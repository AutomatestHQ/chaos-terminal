#if canImport(SwiftUI)
import CaliberTerminalKit
import Foundation
import SwiftUI

@available(iOS 15, macOS 12, *)
@MainActor
final class ChaosTerminalAppModel: ObservableObject {
    static let pairingPlaceholderUri = CaliberPairingUriParser.defaultPlaceholderUri
    static let pairingUriFormatError =
        "Invalid Single-QR pairing URI. Expected chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..."

    @Published var profiles: [CaliberPersistedHostProfile] = []
    @Published var activeHostId: String?
    @Published var reconnectMachine = CaliberReconnectStateMachine(preference: .auto)
    @Published var transportSnapshot = CaliberReconnectStateMachine(preference: .auto).snapshot
    @Published var sessions: [CaliberWsSessionSummary] = []
    @Published var activeSessionId: String = "main"
    @Published var renameSessionInput: String = ""
    @Published var viewport = CaliberTerminalViewportBuffer()
    @Published var commandInput: String = ""
    @Published var pairingUriInput: String = ""
    @Published var pairingErrorMessage: String?
    @Published var statusToastMessage: String?
    @Published var endpointPreferenceIndex: Int = 0
    @Published var sudoPolicy = CaliberSudoGuardPolicy(hostOs: .linux, allowSudo: false)
    @Published var preferDarkMode: Bool = true
    @Published var showPairingSheet: Bool = false
    @Published var showSettingsSheet: Bool = false
    @Published var showSessionActionsSheet: Bool = false
    @Published var showFleetDrawerSheet: Bool = false
    @Published var terminateArmed: Bool = false
    let fleetSyncAction = CaliberAsyncActionController()
    let reconnectAction = CaliberAsyncActionController()
    let pairAction = CaliberAsyncActionController()
    @Published var sessionActionsModel = CaliberSessionActionsSheetModel(
        sessionId: "main",
        title: "Workstation Shell",
        backend: "tmux",
        cwd: "~",
        isRunning: true
    )

    let bundleVersion = CaliberAppBundleVersion.current()
    private let vault: CaliberKeychainVault
    private var transportClient: CaliberLiveTransportClient?
    #if canImport(Network)
    private let networkObserver = CaliberNetworkPathObserver()
    #endif
    private(set) lazy var sceneCoordinator: CaliberScenePhaseCoordinator = {
        CaliberScenePhaseCoordinator(
            declaredBackgroundModes: ["fetch"],
            onForegroundActive: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    let snap = self.reconnectMachine.handleScenePhaseChange(.active)
                    self.transportSnapshot = snap
                    if let client = self.transportClient {
                        let updated = await client.handleScenePhaseChange(.active)
                        self.transportSnapshot = updated
                        if let active = self.activeProfile, !updated.state.isConnected {
                            try? await client.connect(
                                profile: active,
                                preference: active.endpointPreference
                            )
                        }
                    }
                }
            },
            onBackgroundPause: { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    let snap = self.reconnectMachine.handleScenePhaseChange(.background)
                    self.transportSnapshot = snap
                    if let client = self.transportClient {
                        let updated = await client.handleScenePhaseChange(.background)
                        self.transportSnapshot = updated
                        await client.disconnect()
                    }
                }
            }
        )
    }()

    init() {
        #if canImport(Security)
        self.vault = CaliberKeychainVault()
        #else
        self.vault = CaliberKeychainVault(backend: CaliberInMemoryKeychainBackend())
        #endif

        configureTransportClient()
        loadPersistedProfiles()
        bootstrapViewport()
        startNetworkObserver()
    }

    deinit {
        #if canImport(Network)
        networkObserver.stop()
        #endif
        if let client = transportClient {
            Task {
                await client.disconnect()
            }
        }
    }

    var activeProfile: CaliberPersistedHostProfile? {
        if let activeHostId, let match = profiles.first(where: { $0.hostId == activeHostId }) {
            return match
        }
        return profiles.first
    }

    var shortHostBadgeLabel: String {
        guard let name = activeProfile?.displayName, !name.isEmpty else {
            return "LOCAL"
        }
        return String(name.prefix(12))
    }

    var statusLabel: String {
        transportSnapshot.statusChipText
    }

    var isTransportConnected: Bool {
        transportSnapshot.state.isConnected
    }

    private func configureTransportClient() {
        #if canImport(Network) && canImport(Security)
        self.transportClient = CaliberLiveTransportClient { [weak self] event in
            Task { @MainActor [weak self] in
                self?.handleTransportEvent(event)
            }
        }
        #endif
    }

    private func handleTransportEvent(_ event: CaliberTransportEvent) {
        switch event {
        case .stateChanged(let snap):
            transportSnapshot = snap
            switch snap.state {
            case .connected(let path):
                _ = reconnectMachine.markConnected(path: path)
            case .offline(let code):
                _ = reconnectMachine.markOffline(errorCode: code)
            case .pausedBackground:
                _ = reconnectMachine.handleScenePhaseChange(.background)
            case .reconnecting:
                break
            }
        case .sessionsUpdated(let updatedSessions, _, let allowSudo, let hostOsFamily):
            sessions = updatedSessions
            if let osRaw = hostOsFamily?.lowercased(),
               let parsedOs = CaliberSudoGuardPolicy.HostOsKind(rawValue: osRaw) {
                sudoPolicy = CaliberSudoGuardPolicy(
                    hostOs: parsedOs,
                    allowSudo: allowSudo ?? sudoPolicy.allowSudo
                )
            } else if let allowSudo {
                sudoPolicy.setAllowSudo(allowSudo)
            }
            if let current = updatedSessions.first(where: { $0.sessionId == activeSessionId })
                ?? updatedSessions.first {
                selectSession(current)
            }
        case .outputReceived(_, let text, _):
            let clean = text.replacingOccurrences(of: "\r\n", with: "\n")
            for rawLine in clean.split(separator: "\n", omittingEmptySubsequences: true) {
                viewport.append(String(rawLine))
            }
        case .sessionExited(let sid, let exitCode):
            viewport.append("[session \(sid)] exited (code \(exitCode))")
            if sid == sessionActionsModel.sessionId {
                let existing = sessions.first(where: { $0.sessionId == sid })
                sessionActionsModel = CaliberSessionActionsSheetModel(
                    sessionId: sid,
                    title: existing?.title ?? sessionActionsModel.headerTitle,
                    backend: existing?.backend ?? "tmux",
                    cwd: existing?.cwd ?? "~",
                    isRunning: false
                )
            }
        case .serverError(let code, let message):
            let safe = CaliberAsyncActionStateMachine.redactErrorMessage(
                message.isEmpty ? code : "\(code): \(message)"
            )
            statusToastMessage = safe
        }
    }

    func selectSession(_ summary: CaliberWsSessionSummary) {
        activeSessionId = summary.sessionId
        renameSessionInput = summary.title
        sessionActionsModel = CaliberSessionActionsSheetModel(
            sessionId: summary.sessionId,
            title: summary.title,
            backend: summary.backend,
            cwd: summary.cwd,
            isRunning: summary.alive
        )
    }

    func refreshFleetAndSessions() async throws {
        loadPersistedProfiles()
        guard let active = activeProfile else {
            throw NSError(
                domain: "CaliberFleetSync",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "No paired workstation yet. Tap Pair or Retry."]
            )
        }
        guard let client = transportClient else {
            throw CaliberTransportError.invalidEndpoint
        }
        if isTransportConnected {
            try await client.requestSessionList()
        } else {
            try await client.connect(profile: active, preference: active.endpointPreference)
        }
    }

    func formattedHostStaleness(_ profile: CaliberPersistedHostProfile) -> String {
        if isTransportConnected, profile.hostId == activeProfile?.hostId {
            return "Online"
        }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        return CaliberRelativeStalenessFormatter.formatStatus(
            statusBadge: "Offline",
            lastSeenEpochMs: profile.updatedAtEpochMs,
            nowEpochMs: nowMs
        )
    }

    func applyEndpointPreference(index: Int) {
        let all: [CaliberEndpointPreference] = [.auto, .lanOnly, .internetOnly, .beaconOnly]
        let clamped = max(0, min(index, all.count - 1))
        endpointPreferenceIndex = clamped
        let pref = all[clamped]
        reconnectMachine = CaliberReconnectStateMachine(preference: pref)
        transportSnapshot = reconnectMachine.snapshot
        if let hostId = activeProfile?.hostId {
            _ = vault.setEndpointPreference(hostId: hostId, preference: pref)
            loadPersistedProfiles()
        }
        statusToastMessage = "Transport route set to \(pref.rawValue)"
        if let active = activeProfile, let client = transportClient {
            Task { @MainActor in
                try? await client.connect(profile: active, preference: pref)
            }
        }
    }

    func toggleAllowSudo(_ enabled: Bool) {
        sudoPolicy.setAllowSudo(enabled)
        statusToastMessage = sudoPolicy.statusDescription
        if isTransportConnected, let client = transportClient {
            Task { @MainActor in
                do {
                    try await client.sendSudoPolicy(allowSudo: sudoPolicy.allowSudo)
                } catch {
                    statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                        error.localizedDescription
                    )
                }
            }
        }
    }

    func persistAndConnect(parsed: CaliberPairingUri) async throws {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let existingCustomNames = profiles
            .first(where: { $0.hostId == parsed.hostId })?
            .customSessionNames ?? [:]
        let profile = parsed.toHostProfile(
            customSessionNames: existingCustomNames,
            updatedAtEpochMs: nowMs
        )
        switch vault.upsertProfile(profile) {
        case .saved:
            if case .found(var persisted) = vault.loadVault() {
                persisted.activeHostId = profile.hostId
                guard vault.saveVault(persisted) == .saved else {
                    let msg = "Unable to persist active host selection to Keychain."
                    pairingErrorMessage = msg
                    throw NSError(
                        domain: "CaliberPairing",
                        code: 4,
                        userInfo: [NSLocalizedDescriptionKey: msg]
                    )
                }
            }
            loadPersistedProfiles()
            activeHostId = profile.hostId
            reconnectMachine = CaliberReconnectStateMachine(preference: profile.endpointPreference)
            transportSnapshot = reconnectMachine.snapshot
            let endpointLabel = profile.lanHost.isEmpty
                ? (profile.internetEndpoint ?? profile.hostId)
                : "\(profile.lanHost):\(profile.lanPort)"
            viewport.append(
                "[paired] \(profile.displayName) (\(endpointLabel)) saved to Keychain; initiating TLS 1.3 SPKI link"
            )
            pairingUriInput = ""
            statusToastMessage = "Paired \(profile.displayName)"
            if let client = transportClient {
                Task { @MainActor in
                    do {
                        try await client.connect(
                            profile: profile,
                            preference: profile.endpointPreference
                        )
                    } catch {
                        self.statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                            error.localizedDescription
                        )
                    }
                }
            }
        case .temporarilyLocked:
            let msg = "Keychain temporarily locked. Unlock device and retry."
            pairingErrorMessage = msg
            throw NSError(
                domain: "CaliberPairing",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: msg]
            )
        case .corrupted, .failure:
            let msg = "Unable to persist host profile to Keychain."
            pairingErrorMessage = msg
            throw NSError(
                domain: "CaliberPairing",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: msg]
            )
        }
    }

    func savePairingUri() {
        pairingErrorMessage = nil
        do {
            let parsed = try CaliberPairingUriParser.parse(pairingUriInput)
            Task { @MainActor in
                do {
                    try await persistAndConnect(parsed: parsed)
                    showPairingSheet = false
                } catch {
                    pairingErrorMessage = error.localizedDescription
                }
            }
        } catch {
            pairingErrorMessage = Self.pairingUriFormatError
        }
    }

    func sendCommandLine() {
        let trimmed = commandInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        viewport.append("$ \(trimmed)", isCommandEcho: true)
        commandInput = ""
        guard let active = activeProfile else {
            viewport.append("[local] No workstation paired yet. Open Pair to scan Single-QR SPKI code.")
            return
        }
        guard let client = transportClient else {
            statusToastMessage = "Live TLS 1.3 transport unavailable on this platform"
            return
        }
        Task { @MainActor in
            do {
                if !self.isTransportConnected {
                    try await client.connect(profile: active, preference: active.endpointPreference)
                }
                let liveSessionId = self.activeSessionId
                try await client.sendCommandLine(trimmed, sessionId: liveSessionId)
            } catch {
                let redacted = CaliberAsyncActionStateMachine.redactErrorMessage(error.localizedDescription)
                self.viewport.append("[error] Send failed: \(redacted)")
                self.statusToastMessage = redacted
            }
        }
    }

    func sendControlKey(_ label: String) {
        viewport.append("[key] \(label)")
        guard isTransportConnected, let client = transportClient else {
            return
        }
        let targetSessionId = activeSessionId
        Task { @MainActor in
            do {
                try await client.sendControlKey(label, sessionId: targetSessionId)
            } catch {
                self.statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                    error.localizedDescription
                )
            }
        }
    }

    func handleSessionAction(_ kind: CaliberSessionActionKind) {
        let now = Date().timeIntervalSince1970
        let targetSessionId = sessionActionsModel.sessionId
        let targetSessionTitle = sessionActionsModel.headerTitle
        let existingSession = sessions.first(where: { $0.sessionId == targetSessionId })
        switch kind {
        case .rename:
            sessionActionsModel.resetArm()
            terminateArmed = false
            let candidate = renameSessionInput.trimmingCharacters(in: .whitespacesAndNewlines)
            let nextTitle = candidate.isEmpty ? targetSessionTitle : candidate
            let saveRes = vault.setCustomSessionName(sessionId: targetSessionId, customName: nextTitle)
            if saveRes != .saved {
                statusToastMessage = "Keychain busy; retrying live rename"
            }
            sessionActionsModel = CaliberSessionActionsSheetModel(
                sessionId: targetSessionId,
                title: nextTitle,
                backend: existingSession?.backend ?? "tmux",
                cwd: existingSession?.cwd ?? "~",
                isRunning: sessionActionsModel.isRunning
            )
            showSessionActionsSheet = false
            guard let client = transportClient else {
                statusToastMessage = "Saved local session title"
                return
            }
            Task { @MainActor in
                do {
                    try await client.renameSession(sessionId: targetSessionId, title: nextTitle)
                    self.statusToastMessage = "Renamed session to \(nextTitle)"
                } catch {
                    self.statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                        error.localizedDescription
                    )
                }
            }
        case .detach:
            sessionActionsModel.resetArm()
            terminateArmed = false
            showSessionActionsSheet = false
            guard let client = transportClient else {
                statusToastMessage = "Offline [PathUnavailable]"
                return
            }
            Task { @MainActor in
                do {
                    try await client.detachSession(sessionId: targetSessionId)
                    self.statusToastMessage = "Detached from \(targetSessionTitle)"
                } catch {
                    self.statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                        error.localizedDescription
                    )
                }
            }
        case .terminate:
            let outcome = sessionActionsModel.handleTerminateTap(at: now)
            if outcome == .confirmed {
                terminateArmed = false
                showSessionActionsSheet = false
                guard let client = transportClient else {
                    statusToastMessage = "Offline [PathUnavailable]"
                    return
                }
                Task { @MainActor in
                    do {
                        try await client.terminateSession(sessionId: targetSessionId, force: false)
                        self.viewport.append("[session \(targetSessionId)] Terminate requested")
                        self.statusToastMessage = "Terminate requested for \(targetSessionTitle)"
                    } catch {
                        self.statusToastMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                            error.localizedDescription
                        )
                    }
                }
            } else if outcome == .armed {
                terminateArmed = true
            }
        case .removeExited:
            sessionActionsModel.resetArm()
            terminateArmed = false
            sessions.removeAll(where: { $0.sessionId == targetSessionId })
            statusToastMessage = "Removed exited session"
            showSessionActionsSheet = false
        case .cancel:
            sessionActionsModel.resetArm()
            terminateArmed = false
            showSessionActionsSheet = false
        }
    }

    private func loadPersistedProfiles() {
        switch vault.loadVault() {
        case .found(let payload):
            profiles = payload.profiles
            activeHostId = payload.activeHostId ?? payload.profiles.first?.hostId
            if let active = activeProfile {
                reconnectMachine = CaliberReconnectStateMachine(preference: active.endpointPreference)
                if !transportSnapshot.state.isConnected {
                    transportSnapshot = reconnectMachine.snapshot
                }
                switch active.endpointPreference {
                case .auto: endpointPreferenceIndex = 0
                case .lanOnly: endpointPreferenceIndex = 1
                case .internetOnly: endpointPreferenceIndex = 2
                case .beaconOnly: endpointPreferenceIndex = 3
                }
            }
        case .notFound, .temporarilyLocked, .corrupted, .failure:
            profiles = []
            activeHostId = nil
        }
    }

    private func bootstrapViewport() {
        viewport.append("Chaos Terminal iOS (\(bundleVersion.versionName))")
        viewport.append("TLS 1.3 leaf SPKI pinning ready. Allow sudo: OFF by default.")
        if let active = activeProfile {
            let endpointLabel = active.lanHost.isEmpty
                ? (active.internetEndpoint ?? active.hostId)
                : "\(active.lanHost):\(active.lanPort)"
            viewport.append("Active workstation: \(active.displayName) (\(endpointLabel))")
        } else {
            viewport.append("Tap Pair to enroll a workstation via Single-QR SPKI code.")
        }
    }

    private func startNetworkObserver() {
        #if canImport(Network)
        networkObserver.start { [weak self] pathSnapshot in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let snap = self.reconnectMachine.handleNetworkPathChange(pathSnapshot)
                self.transportSnapshot = snap
                if let client = self.transportClient {
                    let updated = await client.handleNetworkPathChange(pathSnapshot)
                    self.transportSnapshot = updated
                }
            }
        }
        #endif
    }
}

@available(iOS 15, macOS 12, *)
struct ChaosTerminalRootView: View {
    @StateObject private var model = ChaosTerminalAppModel()

    var body: some View {
        let pal = CaliberPalette(colorScheme: model.preferDarkMode ? .dark : .light)
        ZStack {
            pal.l0Canvas.ignoresSafeArea()
            VStack(spacing: 10) {
                topStatusBar(pal: pal)
                RootSyncErrorBannerSlot(model: model, syncAction: model.fleetSyncAction)
                if let toast = model.statusToastMessage {
                    CaliberToastBanner(
                        message: toast,
                        dotColor: statusDotColor(pal: pal),
                        state: .default
                    )
                }
                terminalViewport(pal: pal)
                keybarStrip(pal: pal)
                commandComposer(pal: pal)
            }
            .padding(12)
        }
        .preferredColorScheme(model.preferDarkMode ? .dark : .light)
        .caliberSceneLifecycle(coordinator: model.sceneCoordinator)
        .sheet(isPresented: $model.showPairingSheet) {
            pairingSheetView(pal: pal)
        }
        .sheet(isPresented: $model.showSettingsSheet) {
            settingsSheetView(pal: pal)
        }
        .sheet(isPresented: $model.showSessionActionsSheet) {
            sessionActionsSheetView(pal: pal)
        }
        .sheet(isPresented: $model.showFleetDrawerSheet) {
            fleetDrawerSheetView(pal: pal)
        }
        .onDisappear {
            model.fleetSyncAction.cancelAndReset()
            model.reconnectAction.cancelAndReset()
            model.pairAction.cancelAndReset()
        }
    }

    private func statusDotColor(pal: CaliberPalette) -> Color {
        switch model.transportSnapshot.state {
        case .connected:
            return pal.statusConnected
        case .reconnecting:
            return pal.statusReconnecting
        case .pausedBackground:
            return pal.statusInactive
        case .offline:
            return pal.errorText
        }
    }

    private func topStatusBar(pal: CaliberPalette) -> some View {
        HStack(spacing: 6) {
            CaliberStatusIndicator(
                label: model.statusLabel,
                dotColor: statusDotColor(pal: pal),
                state: .default
            )
            .lineLimit(1)
            .truncationMode(.tail)
            .layoutPriority(1)
            Spacer(minLength: 4)
            CaliberAsyncActionButton(
                idleTitle: "\u{21BB}",
                loadingTitle: "",
                variant: .quietSecondaryK03,
                controller: model.fleetSyncAction
            ) {
                try await model.refreshFleetAndSessions()
            }
            .accessibilityLabel("Refresh sessions and fleet hosts")
            Button {
                model.showFleetDrawerSheet = true
            } label: {
                CaliberSquircleBadge(
                    label: model.shortHostBadgeLabel,
                    state: .default
                )
                .lineLimit(1)
                .truncationMode(.tail)
            }
            .buttonStyle(.plain)
            Button {
                model.showPairingSheet = true
            } label: {
                CaliberSquircleBadge(label: "Pair", state: .default)
            }
            .buttonStyle(.plain)
            Button {
                model.showSettingsSheet = true
            } label: {
                CaliberSquircleBadge(label: "Cfg", state: .default)
            }
            .buttonStyle(.plain)
        }
    }

    private func terminalViewport(pal: CaliberPalette) -> some View {
        CaliberCardSurface(tier: 1, innerRadius: 8, padding: 10, containerPrimaryCtaCount: 0) {
            ScrollViewReader { proxy in
                ScrollView(.vertical) {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(model.viewport.lines) { line in
                            Text(line.text)
                                .font(.system(size: 13, weight: line.isCommandEcho ? .semibold : .regular, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(line.isCommandEcho ? pal.ink : pal.muted)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(line.id)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .onChange(of: model.viewport.latestLineId) { latest in
                    guard model.viewport.isPinnedToBottom, let latest else { return }
                    // [17] FrequencyZeroGate: 0ms bottom-pinned viewport follow, 0 SIGWINCH.
                    var tx = Transaction()
                    tx.disablesAnimations = true
                    withTransaction(tx) {
                        proxy.scrollTo(latest, anchor: .bottom)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func keybarStrip(pal: CaliberPalette) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(["ESC", "TAB", "CTRL+C", "UP", "DOWN"], id: \.self) { key in
                    Button {
                        model.sendControlKey(key)
                    } label: {
                        Text(key)
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundStyle(pal.ink)
                            .padding(.horizontal, 12)
                            .frame(
                                minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
                                minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
                            )
                            .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .stroke(pal.border, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .transaction { tx in tx.animation = nil }
                }
            }
        }
    }

    private func commandComposer(pal: CaliberPalette) -> some View {
        HStack(spacing: 8) {
            commandField(pal: pal)
            CaliberActionButton(
                title: "Send",
                isPrimary: true,
                containerPrimaryCtaCount: 1,
                state: .default
            ) {
                model.sendCommandLine()
            }
        }
    }

    @ViewBuilder
    private func commandField(pal: CaliberPalette) -> some View {
        let base = TextField("Type command...", text: $model.commandInput)
            .font(.system(size: 14, weight: .regular, design: .monospaced))
            .foregroundStyle(pal.ink)
            .disableAutocorrection(true)
            .padding(.horizontal, 12)
            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
            .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(pal.border, lineWidth: 1)
            )
            .onSubmit {
                model.sendCommandLine()
            }
            .transaction { tx in tx.animation = nil }
        #if os(iOS)
        base.textInputAutocapitalization(.never)
        #else
        base
        #endif
    }

    private func pairingSheetView(pal: CaliberPalette) -> some View {
        CaliberQrPairingSheetView(
            pairingUriInput: $model.pairingUriInput,
            pairingErrorMessage: $model.pairingErrorMessage,
            preferDarkMode: model.preferDarkMode,
            pairAction: model.pairAction,
            onPaired: { parsed in
                try await model.persistAndConnect(parsed: parsed)
            },
            onDismiss: {
                model.pairingErrorMessage = nil
                model.showPairingSheet = false
            }
        )
    }

    private func settingsSheetView(pal: CaliberPalette) -> some View {
        ZStack {
            pal.l0Canvas.ignoresSafeArea()
            VStack(spacing: 12) {
                CaliberSharedModalSheet(
                    title: "Workspace Settings",
                    containerPrimaryCtaCount: 0,
                    state: .default,
                    onDismiss: { model.showSettingsSheet = false }
                ) {
                    VStack(alignment: .leading, spacing: 14) {
                        Text("Transport Routing")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(pal.muted)
                        CaliberSegmentedSwitch(
                            options: ["Auto", "LAN", "Internet", "Beacon"],
                            selectedIndex: Binding(
                                get: { model.endpointPreferenceIndex },
                                set: { model.applyEndpointPreference(index: $0) }
                            )
                        )
                        Toggle(
                            "Allow sudo (Linux / macOS)",
                            isOn: Binding(
                                get: { model.sudoPolicy.allowSudo },
                                set: { model.toggleAllowSudo($0) }
                            )
                        )
                        .disabled(!model.sudoPolicy.isSupportedOnHost)
                        .foregroundStyle(pal.ink)
                        .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                        Text(model.sudoPolicy.statusDescription)
                            .font(.system(size: 12))
                            .foregroundStyle(pal.muted)

                        SettingsReconnectSection(model: model, reconnectAction: model.reconnectAction)
                        Toggle("Obsidian Dark Theme", isOn: $model.preferDarkMode)
                            .foregroundStyle(pal.ink)
                            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)

                        Divider().background(pal.border)
                        Text(model.bundleVersion.footerText)
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(pal.muted)
                            .frame(maxWidth: .infinity, alignment: .center)
                    }
                }
                Spacer()
            }
            .padding(16)
        }
        .preferredColorScheme(model.preferDarkMode ? .dark : .light)
    }

    private func fleetDrawerSheetView(pal: CaliberPalette) -> some View {
        FleetDrawerSheetContent(
            model: model,
            syncAction: model.fleetSyncAction,
            pal: pal
        )
    }

    private func sessionActionsSheetView(pal: CaliberPalette) -> some View {
        ZStack {
            pal.l0Canvas.ignoresSafeArea()
            VStack(spacing: 12) {
                CaliberSharedModalSheet(
                    title: model.sessionActionsModel.headerTitle,
                    containerPrimaryCtaCount: 0,
                    state: model.terminateArmed ? .error : .default,
                    onDismiss: { model.handleSessionAction(.cancel) }
                ) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(model.sessionActionsModel.metadataLine)
                            .font(.system(size: 12))
                            .foregroundStyle(pal.muted)
                        TextField("Session title", text: $model.renameSessionInput)
                            .font(.system(size: 13))
                            .foregroundStyle(pal.ink)
                            .padding(.horizontal, 12)
                            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                            .background(pal.l2Elevated, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .stroke(pal.interactiveBorder, lineWidth: 1)
                            )
                            .accessibilityLabel("New session title")
                        if model.terminateArmed {
                            CaliberToastBanner(
                                message: "Terminate armed: tap again within 4s to confirm",
                                dotColor: pal.errorText,
                                state: .error
                            )
                        }
                        ForEach(Array(model.sessionActionsModel.actions.enumerated()), id: \.offset) { idx, item in
                            if idx == model.sessionActionsModel.destructiveDividerIndex {
                                Divider().background(pal.border)
                            }
                            let rowTitle = (item.kind == .terminate)
                                ? CaliberSessionActionsSheetModel.terminateTitle(armed: model.terminateArmed)
                                : item.title
                            CaliberActionButton(
                                title: rowTitle,
                                isPrimary: false,
                                containerPrimaryCtaCount: 0,
                                state: item.isDestructive ? .error : .default
                            ) {
                                model.handleSessionAction(item.kind)
                            }
                        }
                    }
                }
                Spacer()
            }
            .padding(16)
        }
        .preferredColorScheme(model.preferDarkMode ? .dark : .light)
    }
}

@available(iOS 15, macOS 12, *)
private struct RootSyncErrorBannerSlot: View {
    @ObservedObject var model: ChaosTerminalAppModel
    @ObservedObject var syncAction: CaliberAsyncActionController

    var body: some View {
        if syncAction.machine.phase == .error {
            CaliberAsyncErrorRetryBanner(message: syncAction.machine.redactedError) {
                Task { @MainActor in
                    await syncAction.run {
                        try await model.refreshFleetAndSessions()
                    }
                }
            }
        }
    }
}

@available(iOS 15, macOS 12, *)
private struct SettingsReconnectSection: View {
    @ObservedObject var model: ChaosTerminalAppModel
    @ObservedObject var reconnectAction: CaliberAsyncActionController

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            CaliberAsyncActionButton(
                idleTitle: "Reconnect Now",
                loadingTitle: "Reconnecting...",
                variant: .quietSecondaryK03,
                cancelOnDisappear: true,
                controller: reconnectAction
            ) {
                try await model.refreshFleetAndSessions()
            }
            if reconnectAction.machine.phase == .error {
                CaliberAsyncErrorRetryBanner(message: reconnectAction.machine.redactedError) {
                    Task { @MainActor in
                        await reconnectAction.run {
                            try await model.refreshFleetAndSessions()
                        }
                    }
                }
            }
        }
    }
}

@available(iOS 15, macOS 12, *)
private struct FleetDrawerSheetContent: View {
    @ObservedObject var model: ChaosTerminalAppModel
    @ObservedObject var syncAction: CaliberAsyncActionController
    let pal: CaliberPalette

    var body: some View {
        ZStack {
            pal.l0Canvas.ignoresSafeArea()
            VStack(spacing: 12) {
                CaliberSharedModalSheet(
                    title: "Sessions & Fleet Hosts",
                    containerPrimaryCtaCount: 0,
                    state: syncAction.machine.phase == .error ? .error : .default,
                    onDismiss: { model.showFleetDrawerSheet = false }
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            if !syncAction.machine.freshnessText.isEmpty {
                                Text(syncAction.machine.freshnessText)
                                    .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(pal.muted)
                            } else {
                                Text("Pull down to refresh hosts")
                                    .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt))
                                    .foregroundStyle(pal.muted)
                            }
                            Spacer()
                            CaliberAsyncActionButton(
                                idleTitle: "\u{21BB} Sync",
                                loadingTitle: "Sync",
                                variant: .quietSecondaryK03,
                                controller: syncAction
                            ) {
                                try await model.refreshFleetAndSessions()
                            }
                        }
                        if syncAction.machine.phase == .error {
                            CaliberAsyncErrorRetryBanner(message: syncAction.machine.redactedError) {
                                Task { @MainActor in
                                    await syncAction.run {
                                        try await model.refreshFleetAndSessions()
                                    }
                                }
                            }
                        }
                        List {
                            ForEach(model.profiles, id: \.hostId) { profile in
                                Button {
                                    model.activeHostId = profile.hostId
                                    model.showFleetDrawerSheet = false
                                } label: {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(profile.displayName)
                                            .font(.system(size: CaliberTerminalTokens.chromeTextPrimaryPt, weight: .semibold))
                                            .foregroundStyle(pal.ink)
                                        Text(model.formattedHostStaleness(profile))
                                            .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, design: .monospaced))
                                            .monospacedDigit()
                                            .foregroundStyle(pal.muted)
                                    }
                                    .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt, alignment: .leading)
                                }
                                .buttonStyle(.plain)
                                .listRowBackground(model.preferDarkMode ? pal.l1Surface : pal.l0Canvas)
                            }
                            ForEach(model.sessions) { session in
                                Button {
                                    model.selectSession(session)
                                    model.showFleetDrawerSheet = false
                                } label: {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(session.title.isEmpty ? session.sessionId : session.title)
                                            .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .medium))
                                            .foregroundStyle(pal.ink)
                                        Text("\(session.alive ? "Running" : "Exited") \u{00B7} \(session.backend)")
                                            .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, design: .monospaced))
                                            .monospacedDigit()
                                            .foregroundStyle(pal.muted)
                                    }
                                    .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt, alignment: .leading)
                                }
                                .buttonStyle(.plain)
                                .listRowBackground(model.preferDarkMode ? pal.l1Surface : pal.l0Canvas)
                            }
                            Button {
                                model.showFleetDrawerSheet = false
                                model.showSessionActionsSheet = true
                            } label: {
                                Text("Session Actions...")
                                    .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .medium))
                                    .foregroundStyle(pal.ink)
                                    .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt, alignment: .leading)
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(model.preferDarkMode ? pal.l1Surface : pal.l0Canvas)
                        }
                        .listStyle(.plain)
                        .refreshable {
                            await syncAction.run {
                                try await model.refreshFleetAndSessions()
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
        .preferredColorScheme(model.preferDarkMode ? .dark : .light)
    }
}

@available(iOS 15, macOS 12, *)
@main
struct ChaosTerminalApp: App {
    var body: some Scene {
        WindowGroup {
            ChaosTerminalRootView()
        }
    }
}
#endif
