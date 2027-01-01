#if canImport(SwiftUI)
import CaliberTerminalKit
import Foundation
import SwiftUI

@available(iOS 15, macOS 12, *)
@MainActor
final class ChaosTerminalAppModel: ObservableObject {
    @Published var profiles: [CaliberPersistedHostProfile] = []
    @Published var activeHostId: String?
    @Published var reconnectMachine = CaliberReconnectStateMachine(preference: .auto)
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
    @Published var sessionActionsModel = CaliberSessionActionsSheetModel(
        sessionId: "main",
        title: "Workstation Shell",
        backend: "tmux",
        cwd: "~",
        isRunning: true
    )

    let bundleVersion = CaliberAppBundleVersion.current()
    private let vault: CaliberKeychainVault
    #if canImport(Network)
    private let networkObserver = CaliberNetworkPathObserver()
    #endif
    private(set) lazy var sceneCoordinator: CaliberScenePhaseCoordinator = {
        CaliberScenePhaseCoordinator(
            declaredBackgroundModes: ["fetch"],
            onForegroundActive: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    _ = self.reconnectMachine.handleScenePhaseChange(.active)
                }
            },
            onBackgroundPause: { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    _ = self.reconnectMachine.handleScenePhaseChange(.background)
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

        loadPersistedProfiles()
        bootstrapViewport()
        startNetworkObserver()
    }

    deinit {
        #if canImport(Network)
        networkObserver.stop()
        #endif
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
        reconnectMachine.statusChip()
    }

    func refreshFleetAndSessions() async throws {
        loadPersistedProfiles()
        if activeProfile == nil {
            throw NSError(
                domain: "CaliberFleetSync",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "No paired workstation yet. Tap Pair or Retry."]
            )
        }
        _ = reconnectMachine.handleScenePhaseChange(.active)
    }

    func formattedHostStaleness(_ profile: CaliberPersistedHostProfile) -> String {
        if case .connected = reconnectMachine.snapshot.state, profile.hostId == activeProfile?.hostId {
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
        if let hostId = activeProfile?.hostId {
            _ = vault.setEndpointPreference(hostId: hostId, preference: pref)
        }
        statusToastMessage = "Transport route set to \(pref.rawValue)"
    }

    func toggleAllowSudo(_ enabled: Bool) {
        sudoPolicy.setAllowSudo(enabled)
        statusToastMessage = sudoPolicy.statusDescription
    }

    func savePairingUri() {
        pairingErrorMessage = nil
        do {
            let parsed = try CaliberPairingUriParser.parse(pairingUriInput)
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
                    _ = vault.saveVault(persisted)
                }
                loadPersistedProfiles()
                activeHostId = profile.hostId
                // Stay in reconnecting state until an actual TLS 1.3 leaf-SPKI handshake succeeds.
                reconnectMachine = CaliberReconnectStateMachine(preference: profile.endpointPreference)
                let endpointLabel = profile.lanHost.isEmpty
                    ? (profile.internetEndpoint ?? profile.hostId)
                    : "\(profile.lanHost):\(profile.lanPort)"
                viewport.append(
                    "[paired] \(profile.displayName) (\(endpointLabel)) saved to Keychain (pending TLS 1.3 SPKI handshake)"
                )
                pairingUriInput = ""
                showPairingSheet = false
                statusToastMessage = "Paired \(profile.displayName) (awaiting TLS 1.3 SPKI handshake)"
            case .temporarilyLocked:
                pairingErrorMessage = "Keychain temporarily locked. Unlock device and retry."
            case .corrupted, .failure:
                pairingErrorMessage = "Unable to persist host profile to Keychain."
            }
        } catch {
            pairingErrorMessage = "Invalid Single-QR pairing URI. Expected chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..."
        }
    }

    func sendCommandLine() {
        let trimmed = commandInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        viewport.append("$ \(trimmed)", isCommandEcho: true)
        if activeProfile == nil {
            viewport.append("[local] No workstation paired yet. Open Pair to scan Single-QR SPKI code.")
        } else {
            viewport.append("[queued] \(reconnectMachine.activePath.chipLabel) (pending handshake): \(trimmed)")
        }
        commandInput = ""
    }

    func sendControlKey(_ label: String) {
        viewport.append("[key] \(label)")
    }

    func handleSessionAction(_ kind: CaliberSessionActionKind) {
        let now = Date().timeIntervalSince1970
        switch kind {
        case .rename:
            sessionActionsModel.resetArm()
            terminateArmed = false
            statusToastMessage = "Queued session rename (pending live daemon link)"
            showSessionActionsSheet = false
        case .detach:
            sessionActionsModel.resetArm()
            terminateArmed = false
            statusToastMessage = "Queued detach request (pending live daemon link)"
            showSessionActionsSheet = false
        case .terminate:
            let outcome = sessionActionsModel.handleTerminateTap(at: now)
            if outcome == .confirmed {
                terminateArmed = false
                viewport.append("[queued] Terminate requested for \(sessionActionsModel.headerTitle) (pending live daemon link)")
                statusToastMessage = "Queued terminate request (pending live daemon link)"
                showSessionActionsSheet = false
            } else if outcome == .armed {
                terminateArmed = true
            }
        case .removeExited:
            sessionActionsModel.resetArm()
            terminateArmed = false
            statusToastMessage = "Cleared local preview session"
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
                _ = self.reconnectMachine.handleNetworkPathChange(pathSnapshot)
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
        }
    }

    private func statusDotColor(pal: CaliberPalette) -> Color {
        switch model.reconnectMachine.snapshot.state {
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

    @ViewBuilder
    private func pairingUriField(pal: CaliberPalette) -> some View {
        let base = TextField(
            CaliberPairingUriParser.defaultPlaceholderUri,
            text: $model.pairingUriInput
        )
        .font(.system(size: 13, design: .monospaced))
        .foregroundStyle(pal.ink)
        .disableAutocorrection(true)
        .padding(.horizontal, 12)
        .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
        .background(pal.l2Elevated, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(pal.border, lineWidth: 1)
        )
        #if os(iOS)
        base.textInputAutocapitalization(.never)
        #else
        base
        #endif
    }

    private func pairingSheetView(pal: CaliberPalette) -> some View {
        ZStack {
            pal.l0Canvas.ignoresSafeArea()
            VStack(spacing: 12) {
                CaliberSharedModalSheet(
                    title: "Single-QR SPKI Pairing",
                    containerPrimaryCtaCount: 1,
                    state: model.pairingErrorMessage == nil ? .default : .error,
                    onDismiss: {
                        model.pairingErrorMessage = nil
                        model.showPairingSheet = false
                    }
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Paste a chaosterm://pair/v1 URI from your workstation daemon.")
                            .font(.system(size: 13))
                            .foregroundStyle(pal.muted)
                        pairingUriField(pal: pal)
                        if let err = model.pairingErrorMessage {
                            Text(err)
                                .font(.system(size: 12))
                                .foregroundStyle(pal.errorText)
                        }
                        CaliberActionButton(
                            title: "Save & Pair Host",
                            isPrimary: true,
                            containerPrimaryCtaCount: 1,
                            state: .default
                        ) {
                            model.savePairingUri()
                        }
                    }
                }
                Spacer()
            }
            .padding(16)
        }
        .preferredColorScheme(model.preferDarkMode ? .dark : .light)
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
