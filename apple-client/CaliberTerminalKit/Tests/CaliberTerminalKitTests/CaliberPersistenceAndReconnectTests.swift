import Foundation
import XCTest
@testable import CaliberTerminalKit

final class CaliberPersistenceAndReconnectTests: XCTestCase {

    private let pinCurrent = String(repeating: "a", count: 64)
    private let pinNext = String(repeating: "b", count: 64)
    private let pinOther = String(repeating: "c", count: 64)

    func testAppleAppIdentityAndLocalDescriptor() {
        XCTAssertEqual(CaliberAppleAppIdentity.cfBundleDisplayName, "Chaos Terminal")
        XCTAssertEqual(CaliberAppleAppIdentity.bundleIdentifier, "io.shafthq.chaosterm.apple")
        XCTAssertEqual(CaliberAppleAppIdentity.localHostUri, "local://host")
        XCTAssertEqual(CaliberAppleAppIdentity.localDeepLinkUri, "chaosterm://local")
        XCTAssertEqual(CaliberAppleAppIdentity.localSessionBadge, "LOCAL")
        XCTAssertEqual(CaliberAppleAppIdentity.localIosOsFamily, "ios")

        let descriptor = CaliberAppleSwiftTermContract.iosLocalHostDescriptor()
        XCTAssertTrue(CaliberAppleSwiftTermContract.validateLocalHostDescriptor(descriptor))
        XCTAssertTrue(CaliberAppleSwiftTermContract.isLocalHostUri("local://host"))
        XCTAssertTrue(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local"))
        XCTAssertTrue(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local?cwd=/tmp&label=Shell"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local#frag"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://user@local"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local?cwd=../etc"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local?bad=1"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("chaosterm://local?cwd=/a&cwd=/b"))
        XCTAssertFalse(CaliberAppleSwiftTermContract.isLocalHostUri("https://example.com"))
    }

    func testKeychainVaultColdRestartAndTransientLockRecovery() {
        let backend = CaliberInMemoryKeychainBackend()
        let firstLaunchVault = CaliberKeychainVault(backend: backend)

        let profile = CaliberPersistedHostProfile(
            hostId: "workstation-1",
            displayName: "Primary Mac",
            lanHost: "192.168.1.50",
            lanPort: 8443,
            internetEndpoint: "wss://relay.example.invalid/ws",
            currentSpkiSha256Hex: pinCurrent,
            nextSpkiSha256Hex: pinNext,
            endpointPreference: .auto,
            customSessionNames: ["sess-1": "Build Runner"],
            updatedAtEpochMs: 1_700_000_000_000
        )

        XCTAssertEqual(firstLaunchVault.upsertProfile(profile), .saved)
        XCTAssertEqual(
            backend.lastAccessibilityTag(
                service: CaliberKeychainVault.defaultService,
                account: CaliberKeychainVault.defaultAccount
            ),
            CaliberKeychainAccessibility.afterFirstUnlockThisDeviceOnly
        )
        XCTAssertEqual(
            firstLaunchVault.setEndpointPreference(hostId: "workstation-1", preference: .internetOnly),
            .saved
        )
        XCTAssertEqual(
            firstLaunchVault.setCustomSessionName(sessionId: "sess-2", customName: "Logs"),
            .saved
        )
        XCTAssertEqual(
            firstLaunchVault.updatePins(
                hostId: "workstation-1",
                currentSpkiSha256Hex: pinNext,
                nextSpkiSha256Hex: pinOther
            ),
            .saved
        )

        // Simulate transient Keychain lock (errSecInteractionNotAllowed = -25308)
        backend.setLocked(true)
        XCTAssertEqual(
            firstLaunchVault.loadVault(),
            .temporarilyLocked(osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus)
        )
        XCTAssertEqual(
            firstLaunchVault.loadProfiles(),
            .temporarilyLocked(osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus)
        )
        XCTAssertEqual(
            firstLaunchVault.upsertProfile(profile),
            .temporarilyLocked(osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus)
        )
        XCTAssertEqual(
            firstLaunchVault.updatePins(
                hostId: "workstation-1",
                currentSpkiSha256Hex: pinOther,
                nextSpkiSha256Hex: nil
            ),
            .temporarilyLocked(osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus)
        )
        XCTAssertEqual(
            firstLaunchVault.removeProfile(hostId: "workstation-1"),
            .temporarilyLocked(osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus)
        )
        // Must NEVER delete stored credentials on transient lock
        XCTAssertEqual(backend.deleteCallCount, 0)

        // Simulate cold restart after device unlock
        backend.setLocked(false)
        let restartedVault = CaliberKeychainVault(backend: backend)
        guard case .found(let loadedVault) = restartedVault.loadVault() else {
            return XCTFail("Expected persisted vault payload after cold restart")
        }
        XCTAssertEqual(loadedVault.activeHostId, "workstation-1")
        XCTAssertEqual(loadedVault.profiles.count, 1)
        XCTAssertEqual(loadedVault.profiles[0].currentSpkiSha256Hex, pinNext)
        XCTAssertEqual(loadedVault.profiles[0].nextSpkiSha256Hex, pinOther)
        XCTAssertEqual(loadedVault.profiles[0].endpointPreference, .internetOnly)
        XCTAssertEqual(loadedVault.endpointPreferences["workstation-1"], .internetOnly)
        XCTAssertEqual(loadedVault.customSessionNames["sess-1"], "Build Runner")
        XCTAssertEqual(loadedVault.customSessionNames["sess-2"], "Logs")
        XCTAssertEqual(backend.deleteCallCount, 0)
    }

    func testKeychainVaultCorruptedReadNeverWipesAndRemoveWorksWhenUnlocked() {
        let backend = CaliberInMemoryKeychainBackend()
        XCTAssertEqual(
            backend.writeData(
                service: CaliberKeychainVault.defaultService,
                account: CaliberKeychainVault.defaultAccount,
                data: Data("not-json".utf8),
                accessibilityTag: CaliberKeychainAccessibility.afterFirstUnlockThisDeviceOnly
            ),
            .saved
        )
        let vault = CaliberKeychainVault(backend: backend)
        XCTAssertEqual(vault.loadVault(), .corrupted)
        XCTAssertEqual(vault.loadProfiles(), .corrupted)
        XCTAssertEqual(backend.deleteCallCount, 0)

        let freshBackend = CaliberInMemoryKeychainBackend()
        let freshVault = CaliberKeychainVault(backend: freshBackend)
        let profile = CaliberPersistedHostProfile(
            hostId: "h1",
            displayName: "Host 1",
            lanHost: "10.0.0.5",
            lanPort: 8443,
            currentSpkiSha256Hex: pinCurrent
        )
        XCTAssertEqual(freshVault.upsertProfile(profile), .saved)
        XCTAssertEqual(freshVault.removeProfile(hostId: "h1"), .saved)
        guard case .found(let profiles) = freshVault.loadProfiles() else {
            return XCTFail("Expected empty profile list after explicit removal")
        }
        XCTAssertTrue(profiles.isEmpty)
    }

    func testReconnectBackoffScheduleAndImmediateWakeResets() {
        var sm = CaliberReconnectStateMachine(preference: .auto)
        XCTAssertEqual(sm.failoverOrder, [.lanMtls, .internetWssE2ee, .rendezvousBeacon])
        XCTAssertEqual(sm.snapshot.statusChipText, "Reconnecting \u{00B7} LAN mTLS 1.3")

        let expectedDelays: [Int64] = [500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]
        for (idx, expected) in expectedDelays.enumerated() {
            let snap = sm.recordFailure(errorCode: "URLError")
            XCTAssertEqual(snap.attempt, idx + 1)
            XCTAssertEqual(snap.nextDelayMs, expected)
        }

        // 1) Immediate reset on NWPathMonitor network regain
        let offlinePath = CaliberNetworkPathSnapshot(
            isSatisfied: false,
            primaryInterface: .none,
            timestampMs: 100
        )
        let offlineSnap = sm.handleNetworkPathChange(offlinePath)
        XCTAssertEqual(offlineSnap.statusChipText, "Offline [NoNetwork]")

        let wifiPath = CaliberNetworkPathSnapshot(
            isSatisfied: true,
            primaryInterface: .wifi,
            timestampMs: 200
        )
        let regainSnap = sm.handleNetworkPathChange(wifiPath)
        XCTAssertEqual(regainSnap.attempt, 0)
        XCTAssertEqual(regainSnap.nextDelayMs, 0)
        XCTAssertEqual(regainSnap.activePath, .lanMtls)
        XCTAssertEqual(regainSnap.lastWakeTrigger, .networkRegained)

        // 2) Immediate reset on Wi-Fi <-> cellular interface switch
        _ = sm.recordFailure(errorCode: "URLError")
        _ = sm.recordFailure(errorCode: "URLError")
        XCTAssertEqual(sm.advanceFailoverPath(), .internetWssE2ee)
        XCTAssertEqual(sm.snapshot.statusChipText, "Reconnecting \u{00B7} Internet E2EE")

        let cellularPath = CaliberNetworkPathSnapshot(
            isSatisfied: true,
            primaryInterface: .cellular,
            isExpensive: true,
            timestampMs: 300
        )
        let switchSnap = sm.handleNetworkPathChange(cellularPath)
        XCTAssertEqual(switchSnap.attempt, 0)
        XCTAssertEqual(switchSnap.nextDelayMs, 0)
        XCTAssertEqual(switchSnap.activePath, .lanMtls)
        XCTAssertEqual(switchSnap.lastWakeTrigger, .interfaceSwitched)

        // 3) Immediate reset on scenePhase == .active
        _ = sm.recordFailure(errorCode: "TLSError")
        _ = sm.recordFailure(errorCode: "TLSError")
        let bgSnap = sm.handleScenePhaseChange(.background)
        XCTAssertEqual(bgSnap.statusChipText, "Paused \u{00B7} Background")
        let fgSnap = sm.handleScenePhaseChange(.active)
        XCTAssertEqual(fgSnap.attempt, 0)
        XCTAssertEqual(fgSnap.nextDelayMs, 0)
        XCTAssertEqual(fgSnap.lastWakeTrigger, .foregroundActive)

        // 4) Immediate reset on BGAppRefreshTask wake
        _ = sm.recordFailure(errorCode: "Timeout")
        _ = sm.recordFailure(errorCode: "Timeout")
        let refreshSnap = sm.handleBackgroundRefreshWake()
        XCTAssertEqual(refreshSnap.attempt, 0)
        XCTAssertEqual(refreshSnap.nextDelayMs, 0)
        XCTAssertEqual(refreshSnap.lastWakeTrigger, .backgroundRefresh)
    }

    func testMultiPathFailoverOrderAndRedactedStatusChips() {
        var sm = CaliberReconnectStateMachine(preference: .auto)
        XCTAssertEqual(sm.activePath, .lanMtls)
        XCTAssertEqual(sm.advanceFailoverPath(), .internetWssE2ee)
        XCTAssertEqual(sm.snapshot.statusChipText, "Reconnecting \u{00B7} Internet E2EE")
        XCTAssertEqual(sm.advanceFailoverPath(), .rendezvousBeacon)
        XCTAssertEqual(sm.snapshot.statusChipText, "Reconnecting \u{00B7} Beacon Failover")
        XCTAssertNil(sm.advanceFailoverPath(errorCode: "URLError"))
        XCTAssertEqual(sm.snapshot.statusChipText, "Offline [URLError]")

        // Connected chip formatting
        let connectedLan = sm.markConnected(path: .lanMtls)
        XCTAssertEqual(connectedLan.statusChipText, "Connected \u{00B7} LAN mTLS 1.3")
        let connectedInet = sm.markConnected(path: .internetWssE2ee)
        XCTAssertEqual(connectedInet.statusChipText, "Connected \u{00B7} Internet E2EE")

        // Redact unknown, secret-like, IP, URL, and token strings strictly via allowlist
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("URLError"), "URLError")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("Timeout"), "Timeout")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("NetworkLost"), "NetworkLost")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("HandshakeFailed"), "HandshakeFailed")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("PinMismatch"), "PinMismatch")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("AuthExpired"), "AuthExpired")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("RelayUnavailable"), "RelayUnavailable")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("ServerUnavailable"), "ServerUnavailable")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("SocketClosed"), "SocketClosed")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("KeychainLocked"), "KeychainLocked")
        XCTAssertEqual(CaliberReconnectStateMachine.redactErrorCode("BackgroundPaused"), "BackgroundPaused")
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("NWError_50"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("sk_live_abc12"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("deadbeef"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("192.168.1.50"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("wss://secret.host/token"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("Bearer abc123secret"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.redactErrorCode("Token98765"),
            CaliberReconnectStateMachine.defaultRedactedErrorCode
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.formatStatusChip(for: .offline(errorCode: "10.20.30.40")),
            "Offline [Error]"
        )

        // Endpoint preference failover filtering
        XCTAssertEqual(CaliberReconnectStateMachine.failoverOrder(for: .lanOnly), [.lanMtls])
        XCTAssertEqual(
            CaliberReconnectStateMachine.failoverOrder(for: .internetOnly),
            [.internetWssE2ee]
        )
        XCTAssertEqual(
            CaliberReconnectStateMachine.failoverOrder(for: .beaconOnly),
            [.rendezvousBeacon]
        )
    }

    func testIosBackgroundPolicyAndSceneCoordinator() throws {
        XCTAssertEqual(
            CaliberIosBackgroundPolicy.taskIdentifier,
            "io.shafthq.chaosterm.apple.refresh"
        )
        XCTAssertEqual(
            try CaliberIosBackgroundPolicy.resolveTransition(
                declaredUiBackgroundModes: ["fetch"],
                elapsedBackgroundSeconds: 10,
                pipBuildMonitorActive: false
            ),
            .keepSocketAliveInGraceWindow
        )
        XCTAssertEqual(
            try CaliberIosBackgroundPolicy.resolveTransition(
                declaredUiBackgroundModes: [],
                elapsedBackgroundSeconds: 28,
                pipBuildMonitorActive: false
            ),
            .flushPauseAndReconnectTmuxOnForeground
        )
        XCTAssertEqual(
            try CaliberIosBackgroundPolicy.resolveTransition(
                declaredUiBackgroundModes: [],
                elapsedBackgroundSeconds: 120,
                pipBuildMonitorActive: true
            ),
            .keepSocketAliveViaPublicPipMonitor
        )
        for forbidden in ["location", "audio", "voip", " VoIP "] {
            XCTAssertThrowsError(
                try CaliberIosBackgroundPolicy.resolveTransition(
                    declaredUiBackgroundModes: [forbidden],
                    elapsedBackgroundSeconds: 5,
                    pipBuildMonitorActive: false
                )
            )
        }
        XCTAssertThrowsError(
            try CaliberIosBackgroundPolicy.resolveTransition(
                declaredUiBackgroundModes: [],
                elapsedBackgroundSeconds: -1,
                pipBuildMonitorActive: false
            )
        )

        final class CallbackRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private var fgCount = 0
            private var bgActions: [CaliberIosBackgroundPolicy.Action] = []

            func recordForeground() {
                lock.lock()
                fgCount += 1
                lock.unlock()
            }

            func recordBackground(_ action: CaliberIosBackgroundPolicy.Action) {
                lock.lock()
                bgActions.append(action)
                lock.unlock()
            }

            var foregroundCount: Int {
                lock.lock()
                defer { lock.unlock() }
                return fgCount
            }

            var backgroundActions: [CaliberIosBackgroundPolicy.Action] {
                lock.lock()
                defer { lock.unlock() }
                return bgActions
            }
        }

        let recorder = CallbackRecorder()
        let coordinator = CaliberScenePhaseCoordinator(
            declaredBackgroundModes: ["fetch"],
            onForegroundActive: { recorder.recordForeground() },
            onBackgroundPause: { action in recorder.recordBackground(action) }
        )
        let bgAction = try coordinator.transition(to: .background, elapsedBackgroundSeconds: 30)
        XCTAssertEqual(bgAction, .flushPauseAndReconnectTmuxOnForeground)
        XCTAssertEqual(coordinator.phase, .background)
        XCTAssertEqual(recorder.backgroundActions, [.flushPauseAndReconnectTmuxOnForeground])

        let fgAction = try coordinator.transition(to: .active)
        XCTAssertNil(fgAction)
        XCTAssertEqual(coordinator.phase, .active)
        XCTAssertEqual(recorder.foregroundCount, 1)
    }

    func testKeychainVaultConcurrentUpsertsLoseNoUpdates() {
        let backend = CaliberInMemoryKeychainBackend()
        let vault = CaliberKeychainVault(backend: backend)
        let totalProfiles = 64
        let pin = pinCurrent

        DispatchQueue.concurrentPerform(iterations: totalProfiles) { idx in
            let profile = CaliberPersistedHostProfile(
                hostId: "host-\(idx)",
                displayName: "Host \(idx)",
                lanHost: "10.0.0.\(idx % 250 + 1)",
                lanPort: 8443,
                currentSpkiSha256Hex: pin,
                endpointPreference: .auto,
                customSessionNames: ["sess-\(idx)": "Session \(idx)"],
                updatedAtEpochMs: Int64(idx)
            )
            XCTAssertEqual(vault.upsertProfile(profile), .saved)
        }

        guard case .found(let loadedVault) = vault.loadVault() else {
            return XCTFail("Expected persisted vault payload after concurrent upserts")
        }
        XCTAssertEqual(loadedVault.profiles.count, totalProfiles)
        XCTAssertEqual(loadedVault.endpointPreferences.count, totalProfiles)
        XCTAssertEqual(loadedVault.customSessionNames.count, totalProfiles)
        let hostIds = Set(loadedVault.profiles.map { $0.hostId })
        for idx in 0..<totalProfiles {
            XCTAssertTrue(hostIds.contains("host-\(idx)"))
            XCTAssertEqual(loadedVault.customSessionNames["sess-\(idx)"], "Session \(idx)")
        }
    }

    func testKeychainVaultCorruptedWriteReturnsCorruptedResult() {
        let backend = CaliberInMemoryKeychainBackend()
        XCTAssertEqual(
            backend.writeData(
                service: CaliberKeychainVault.defaultService,
                account: CaliberKeychainVault.defaultAccount,
                data: Data("{invalid".utf8),
                accessibilityTag: CaliberKeychainAccessibility.afterFirstUnlockThisDeviceOnly
            ),
            .saved
        )
        let vault = CaliberKeychainVault(backend: backend)
        let profile = CaliberPersistedHostProfile(
            hostId: "h-corrupt",
            displayName: "Host",
            lanHost: "10.0.0.9",
            lanPort: 8443,
            currentSpkiSha256Hex: pinCurrent
        )
        XCTAssertEqual(vault.upsertProfile(profile), .corrupted)
        XCTAssertEqual(
            vault.updatePins(
                hostId: "h-corrupt",
                currentSpkiSha256Hex: pinNext,
                nextSpkiSha256Hex: nil
            ),
            .corrupted
        )
        XCTAssertEqual(
            vault.setEndpointPreference(hostId: "h-corrupt", preference: .lanOnly),
            .corrupted
        )
        XCTAssertEqual(
            vault.setCustomSessionName(sessionId: "sess-1", customName: "Build"),
            .corrupted
        )
        XCTAssertEqual(vault.removeProfile(hostId: "h-corrupt"), .corrupted)
        XCTAssertEqual(backend.deleteCallCount, 0)
    }

    func testKeychainVaultRemoveProfileCleansOrphanedSessionNames() {
        let backend = CaliberInMemoryKeychainBackend()
        let vault = CaliberKeychainVault(backend: backend)
        let hostA = CaliberPersistedHostProfile(
            hostId: "host-a",
            displayName: "Host A",
            lanHost: "10.0.0.1",
            lanPort: 8443,
            currentSpkiSha256Hex: pinCurrent,
            customSessionNames: ["sess-only-a": "A", "sess-shared": "Shared"]
        )
        let hostB = CaliberPersistedHostProfile(
            hostId: "host-b",
            displayName: "Host B",
            lanHost: "10.0.0.2",
            lanPort: 8443,
            currentSpkiSha256Hex: pinNext,
            customSessionNames: ["sess-only-b": "B", "sess-shared": "Shared"]
        )
        XCTAssertEqual(vault.upsertProfile(hostA), .saved)
        XCTAssertEqual(vault.upsertProfile(hostB), .saved)

        XCTAssertEqual(vault.removeProfile(hostId: "host-a"), .saved)
        guard case .found(let afterA) = vault.loadVault() else {
            return XCTFail("Expected vault payload after removing host-a")
        }
        XCTAssertNil(afterA.customSessionNames["sess-only-a"])
        XCTAssertEqual(afterA.customSessionNames["sess-shared"], "Shared")
        XCTAssertEqual(afterA.customSessionNames["sess-only-b"], "B")
        XCTAssertEqual(afterA.activeHostId, "host-b")

        XCTAssertEqual(
            vault.removeProfile(hostId: "host-b", removeAssociatedSessionNames: false),
            .saved
        )
        guard case .found(let afterB) = vault.loadVault() else {
            return XCTFail("Expected vault payload after removing host-b")
        }
        XCTAssertEqual(afterB.customSessionNames["sess-only-b"], "B")
        XCTAssertEqual(afterB.customSessionNames["sess-shared"], "Shared")
    }

    #if canImport(Network)
    func testNetworkPathObserverRestartCycle() {
        if #available(iOS 15, macOS 12, *) {
            let observer = CaliberNetworkPathObserver()
            observer.start { _ in }
            observer.stop()
            observer.start { _ in }
            observer.stop()
        }
    }
    #endif

    func testReconnectStateMachineBackgroundPauseForegroundResetAndAllowlistRedaction() {
        var sm = CaliberReconnectStateMachine(preference: .auto)

        // Start on satisfied Wi-Fi and advance failover all the way to beacon.
        let wifi = CaliberNetworkPathSnapshot(
            isSatisfied: true,
            primaryInterface: .wifi,
            timestampMs: 10
        )
        let cellular = CaliberNetworkPathSnapshot(
            isSatisfied: true,
            primaryInterface: .cellular,
            isExpensive: true,
            timestampMs: 20
        )
        let unsatisfied = CaliberNetworkPathSnapshot(
            isSatisfied: false,
            primaryInterface: .none,
            timestampMs: 30
        )

        _ = sm.handleNetworkPathChange(wifi)
        XCTAssertEqual(sm.advanceFailoverPath(), .internetWssE2ee)
        XCTAssertEqual(sm.advanceFailoverPath(), .rendezvousBeacon)
        XCTAssertEqual(sm.activePath, .rendezvousBeacon)

        // While paused in background, network switches and outages MUST NOT wake.
        let paused = sm.handleScenePhaseChange(.background)
        XCTAssertEqual(paused.state, .pausedBackground)
        let duringSwitch = sm.handleNetworkPathChange(cellular)
        XCTAssertEqual(duringSwitch.state, .pausedBackground)
        XCTAssertEqual(duringSwitch.statusChipText, "Paused \u{00B7} Background")
        let duringDrop = sm.handleNetworkPathChange(unsatisfied)
        XCTAssertEqual(duringDrop.state, .pausedBackground)
        let duringRegain = sm.handleNetworkPathChange(wifi)
        XCTAssertEqual(duringRegain.state, .pausedBackground)

        // Returning to foreground with satisfied network resets activePath to .lanMtls.
        let wokePrimary = sm.handleScenePhaseChange(.active)
        XCTAssertEqual(wokePrimary.activePath, .lanMtls)
        XCTAssertEqual(wokePrimary.attempt, 0)
        XCTAssertEqual(wokePrimary.nextDelayMs, 0)
        XCTAssertEqual(wokePrimary.lastWakeTrigger, .foregroundActive)

        // Returning to foreground when last network snapshot was unsatisfied stays offline.
        _ = sm.handleScenePhaseChange(.background)
        _ = sm.handleNetworkPathChange(unsatisfied)
        let fgOffline = sm.handleScenePhaseChange(.active)
        XCTAssertEqual(fgOffline.state, .offline(errorCode: "NoNetwork"))
        XCTAssertEqual(sm.statusChip(), "Offline [NoNetwork]")

        // Regaining network wakes immediately to primary.
        let regained = sm.handleNetworkPathChange(wifi)
        XCTAssertEqual(regained.activePath, .lanMtls)
        XCTAssertEqual(regained.lastWakeTrigger, .networkRegained)

        // recordFailure persists redacted error code and surfaces via statusChip() on offline.
        _ = sm.recordFailure(errorCode: "URLError")
        XCTAssertEqual(sm.lastRedactedErrorCode, "URLError")
        XCTAssertEqual(sm.advanceFailoverPath(), .internetWssE2ee)
        XCTAssertEqual(sm.advanceFailoverPath(), .rendezvousBeacon)
        XCTAssertNil(sm.advanceFailoverPath())
        XCTAssertEqual(sm.statusChip(), "Offline [URLError]")

        // Secret-like or unknown error strings collapse strictly to "Error".
        _ = sm.recordFailure(errorCode: "sk_live_abc12")
        XCTAssertEqual(sm.lastRedactedErrorCode, "Error")
        XCTAssertNil(sm.advanceFailoverPath())
        XCTAssertEqual(sm.statusChip(), "Offline [Error]")
        _ = sm.recordFailure(errorCode: "deadbeef")
        XCTAssertEqual(sm.lastRedactedErrorCode, "Error")
    }

    func testAppleSwiftTermContractParity() throws {
        // Leaf-SPKI pin verification
        XCTAssertTrue(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 1,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: pinCurrent,
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: pinNext
            )
        )
        XCTAssertTrue(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 1,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: pinNext.uppercased(),
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: pinNext
            )
        )
        XCTAssertFalse(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.2",
                certChainLength: 1,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: pinCurrent,
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: nil
            )
        )
        XCTAssertFalse(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 2,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: pinCurrent,
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: nil
            )
        )
        XCTAssertFalse(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 1,
                basicConstraintsIsCa: true,
                peerSpkiSha256Hex: pinCurrent,
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: nil
            )
        )
        XCTAssertFalse(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 1,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: pinOther,
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: pinNext
            )
        )
        XCTAssertFalse(
            CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
                tlsProtocol: "TLSv1.3",
                certChainLength: 1,
                basicConstraintsIsCa: false,
                peerSpkiSha256Hex: "short",
                pinnedCurrentSpkiHex: pinCurrent,
                pinnedNextSpkiHex: nil
            )
        )

        // Alt-screen touch routing
        XCTAssertEqual(
            CaliberAppleSwiftTermContract.routeTouchDragInAltScreen(
                altScreen1049Active: true,
                sgrMouseCaptureActive: false,
                selectBypassChipActive: true,
                deltaLines: 3
            ),
            "LOCAL_SOFT_WRAP_TEXT_SELECTION"
        )
        XCTAssertEqual(
            CaliberAppleSwiftTermContract.routeTouchDragInAltScreen(
                altScreen1049Active: true,
                sgrMouseCaptureActive: false,
                selectBypassChipActive: false,
                deltaLines: 0
            ),
            "NOOP"
        )
        XCTAssertEqual(
            CaliberAppleSwiftTermContract.routeTouchDragInAltScreen(
                altScreen1049Active: true,
                sgrMouseCaptureActive: false,
                selectBypassChipActive: false,
                deltaLines: 2
            ),
            "EMIT_SGR_WHEEL_UP_64"
        )
        XCTAssertEqual(
            CaliberAppleSwiftTermContract.routeTouchDragInAltScreen(
                altScreen1049Active: false,
                sgrMouseCaptureActive: true,
                selectBypassChipActive: false,
                deltaLines: -2
            ),
            "EMIT_SGR_WHEEL_DOWN_65"
        )
        XCTAssertEqual(
            CaliberAppleSwiftTermContract.routeTouchDragInAltScreen(
                altScreen1049Active: false,
                sgrMouseCaptureActive: false,
                selectBypassChipActive: false,
                deltaLines: 2
            ),
            "SCROLL_PRIMARY_BUFFER"
        )

        // Attach injection payload formatting and safety rejections
        XCTAssertEqual(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 48,
                triggersPtySigwinchOnRowToggle: false,
                destination: "STAGE",
                format: "AGENT_AT",
                stagedPosixPath: "/tmp/paste/report.png"
            ),
            "@/tmp/paste/report.png "
        )
        XCTAssertEqual(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 48,
                triggersPtySigwinchOnRowToggle: false,
                destination: "STAGE",
                format: "AGENT_AT",
                stagedPosixPath: "/tmp/my file's.png"
            ),
            "@'/tmp/my file'\\''s.png' "
        )
        XCTAssertEqual(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 48,
                triggersPtySigwinchOnRowToggle: false,
                destination: "CWD",
                format: "SHELL",
                stagedPosixPath: "/tmp/a'b.txt"
            ),
            "'/tmp/a'\\''b.txt' "
        )
        XCTAssertEqual(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 48,
                triggersPtySigwinchOnRowToggle: false,
                destination: "STAGE",
                format: "STAGE_ONLY",
                stagedPosixPath: "/tmp/paste/doc.pdf"
            ),
            ""
        )
        XCTAssertThrowsError(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 47,
                triggersPtySigwinchOnRowToggle: false,
                destination: "STAGE",
                format: "SHELL",
                stagedPosixPath: "/tmp/a.txt"
            )
        )
        XCTAssertThrowsError(
            try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                dockHeightPt: 48,
                triggersPtySigwinchOnRowToggle: true,
                destination: "STAGE",
                format: "SHELL",
                stagedPosixPath: "/tmp/a.txt"
            )
        )
        for badPath in ["relative/a.txt", "/tmp/../etc/passwd", "/tmp//a.txt", "/tmp/dir/", "/tmp/a\nb.txt"] {
            XCTAssertThrowsError(
                try CaliberAppleSwiftTermContract.formatAttachInjectionPayload(
                    dockHeightPt: 48,
                    triggersPtySigwinchOnRowToggle: false,
                    destination: "STAGE",
                    format: "SHELL",
                    stagedPosixPath: badPath
                )
            )
        }

        // Caliber drawer tokens
        let darkTokens = CaliberAppleSwiftTermContract.sessionDrawerTokens(darkTheme: true)
        XCTAssertEqual(darkTokens["bg"], "#0F172A")
        XCTAssertEqual(darkTokens["activeTabSurface"], "#162033")
        XCTAssertEqual(darkTokens["ctaAccent"], "#E11D48")

        let lightTokens = CaliberAppleSwiftTermContract.sessionDrawerTokens(darkTheme: false)
        XCTAssertEqual(lightTokens["bg"], "#FFFFFF")
        XCTAssertEqual(lightTokens["activeTabInk"], "#0F172A")
        XCTAssertEqual(lightTokens["ctaAccent"], "#C4162A")
    }

    func testInitialNwPathDeliveryPreservesConnectedAndBackgroundWakeRespectsOffline() {
        // P1-2: Initial satisfied NWPathMonitor callback must not disrupt an already-connected session.
        var sm = CaliberReconnectStateMachine(preference: .auto)
        sm.markConnected(path: .lanMtls)
        let initialWifi = CaliberNetworkPathSnapshot(
            isSatisfied: true,
            primaryInterface: .wifi,
            isExpensive: false,
            isConstrained: false
        )
        let afterInitial = sm.handleNetworkPathChange(initialWifi)
        XCTAssertEqual(afterInitial.state, .connected(path: .lanMtls))
        XCTAssertEqual(afterInitial.statusChipText, "Connected \u{00B7} LAN mTLS 1.3")

        // P2-5: Background refresh wake stays offline while network is unsatisfied.
        let offline = CaliberNetworkPathSnapshot(
            isSatisfied: false,
            primaryInterface: .none,
            isExpensive: false,
            isConstrained: false
        )
        _ = sm.handleNetworkPathChange(offline)
        let bgWake = sm.handleBackgroundRefreshWake()
        XCTAssertEqual(bgWake.state, .offline(errorCode: "NoNetwork"))
    }

    func testConnectionStateIsConnectedAssociatedValueHelper() {
        for path in CaliberReconnectStateMachine.TransportPath.allCases {
            XCTAssertTrue(CaliberReconnectStateMachine.ConnectionState.connected(path: path).isConnected)
        }
        XCTAssertFalse(
            CaliberReconnectStateMachine.ConnectionState.reconnecting(
                path: .lanMtls,
                attempt: 1,
                nextDelayMs: 500
            ).isConnected
        )
        XCTAssertFalse(CaliberReconnectStateMachine.ConnectionState.pausedBackground.isConnected)
        XCTAssertFalse(
            CaliberReconnectStateMachine.ConnectionState.offline(errorCode: "NoNetwork").isConnected
        )
    }
}
