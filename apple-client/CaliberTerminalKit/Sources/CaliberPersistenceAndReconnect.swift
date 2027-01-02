import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif
#if canImport(Network)
import Network
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if canImport(BackgroundTasks) && os(iOS)
import BackgroundTasks
#endif

/// Canonical Apple client app identity matching the Brand UX ADR and core contract.
public enum CaliberAppleAppIdentity {
    public static let cfBundleDisplayName = "Chaos Terminal"
    public static let bundleIdentifier = "io.shafthq.chaosterm.apple"
    public static let localHostUri = "local://host"
    public static let localDeepLinkUri = "chaosterm://local"
    public static let localSessionBadge = "LOCAL"
    public static let localIosOsFamily = "ios"
}

/// Preferred transport routing mode persisted per paired host profile.
public enum CaliberEndpointPreference: String, Codable, CaseIterable, Sendable, Equatable {
    case auto = "auto"
    case lanOnly = "lan_only"
    case internetOnly = "internet_only"
    case beaconOnly = "beacon_only"
}

/// Paired host profile persisted in Keychain across cold restart, reboot, and update.
public struct CaliberPersistedHostProfile: Codable, Sendable, Equatable {
    public var hostId: String
    public var displayName: String
    public var lanHost: String
    public var lanPort: Int
    public var internetEndpoint: String?
    public var currentSpkiSha256Hex: String
    public var nextSpkiSha256Hex: String?
    public var endpointPreference: CaliberEndpointPreference
    public var customSessionNames: [String: String]
    public var updatedAtEpochMs: Int64

    public init(
        hostId: String,
        displayName: String,
        lanHost: String,
        lanPort: Int,
        internetEndpoint: String? = nil,
        currentSpkiSha256Hex: String,
        nextSpkiSha256Hex: String? = nil,
        endpointPreference: CaliberEndpointPreference = .auto,
        customSessionNames: [String: String] = [:],
        updatedAtEpochMs: Int64 = 0
    ) {
        self.hostId = hostId
        self.displayName = displayName
        self.lanHost = lanHost
        self.lanPort = lanPort
        self.internetEndpoint = internetEndpoint
        self.currentSpkiSha256Hex = currentSpkiSha256Hex
        self.nextSpkiSha256Hex = nextSpkiSha256Hex
        self.endpointPreference = endpointPreference
        self.customSessionNames = customSessionNames
        self.updatedAtEpochMs = updatedAtEpochMs
    }
}

/// Envelope persisted inside the Apple Keychain vault item.
public struct CaliberKeychainVaultPayload: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public var activeHostId: String?
    public var profiles: [CaliberPersistedHostProfile]
    public var endpointPreferences: [String: CaliberEndpointPreference]
    public var customSessionNames: [String: String]

    public init(
        schemaVersion: Int = CaliberKeychainVaultPayload.currentSchemaVersion,
        activeHostId: String? = nil,
        profiles: [CaliberPersistedHostProfile] = [],
        endpointPreferences: [String: CaliberEndpointPreference] = [:],
        customSessionNames: [String: String] = [:]
    ) {
        self.schemaVersion = schemaVersion
        self.activeHostId = activeHostId
        self.profiles = profiles
        self.endpointPreferences = endpointPreferences
        self.customSessionNames = customSessionNames
    }
}

/// Low-level Keychain read result separating transient lock from missing items.
public enum CaliberKeychainDataResult: Sendable, Equatable {
    case found(Data)
    case notFound
    case temporarilyLocked(osStatus: Int32)
    case failure(osStatus: Int32)
}

/// Keychain read result for typed vault operations.
public enum CaliberKeychainReadResult<T: Sendable & Equatable>: Sendable, Equatable {
    case found(T)
    case notFound
    case temporarilyLocked(osStatus: Int32)
    case corrupted
    case failure(osStatus: Int32)
}

/// Keychain write result preserving explicit transient-lock and corruption statuses.
public enum CaliberKeychainWriteResult: Sendable, Equatable {
    case saved
    case temporarilyLocked(osStatus: Int32)
    case corrupted
    case failure(osStatus: Int32)
}

/// Keychain accessibility constants matching Apple first-unlock persistence policy.
public enum CaliberKeychainAccessibility {
    public static let afterFirstUnlockThisDeviceOnly =
        "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"
    /// Matches Apple Security framework `errSecInteractionNotAllowed` (-25308).
    public static let interactionNotAllowedStatus: Int32 = -25308
    /// Matches Apple Security framework `errSecSuccess` (0).
    public static let successStatus: Int32 = 0
    /// Matches Apple Security framework `errSecItemNotFound` (-25300).
    public static let itemNotFoundStatus: Int32 = -25300
}

/// Injectable Keychain backend protocol enabling deterministic SwiftPM tests.
public protocol CaliberKeychainBackend: AnyObject, Sendable {
    func readData(service: String, account: String) -> CaliberKeychainDataResult
    func writeData(
        service: String,
        account: String,
        data: Data,
        accessibilityTag: String
    ) -> CaliberKeychainWriteResult
    func deleteData(service: String, account: String) -> CaliberKeychainWriteResult
}

#if canImport(Security)
/// Production Apple Keychain backend using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
public final class CaliberSecurityKeychainBackend: CaliberKeychainBackend, @unchecked Sendable {
    public init() {}

    private static func applyNonInteractiveOptions(_ query: inout [String: Any]) {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        #endif
    }

    public func readData(service: String, account: String) -> CaliberKeychainDataResult {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        Self.applyNonInteractiveOptions(&query)
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecInteractionNotAllowed {
            return .temporarilyLocked(osStatus: status)
        }
        if status == errSecItemNotFound {
            return .notFound
        }
        guard status == errSecSuccess else {
            return .failure(osStatus: status)
        }
        guard let data = result as? Data else {
            return .failure(osStatus: errSecDecode)
        }
        return .found(data)
    }

    public func writeData(
        service: String,
        account: String,
        data: Data,
        accessibilityTag: String
    ) -> CaliberKeychainWriteResult {
        guard accessibilityTag == CaliberKeychainVault.requiredAccessibilityAttribute else {
            return .failure(osStatus: errSecParam)
        }
        // Always apply AfterFirstUnlockThisDeviceOnly to prevent accessibility downgrade.
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        Self.applyNonInteractiveOptions(&query)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return .saved
        }
        if updateStatus == errSecInteractionNotAllowed {
            return .temporarilyLocked(osStatus: updateStatus)
        }
        if updateStatus == errSecItemNotFound {
            var addAttributes: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            Self.applyNonInteractiveOptions(&addAttributes)
            let addStatus = SecItemAdd(addAttributes as CFDictionary, nil)
            if addStatus == errSecSuccess {
                return .saved
            }
            if addStatus == errSecInteractionNotAllowed {
                return .temporarilyLocked(osStatus: addStatus)
            }
            return .failure(osStatus: addStatus)
        }
        return .failure(osStatus: updateStatus)
    }

    public func deleteData(service: String, account: String) -> CaliberKeychainWriteResult {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        Self.applyNonInteractiveOptions(&query)
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return .saved
        }
        if status == errSecInteractionNotAllowed {
            return .temporarilyLocked(osStatus: status)
        }
        return .failure(osStatus: status)
    }
}
#endif

/// Thread-safe in-memory Keychain backend for deterministic tests of lock and restart behavior.
public final class CaliberInMemoryKeychainBackend: CaliberKeychainBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    private var accessibilityByKey: [String: String] = [:]
    private var locked: Bool = false
    private var writeCount: Int = 0
    private var deleteCount: Int = 0

    public init() {}

    public func setLocked(_ isLocked: Bool) {
        lock.lock()
        defer { lock.unlock() }
        locked = isLocked
    }

    public var isLocked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return locked
    }

    public var writeCallCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return writeCount
    }

    public var deleteCallCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return deleteCount
    }

    public func lastAccessibilityTag(service: String, account: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return accessibilityByKey[Self.key(service: service, account: account)]
    }

    public func readData(service: String, account: String) -> CaliberKeychainDataResult {
        lock.lock()
        defer { lock.unlock() }
        if locked {
            return .temporarilyLocked(
                osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus
            )
        }
        guard let data = storage[Self.key(service: service, account: account)] else {
            return .notFound
        }
        return .found(data)
    }

    public func writeData(
        service: String,
        account: String,
        data: Data,
        accessibilityTag: String
    ) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        if locked {
            return .temporarilyLocked(
                osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus
            )
        }
        let k = Self.key(service: service, account: account)
        storage[k] = data
        accessibilityByKey[k] = accessibilityTag
        writeCount += 1
        return .saved
    }

    public func deleteData(service: String, account: String) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        if locked {
            return .temporarilyLocked(
                osStatus: CaliberKeychainAccessibility.interactionNotAllowedStatus
            )
        }
        let k = Self.key(service: service, account: account)
        storage.removeValue(forKey: k)
        accessibilityByKey.removeValue(forKey: k)
        deleteCount += 1
        return .saved
    }

    private static func key(service: String, account: String) -> String {
        "\(service)\u{001F}\(account)"
    }
}

/// Persistent vault for paired host profiles, leaf SPKI SHA-256 pins, endpoint preferences,
/// and custom session names. Never deletes stored credentials on transient Keychain lock.
public final class CaliberKeychainVault: @unchecked Sendable {
    public static let defaultService = "io.shafthq.chaosterm.apple.vault"
    public static let defaultAccount = "paired_hosts_v1"
    public static let requiredAccessibilityAttribute =
        CaliberKeychainAccessibility.afterFirstUnlockThisDeviceOnly

    public let service: String
    public let account: String
    private let backend: CaliberKeychainBackend
    private let lock = NSLock()

    public init(
        service: String = CaliberKeychainVault.defaultService,
        account: String = CaliberKeychainVault.defaultAccount,
        backend: CaliberKeychainBackend
    ) {
        self.service = service
        self.account = account
        self.backend = backend
    }

    #if canImport(Security)
    public convenience init(
        service: String = CaliberKeychainVault.defaultService,
        account: String = CaliberKeychainVault.defaultAccount
    ) {
        self.init(
            service: service,
            account: account,
            backend: CaliberSecurityKeychainBackend()
        )
    }
    #endif

    public func loadVault() -> CaliberKeychainReadResult<CaliberKeychainVaultPayload> {
        lock.lock()
        defer { lock.unlock() }
        return loadVaultUnlocked()
    }

    public func saveVault(_ payload: CaliberKeychainVaultPayload) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        return saveVaultUnlocked(payload)
    }

    public func loadProfiles() -> CaliberKeychainReadResult<[CaliberPersistedHostProfile]> {
        lock.lock()
        defer { lock.unlock() }
        switch loadVaultUnlocked() {
        case .found(let payload):
            return .found(payload.profiles)
        case .notFound:
            return .notFound
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
    }

    public func upsertProfile(_ profile: CaliberPersistedHostProfile) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        var vault: CaliberKeychainVaultPayload
        switch loadVaultUnlocked() {
        case .found(let existing):
            vault = existing
        case .notFound:
            vault = CaliberKeychainVaultPayload()
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
        if let idx = vault.profiles.firstIndex(where: { $0.hostId == profile.hostId }) {
            vault.profiles[idx] = profile
        } else {
            vault.profiles.append(profile)
        }
        vault.endpointPreferences[profile.hostId] = profile.endpointPreference
        for (sessionId, customName) in profile.customSessionNames {
            vault.customSessionNames[sessionId] = customName
        }
        if vault.activeHostId == nil {
            vault.activeHostId = profile.hostId
        }
        return saveVaultUnlocked(vault)
    }

    public func updatePins(
        hostId: String,
        currentSpkiSha256Hex: String,
        nextSpkiSha256Hex: String?
    ) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        switch loadVaultUnlocked() {
        case .found(var vault):
            guard let idx = vault.profiles.firstIndex(where: { $0.hostId == hostId }) else {
                return .failure(osStatus: CaliberKeychainAccessibility.itemNotFoundStatus)
            }
            vault.profiles[idx].currentSpkiSha256Hex = currentSpkiSha256Hex
            vault.profiles[idx].nextSpkiSha256Hex = nextSpkiSha256Hex
            return saveVaultUnlocked(vault)
        case .notFound:
            return .failure(osStatus: CaliberKeychainAccessibility.itemNotFoundStatus)
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
    }

    public func setEndpointPreference(
        hostId: String,
        preference: CaliberEndpointPreference
    ) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        var vault: CaliberKeychainVaultPayload
        switch loadVaultUnlocked() {
        case .found(let existing):
            vault = existing
        case .notFound:
            vault = CaliberKeychainVaultPayload()
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
        vault.endpointPreferences[hostId] = preference
        if let idx = vault.profiles.firstIndex(where: { $0.hostId == hostId }) {
            vault.profiles[idx].endpointPreference = preference
        }
        return saveVaultUnlocked(vault)
    }

    public func setCustomSessionName(
        sessionId: String,
        customName: String
    ) -> CaliberKeychainWriteResult {
        let trimmedSession = sessionId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSession.isEmpty else {
            return .failure(osStatus: -50)
        }
        lock.lock()
        defer { lock.unlock() }
        var vault: CaliberKeychainVaultPayload
        switch loadVaultUnlocked() {
        case .found(let existing):
            vault = existing
        case .notFound:
            vault = CaliberKeychainVaultPayload()
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
        if trimmedName.isEmpty {
            vault.customSessionNames.removeValue(forKey: trimmedSession)
        } else {
            vault.customSessionNames[trimmedSession] = trimmedName
        }
        return saveVaultUnlocked(vault)
    }

    public func removeProfile(
        hostId: String,
        removeAssociatedSessionNames: Bool = true
    ) -> CaliberKeychainWriteResult {
        lock.lock()
        defer { lock.unlock() }
        switch loadVaultUnlocked() {
        case .found(var vault):
            let removedSessionIds = Set(
                vault.profiles
                    .filter { $0.hostId == hostId }
                    .flatMap { $0.customSessionNames.keys }
            )
            vault.profiles.removeAll(where: { $0.hostId == hostId })
            vault.endpointPreferences.removeValue(forKey: hostId)
            if removeAssociatedSessionNames && !removedSessionIds.isEmpty {
                let retainedSessionIds = Set(
                    vault.profiles.flatMap { $0.customSessionNames.keys }
                )
                for sessionId in removedSessionIds where !retainedSessionIds.contains(sessionId) {
                    vault.customSessionNames.removeValue(forKey: sessionId)
                }
            }
            if vault.activeHostId == hostId {
                vault.activeHostId = vault.profiles.first?.hostId
            }
            return saveVaultUnlocked(vault)
        case .notFound:
            return .saved
        case .temporarilyLocked(let status):
            return .temporarilyLocked(osStatus: status)
        case .corrupted:
            return .corrupted
        case .failure(let status):
            return .failure(osStatus: status)
        }
    }

    private func loadVaultUnlocked() -> CaliberKeychainReadResult<CaliberKeychainVaultPayload> {
        switch backend.readData(service: service, account: account) {
        case .notFound:
            return .notFound
        case .temporarilyLocked(let status):
            // Never delete or wipe vault when Keychain returns errSecInteractionNotAllowed.
            return .temporarilyLocked(osStatus: status)
        case .failure(let status):
            return .failure(osStatus: status)
        case .found(let data):
            let decoder = JSONDecoder()
            guard let payload = try? decoder.decode(CaliberKeychainVaultPayload.self, from: data) else {
                return .corrupted
            }
            return .found(payload)
        }
    }

    private func saveVaultUnlocked(_ payload: CaliberKeychainVaultPayload) -> CaliberKeychainWriteResult {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(payload) else {
            return .failure(osStatus: -50)
        }
        return backend.writeData(
            service: service,
            account: account,
            data: data,
            accessibilityTag: Self.requiredAccessibilityAttribute
        )
    }
}

/// Network interface classification translated from `NWPath`.
public enum CaliberNetworkInterfaceKind: String, Codable, Sendable, Equatable {
    case wifi = "wifi"
    case cellular = "cellular"
    case wiredEthernet = "wired_ethernet"
    case loopback = "loopback"
    case other = "other"
    case none = "none"
}

/// Snapshot of system reachability and active transport interface.
public struct CaliberNetworkPathSnapshot: Sendable, Equatable {
    public let isSatisfied: Bool
    public let primaryInterface: CaliberNetworkInterfaceKind
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let timestampMs: Int64

    public init(
        isSatisfied: Bool,
        primaryInterface: CaliberNetworkInterfaceKind,
        isExpensive: Bool = false,
        isConstrained: Bool = false,
        timestampMs: Int64 = 0
    ) {
        self.isSatisfied = isSatisfied
        self.primaryInterface = primaryInterface
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
        self.timestampMs = timestampMs
    }

    public func didRegainNetwork(from previous: CaliberNetworkPathSnapshot?) -> Bool {
        guard isSatisfied else { return false }
        guard let previous else { return true }
        return !previous.isSatisfied
    }

    public func didSwitchInterface(from previous: CaliberNetworkPathSnapshot?) -> Bool {
        guard isSatisfied, let previous, previous.isSatisfied else { return false }
        return previous.primaryInterface != primaryInterface
    }
}

#if canImport(Network)
/// Real `NWPathMonitor` adapter publishing Wi-Fi <-> cellular <-> wired Ethernet transitions.
@available(iOS 15, macOS 12, *)
public final class CaliberNetworkPathObserver: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.shafthq.chaosterm.apple.nwpath")
    private var monitor: NWPathMonitor?
    private var started = false
    private var onChangeHandler: (@Sendable (CaliberNetworkPathSnapshot) -> Void)?

    public init() {}

    deinit {
        stop()
    }

    public static func snapshot(
        from path: NWPath,
        timestampMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0)
    ) -> CaliberNetworkPathSnapshot {
        let iface: CaliberNetworkInterfaceKind
        if path.status != .satisfied {
            iface = .none
        } else if path.usesInterfaceType(.wifi) {
            iface = .wifi
        } else if path.usesInterfaceType(.cellular) {
            iface = .cellular
        } else if path.usesInterfaceType(.wiredEthernet) {
            iface = .wiredEthernet
        } else if path.usesInterfaceType(.loopback) {
            iface = .loopback
        } else {
            iface = .other
        }
        return CaliberNetworkPathSnapshot(
            isSatisfied: path.status == .satisfied,
            primaryInterface: iface,
            isExpensive: path.isExpensive,
            isConstrained: path.isConstrained,
            timestampMs: timestampMs
        )
    }

    public func start(onChange: @escaping @Sendable (CaliberNetworkPathSnapshot) -> Void) {
        lock.lock()
        onChangeHandler = onChange
        if started {
            lock.unlock()
            return
        }
        let newMonitor = NWPathMonitor()
        newMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let snapshot = Self.snapshot(from: path)
            self.lock.lock()
            let handler = self.onChangeHandler
            self.lock.unlock()
            handler?(snapshot)
        }
        monitor = newMonitor
        started = true
        newMonitor.start(queue: queue)
        lock.unlock()
    }

    public func stop() {
        lock.lock()
        let activeMonitor = monitor
        monitor = nil
        started = false
        onChangeHandler = nil
        lock.unlock()
        activeMonitor?.cancel()
    }
}
#endif

/// Platform-neutral scene lifecycle phase matching SwiftUI `ScenePhase`.
public enum CaliberScenePhaseKind: String, Sendable, Equatable {
    case active = "active"
    case inactive = "inactive"
    case background = "background"
}

/// App Store 2.5.4-clean iOS background lifecycle policy matching `AppleSwiftTermClientContract`.
public enum CaliberIosBackgroundPolicy {
    public static let taskIdentifier = "io.shafthq.chaosterm.apple.refresh"
    public static let graceBudgetSeconds = 28
    public static let foregroundReconnectSlaMs = 200
    public static let forbiddenBackgroundModes: Set<String> = ["location", "audio", "voip"]

    public enum Action: String, Sendable, Equatable {
        case keepSocketAliveInGraceWindow = "KEEP_SOCKET_ALIVE_IN_GRACE_WINDOW"
        case keepSocketAliveViaPublicPipMonitor = "KEEP_SOCKET_ALIVE_VIA_PUBLIC_PIP_MONITOR"
        case flushPauseAndReconnectTmuxOnForeground = "FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND"
    }

    public enum PolicyError: Error, Equatable, Sendable {
        case negativeElapsedSeconds(Int)
        case forbiddenBackgroundMode(String)
    }

    public static func resolveTransition(
        declaredUiBackgroundModes: Set<String>,
        elapsedBackgroundSeconds: Int,
        pipBuildMonitorActive: Bool
    ) throws -> Action {
        if elapsedBackgroundSeconds < 0 {
            throw PolicyError.negativeElapsedSeconds(elapsedBackgroundSeconds)
        }
        for mode in declaredUiBackgroundModes {
            let normalized = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if forbiddenBackgroundModes.contains(normalized) {
                throw PolicyError.forbiddenBackgroundMode(mode)
            }
        }
        if pipBuildMonitorActive {
            return .keepSocketAliveViaPublicPipMonitor
        }
        if elapsedBackgroundSeconds < graceBudgetSeconds {
            return .keepSocketAliveInGraceWindow
        }
        return .flushPauseAndReconnectTmuxOnForeground
    }
}

/// Coordinates `scenePhase` transitions with reconnect wake and clean background pause.
public final class CaliberScenePhaseCoordinator: @unchecked Sendable {
    private let lock = NSLock()
    private var currentPhase: CaliberScenePhaseKind = .inactive
    private let declaredBackgroundModes: Set<String>
    private let onForegroundActive: @Sendable () -> Void
    private let onBackgroundPause: @Sendable (CaliberIosBackgroundPolicy.Action) -> Void

    public init(
        declaredBackgroundModes: Set<String> = [],
        onForegroundActive: @escaping @Sendable () -> Void,
        onBackgroundPause: @escaping @Sendable (CaliberIosBackgroundPolicy.Action) -> Void
    ) {
        self.declaredBackgroundModes = declaredBackgroundModes
        self.onForegroundActive = onForegroundActive
        self.onBackgroundPause = onBackgroundPause
    }

    public var phase: CaliberScenePhaseKind {
        lock.lock()
        defer { lock.unlock() }
        return currentPhase
    }

    @discardableResult
    public func transition(
        to newPhase: CaliberScenePhaseKind,
        elapsedBackgroundSeconds: Int = CaliberIosBackgroundPolicy.graceBudgetSeconds,
        pipBuildMonitorActive: Bool = false
    ) throws -> CaliberIosBackgroundPolicy.Action? {
        lock.lock()
        currentPhase = newPhase
        lock.unlock()

        switch newPhase {
        case .active:
            onForegroundActive()
            return nil
        case .inactive:
            return nil
        case .background:
            let action = try CaliberIosBackgroundPolicy.resolveTransition(
                declaredUiBackgroundModes: declaredBackgroundModes,
                elapsedBackgroundSeconds: elapsedBackgroundSeconds,
                pipBuildMonitorActive: pipBuildMonitorActive
            )
            onBackgroundPause(action)
            return action
        }
    }
}

#if canImport(SwiftUI)
/// SwiftUI `ViewModifier` observing `@Environment(\.scenePhase)` with iOS 15 / macOS 12 support.
@available(iOS 15, macOS 12, *)
public struct CaliberSceneLifecycleModifier: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    private let coordinator: CaliberScenePhaseCoordinator

    public init(coordinator: CaliberScenePhaseCoordinator) {
        self.coordinator = coordinator
    }

    public func body(content: Content) -> some View {
        content.onChange(of: scenePhase) { newPhase in
            let mapped: CaliberScenePhaseKind
            switch newPhase {
            case .active:
                mapped = .active
            case .inactive:
                mapped = .inactive
            case .background:
                mapped = .background
            @unknown default:
                mapped = .inactive
            }
            _ = try? coordinator.transition(to: mapped)
        }
    }
}

@available(iOS 15, macOS 12, *)
public extension View {
    func caliberSceneLifecycle(coordinator: CaliberScenePhaseCoordinator) -> some View {
        modifier(CaliberSceneLifecycleModifier(coordinator: coordinator))
    }
}
#endif

#if canImport(BackgroundTasks) && os(iOS)
/// Real iOS `BGAppRefreshTask` coordinator waking reconnect on background refresh.
@available(iOS 15, *)
public final class CaliberBackgroundRefreshCoordinator: Sendable {
    private final class TaskCompletionBox: @unchecked Sendable {
        private let completionLock = NSLock()
        private var completed = false
        private let task: BGAppRefreshTask

        init(task: BGAppRefreshTask) {
            self.task = task
        }

        func complete(success: Bool) {
            completionLock.lock()
            let shouldComplete = !completed
            completed = true
            completionLock.unlock()
            if shouldComplete {
                task.setTaskCompleted(success: success)
            }
        }
    }

    public let taskIdentifier: String
    private let defaultEarliestBeginSeconds: TimeInterval

    public init(
        taskIdentifier: String = CaliberIosBackgroundPolicy.taskIdentifier,
        defaultEarliestBeginSeconds: TimeInterval = 15.0 * 60.0
    ) {
        self.taskIdentifier = taskIdentifier
        self.defaultEarliestBeginSeconds = max(60.0, defaultEarliestBeginSeconds)
    }

    @discardableResult
    public func register(
        onRefreshWake: @escaping @Sendable (@escaping @Sendable (Bool) -> Void) -> Void
    ) -> Bool {
        return BGTaskScheduler.shared.register(
            forTaskWithIdentifier: taskIdentifier,
            using: nil
        ) { [weak self] task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self?.handle(task: refreshTask, onRefreshWake: onRefreshWake)
        }
    }

    @discardableResult
    public func register(onRefreshWake: @escaping @Sendable () -> Bool) -> Bool {
        register { complete in
            complete(onRefreshWake())
        }
    }

    public func scheduleNext(earliestBeginSeconds: TimeInterval? = nil) throws {
        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        let interval = max(60.0, earliestBeginSeconds ?? defaultEarliestBeginSeconds)
        request.earliestBeginDate = Date(timeIntervalSinceNow: interval)
        try BGTaskScheduler.shared.submit(request)
    }

    private func handle(
        task: BGAppRefreshTask,
        onRefreshWake: @escaping @Sendable (@escaping @Sendable (Bool) -> Void) -> Void
    ) {
        try? scheduleNext()
        let completion = TaskCompletionBox(task: task)
        task.expirationHandler = {
            completion.complete(success: false)
        }
        onRefreshWake { success in
            completion.complete(success: success)
        }
    }
}
#endif

/// Reconnect state machine with exponential backoff (500ms -> 30s cap), instant 0ms reset
/// on network regain / interface switch / foreground / BGAppRefreshTask, multi-path failover
/// (Direct LAN mTLS 1.3 -> Internet WSS E2EE -> CTB1/RTB1 rendezvous beacon), and redacted chips.
public struct CaliberReconnectStateMachine: Sendable, Equatable {
    public static let backoffScheduleMs: [Int64] = [
        500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000,
    ]
    public static let maxBackoffMs: Int64 = 30_000
    public static let defaultRedactedErrorCode = "Error"
    public static let allowedErrorCodes: Set<String> = [
        "URLError",
        "Timeout",
        "NetworkLost",
        "NoNetwork",
        "PathUnavailable",
        "TLSError",
        "HandshakeFailed",
        "PinMismatch",
        "AuthExpired",
        "RelayUnavailable",
        "ServerUnavailable",
        "SocketClosed",
        "KeychainLocked",
        "BackgroundPaused",
    ]

    public enum TransportPath: String, CaseIterable, Sendable, Equatable {
        case lanMtls = "lan_mtls"
        case internetWssE2ee = "internet_wss_e2ee"
        case rendezvousBeacon = "rendezvous_beacon"

        public var chipLabel: String {
            switch self {
            case .lanMtls:
                return "LAN mTLS 1.3"
            case .internetWssE2ee:
                return "Internet E2EE"
            case .rendezvousBeacon:
                return "Beacon Failover"
            }
        }

        public static let defaultFailoverOrder: [TransportPath] = [
            .lanMtls,
            .internetWssE2ee,
            .rendezvousBeacon,
        ]
    }

    public enum ConnectionState: Sendable, Equatable {
        case connected(path: TransportPath)
        case reconnecting(path: TransportPath, attempt: Int, nextDelayMs: Int64)
        case pausedBackground
        case offline(errorCode: String)

        public var isConnected: Bool {
            if case .connected = self {
                return true
            }
            return false
        }
    }

    public enum WakeTrigger: String, Sendable, Equatable {
        case networkRegained = "network_regained"
        case interfaceSwitched = "interface_switched"
        case foregroundActive = "foreground_active"
        case backgroundRefresh = "background_refresh"
    }

    public struct StateSnapshot: Sendable, Equatable {
        public let state: ConnectionState
        public let activePath: TransportPath
        public let attempt: Int
        public let nextDelayMs: Int64
        public let statusChipText: String
        public let lastWakeTrigger: WakeTrigger?

        public init(
            state: ConnectionState,
            activePath: TransportPath,
            attempt: Int,
            nextDelayMs: Int64,
            statusChipText: String,
            lastWakeTrigger: WakeTrigger?
        ) {
            self.state = state
            self.activePath = activePath
            self.attempt = attempt
            self.nextDelayMs = nextDelayMs
            self.statusChipText = statusChipText
            self.lastWakeTrigger = lastWakeTrigger
        }
    }

    public let preference: CaliberEndpointPreference
    public let failoverOrder: [TransportPath]
    public private(set) var lastRedactedErrorCode: String?
    private var pathIndex: Int = 0
    private var attempt: Int = 0
    private var nextDelayMs: Int64 = 0
    private var state: ConnectionState
    private var lastNetworkSnapshot: CaliberNetworkPathSnapshot?
    private var lastWakeTrigger: WakeTrigger?

    public init(preference: CaliberEndpointPreference = .auto) {
        self.preference = preference
        let order = Self.failoverOrder(for: preference)
        self.failoverOrder = order
        self.state = .reconnecting(path: order[0], attempt: 0, nextDelayMs: 0)
    }

    public static func failoverOrder(for preference: CaliberEndpointPreference) -> [TransportPath] {
        switch preference {
        case .auto:
            return TransportPath.defaultFailoverOrder
        case .lanOnly:
            return [.lanMtls]
        case .internetOnly:
            return [.internetWssE2ee]
        case .beaconOnly:
            return [.rendezvousBeacon]
        }
    }

    public static func backoffDelayMs(forFailureNumber failureNumber: Int) -> Int64 {
        guard failureNumber > 0 else { return 0 }
        let idx = min(failureNumber - 1, backoffScheduleMs.count - 1)
        return min(backoffScheduleMs[idx], maxBackoffMs)
    }

    public static func redactErrorCode(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard allowedErrorCodes.contains(trimmed) else {
            return defaultRedactedErrorCode
        }
        return trimmed
    }

    public static func formatStatusChip(for state: ConnectionState) -> String {
        switch state {
        case .connected(let path):
            return "Connected \u{00B7} \(path.chipLabel)"
        case .reconnecting(let path, _, _):
            return "Reconnecting \u{00B7} \(path.chipLabel)"
        case .pausedBackground:
            return "Paused \u{00B7} Background"
        case .offline(let errorCode):
            return "Offline [\(redactErrorCode(errorCode))]"
        }
    }

    public var activePath: TransportPath {
        failoverOrder[pathIndex]
    }

    public func statusChip() -> String {
        Self.formatStatusChip(for: state)
    }

    public var snapshot: StateSnapshot {
        StateSnapshot(
            state: state,
            activePath: activePath,
            attempt: attempt,
            nextDelayMs: nextDelayMs,
            statusChipText: Self.formatStatusChip(for: state),
            lastWakeTrigger: lastWakeTrigger
        )
    }

    @discardableResult
    public mutating func markConnected(path: TransportPath) -> StateSnapshot {
        if let idx = failoverOrder.firstIndex(of: path) {
            pathIndex = idx
        }
        attempt = 0
        nextDelayMs = 0
        lastRedactedErrorCode = nil
        state = .connected(path: activePath)
        return snapshot
    }

    @discardableResult
    public mutating func recordFailure(errorCode: String) -> StateSnapshot {
        lastRedactedErrorCode = Self.redactErrorCode(errorCode)
        attempt += 1
        nextDelayMs = Self.backoffDelayMs(forFailureNumber: attempt)
        state = .reconnecting(path: activePath, attempt: attempt, nextDelayMs: nextDelayMs)
        return snapshot
    }

    @discardableResult
    public mutating func advanceFailoverPath(errorCode: String? = nil) -> TransportPath? {
        if let errorCode {
            lastRedactedErrorCode = Self.redactErrorCode(errorCode)
        }
        if pathIndex + 1 < failoverOrder.count {
            pathIndex += 1
            state = .reconnecting(path: activePath, attempt: attempt, nextDelayMs: nextDelayMs)
            return activePath
        }
        let offlineCode = lastRedactedErrorCode ?? "PathUnavailable"
        lastRedactedErrorCode = offlineCode
        state = .offline(errorCode: offlineCode)
        return nil
    }

    @discardableResult
    public mutating func markOffline(errorCode: String) -> StateSnapshot {
        let redacted = Self.redactErrorCode(errorCode)
        lastRedactedErrorCode = redacted
        state = .offline(errorCode: redacted)
        return snapshot
    }

    @discardableResult
    public mutating func handleNetworkPathChange(
        _ newSnapshot: CaliberNetworkPathSnapshot
    ) -> StateSnapshot {
        let previous = lastNetworkSnapshot
        lastNetworkSnapshot = newSnapshot

        if state == .pausedBackground {
            return snapshot
        }

        if !newSnapshot.isSatisfied {
            lastRedactedErrorCode = "NoNetwork"
            state = .offline(errorCode: "NoNetwork")
            return snapshot
        }

        if newSnapshot.didSwitchInterface(from: previous) {
            return wakeImmediately(trigger: .interfaceSwitched, resetPathToPrimary: true)
        }
        if newSnapshot.didRegainNetwork(from: previous) {
            if case .connected = state {
                return snapshot
            }
            return wakeImmediately(trigger: .networkRegained, resetPathToPrimary: true)
        }
        return snapshot
    }

    @discardableResult
    public mutating func handleScenePhaseChange(_ phase: CaliberScenePhaseKind) -> StateSnapshot {
        switch phase {
        case .active:
            if case .connected = state {
                return snapshot
            }
            if lastNetworkSnapshot?.isSatisfied == false {
                lastRedactedErrorCode = "NoNetwork"
                state = .offline(errorCode: "NoNetwork")
                return snapshot
            }
            return wakeImmediately(trigger: .foregroundActive, resetPathToPrimary: true)
        case .inactive:
            return snapshot
        case .background:
            state = .pausedBackground
            return snapshot
        }
    }

    @discardableResult
    public mutating func handleBackgroundRefreshWake() -> StateSnapshot {
        if case .connected = state {
            return snapshot
        }
        if lastNetworkSnapshot?.isSatisfied == false {
            lastRedactedErrorCode = "NoNetwork"
            state = .offline(errorCode: "NoNetwork")
            return snapshot
        }
        return wakeImmediately(trigger: .backgroundRefresh, resetPathToPrimary: false)
    }

    private mutating func wakeImmediately(
        trigger: WakeTrigger,
        resetPathToPrimary: Bool
    ) -> StateSnapshot {
        if resetPathToPrimary {
            pathIndex = 0
        }
        attempt = 0
        nextDelayMs = 0
        lastRedactedErrorCode = nil
        lastWakeTrigger = trigger
        state = .reconnecting(path: activePath, attempt: 0, nextDelayMs: 0)
        return snapshot
    }
}

/// Exact Swift parity with `io.shafthq.chaosterm.core.AppleSwiftTermClientContract`.
public enum CaliberAppleSwiftTermContract {
    public static let minKeyDockHeightPt = 48
    public static let iosBgGraceBudgetSeconds = CaliberIosBackgroundPolicy.graceBudgetSeconds
    public static let foregroundReconnectSlaMs = CaliberIosBackgroundPolicy.foregroundReconnectSlaMs

    public static let minTerminalCols = 20
    public static let maxTerminalCols = 240
    public static let minTerminalRows = 5
    public static let maxTerminalRows = 200
    public static let maxLocalUriChars = 512

    public static let localHostUri = CaliberAppleAppIdentity.localHostUri
    public static let localDeepLinkUri = CaliberAppleAppIdentity.localDeepLinkUri
    public static let localSessionBadge = CaliberAppleAppIdentity.localSessionBadge
    public static let localIosOsFamily = CaliberAppleAppIdentity.localIosOsFamily

    public static let caliberDarkBg = CaliberTerminalTokens.darkL0CanvasHex
    public static let caliberDarkSurface = CaliberTerminalTokens.darkL1SurfaceHex
    public static let caliberDarkGarnet = CaliberTerminalTokens.darkCtaHex
    public static let caliberLightCta = CaliberTerminalTokens.lightCtaHex
    public static let caliberLightBg = CaliberTerminalTokens.lightL0CanvasHex
    public static let caliberLightInk = CaliberTerminalTokens.darkL0CanvasHex

    private static let allowedAttachDestinations: Set<String> = ["STAGE", "CWD"]
    private static let allowedAttachFormats: Set<String> = ["AGENT_AT", "SHELL", "STAGE_ONLY"]

    public enum ContractError: Error, Equatable, Sendable {
        case dockHeightBelowFloor(Int)
        case transientSigwinchRejected
        case unsupportedAttachDestinationOrFormat
        case unsafeAttachmentPath
    }

    public struct LocalHostTerminalDescriptor: Sendable, Equatable {
        public let endpointUri: String
        public let deepLinkUri: String
        public let badge: String
        public let osFamily: String
        public let offlineCapable: Bool
        public let requiresRemoteAuth: Bool
        public let defaultCols: Int
        public let defaultRows: Int

        public init(
            endpointUri: String,
            deepLinkUri: String,
            badge: String,
            osFamily: String,
            offlineCapable: Bool,
            requiresRemoteAuth: Bool,
            defaultCols: Int,
            defaultRows: Int
        ) {
            self.endpointUri = endpointUri
            self.deepLinkUri = deepLinkUri
            self.badge = badge
            self.osFamily = osFamily
            self.offlineCapable = offlineCapable
            self.requiresRemoteAuth = requiresRemoteAuth
            self.defaultCols = defaultCols
            self.defaultRows = defaultRows
        }
    }

    public static func iosLocalHostDescriptor() -> LocalHostTerminalDescriptor {
        LocalHostTerminalDescriptor(
            endpointUri: localHostUri,
            deepLinkUri: localDeepLinkUri,
            badge: localSessionBadge,
            osFamily: localIosOsFamily,
            offlineCapable: true,
            requiresRemoteAuth: false,
            defaultCols: 80,
            defaultRows: 24
        )
    }

    public static func isLocalHostUri(_ rawUri: String?) -> Bool {
        guard let rawUri,
              rawUri.count <= maxLocalUriChars,
              !hasControlChars(rawUri)
        else {
            return false
        }
        let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased() == localHostUri {
            return true
        }
        return isValidLocalDeepLink(trimmed)
    }

    public static func validateLocalHostDescriptor(_ descriptor: LocalHostTerminalDescriptor?) -> Bool {
        guard let descriptor else { return false }
        guard descriptor.endpointUri == localHostUri else { return false }
        guard isValidLocalDeepLink(descriptor.deepLinkUri) else { return false }
        guard descriptor.badge == localSessionBadge else { return false }
        guard descriptor.offlineCapable && !descriptor.requiresRemoteAuth else { return false }
        return descriptor.defaultCols >= minTerminalCols
            && descriptor.defaultCols <= maxTerminalCols
            && descriptor.defaultRows >= minTerminalRows
            && descriptor.defaultRows <= maxTerminalRows
    }

    /// Constant-time leaf-SPKI SHA-256 verification matching Java `MessageDigest.isEqual`.
    public static func verifyLeafSpkiPinOnly(
        tlsProtocol: String?,
        certChainLength: Int,
        basicConstraintsIsCa: Bool,
        peerSpkiSha256Hex: String?,
        pinnedCurrentSpkiHex: String?,
        pinnedNextSpkiHex: String?
    ) -> Bool {
        guard tlsProtocol == "TLSv1.3", certChainLength == 1, !basicConstraintsIsCa else {
            return false
        }
        guard let peerRaw = peerSpkiSha256Hex, let curRaw = pinnedCurrentSpkiHex else {
            return false
        }
        let peer = peerRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cur = curRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isHex64(peer), isHex64(cur) else {
            return false
        }
        let peerBytes = Array(peer.utf8)
        if constantTimeEqual(peerBytes, Array(cur.utf8)) {
            return true
        }
        if let nextRaw = pinnedNextSpkiHex {
            let next = nextRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !next.isEmpty, isHex64(next), constantTimeEqual(peerBytes, Array(next.utf8)) {
                return true
            }
        }
        return false
    }

    public static func routeTouchDragInAltScreen(
        altScreen1049Active: Bool,
        sgrMouseCaptureActive: Bool,
        selectBypassChipActive: Bool,
        deltaLines: Int
    ) -> String {
        if selectBypassChipActive {
            return "LOCAL_SOFT_WRAP_TEXT_SELECTION"
        }
        if altScreen1049Active || sgrMouseCaptureActive {
            if deltaLines == 0 {
                return "NOOP"
            }
            return deltaLines > 0 ? "EMIT_SGR_WHEEL_UP_64" : "EMIT_SGR_WHEEL_DOWN_65"
        }
        return "SCROLL_PRIMARY_BUFFER"
    }

    public static func formatAttachInjectionPayload(
        dockHeightPt: Int,
        triggersPtySigwinchOnRowToggle: Bool,
        destination: String?,
        format: String?,
        stagedPosixPath: String?
    ) throws -> String {
        guard dockHeightPt >= minKeyDockHeightPt else {
            throw ContractError.dockHeightBelowFloor(dockHeightPt)
        }
        guard !triggersPtySigwinchOnRowToggle else {
            throw ContractError.transientSigwinchRejected
        }
        guard let destination, let format,
              allowedAttachDestinations.contains(destination),
              allowedAttachFormats.contains(format)
        else {
            throw ContractError.unsupportedAttachDestinationOrFormat
        }
        guard let stagedPosixPath, !hasControlChars(stagedPosixPath) else {
            throw ContractError.unsafeAttachmentPath
        }
        let clean = stagedPosixPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isSafeAbsolutePosixFilePath(clean) else {
            throw ContractError.unsafeAttachmentPath
        }
        if format == "STAGE_ONLY" {
            return ""
        }
        if format == "AGENT_AT" {
            return formatAgentAtPathToken(clean) + " "
        }
        return "'" + clean.replacingOccurrences(of: "'", with: "'\\''") + "' "
    }

    public static func sessionDrawerTokens(darkTheme: Bool) -> [String: String] {
        if darkTheme {
            return [
                "bg": caliberDarkBg,
                "activeTabSurface": caliberDarkSurface,
                "ctaAccent": caliberDarkGarnet,
            ]
        }
        return [
            "bg": caliberLightBg,
            "activeTabInk": caliberLightInk,
            "ctaAccent": caliberLightCta,
        ]
    }

    private static func isValidLocalDeepLink(_ raw: String) -> Bool {
        guard raw.count <= maxLocalUriChars,
              !hasControlChars(raw),
              !raw.contains("#"),
              let components = URLComponents(string: raw),
              components.scheme?.lowercased() == "chaosterm",
              components.host?.lowercased() == "local",
              components.user == nil,
              components.password == nil,
              components.fragment == nil,
              components.path.isEmpty || components.path == "/"
        else {
            return false
        }
        var sawCwd = false
        var sawLabel = false
        if let items = components.queryItems {
            for item in items {
                let key = item.name.lowercased()
                let value = item.value ?? ""
                if key == "cwd" {
                    guard !sawCwd,
                          !hasControlChars(value),
                          !value.contains(".."),
                          !value.contains("\\"),
                          value.count <= 256,
                          value.isEmpty || value.hasPrefix("/")
                    else {
                        return false
                    }
                    sawCwd = true
                } else if key == "label" {
                    guard !sawLabel,
                          !hasControlChars(value),
                          value.count <= 48
                    else {
                        return false
                    }
                    sawLabel = true
                } else {
                    return false
                }
            }
        }
        return true
    }

    private static func isHex64(_ value: String) -> Bool {
        let bytes = value.utf8
        guard bytes.count == 64 else { return false }
        for b in bytes {
            let isDigit = b >= 0x30 && b <= 0x39
            let isLowerHex = b >= 0x61 && b <= 0x66
            if !(isDigit || isLowerHex) {
                return false
            }
        }
        return true
    }

    private static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    private static func isSafeAbsolutePosixFilePath(_ path: String) -> Bool {
        guard path.count >= 2,
              path.hasPrefix("/"),
              !path.hasSuffix("/"),
              !path.contains("//"),
              !hasControlChars(path)
        else {
            return false
        }
        let remainder = path.dropFirst()
        let segments = remainder.split(separator: "/", omittingEmptySubsequences: false)
        for seg in segments {
            if seg.isEmpty || seg == "." || seg == ".." {
                return false
            }
        }
        return true
    }

    private static func hasControlChars(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v <= 0x1F || (v >= 0x7F && v <= 0x9F) || v == 0x2028 || v == 0x2029 {
                return true
            }
        }
        return false
    }

    private static func formatAgentAtPathToken(_ path: String) -> String {
        if isUnquotedPosixToken(path) {
            return "@" + path
        }
        return "@'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func isUnquotedPosixToken(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        for scalar in value.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || (v >= 0x30 && v <= 0x39)
                || v == 0x2E || v == 0x5F || v == 0x2F || v == 0x40 || v == 0x2B || v == 0x2D
            if !ok {
                return false
            }
        }
        return true
    }
}
