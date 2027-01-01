import Foundation

/// Parsed Single-QR SPKI-pinned TLS 1.3 / relay pairing URI payload.
public struct CaliberPairingUri: Sendable, Equatable {
    public let hostId: String
    public let displayName: String
    public let lanHost: String
    public let lanPort: Int
    public let internetEndpoint: String?
    public let currentSpkiSha256Hex: String
    public let nextSpkiSha256Hex: String?
    public let clientSpkiSha256Hex: String?
    public let slots: String
    public let endpointPreference: CaliberEndpointPreference

    public init(
        hostId: String,
        displayName: String,
        lanHost: String,
        lanPort: Int,
        internetEndpoint: String? = nil,
        currentSpkiSha256Hex: String,
        nextSpkiSha256Hex: String? = nil,
        clientSpkiSha256Hex: String? = nil,
        slots: String = "chaosterm",
        endpointPreference: CaliberEndpointPreference = .auto
    ) {
        self.hostId = hostId
        self.displayName = displayName
        self.lanHost = lanHost
        self.lanPort = lanPort
        self.internetEndpoint = internetEndpoint
        self.currentSpkiSha256Hex = currentSpkiSha256Hex
        self.nextSpkiSha256Hex = nextSpkiSha256Hex
        self.clientSpkiSha256Hex = clientSpkiSha256Hex
        self.slots = slots
        self.endpointPreference = endpointPreference
    }

    public func toHostProfile(
        customSessionNames: [String: String] = [:],
        updatedAtEpochMs: Int64 = 0
    ) -> CaliberPersistedHostProfile {
        CaliberPersistedHostProfile(
            hostId: hostId,
            displayName: displayName,
            lanHost: lanHost,
            lanPort: lanPort,
            internetEndpoint: internetEndpoint,
            currentSpkiSha256Hex: currentSpkiSha256Hex,
            nextSpkiSha256Hex: nextSpkiSha256Hex,
            endpointPreference: endpointPreference,
            customSessionNames: customSessionNames,
            updatedAtEpochMs: updatedAtEpochMs
        )
    }
}

/// Fail-closed parser for canonical `chaosterm://pair/v1?tls=TLSv1.3&serverSpki=...` Single-QR SPKI pairing URIs.
public enum CaliberPairingUriParser {
    public static let maxUriChars = 2048
    public static let defaultLanPort = 9443
    public static let requiredPath = "/v1"
    public static let requiredTlsProtocol = "TLSv1.3"
    /// RFC 5737 TEST-NET-1 documentation placeholder IP (never RFC 1918 LAN IP in UI prompts).
    public static let defaultPlaceholderHost = "192.0.2.10"
    public static let defaultPlaceholderUri =
        "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&host=\(defaultPlaceholderHost)&port=\(defaultLanPort)"

    public enum ParseError: Error, Equatable, Sendable {
        case emptyOrTooLong
        case containsControlCharacters
        case duplicateQueryParameter
        case forbiddenSecretKey
        case invalidSchemeOrAction
        case invalidTlsProtocol
        case missingOrInvalidHost
        case invalidPort
        case invalidSpkiPin
        case invalidNextSpkiPin
        case invalidClientSpkiPin
        case invalidSlots
        case invalidRelayUrl
        case invalidPreference
    }

    public static func parse(_ rawUri: String) throws -> CaliberPairingUri {
        let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maxUriChars else {
            throw ParseError.emptyOrTooLong
        }
        guard !hasControlChars(trimmed) else {
            throw ParseError.containsControlCharacters
        }
        guard let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "chaosterm",
              components.host?.lowercased() == "pair",
              components.path == requiredPath,
              components.port == nil,
              components.user == nil,
              components.password == nil,
              components.fragment == nil
        else {
            throw ParseError.invalidSchemeOrAction
        }

        var seenLowerKeys = Set<String>()
        var params: [String: String] = [:]
        for item in components.queryItems ?? [] {
            if item.name.isEmpty && item.value == nil {
                continue
            }
            guard !hasControlChars(item.name) else {
                throw ParseError.containsControlCharacters
            }
            let lowerKey = item.name.lowercased()
            if lowerKey.contains("token")
                || lowerKey.contains("secret")
                || lowerKey.contains("password")
                || lowerKey.contains("passwd")
                || lowerKey.contains("private")
            {
                throw ParseError.forbiddenSecretKey
            }
            guard seenLowerKeys.insert(lowerKey).inserted else {
                throw ParseError.duplicateQueryParameter
            }
            if let val = item.value {
                guard !hasControlChars(val) else {
                    throw ParseError.containsControlCharacters
                }
                params[item.name] = val
            } else {
                params[item.name] = ""
            }
        }

        guard params["tls"] == requiredTlsProtocol else {
            throw ParseError.invalidTlsProtocol
        }

        guard let spkiRaw = params["serverSpki"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              isHex64(spkiRaw)
        else {
            throw ParseError.invalidSpkiPin
        }

        let nextSpki: String?
        if let nextVal = params["nextServerSpki"] {
            let nextRaw = nextVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !nextRaw.isEmpty {
                guard isHex64(nextRaw) else {
                    throw ParseError.invalidNextSpkiPin
                }
                nextSpki = nextRaw
            } else {
                nextSpki = nil
            }
        } else {
            nextSpki = nil
        }

        let clientSpki: String?
        if let clientVal = params["clientSpki"] {
            let clientRaw = clientVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !clientRaw.isEmpty {
                guard isHex64(clientRaw) else {
                    throw ParseError.invalidClientSpkiPin
                }
                clientSpki = clientRaw
            } else {
                clientSpki = nil
            }
        } else {
            clientSpki = nil
        }

        let slots: String
        if let slotsVal = params["slots"] {
            let slotsRaw = slotsVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !slotsRaw.isEmpty {
                guard slotsRaw == "chaosterm" || slotsRaw == "chaosterm,chaoscontrol" else {
                    throw ParseError.invalidSlots
                }
                slots = slotsRaw
            } else {
                slots = "chaosterm"
            }
        } else {
            slots = "chaosterm"
        }

        let lanHost: String
        if let hostVal = params["host"] {
            let hostRaw = hostVal.trimmingCharacters(in: .whitespacesAndNewlines)
            if !hostRaw.isEmpty {
                guard isValidLanHost(hostRaw), !isWildcardHost(hostRaw) else {
                    throw ParseError.missingOrInvalidHost
                }
                lanHost = hostRaw
            } else {
                lanHost = ""
            }
        } else {
            lanHost = ""
        }

        let lanPort: Int
        if let portRaw = params["port"] {
            guard !portRaw.isEmpty,
                  isCanonicalPositiveAsciiInt(portRaw),
                  let parsedPort = Int(portRaw),
                  parsedPort >= 1,
                  parsedPort <= 65_535
            else {
                throw ParseError.invalidPort
            }
            lanPort = parsedPort
        } else {
            lanPort = defaultLanPort
        }

        let relayEndpoint: String?
        var relayHostForFallback: String?
        if let relayVal = params["relay"] {
            let relayRaw = relayVal.trimmingCharacters(in: .whitespacesAndNewlines)
            if !relayRaw.isEmpty {
                guard !hasControlChars(relayRaw),
                      !relayRaw.contains(where: { $0.isWhitespace }),
                      let relayUrl = URLComponents(string: relayRaw),
                      relayUrl.scheme?.lowercased() == "wss",
                      relayUrl.user == nil,
                      relayUrl.password == nil,
                      relayUrl.fragment == nil,
                      let relayHost = relayUrl.host,
                      isValidRelayHost(relayHost),
                      !isWildcardHost(relayHost),
                      (relayUrl.port == nil || (relayUrl.port! >= 1 && relayUrl.port! <= 65_535))
                else {
                    throw ParseError.invalidRelayUrl
                }
                relayEndpoint = relayRaw
                relayHostForFallback = relayHost
            } else {
                relayEndpoint = nil
            }
        } else {
            relayEndpoint = nil
        }

        let pref: CaliberEndpointPreference
        if let prefVal = params["pref"] {
            let prefRaw = prefVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !prefRaw.isEmpty {
                guard let parsedPref = CaliberEndpointPreference(rawValue: prefRaw) else {
                    throw ParseError.invalidPreference
                }
                pref = parsedPref
            } else {
                pref = .auto
            }
        } else {
            pref = .auto
        }

        let fallbackLabel = !lanHost.isEmpty
            ? lanHost
            : (relayHostForFallback ?? "spki-\(String(spkiRaw.prefix(8)))")
        let displayNameRaw = (params["name"] ?? fallbackLabel).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hasControlChars(displayNameRaw) else {
            throw ParseError.containsControlCharacters
        }
        let displayName = displayNameRaw.isEmpty ? fallbackLabel : String(displayNameRaw.prefix(64))

        let fallbackHostId = !lanHost.isEmpty
            ? "\(lanHost):\(lanPort)"
            : "spki-\(String(spkiRaw.prefix(16)))"
        let hostIdRaw = (params["host_id"] ?? fallbackHostId).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hasControlChars(hostIdRaw) else {
            throw ParseError.containsControlCharacters
        }
        let hostId = hostIdRaw.isEmpty ? fallbackHostId : String(hostIdRaw.prefix(96))

        return CaliberPairingUri(
            hostId: hostId,
            displayName: displayName,
            lanHost: lanHost,
            lanPort: lanPort,
            internetEndpoint: relayEndpoint,
            currentSpkiSha256Hex: spkiRaw,
            nextSpkiSha256Hex: nextSpki,
            clientSpkiSha256Hex: clientSpki,
            slots: slots,
            endpointPreference: pref
        )
    }

    private static func isValidRelayHost(_ host: String) -> Bool {
        if isValidLanHost(host) {
            return true
        }
        // URLComponents.host strips brackets from IPv6 literals (e.g. "wss://[::1]:8443/ws" -> "::1").
        guard host.contains(":"), host.count <= 253, !hasControlChars(host) else {
            return false
        }
        for scalar in host.unicodeScalars {
            let v = scalar.value
            let isHex = (v >= 0x30 && v <= 0x39)
                || (v >= 0x41 && v <= 0x46)
                || (v >= 0x61 && v <= 0x66)
            if !(isHex || v == 0x3A || v == 0x2E) {
                return false
            }
        }
        return true
    }

    private static func isWildcardHost(_ host: String) -> Bool {
        var norm = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if norm.hasPrefix("[") && norm.hasSuffix("]") && norm.count > 2 {
            norm = String(norm.dropFirst().dropLast())
        }
        while norm.hasSuffix(".") && norm.count > 1 {
            norm.removeLast()
        }
        if let zoneIdx = norm.firstIndex(of: "%") {
            norm = String(norm[..<zoneIdx])
        }
        if norm == "0.0.0.0" || norm == "*" || norm == "::" || norm == "::0" || norm == "::ffff:0.0.0.0" || norm == "::ffff:0:0" {
            return true
        }
        if norm.contains(":") {
            let trimmedZeros = norm.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: "0", with: "")
            if trimmedZeros.isEmpty {
                return true
            }
            if norm.hasSuffix(":0.0.0.0") {
                let prefix = String(norm.dropLast(":0.0.0.0".count))
                let rem = prefix.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: "0", with: "")
                if rem.isEmpty || rem == "ffff" {
                    return true
                }
            }
        }
        return false
    }

    private static func isValidLanHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 253, !hasControlChars(host) else {
            return false
        }
        // Bracketed IPv6 literal (e.g. [::1], [fe80::1])
        if host.hasPrefix("[") || host.hasSuffix("]") {
            guard host.hasPrefix("["), host.hasSuffix("]"), host.count >= 4 else {
                return false
            }
            let inner = host.dropFirst().dropLast()
            guard inner.contains(":") else { return false }
            for scalar in inner.unicodeScalars {
                let v = scalar.value
                let isHex = (v >= 0x30 && v <= 0x39)
                    || (v >= 0x41 && v <= 0x46)
                    || (v >= 0x61 && v <= 0x66)
                if !(isHex || v == 0x3A || v == 0x2E) {
                    return false
                }
            }
            return true
        }
        // Hostname or IPv4: reject colons, brackets, paths, credentials, and whitespace.
        if host.hasPrefix("-") || host.hasSuffix("-") || host.hasPrefix(".") || host.hasSuffix(".") || host.contains("..") {
            return false
        }
        for scalar in host.unicodeScalars {
            let v = scalar.value
            let isAlnum = (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A)
            if !(isAlnum || v == 0x2E || v == 0x2D) {
                return false
            }
        }
        return true
    }

    private static func isCanonicalPositiveAsciiInt(_ value: String) -> Bool {
        guard let first = value.utf8.first, first >= 0x31 && first <= 0x39 else {
            return false
        }
        for b in value.utf8 {
            if b < 0x30 || b > 0x39 {
                return false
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

    private static func hasControlChars(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v <= 0x1F || (v >= 0x7F && v <= 0x9F) || v == 0x2028 || v == 0x2029 {
                return true
            }
        }
        return false
    }
}

/// CalVer (`<MAJOR>.<YYYYMMDD>.<INDEX>`) and invertible `versionCode` helper matching `scripts/ct_version.py`.
public struct CaliberAppBundleVersion: Sendable, Equatable {
    public static let iosBundleIdentifier = "io.shafthq.chaosterm.ios"
    public static let maxIndexPerDay = 999
    public static let maxDaysSinceEpoch = 99_999
    public static let maxVersionCode = 2_100_000_000
    public static let maxMajor = maxVersionCode / 100_000_000

    public let versionName: String
    public let versionCode: String

    public init(versionName: String, versionCode: String) {
        self.versionName = versionName
        self.versionCode = versionCode
    }

    public static func from(infoDictionary: [String: Any]?) -> CaliberAppBundleVersion {
        let name = (infoDictionary?["CFBundleShortVersionString"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let code = (infoDictionary?["CFBundleVersion"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return CaliberAppBundleVersion(
            versionName: (name?.isEmpty == false) ? name! : "4.3.5",
            versionCode: (code?.isEmpty == false) ? code! : "31"
        )
    }

    public static func current() -> CaliberAppBundleVersion {
        from(infoDictionary: Bundle.main.infoDictionary)
    }

    public var footerText: String {
        "\(CaliberAppleAppIdentity.cfBundleDisplayName) v\(versionName) (\(versionCode))"
    }

    private static func isCanonicalAsciiDigits(_ s: Substring, allowZeroOnly: Bool) -> Bool {
        let bytes = Array(s.utf8)
        guard !bytes.isEmpty else { return false }
        for b in bytes where b < 0x30 || b > 0x39 {
            return false
        }
        if bytes.count > 1 && bytes[0] == 0x30 {
            return false
        }
        if !allowZeroOnly && bytes[0] == 0x30 {
            return false
        }
        return true
    }

    private static func isPureAsciiDigits(_ s: Substring, exactLength: Int) -> Bool {
        guard s.utf8.count == exactLength else { return false }
        for b in s.utf8 where b < 0x30 || b > 0x39 {
            return false
        }
        return true
    }

    /// Computes invertible `versionCode = MAJOR * 100_000_000 + utcDaysSince20260101 * 1_000 + INDEX`.
    public static func versionToCode(_ rawVersion: String) -> Int? {
        let cleaned = rawVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = cleaned.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              isCanonicalAsciiDigits(parts[0], allowZeroOnly: false),
              isPureAsciiDigits(parts[1], exactLength: 8),
              isCanonicalAsciiDigits(parts[2], allowZeroOnly: true),
              let major = Int(parts[0]), major >= 1, major <= maxMajor,
              let year = Int(parts[1].prefix(4)),
              let month = Int(parts[1].dropFirst(4).prefix(2)),
              let day = Int(parts[1].dropFirst(6).prefix(2)),
              let index = Int(parts[2]), index >= 0, index <= maxIndexPerDay
        else {
            return nil
        }

        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        var epochComps = DateComponents()
        epochComps.year = 2026
        epochComps.month = 1
        epochComps.day = 1
        var targetComps = DateComponents()
        targetComps.year = year
        targetComps.month = month
        targetComps.day = day
        guard let epochDate = cal.date(from: epochComps),
              let targetDate = cal.date(from: targetComps)
        else {
            return nil
        }
        let roundtrip = cal.dateComponents([.year, .month, .day], from: targetDate)
        guard roundtrip.year == year, roundtrip.month == month, roundtrip.day == day else {
            return nil
        }
        guard let days = cal.dateComponents([.day], from: epochDate, to: targetDate).day,
              days >= 0, days <= maxDaysSinceEpoch
        else {
            return nil
        }
        let (majorPart, majorOverflow) = major.multipliedReportingOverflow(by: 100_000_000)
        guard !majorOverflow else { return nil }
        let (daysPart, daysOverflow) = days.multipliedReportingOverflow(by: 1_000)
        guard !daysOverflow else { return nil }
        let (sum1, addOverflow1) = majorPart.addingReportingOverflow(daysPart)
        guard !addOverflow1 else { return nil }
        let (code, addOverflow2) = sum1.addingReportingOverflow(index)
        guard !addOverflow2, code > 0, code <= maxVersionCode else {
            return nil
        }
        return code
    }
}

/// Opt-in `Allow sudo` Settings guard matching Android `HostSudoSupport` parity.
public struct CaliberSudoGuardPolicy: Sendable, Equatable {
    public enum HostOsKind: String, Sendable, Equatable {
        case linux = "linux"
        case macos = "macos"
        case windows = "windows"
        case unknown = "unknown"
    }

    public private(set) var allowSudo: Bool
    public let hostOs: HostOsKind

    public init(hostOs: HostOsKind = .linux, allowSudo: Bool = false) {
        self.hostOs = hostOs
        self.allowSudo = (hostOs == .windows) ? false : allowSudo
    }

    public var isSupportedOnHost: Bool {
        hostOs != .windows
    }

    public var statusDescription: String {
        if !isSupportedOnHost {
            return "Not supported on connected host OS (Windows)"
        }
        return allowSudo
            ? "Enabled for this workstation (opt-in)"
            : "Disabled by default (PR_SET_NO_NEW_PRIVS + 0700 guard)"
    }

    public mutating func setAllowSudo(_ requested: Bool) {
        guard isSupportedOnHost else {
            allowSudo = false
            return
        }
        allowSudo = requested
    }
}

/// Bottom-pinned terminal line entry rendered with 0ms `FrequencyZeroGate`.
public struct CaliberTerminalLine: Identifiable, Sendable, Equatable {
    public let id: Int
    public let text: String
    public let isCommandEcho: Bool

    public init(id: Int, text: String, isCommandEcho: Bool = false) {
        self.id = id
        self.text = text
        self.isCommandEcho = isCommandEcho
    }
}

/// Bounded bottom-pinned terminal viewport state with zero SIGWINCH on append.
public struct CaliberTerminalViewportBuffer: Sendable, Equatable {
    public let maxLines: Int
    public private(set) var lines: [CaliberTerminalLine] = []
    public private(set) var isPinnedToBottom: Bool = true
    public private(set) var nextLineId: Int = 1

    public init(maxLines: Int = 500) {
        self.maxLines = max(50, maxLines)
    }

    @discardableResult
    public mutating func append(_ text: String, isCommandEcho: Bool = false) -> CaliberTerminalLine {
        let entry = CaliberTerminalLine(id: nextLineId, text: text, isCommandEcho: isCommandEcho)
        nextLineId += 1
        lines.append(entry)
        if lines.count > maxLines {
            lines.removeFirst(lines.count - maxLines)
        }
        return entry
    }

    public mutating func setPinnedToBottom(_ pinned: Bool) {
        isPinnedToBottom = pinned
    }

    public var latestLineId: Int? {
        lines.last?.id
    }
}
