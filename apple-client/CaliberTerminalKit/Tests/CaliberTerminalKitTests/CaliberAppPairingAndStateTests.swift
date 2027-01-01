import Foundation
import XCTest
@testable import CaliberTerminalKit

final class CaliberAppPairingAndStateTests: XCTestCase {
    private let sampleSpkiA = String(repeating: "a", count: 64)
    private let sampleSpkiB = String(repeating: "b", count: 64)
    private let sampleSpkiC = String(repeating: "c", count: 64)

    func testPairingUriParserAcceptsValidLanAndRelayAndPersistsToKeychain() throws {
        let uri = "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&nextServerSpki=\(sampleSpkiB)&clientSpki=\(sampleSpkiC)&slots=chaosterm,chaoscontrol&host=192.0.2.42&port=9443&relay=wss://relay.example.invalid/ws&name=DevBox&pref=auto"
        let parsed = try CaliberPairingUriParser.parse(uri)
        XCTAssertEqual(parsed.lanHost, "192.0.2.42")
        XCTAssertEqual(parsed.lanPort, 9443)
        XCTAssertEqual(parsed.currentSpkiSha256Hex, sampleSpkiA)
        XCTAssertEqual(parsed.nextSpkiSha256Hex, sampleSpkiB)
        XCTAssertEqual(parsed.clientSpkiSha256Hex, sampleSpkiC)
        XCTAssertEqual(parsed.slots, "chaosterm,chaoscontrol")
        XCTAssertEqual(parsed.internetEndpoint, "wss://relay.example.invalid/ws")
        XCTAssertEqual(parsed.displayName, "DevBox")
        XCTAssertEqual(parsed.endpointPreference, .auto)

        let backend = CaliberInMemoryKeychainBackend()
        let vault = CaliberKeychainVault(backend: backend)
        XCTAssertEqual(vault.upsertProfile(parsed.toHostProfile(updatedAtEpochMs: 1234)), .saved)
        if case .found(let profiles) = vault.loadProfiles() {
            XCTAssertEqual(profiles.count, 1)
            XCTAssertEqual(profiles[0].currentSpkiSha256Hex, sampleSpkiA)
        } else {
            XCTFail("Expected saved profile in Keychain vault")
        }
    }

    func testDefaultPlaceholderHostUsesRfc5737AndAppContainsNoRfc1918Literals() throws {
        XCTAssertEqual(CaliberPairingUriParser.defaultPlaceholderHost, "192.0.2.10")
        XCTAssertEqual(
            CaliberPairingUriParser.defaultPlaceholderUri,
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&host=192.0.2.10&port=9443"
        )
        let samplePlaceholderUri =
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&host=\(CaliberPairingUriParser.defaultPlaceholderHost)&port=\(CaliberPairingUriParser.defaultLanPort)"
        let parsed = try CaliberPairingUriParser.parse(samplePlaceholderUri)
        XCTAssertEqual(parsed.lanHost, "192.0.2.10")
        XCTAssertEqual(parsed.lanPort, 9443)

        let testFileUrl = URL(fileURLWithPath: #filePath)
        let pkgRoot = testFileUrl
            .deletingLastPathComponent() // CaliberTerminalKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // CaliberTerminalKit
        let appSwiftUrl = pkgRoot.appendingPathComponent("App/ChaosTerminalApp/ChaosTerminalApp.swift")
        let appSwiftText = try String(contentsOf: appSwiftUrl, encoding: .utf8)
        XCTAssertTrue(
            appSwiftText.contains("CaliberPairingUriParser.defaultPlaceholderUri"),
            "ChaosTerminalApp.swift must use CaliberPairingUriParser.defaultPlaceholderUri"
        )
        XCTAssertTrue(
            appSwiftText.contains("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..."),
            "ChaosTerminalApp.swift error string must cite canonical chaosterm://pair/v1 format"
        )
        let rfc1918Pattern = #"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"#
        XCTAssertNil(
            appSwiftText.range(of: rfc1918Pattern, options: .regularExpression),
            "ChaosTerminalApp.swift must not contain RFC 1918 placeholder IP literals"
        )
    }

    func testPairingUriParserRejectsUnsafeAndPercentEncodedControlInputs() {
        XCTAssertThrowsError(try CaliberPairingUriParser.parse(""))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("https://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair?host=192.0.2.10&port=9443&spki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.2&host=192.0.2.10&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&port=99999&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&port=+9443&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=deadbeef"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=\(sampleSpkiA)&relay=ws://insecure.invalid/ws"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=\(sampleSpkiA)&relay=wss://user:pass@example.com/ws"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10/evil&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10:8080&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=[::1]evil&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=a:b:c&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=\(sampleSpkiA)&name=%1B%5B31mFake"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki=\(sampleSpkiA)&serverSpki=\(sampleSpkiB)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10&serverSpki&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=192.0.2.10\n&serverSpki=\(sampleSpkiA)"))
        XCTAssertThrowsError(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&token=secret"))
        XCTAssertNoThrow(try CaliberPairingUriParser.parse("chaosterm://pair/v1?tls=TLSv1.3&host=%5B%3A%3A1%5D&port=9443&serverSpki=\(sampleSpkiA)"))
    }

    func testSharedCrossLanguageGoldenVectorsMatchJavaCodec() throws {
        let testFileUrl = URL(fileURLWithPath: #filePath)
        let repoRoot = testFileUrl
            .deletingLastPathComponent() // CaliberTerminalKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // CaliberTerminalKit
            .deletingLastPathComponent() // apple-client
            .deletingLastPathComponent() // repo root
        let fixtureUrl = repoRoot.appendingPathComponent(
            "protocol-core/src/test/resources/fixtures/single-qr-pairing-v1-vectors.json"
        )
        let data = try Data(contentsOf: fixtureUrl)
        let obj = try JSONSerialization.jsonObject(with: data, options: [])
        guard let root = obj as? [String: Any],
              let valid = root["valid"] as? [[String: Any]],
              let invalid = root["invalid"] as? [[String: Any]]
        else {
            return XCTFail("Failed to decode shared single-qr-pairing-v1-vectors.json")
        }
        XCTAssertFalse(valid.isEmpty)
        XCTAssertFalse(invalid.isEmpty)

        for vec in valid {
            let id = vec["id"] as? String ?? "<unknown>"
            let uri = try XCTUnwrap(vec["uri"] as? String, "Missing uri for \(id)")
            let parsed = try CaliberPairingUriParser.parse(uri)
            XCTAssertEqual(parsed.currentSpkiSha256Hex, vec["serverSpki"] as? String, "serverSpki mismatch for \(id)")
            let expectedNext = (vec["nextServerSpki"] as? String ?? "")
            XCTAssertEqual(parsed.nextSpkiSha256Hex ?? "", expectedNext, "nextServerSpki mismatch for \(id)")
            let expectedClient = (vec["clientSpki"] as? String ?? "")
            XCTAssertEqual(parsed.clientSpkiSha256Hex ?? "", expectedClient, "clientSpki mismatch for \(id)")
            XCTAssertEqual(parsed.slots, vec["slots"] as? String, "slots mismatch for \(id)")
            XCTAssertEqual(parsed.lanHost, vec["host"] as? String, "host mismatch for \(id)")
            let expectedPort = (vec["port"] as? NSNumber)?.intValue ?? 0
            XCTAssertEqual(
                parsed.lanPort,
                expectedPort > 0 ? expectedPort : CaliberPairingUriParser.defaultLanPort,
                "port mismatch for \(id)"
            )
            let expectedRelay = (vec["relay"] as? String ?? "")
            XCTAssertEqual(parsed.internetEndpoint ?? "", expectedRelay, "relay mismatch for \(id)")
        }

        for vec in invalid {
            let id = vec["id"] as? String ?? "<unknown>"
            let uri = try XCTUnwrap(vec["uri"] as? String, "Missing uri for \(id)")
            XCTAssertThrowsError(
                try CaliberPairingUriParser.parse(uri),
                "Invalid golden vector must fail closed: \(id)"
            )
        }
    }

    func testSudoGuardDefaultsOffAndDisablesOnWindows() {
        var linux = CaliberSudoGuardPolicy(hostOs: .linux)
        XCTAssertFalse(linux.allowSudo)
        XCTAssertTrue(linux.isSupportedOnHost)
        linux.setAllowSudo(true)
        XCTAssertTrue(linux.allowSudo)

        var windows = CaliberSudoGuardPolicy(hostOs: .windows, allowSudo: true)
        XCTAssertFalse(windows.allowSudo)
        XCTAssertFalse(windows.isSupportedOnHost)
        windows.setAllowSudo(true)
        XCTAssertFalse(windows.allowSudo)
        XCTAssertTrue(windows.statusDescription.contains("Windows"))
    }

    func testCalVerVersionToCodeBijectionAndOverflowSafety() {
        XCTAssertEqual(CaliberAppBundleVersion.versionToCode("4.20260101.0"), 400_000_000)
        XCTAssertEqual(CaliberAppBundleVersion.versionToCode("4.20261230.1"), 400_363_001)
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("4.20260231.0"))
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("0.20261230.0"))
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("+4.20261230.0"))
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("04.20261230.0"))
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("4.20261230.01"))
        XCTAssertNil(CaliberAppBundleVersion.versionToCode("999999999999.20261230.0"))

        let ver = CaliberAppBundleVersion(versionName: "4.20261230.1", versionCode: "400363001")
        XCTAssertEqual(ver.footerText, "Chaos Terminal v4.20261230.1 (400363001)")
    }

    func testSupportInfoXtoolPlistContractConsistency() throws {
        let testFileUrl = URL(fileURLWithPath: #filePath)
        let pkgRoot = testFileUrl
            .deletingLastPathComponent() // CaliberTerminalKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // CaliberTerminalKit
        let plistUrl = pkgRoot.appendingPathComponent("Support/Info.xtool.plist")
        let data = try Data(contentsOf: plistUrl)
        let rawText = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(rawText.contains("$("), "Info.xtool.plist must not contain Xcode $(...) macros")

        let obj = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let dict = obj as? [String: Any] else {
            return XCTFail("Info.xtool.plist must decode to a dictionary")
        }
        XCTAssertEqual(dict["DTPlatformName"] as? String, "iphoneos")
        XCTAssertEqual(dict["CFBundleSupportedPlatforms"] as? [String], ["iPhoneOS"])
        XCTAssertEqual(dict["CFBundleDisplayName"] as? String, "Chaos Terminal")
        XCTAssertEqual(dict["CFBundleIdentifier"] as? String, CaliberAppBundleVersion.iosBundleIdentifier)
        XCTAssertNil(dict["CFBundleExecutable"], "CFBundleExecutable must be omitted so xtool sets it")

        let ats = dict["NSAppTransportSecurity"] as? [String: Any]
        XCTAssertEqual(ats?["NSAllowsArbitraryLoads"] as? Bool, false)
        XCTAssertFalse((dict["NSCameraUsageDescription"] as? String ?? "").isEmpty)
        XCTAssertFalse((dict["NSLocalNetworkUsageDescription"] as? String ?? "").isEmpty)

        let shortVer = try XCTUnwrap(dict["CFBundleShortVersionString"] as? String)
        let bundleVer = try XCTUnwrap(dict["CFBundleVersion"] as? String)
        let expectedCode = try XCTUnwrap(CaliberAppBundleVersion.versionToCode(shortVer))
        XCTAssertEqual(bundleVer, String(expectedCode))
    }

    func testBottomPinnedViewportBufferRespectsCap() {
        var buf = CaliberTerminalViewportBuffer(maxLines: 50)
        XCTAssertTrue(buf.isPinnedToBottom)
        for i in 1...65 {
            buf.append("line \(i)")
        }
        XCTAssertEqual(buf.lines.count, 50)
        XCTAssertEqual(buf.lines.first?.text, "line 16")
        XCTAssertEqual(buf.lines.last?.text, "line 65")
        XCTAssertEqual(buf.latestLineId, 65)
    }
}
