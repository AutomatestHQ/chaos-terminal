import Foundation
import XCTest
@testable import CaliberTerminalKit

final class CaliberQrScannerTests: XCTestCase {
    private let sampleSpkiA = String(repeating: "a", count: 64)
    private let sampleSpkiB = String(repeating: "b", count: 64)

    private var validUri: String {
        "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&nextServerSpki=\(sampleSpkiB)&host=192.0.2.42&port=9443&relay=wss://relay.example.invalid/ws&name=DevBox"
    }

    func testValidScannedQrPayloadParsesPersistsToKeychainAndStopsCameraImmediately() {
        var scanner = CaliberQrScannerStateMachine(initialCameraStatus: .authorized)
        XCTAssertTrue(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .scanning)

        let outcome = scanner.handleScannedPayload(validUri, at: 10.0)
        guard case .accepted(let parsed) = outcome else {
            return XCTFail("Expected .accepted outcome, got \(outcome)")
        }

        XCTAssertEqual(parsed.lanHost, "192.0.2.42")
        XCTAssertEqual(parsed.lanPort, 9443)
        XCTAssertEqual(parsed.currentSpkiSha256Hex, sampleSpkiA)
        XCTAssertEqual(parsed.nextSpkiSha256Hex, sampleSpkiB)
        XCTAssertEqual(parsed.internetEndpoint, "wss://relay.example.invalid/ws")
        XCTAssertEqual(parsed.displayName, "DevBox")
        XCTAssertFalse(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .paired(parsed))
        XCTAssertNil(scanner.lastErrorMessage)

        let backend = CaliberInMemoryKeychainBackend()
        let vault = CaliberKeychainVault(backend: backend)
        XCTAssertEqual(vault.upsertProfile(parsed.toHostProfile(updatedAtEpochMs: 1234)), .saved)
        if case .found(let profiles) = vault.loadProfiles() {
            XCTAssertEqual(profiles.count, 1)
            XCTAssertEqual(profiles[0].currentSpkiSha256Hex, sampleSpkiA)
            XCTAssertEqual(profiles[0].nextSpkiSha256Hex, sampleSpkiB)
            XCTAssertEqual(profiles[0].lanHost, "192.0.2.42")
        } else {
            XCTFail("Expected persisted profile in Keychain vault")
        }

        // Subsequent scans while stopped must be ignored.
        XCTAssertEqual(scanner.handleScannedPayload(validUri, at: 20.0), .ignoredInactive)
    }

    func testMalformedQrPayloadsRejectedAndKeepScannerReady() {
        var scanner = CaliberQrScannerStateMachine(initialCameraStatus: .authorized)
        let badPayloads: [String] = [
            "chaosterm://pair?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&host=192.0.2.42",
            "chaosterm://pair/v1?tls=TLSv1.2&serverSpki=\(sampleSpkiA)&host=192.0.2.42",
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=deadbeef&host=192.0.2.42",
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&host=192.0.2.42&token=nope",
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&host=192.0.2.42\n&port=9443",
            "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=\(sampleSpkiA)&host=192.0.2.42&name=%1B%5B31mFake",
        ]

        var timestamp = 1.0
        for bad in badPayloads {
            let outcome = scanner.handleScannedPayload(bad, at: timestamp)
            guard case .rejectedMalformed = outcome else {
                XCTFail("Expected .rejectedMalformed for \(bad), got \(outcome)")
                continue
            }
            XCTAssertEqual(
                scanner.lastErrorMessage,
                CaliberQrScannerStateMachine.pairingUriFormatErrorMessage
            )
            XCTAssertTrue(
                scanner.lastErrorMessage?.contains("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&...") == true
            )
            XCTAssertTrue(scanner.isCaptureSessionActive)
            XCTAssertEqual(scanner.phase, .scanning)
            timestamp += 5.0
        }
    }

    func testDuplicateScanDebounceWindow() {
        var scanner = CaliberQrScannerStateMachine(
            initialCameraStatus: .authorized,
            debounceWindowSeconds: 1.5
        )
        let payloadA = "chaosterm://pair/v1?tls=TLSv1.2&serverSpki=\(sampleSpkiA)&host=192.0.2.10"
        let payloadB = "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=short&host=192.0.2.10"

        guard case .rejectedMalformed = scanner.handleScannedPayload(payloadA, at: 100.0) else {
            return XCTFail("Expected initial payloadA evaluation")
        }
        XCTAssertEqual(scanner.handleScannedPayload(payloadA, at: 100.5), .debouncedDuplicate)
        XCTAssertEqual(scanner.handleScannedPayload("  \(payloadA)\n", at: 101.49), .debouncedDuplicate)

        // Different payload is evaluated immediately even inside the debounce window.
        guard case .rejectedMalformed = scanner.handleScannedPayload(payloadB, at: 101.2) else {
            return XCTFail("Expected different payloadB to bypass debounce")
        }
        XCTAssertEqual(scanner.handleScannedPayload(payloadB, at: 102.69), .debouncedDuplicate)

        // After debounce window elapses (>= 1.5s), same payload is evaluated again.
        guard case .rejectedMalformed = scanner.handleScannedPayload(payloadB, at: 102.7) else {
            return XCTFail("Expected payloadB re-evaluation after debounce window")
        }
    }

    func testCameraPermissionDeniedRestrictedUnavailableFallbackToManualPaste() {
        let cases: [(CaliberCameraAuthorizationStatus, CaliberCameraFallbackReason)] = [
            (.denied, .permissionDenied),
            (.restricted, .permissionRestricted),
            (.unavailable, .cameraUnavailable),
        ]

        for (status, reason) in cases {
            var scanner = CaliberQrScannerStateMachine(initialCameraStatus: .notDetermined)
            scanner.updateCameraStatus(status)
            XCTAssertFalse(scanner.isCaptureSessionActive)
            XCTAssertEqual(scanner.phase, .manualFallback(reason: reason))
            XCTAssertEqual(scanner.handleScannedPayload(validUri, at: 1.0), .ignoredInactive)

            scanner.resumeCameraIfAuthorized()
            XCTAssertFalse(scanner.isCaptureSessionActive)
            XCTAssertEqual(scanner.phase, .manualFallback(reason: reason))

            let badResult = scanner.submitManualUri("https://invalid.example.invalid")
            if case .failure = badResult {
                XCTAssertEqual(
                    scanner.lastErrorMessage,
                    CaliberQrScannerStateMachine.pairingUriFormatErrorMessage
                )
            } else {
                XCTFail("Expected manual submit failure for malformed URI")
            }

            let okResult = scanner.submitManualUri(validUri)
            guard case .success(let parsed) = okResult else {
                return XCTFail("Expected manual submit success for valid URI under \(status)")
            }
            XCTAssertFalse(scanner.isCaptureSessionActive)
            XCTAssertEqual(scanner.phase, .paired(parsed))
            XCTAssertNil(scanner.lastErrorMessage)
        }

        // User-selected manual toggle while authorized can resume back to scanning.
        var manualScanner = CaliberQrScannerStateMachine(initialCameraStatus: .authorized)
        manualScanner.switchToManualFallback()
        XCTAssertFalse(manualScanner.isCaptureSessionActive)
        XCTAssertEqual(manualScanner.phase, .manualFallback(reason: .userSelectedManual))
        manualScanner.resumeCameraIfAuthorized()
        XCTAssertTrue(manualScanner.isCaptureSessionActive)
        XCTAssertEqual(manualScanner.phase, .scanning)
    }

    func testZeroBackgroundCameraUsageOnBackgroundInactiveAndDismiss() {
        var scanner = CaliberQrScannerStateMachine(initialCameraStatus: .authorized)
        XCTAssertTrue(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .scanning)

        scanner.handleScenePhaseChange(.background)
        XCTAssertFalse(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .pausedInactive)
        XCTAssertEqual(scanner.handleScannedPayload(validUri, at: 10.0), .ignoredInactive)

        scanner.handleScenePhaseChange(.active)
        XCTAssertTrue(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .scanning)

        scanner.handleScenePhaseChange(.inactive)
        XCTAssertFalse(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .pausedInactive)

        scanner.handleScenePhaseChange(.active)
        XCTAssertTrue(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .scanning)

        // Manual fallback must not restart camera on foreground return.
        scanner.switchToManualFallback()
        scanner.handleScenePhaseChange(.background)
        scanner.handleScenePhaseChange(.active)
        XCTAssertFalse(scanner.isCaptureSessionActive)
        XCTAssertEqual(scanner.phase, .manualFallback(reason: .userSelectedManual))

        // Dismiss unconditionally stops capture and resets debounce state.
        scanner.resumeCameraIfAuthorized()
        let bad = "chaosterm://pair/v1?tls=TLSv1.2&serverSpki=\(sampleSpkiA)&host=192.0.2.10"
        _ = scanner.handleScannedPayload(bad, at: 50.0)
        scanner.handleDismiss()
        XCTAssertFalse(scanner.isCaptureSessionActive)
        scanner.resumeCameraIfAuthorized()
        guard case .rejectedMalformed = scanner.handleScannedPayload(bad, at: 50.0) else {
            return XCTFail("Expected debounce state to reset after handleDismiss()")
        }
    }

    func testCaliberV21ScannerTokensAndReducedMotionContract() throws {
        let bannedHex = "#" + "00" + "5596"
        XCTAssertEqual(CaliberQrScannerTokens.darkScrimHex, "#0F172A")
        XCTAssertEqual(CaliberQrScannerTokens.reticleAccentHex, "#C4162A")
        XCTAssertEqual(CaliberQrScannerTokens.manualInputBorderHex, "#64748B")
        XCTAssertNotEqual(CaliberQrScannerTokens.reticleAccentHex.uppercased(), bannedHex)
        XCTAssertNotEqual(CaliberQrScannerTokens.darkScrimHex.uppercased(), bannedHex)
        XCTAssertNotEqual(CaliberQrScannerTokens.manualInputBorderHex.uppercased(), bannedHex)
        XCTAssertGreaterThanOrEqual(CaliberQrScannerTokens.closeButtonMinPt, 48.0)
        XCTAssertLessThanOrEqual(CaliberQrScannerTokens.opticalCenterTolerancePt, 1.0)
        XCTAssertEqual(CaliberQrScannerTokens.defaultDebounceSeconds, 1.5)
        XCTAssertEqual(
            CaliberQrScannerTokens.reticleAnimationDurationSeconds(reducedMotion: true),
            0.0
        )
        XCTAssertEqual(
            CaliberQrScannerTokens.reticleAnimationDurationSeconds(reducedMotion: false),
            Double(CaliberTerminalMotion.OpticalIconSwap.durationMs) / 1000.0
        )

        let testFileUrl = URL(fileURLWithPath: #filePath)
        let sourceUrl = testFileUrl
            .deletingLastPathComponent() // CaliberTerminalKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // CaliberTerminalKit
            .appendingPathComponent("Sources/CaliberQrScannerSheet.swift")
        let sourceText = try String(contentsOf: sourceUrl, encoding: .utf8)
        XCTAssertFalse(sourceText.contains("\u{2014}"), "Em-dash forbidden in Swift sources")
        XCTAssertFalse(sourceText.uppercased().contains(bannedHex), "Banned accent hex forbidden")
        XCTAssertTrue(sourceText.contains("CaliberPairingUriParser.defaultPlaceholderUri"))
        XCTAssertTrue(sourceText.contains("CaliberTerminalTokens.darkL0CanvasHex"))
        XCTAssertTrue(sourceText.contains("CaliberTerminalTokens.lightCtaHex"))
        XCTAssertTrue(sourceText.contains("CaliberTerminalTokens.darkInteractiveBorderHex"))
        XCTAssertFalse(sourceText.contains(".padding(.left"))
        XCTAssertFalse(sourceText.contains(".padding(.right"))
        let rfc1918Pattern = #"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"#
        XCTAssertNil(
            sourceText.range(of: rfc1918Pattern, options: .regularExpression),
            "RFC 1918 placeholder IP literals are forbidden in Sources/"
        )
    }
}
