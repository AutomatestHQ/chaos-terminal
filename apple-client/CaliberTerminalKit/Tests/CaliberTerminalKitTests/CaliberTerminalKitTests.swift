import Foundation
import XCTest
@testable import CaliberTerminalKit

final class CaliberTerminalKitTests: XCTestCase {

    func testTokensAndConcentricGeometry() {
        XCTAssertEqual(CaliberTerminalTokens.geometryId, "caliber-v1")
        XCTAssertEqual(CaliberTerminalTokens.version, "2.1")
        XCTAssertEqual(CaliberTerminalTokens.lightL0CanvasHex, "#FFFFFF")
        XCTAssertEqual(CaliberTerminalTokens.darkL0CanvasHex, "#0F172A")
        XCTAssertEqual(CaliberTerminalTokens.darkBorderHex, "#64748B")
        XCTAssertEqual(CaliberTerminalTokens.lightCtaHex, "#C4162A")
        XCTAssertEqual(CaliberTerminalTokens.darkCtaHex, "#E11D48")
        XCTAssertEqual(CaliberTerminalTokens.cachedShellMs, 0)
        XCTAssertLessThanOrEqual(CaliberTerminalTokens.launchFanoutMaxMs, 400)
        XCTAssertEqual(CaliberTerminalTokens.concentricOuterRadius(innerRadius: 8, padding: 12), 20)
        XCTAssertEqual(CaliberTerminalTokens.concentricOuterRadius(innerRadius: -4, padding: 10), 10)
    }

    func testFrequencyZeroGateAndReducedMotion() {
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .ptyOutput, nominalMs: 220, reducedMotion: false),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .keybarKeystroke, nominalMs: 180, reducedMotion: false),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .commandPaletteNav, nominalMs: 240, reducedMotion: false),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .arrowNav, nominalMs: 180, reducedMotion: false),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .tabModifier, nominalMs: 180, reducedMotion: false),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .lowFreqConfirm, nominalMs: 220, reducedMotion: true),
            0)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .lowFreqConfirm, nominalMs: 220, reducedMotion: false),
            220)
        XCTAssertEqual(
            CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                for: .lowFreqSheet, nominalMs: 900, reducedMotion: false),
            CaliberTerminalMotion.DohertyFlowBudget.maxSettleMs)
        XCTAssertEqual(CaliberTerminalMotion.FrequencyZeroGate.sigwinchCount, 0)
    }

    func testRubberBandOverflowSafetyAndBlurCap() {
        XCTAssertEqual(
            CaliberTerminalMotion.RubberBandBoundary.compute(distance: 100, dimension: 400),
            68.75,
            accuracy: 1e-9)
        XCTAssertEqual(
            CaliberTerminalMotion.RubberBandBoundary.compute(distance: 0, dimension: 400), 0)
        XCTAssertEqual(
            CaliberTerminalMotion.RubberBandBoundary.compute(distance: .nan, dimension: 400), 0)
        let huge = CaliberTerminalMotion.RubberBandBoundary.compute(
            distance: Double.greatestFiniteMagnitude,
            dimension: Double.greatestFiniteMagnitude)
        XCTAssertTrue(huge.isFinite && huge > 0)
        XCTAssertEqual(CaliberTerminalMotion.StagedFocusScrim.clampedBlur(20), 8.0)
        XCTAssertEqual(CaliberTerminalMotion.StagedFocusScrim.clampedBlur(5), 5.0)
        XCTAssertEqual(CaliberTerminalMotion.StagedFocusScrim.clampedBlur(.nan), 0.0)
    }

    func testTwelveComponentsEightStatesAndUxLaws() {
        XCTAssertEqual(CaliberComponentId.allCases.count, 12)
        XCTAssertEqual(CaliberComponentState.allCases.count, 8)
        XCTAssertGreaterThanOrEqual(CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt, 48.0)
        XCTAssertTrue(CaliberTerminalMotion.HicksProgressiveDisclosure.isValidPrimaryCtaCount(0))
        XCTAssertTrue(CaliberTerminalMotion.HicksProgressiveDisclosure.isValidPrimaryCtaCount(1))
        XCTAssertFalse(CaliberTerminalMotion.HicksProgressiveDisclosure.isValidPrimaryCtaCount(2))
        XCTAssertTrue(CaliberTerminalMotion.DohertyFlowBudget.isWithinBudget(ackMs: 100, settleMs: 380))
        XCTAssertFalse(CaliberTerminalMotion.DohertyFlowBudget.isWithinBudget(ackMs: 101, settleMs: 300))
        XCTAssertEqual(CaliberTerminalMotion.ConfirmPulse.durationSeconds(reducedMotion: true), 0.0)
        XCTAssertEqual(CaliberTerminalMotion.SharedElementMorph.detachesPtyFd, false)
        XCTAssertEqual(CaliberTerminalMotion.OpticalIconSwap.scaleFrom, 0.92, accuracy: 1e-9)
    }

    func testUnifiedSessionActionsSheetContractParity() {
        var running = CaliberSessionActionsSheetModel(
            sessionId: "sess-1",
            title: "Build Runner",
            backend: "tmux",
            cwd: "~/repo",
            isRunning: true
        )
        XCTAssertEqual(running.actions.map(\.kind), [.rename, .detach, .terminate, .cancel])
        XCTAssertEqual(running.actions.map(\.title), ["Rename", "Detach", "Terminate", "Cancel"])
        XCTAssertEqual(running.destructiveDividerIndex, 2)
        XCTAssertTrue(running.dismissesImeOnOpen)
        XCTAssertFalse(running.launchesNestedDialog)
        XCTAssertEqual(running.metadataLine, "Running \u{00B7} tmux \u{00B7} ~/repo")
        XCTAssertEqual(CaliberSessionActionsSheetModel.darkSurfaceHex, "#162033")
        XCTAssertEqual(CaliberSessionActionsSheetModel.darkBorderHex, "#64748B")
        XCTAssertEqual(CaliberSessionActionsSheetModel.darkDividerHex, "#334155")
        XCTAssertEqual(CaliberSessionActionsSheetModel.destructiveArmFillHex, "#C4162A")
        XCTAssertEqual(CaliberSessionActionsSheetModel.destructiveArmTextHex, "#FFFFFF")
        for item in running.actions {
            XCTAssertGreaterThanOrEqual(item.minHitTargetPt, 48.0)
        }

        // Two-tap arming with 4s auto-reset (zero second modal)
        XCTAssertEqual(running.handleTerminateTap(at: 10.0), .armed)
        XCTAssertTrue(running.isTerminateArmed(at: 13.5))
        XCTAssertEqual(CaliberSessionActionsSheetModel.terminateTitle(armed: true), "Tap again to terminate")
        XCTAssertFalse(running.isTerminateArmed(at: 14.0))

        // Re-arm and confirm within 4s window
        XCTAssertEqual(running.handleTerminateTap(at: 20.0), .armed)
        XCTAssertEqual(running.handleTerminateTap(at: 22.5), .confirmed)
        XCTAssertFalse(running.isTerminateArmed(at: 22.6))

        // Exited session removes Detach and uses 1-tap Remove exited session
        var exited = CaliberSessionActionsSheetModel(
            sessionId: "sess-2",
            title: "Old Build",
            backend: "tmux",
            cwd: "~/old",
            isRunning: false
        )
        XCTAssertEqual(exited.actions.map(\.kind), [.rename, .removeExited, .cancel])
        XCTAssertEqual(exited.actions.map(\.title), ["Rename", "Remove exited session", "Cancel"])
        XCTAssertEqual(exited.destructiveDividerIndex, 1)
        XCTAssertEqual(exited.metadataLine, "Exited \u{00B7} ~/old")
        XCTAssertEqual(exited.handleTerminateTap(at: 1.0), .ignoredNotRunning)

        // Local on-device session omits Detach and uses device-local copy
        let localRunning = CaliberSessionActionsSheetModel(
            sessionId: "local:1",
            title: "Local Shell",
            backend: "LOCAL",
            cwd: "/data/user/0/files",
            isRunning: true
        )
        XCTAssertTrue(localRunning.isLocalSession)
        XCTAssertEqual(localRunning.actions.map(\.kind), [.rename, .terminate, .cancel])
        XCTAssertEqual(localRunning.destructiveDividerIndex, 1)
    }

    func testCaliberAsyncActionFourPhasePullToRefreshAndStalenessParity() {
        var machine = CaliberAsyncActionStateMachine(reducedMotion: false)
        XCTAssertEqual(machine.phase, .idle)
        XCTAssertEqual(CaliberAsyncActionStateMachine.pressScale, 0.97, accuracy: 1e-9)
        XCTAssertEqual(machine.effectiveIconSwapMs, 180)
        XCTAssertEqual(machine.effectiveConfirmPulseMs, 220)
        XCTAssertEqual(CaliberAsyncActionStateMachine.confirmHoldMs, 1200)
        XCTAssertEqual(CaliberAsyncActionStateMachine.minHitTargetPt, 48.0, accuracy: 1e-9)

        // Phase 1: Press ack
        XCTAssertEqual(machine.notifyPressDown(), .pressLight)

        // Phase 2: In-flight dedupe lock + fixed min-width CLS=0
        let t1 = machine.tryStart(preLoadingWidthPt: 112.0)
        XCTAssertGreaterThan(t1, 0)
        XCTAssertEqual(machine.phase, .loading)
        XCTAssertEqual(machine.lockedMinWidthPt, 112.0, accuracy: 1e-9)
        XCTAssertEqual(machine.tryStart(preLoadingWidthPt: 64.0), 0)
        XCTAssertEqual(machine.lockedMinWidthPt, 112.0, accuracy: 1e-9)

        // Phase 3a: Success -> ConfirmPulse + CONFIRM haptic + tabular freshness + 1.2s reset
        let nowMs: Int64 = 1_767_100_720_000
        let utc = TimeZone(secondsFromGMT: 0)!
        XCTAssertTrue(machine.completeSuccess(token: t1, nowEpochMs: nowMs, timeZone: utc))
        XCTAssertEqual(machine.phase, .success)
        XCTAssertEqual(machine.lastHaptic, .confirm)
        XCTAssertTrue(machine.freshnessText.hasPrefix("Updated "))
        XCTAssertTrue(machine.resetAfterConfirmHold(expectedGeneration: machine.generation))
        XCTAssertEqual(machine.phase, .idle)

        // Phase 3b: Error -> REJECT haptic + secret-redacted error + 1-tap Retry
        let t2 = machine.tryStart(preLoadingWidthPt: 88.0)
        XCTAssertTrue(
            machine.completeError(
                token: t2,
                rawError: "https://user:pass99@example.com Bearer tok_secret1234567890 token=abc\nfail"
            )
        )
        XCTAssertEqual(machine.phase, .error)
        XCTAssertEqual(machine.lastHaptic, .reject)
        XCTAssertFalse(machine.redactedError.contains("pass99"))
        XCTAssertFalse(machine.redactedError.contains("tok_secret1234567890"))
        XCTAssertFalse(machine.redactedError.contains("\n"))
        XCTAssertTrue(machine.redactedError.contains("[REDACTED]"))

        let authHeaderRedacted = CaliberAsyncActionStateMachine.redactErrorMessage(
            "Authorization: Bearer secret_xyz12345 Authorization: Basic dXNlcjpwYXNz access_token=tok_abc123 client_secret=sec_987"
        )
        XCTAssertFalse(authHeaderRedacted.contains("secret_xyz12345"))
        XCTAssertFalse(authHeaderRedacted.contains("dXNlcjpwYXNz"))
        XCTAssertFalse(authHeaderRedacted.contains("tok_abc123"))
        XCTAssertFalse(authHeaderRedacted.contains("sec_987"))
        XCTAssertTrue(authHeaderRedacted.contains("[REDACTED]"))

        let syntheticGh = "ghp" + "_1234567890abcdef"
        let syntheticSk = "sk" + "-abcdef1234567890"
        let userinfoUrlRedacted = CaliberAsyncActionStateMachine.redactErrorMessage(
            "https://\(syntheticGh)@example.com/api \(syntheticSk)"
        )
        XCTAssertFalse(userinfoUrlRedacted.contains(syntheticGh))
        XCTAssertFalse(userinfoUrlRedacted.contains(syntheticSk))
        XCTAssertTrue(userinfoUrlRedacted.contains("[REDACTED]"))

        // Reduced-motion 0ms & lifecycle-safe reset invalidating stale token
        machine.reducedMotion = true
        XCTAssertEqual(machine.effectivePressMs, 0)
        XCTAssertEqual(machine.effectiveIconSwapMs, 0)
        XCTAssertEqual(machine.effectiveConfirmPulseMs, 0)
        let t3 = machine.tryStart(preLoadingWidthPt: 90.0)
        machine.resetLifecycleSafe()
        XCTAssertEqual(machine.phase, .idle)
        XCTAssertFalse(machine.completeSuccess(token: t3, nowEpochMs: nowMs, timeZone: utc))

        // Pull-to-refresh Chaos palette (#162033 dark / #FFFFFF light)
        XCTAssertEqual(CaliberPullToRefreshStyle.containerHex(isLight: false), "#162033")
        XCTAssertEqual(CaliberPullToRefreshStyle.containerHex(isLight: true), "#FFFFFF")
        XCTAssertEqual(CaliberPullToRefreshStyle.borderHex(isLight: false), "#64748B")
        XCTAssertEqual(CaliberPullToRefreshStyle.borderHex(isLight: true), "#526378")
        XCTAssertEqual(CaliberPullToRefreshStyle.reducedMotionMs, 0)

        // Tabular relative staleness age ("Offline · 12m ago")
        XCTAssertEqual(
            CaliberRelativeStalenessFormatter.formatStatus(
                statusBadge: "Offline",
                lastSeenEpochMs: nowMs - 12 * 60_000,
                nowEpochMs: nowMs
            ),
            "Offline \u{00B7} 12m ago"
        )
        XCTAssertEqual(
            CaliberRelativeStalenessFormatter.formatAge(
                lastSeenEpochMs: nowMs - 5_000,
                nowEpochMs: nowMs
            ),
            "just now"
        )
        XCTAssertEqual(
            CaliberRelativeStalenessFormatter.formatAge(
                lastSeenEpochMs: nowMs - 2 * 3_600_000,
                nowEpochMs: nowMs
            ),
            "2h ago"
        )
    }

    func testDayNightContrastTypographyAndZero33BannedHexes() {
        XCTAssertEqual(CaliberTerminalTokens.chromeTextPrimaryPt, 14.0, accuracy: 1e-9)
        XCTAssertEqual(CaliberTerminalTokens.chromeTextSecondaryPt, 12.5, accuracy: 1e-9)
        XCTAssertEqual(CaliberTerminalTokens.chromeTextMetaPt, 11.0, accuracy: 1e-9)
        XCTAssertEqual(CaliberTerminalTokens.darkInteractiveBorderHex, "#64748B")
        XCTAssertEqual(CaliberTerminalTokens.lightInteractiveBorderHex, "#526378")

        func contrastRatio(_ hexA: String, _ hexB: String) -> Double {
            func relLum(_ hex: String) -> Double {
                let clean = hex.hasPrefix("#") ? String(hex.dropFirst()) : hex
                let val = UInt32(clean, radix: 16) ?? 0
                func lin(_ c: Double) -> Double {
                    c <= 0.04045 ? (c / 12.92) : pow((c + 0.055) / 1.055, 2.4)
                }
                let r = lin(Double((val >> 16) & 0xFF) / 255.0)
                let g = lin(Double((val >> 8) & 0xFF) / 255.0)
                let b = lin(Double(val & 0xFF) / 255.0)
                return 0.2126 * r + 0.7152 * g + 0.0722 * b
            }
            let l1 = max(relLum(hexA), relLum(hexB))
            let l2 = min(relLum(hexA), relLum(hexB))
            return (l1 + 0.05) / (l2 + 0.05)
        }

        XCTAssertGreaterThanOrEqual(
            contrastRatio(CaliberTerminalTokens.darkInteractiveBorderHex, CaliberTerminalTokens.darkL0CanvasHex),
            3.0
        )
        XCTAssertGreaterThanOrEqual(
            contrastRatio(CaliberTerminalTokens.darkInteractiveBorderHex, CaliberTerminalTokens.darkL1SurfaceHex),
            3.0
        )
        XCTAssertGreaterThanOrEqual(
            contrastRatio(CaliberTerminalTokens.lightInteractiveBorderHex, CaliberTerminalTokens.lightL0CanvasHex),
            3.0
        )
        XCTAssertGreaterThanOrEqual(
            contrastRatio(CaliberTerminalTokens.lightInteractiveBorderHex, CaliberTerminalTokens.lightL1SurfaceHex),
            3.0
        )

        let banned33: [String] = [
            "06" + "080D", "10" + "141C", "16" + "1C28", "F2" + "F7FF", "FF" + "3B4D",
            "2F" + "7DFF", "61" + "D4FF", "1B" + "5FD6", "0A" + "6FBF", "00" + "60A8",
            "00" + "6EC0", "01" + "62AB", "00" + "E5FF", "47" + "4747", "48" + "4848",
            "08" + "3344", "06" + "B6D4", "0B" + "1220", "07" + "111F", "10" + "2A31",
            "00" + "263F", "AF" + "0505", "FF" + "B547", "FF" + "C46B", "7F" + "D8C4",
            "4C" + "C2FF", "8C" + "C8FF", "7C" + "C4FA", "F5" + "FDFF", "DF" + "F5F4",
            "0E" + "A5E9", "14" + "B8A6", "00" + "5596"
        ]
        XCTAssertEqual(banned33.count, 33)
        let activeTokens = [
            CaliberTerminalTokens.lightL0CanvasHex,
            CaliberTerminalTokens.lightL1SurfaceHex,
            CaliberTerminalTokens.lightL2ElevatedHex,
            CaliberTerminalTokens.lightBorderHex,
            CaliberTerminalTokens.lightInteractiveBorderHex,
            CaliberTerminalTokens.lightInkHex,
            CaliberTerminalTokens.lightMutedHex,
            CaliberTerminalTokens.lightCtaHex,
            CaliberTerminalTokens.darkL0CanvasHex,
            CaliberTerminalTokens.darkL1SurfaceHex,
            CaliberTerminalTokens.darkL2ElevatedHex,
            CaliberTerminalTokens.darkBorderHex,
            CaliberTerminalTokens.darkInteractiveBorderHex,
            CaliberTerminalTokens.darkInkHex,
            CaliberTerminalTokens.darkMutedHex,
            CaliberTerminalTokens.darkCtaHex
        ].map { $0.uppercased() }
        for bad in banned33 {
            XCTAssertFalse(activeTokens.contains("#\(bad)"), "Banned legacy hex #\(bad) leaked")
        }
    }
}
