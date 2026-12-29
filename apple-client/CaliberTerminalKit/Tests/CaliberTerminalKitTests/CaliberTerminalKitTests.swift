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
}
