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
}
