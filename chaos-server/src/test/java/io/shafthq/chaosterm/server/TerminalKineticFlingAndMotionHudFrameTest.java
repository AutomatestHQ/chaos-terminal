package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.TerminalKineticFlingAndMotionHudFrame.TouchSample;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.testng.annotations.Test;

/**
 * Pure-JDK 17 and TestNG verification suite for TerminalKineticFlingAndMotionHudFrame.
 * Run via Maven TestNG or standalone with {@code java -ea}.
 */
// assert-justified: verifies kinetic fling velocity/momentum, rubber-band bounds, reduced-motion dissolve, and Caliber HUD compliance
public final class TerminalKineticFlingAndMotionHudFrameTest {

    public static void main(String[] args) throws Exception {
        TerminalKineticFlingAndMotionHudFrameTest suite = new TerminalKineticFlingAndMotionHudFrameTest();
        suite.testWindowVelocityAndMomentum();
        suite.testWindowVelocityHandlesStaleSamplesOutOfOrderAndEdgeCases();
        suite.testRubberBandAndKeyboardAndReducedMotionBypass();
        suite.testFrameBudgetClassifier();
        suite.testCompactHudFrameCaliberComplianceAndEndToEndFling();
        suite.testSourceContainsNoEmDashOrLegacyBlue();
        System.out.println("TerminalKineticFlingAndMotionHudFrameTest: 6/6 tests PASS");
    }

    @Test
    public void testWindowVelocityAndMomentum() {
        // assert-justified: verifies trailing 100ms velocity calculation and momentum projection
        List<TouchSample> samples = List.of(
                new TouchSample(0.0, 0.0),
                new TouchSample(50.0, 40.0),
                new TouchSample(100.0, 140.0)
        );
        double velocity = TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(samples);
        require(Math.abs(velocity - 1400.0) < 1e-6, "Expected 1400 px/s, got " + velocity);
        double delta = TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(velocity, 0.998);
        require(delta > 690.0 && delta < 710.0, "Unexpected momentum delta: " + delta);
    }

    @Test
    public void testWindowVelocityHandlesStaleSamplesOutOfOrderAndEdgeCases() {
        // assert-justified: verifies stale samples outside 100ms cutoff are excluded and invalid inputs fail closed
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(null) == 0.0,
                "Null sample list must yield 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(List.of(new TouchSample(10.0, 5.0))) == 0.0,
                "Single sample must yield 0.0");

        List<TouchSample> unsortedWithStale = List.of(
                new TouchSample(200.0, 300.0),
                new TouchSample(10.0, 0.0),
                new TouchSample(150.0, 200.0)
        );
        double velocity = TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(unsortedWithStale);
        require(Math.abs(velocity - 2000.0) < 1e-6, "Expected 2000 px/s from trailing window, got " + velocity);

        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(1000.0, 1.0) == 0.0,
                "Deceleration >= 1.0 must fail closed to 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(Double.NaN, 0.99) == 0.0,
                "NaN velocity must fail closed to 0.0");

        boolean threwNonFinite = false;
        try {
            new TouchSample(Double.NaN, 10.0);
        } catch (IllegalArgumentException expected) {
            threwNonFinite = true;
        }
        require(threwNonFinite, "Non-finite TouchSample must throw IllegalArgumentException");

        boolean threwNullElem = false;
        try {
            TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(
                    Arrays.asList(new TouchSample(0.0, 0.0), null));
        } catch (IllegalArgumentException expected) {
            threwNullElem = true;
        }
        require(threwNullElem, "Null TouchSample element must throw IllegalArgumentException");
    }

    @Test
    public void testRubberBandAndKeyboardAndReducedMotionBypass() {
        // assert-justified: checks asymptotic rubber-band symmetry, 0ms keyboard/PTY bypass, and 120ms reduced-motion cap
        double clampedPos = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(2000.0, 320.0);
        double clampedNeg = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(-2000.0, 320.0);
        require(clampedPos > 0.0 && clampedPos < 320.0, "Positive rubber-band out of bounds: " + clampedPos);
        require(Math.abs(clampedPos + clampedNeg) < 1e-9, "Rubber-band must be symmetric around 0");
        require(TerminalKineticFlingAndMotionHudFrame.clampRubberBand(0.0, 320.0) == 0.0,
                "Zero overshoot must yield 0.0");

        boolean threwBadContainer = false;
        try {
            TerminalKineticFlingAndMotionHudFrame.clampRubberBand(50.0, 0.0);
        } catch (IllegalArgumentException expected) {
            threwBadContainer = true;
        }
        require(threwBadContainer, "Non-positive containerPx must throw IllegalArgumentException");

        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("keyboard", 220) == 0,
                "Keyboard trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("pty", 180) == 0,
                "PTY trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("high-frequency", 180) == 0,
                "High-frequency trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 180) == 180,
                "Touch trigger must preserve requested duration");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 240, true) == 120,
                "prefers-reduced-motion must cap dissolve at 120ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 80, true) == 80,
                "prefers-reduced-motion must preserve durations <= 120ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("keyboard", 240, true) == 0,
                "Keyboard trigger must remain 0ms under prefers-reduced-motion");
    }

    @Test
    public void testFrameBudgetClassifier() {
        // assert-justified: checks 120Hz, 60Hz, over-budget, and non-finite fail-closed thresholds
        require("PASS_120HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(7.5)),
                "7.5ms must pass 120Hz");
        require("PASS_60HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(14.0)),
                "14.0ms must pass 60Hz");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(20.0)),
                "20.0ms must be OVER_BUDGET");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(-1.0)),
                "Negative frame time must fail closed to OVER_BUDGET");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(Double.NaN)),
                "NaN frame time must fail closed to OVER_BUDGET");
    }

    @Test
    public void testCompactHudFrameCaliberComplianceAndEndToEndFling() {
        // assert-justified: end-to-end fling pipeline emits Caliber v2.1 SIGWINCH-safe HUD line without em-dash or legacy blue
        List<TouchSample> gesture = List.of(
                new TouchSample(1000.0, 0.0),
                new TouchSample(1040.0, 34.0),
                new TouchSample(1080.0, 68.0)
        );
        double velocity = TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(gesture);
        double momentum = TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(velocity, 0.995);
        double clamped = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(momentum, 400.0);
        require(clamped > 0.0 && clamped < 400.0, "Clamped fling out of range: " + clamped);

        String out = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(true, 120, 7.2, velocity);
        require(!out.contains("\u2014"), "Em-dash forbidden in HUD frame");
        require(!out.toLowerCase(Locale.ROOT).contains(
                TerminalKineticFlingAndMotionHudFrame.LEGACY_FORBIDDEN_HEX.toLowerCase(Locale.ROOT)
        ), "Legacy blue forbidden in HUD frame");
        require(out.contains("?1049h"), "Alt-screen tag missing");
        require(out.contains(TerminalKineticFlingAndMotionHudFrame.CALIBER_BG_SLATE), "Caliber bg missing");
        require(out.contains(TerminalKineticFlingAndMotionHudFrame.CALIBER_GREEN_BRIGHT), "Caliber 120Hz accent missing");

        String main60 = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(false, 120, 14.0, 120.0);
        require(main60.contains("[main] PASS_60HZ"), "Main 60Hz tag missing: " + main60);
        require(main60.contains(TerminalKineticFlingAndMotionHudFrame.CALIBER_GREEN_PRIMARY), "60Hz green missing");

        String clipped = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(true, 40, 19.0, 0.0);
        require(clipped.length() <= 40, "Clipped HUD exceeded 40 cols: " + clipped);
        require(clipped.contains("OVER_BUDGET"), "Over-budget marker missing: " + clipped);
    }

    @Test
    public void testSourceContainsNoEmDashOrLegacyBlue() throws Exception {
        // assert-justified: checks main source file has zero U+2014 em-dashes and zero literal legacy sapphire hex
        Path rel = Path.of("chaos-server/src/main/java/io/shafthq/chaosterm/server/TerminalKineticFlingAndMotionHudFrame.java");
        Path resolved = Files.exists(rel)
                ? rel
                : Path.of("src/main/java/io/shafthq/chaosterm/server/TerminalKineticFlingAndMotionHudFrame.java");
        String src = Files.readString(resolved);
        require(!src.contains("\u2014"), "Source must not contain U+2014 em-dash");
        require(!src.toLowerCase(Locale.ROOT).contains("#00" + "5596"), "Source must not contain legacy sapphire hex");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
