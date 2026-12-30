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
// assert-justified: verifies kinetic fling velocity/momentum, strict rubber-band bounds, reduced-motion dissolve, and SIGWINCH-safe Caliber HUD compliance
public final class TerminalKineticFlingAndMotionHudFrameTest {

    public static void main(String[] args) throws Exception {
        TerminalKineticFlingAndMotionHudFrameTest suite = new TerminalKineticFlingAndMotionHudFrameTest();
        suite.testWindowVelocityAndMomentum();
        suite.testWindowVelocityEnforces100msCutoffAndFailsClosedOnOverflow();
        suite.testRubberBandStrictBoundsPrecisionAndEdgeCases();
        suite.testKeyboardAndReducedMotionBypass();
        suite.testFrameBudgetClassifierBoundaries();
        suite.testCompactHudFrameSigwinchAndCaliberCompliance();
        suite.testSourcesContainNoEmDashOrLegacyBlue();
        System.out.println("TerminalKineticFlingAndMotionHudFrameTest: 7/7 tests PASS");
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

        double negVelocity = TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(List.of(
                new TouchSample(0.0, 140.0),
                new TouchSample(100.0, 0.0)
        ));
        require(Math.abs(negVelocity + 1400.0) < 1e-6, "Expected -1400 px/s, got " + negVelocity);
    }

    @Test
    public void testWindowVelocityEnforces100msCutoffAndFailsClosedOnOverflow() {
        // assert-justified: verifies stale >100ms pause returns 0.0 and subnormal/overflow fail closed to 0.0
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(null) == 0.0,
                "Null sample list must yield 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(List.of()) == 0.0,
                "Empty sample list must yield 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(List.of(new TouchSample(10.0, 5.0))) == 0.0,
                "Single sample must yield 0.0");

        List<TouchSample> pausedBeforeLift = List.of(
                new TouchSample(0.0, 0.0),
                new TouchSample(50.0, 120.0),
                new TouchSample(250.0, 120.0)
        );
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(pausedBeforeLift) == 0.0,
                "Single sample inside trailing 100ms window after pause must return 0.0");

        List<TouchSample> duplicateTailTimestamp = List.of(
                new TouchSample(100.0, 0.0),
                new TouchSample(100.0, 50.0)
        );
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(duplicateTailTimestamp) == 0.0,
                "Zero dtMs must yield 0.0");

        List<TouchSample> subnormalDt = List.of(
                new TouchSample(0.0, 0.0),
                new TouchSample(1e-320, 100.0)
        );
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(subnormalDt) == 0.0,
                "Subnormal dtMs overflow must fail closed to 0.0");

        List<TouchSample> extremeDelta = List.of(
                new TouchSample(0.0, -Double.MAX_VALUE),
                new TouchSample(10.0, Double.MAX_VALUE)
        );
        require(TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(extremeDelta) == 0.0,
                "Overflowing position delta must fail closed to 0.0");

        List<TouchSample> unsortedWithStale = List.of(
                new TouchSample(200.0, 300.0),
                new TouchSample(10.0, 0.0),
                new TouchSample(150.0, 200.0)
        );
        double velocity = TerminalKineticFlingAndMotionHudFrame.estimateWindowVelocityPxPerSec(unsortedWithStale);
        require(Math.abs(velocity - 2000.0) < 1e-6, "Expected 2000 px/s from trailing window, got " + velocity);

        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(1000.0, 0.0) == 0.0,
                "Deceleration <= 0.0 must fail closed to 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(1000.0, 1.0) == 0.0,
                "Deceleration >= 1.0 must fail closed to 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(Double.NaN, 0.99) == 0.0,
                "NaN velocity must fail closed to 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(1000.0, Double.NaN) == 0.0,
                "NaN deceleration must fail closed to 0.0");
        require(TerminalKineticFlingAndMotionHudFrame.projectMomentumDeltaPx(Double.MAX_VALUE, Math.nextDown(1.0)) == 0.0,
                "Overflowing momentum projection must fail closed to 0.0");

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
    public void testRubberBandStrictBoundsPrecisionAndEdgeCases() {
        // assert-justified: checks strict |result| < containerPx even at extreme overshoots and no cancellation for tiny overshoots
        double clampedPos = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(2000.0, 320.0);
        double clampedNeg = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(-2000.0, 320.0);
        require(clampedPos > 0.0 && clampedPos < 320.0, "Positive rubber-band out of bounds: " + clampedPos);
        require(Math.abs(clampedPos + clampedNeg) < 1e-9, "Rubber-band must be symmetric around 0");
        require(TerminalKineticFlingAndMotionHudFrame.clampRubberBand(0.0, 320.0) == 0.0,
                "Zero overshoot must yield 0.0");

        double extremePos = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(1e25, 320.0);
        double extremeNeg = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(-1e25, 320.0);
        require(extremePos > 0.0 && extremePos < 320.0, "Extreme positive overshoot must stay strictly < containerPx");
        require(extremeNeg < 0.0 && Math.abs(extremeNeg) < 320.0, "Extreme negative overshoot must stay strictly < containerPx");

        double extremeRatio = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(1e20, 1e-300);
        require(extremeRatio > 0.0 && extremeRatio < 1e-300, "Extreme ratio must stay strictly < containerPx");

        double tiny = TerminalKineticFlingAndMotionHudFrame.clampRubberBand(1e-18, 320.0);
        require(tiny > 0.0 && Math.abs(tiny - 0.55e-18) < 1e-24,
                "Tiny overshoot must not cancel to 0.0: " + tiny);

        for (double badContainer : new double[] {0.0, -10.0, Double.NaN, Double.POSITIVE_INFINITY}) {
            boolean threw = false;
            try {
                TerminalKineticFlingAndMotionHudFrame.clampRubberBand(50.0, badContainer);
            } catch (IllegalArgumentException expected) {
                threw = true;
            }
            require(threw, "Invalid containerPx must throw: " + badContainer);
        }

        for (double badOvershoot : new double[] {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            boolean threw = false;
            try {
                TerminalKineticFlingAndMotionHudFrame.clampRubberBand(badOvershoot, 320.0);
            } catch (IllegalArgumentException expected) {
                threw = true;
            }
            require(threw, "Non-finite overshootPx must throw: " + badOvershoot);
        }
    }

    @Test
    public void testKeyboardAndReducedMotionBypass() {
        // assert-justified: checks 0ms keyboard/PTY/high-frequency bypass, trim/case insensitivity, and 120ms reduced-motion cap
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("keyboard", 220) == 0,
                "Keyboard trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs(" KEYBOARD ", 220) == 0,
                "Trimmed mixed-case keyboard trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("Pty", 180) == 0,
                "PTY trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("high-frequency", 180) == 0,
                "High-frequency trigger must be 0ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 180) == 180,
                "Touch trigger must preserve requested duration");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs(null, 180) == 180,
                "Null trigger must preserve clamped duration");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", -50) == 0,
                "Negative duration must clamp to 0");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 240, true) == 120,
                "prefers-reduced-motion must cap dissolve at 120ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("touch", 80, true) == 80,
                "prefers-reduced-motion must preserve durations <= 120ms");
        require(TerminalKineticFlingAndMotionHudFrame.resolveMotionDurationMs("keyboard", 240, true) == 0,
                "Keyboard trigger must remain 0ms under prefers-reduced-motion");
    }

    @Test
    public void testFrameBudgetClassifierBoundaries() {
        // assert-justified: checks exact 120Hz (8.33ms), 60Hz (16.67ms), over-budget, and non-finite thresholds
        require("PASS_120HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(0.0)),
                "0.0ms must pass 120Hz");
        require("PASS_120HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(1000.0 / 120.0)),
                "Exact 120Hz boundary must pass 120Hz");
        require("PASS_60HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(8.34)),
                "8.34ms must classify as PASS_60HZ");
        require("PASS_60HZ".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(1000.0 / 60.0)),
                "Exact 60Hz boundary must pass 60Hz");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(16.67)),
                "16.67ms must be OVER_BUDGET");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(-1.0)),
                "Negative frame time must fail closed to OVER_BUDGET");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(Double.NaN)),
                "NaN frame time must fail closed to OVER_BUDGET");
        require("OVER_BUDGET".equals(TerminalKineticFlingAndMotionHudFrame.classifyFrameBudget(Double.POSITIVE_INFINITY)),
                "Infinity frame time must fail closed to OVER_BUDGET");
    }

    @Test
    public void testCompactHudFrameSigwinchAndCaliberCompliance() {
        // assert-justified: end-to-end fling pipeline emits Caliber v2.1 SIGWINCH-safe HUD bounded even for columns < 20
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

        String main60 = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(false, 120, 14.0, -0.1);
        require(main60.contains("[main] PASS_60HZ"), "Main 60Hz tag missing: " + main60);
        require(main60.contains("v=0px/s"), "Tiny negative velocity must not format as -0px/s: " + main60);
        require(main60.contains(TerminalKineticFlingAndMotionHudFrame.CALIBER_GREEN_PRIMARY), "60Hz green missing");

        String invalidFt = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(true, 120, Double.NaN, Double.POSITIVE_INFINITY);
        require(invalidFt.contains("OVER_BUDGET") && invalidFt.contains("ft=invalid"),
                "Non-finite frameTimeMs must format cleanly as invalid OVER_BUDGET: " + invalidFt);

        for (int cols : new int[] {-5, 0, 1, 10, 16, 40}) {
            String bounded = TerminalKineticFlingAndMotionHudFrame.formatCompactHudFrame(true, cols, 19.0, 0.0);
            int expectedMax = Math.max(0, cols);
            require(bounded.length() <= expectedMax,
                    "SIGWINCH HUD exceeded column budget " + expectedMax + ": " + bounded);
        }
    }

    @Test
    public void testSourcesContainNoEmDashOrLegacyBlue() throws Exception {
        // assert-justified: checks both main and test sources have zero U+2014 em-dashes and zero literal legacy sapphire hex
        String[] relPaths = {
            "src/main/java/io/shafthq/chaosterm/server/TerminalKineticFlingAndMotionHudFrame.java",
            "src/test/java/io/shafthq/chaosterm/server/TerminalKineticFlingAndMotionHudFrameTest.java"
        };
        for (String rel : relPaths) {
            Path p = Files.exists(Path.of("chaos-server", rel)) ? Path.of("chaos-server", rel) : Path.of(rel);
            String src = Files.readString(p);
            require(!src.contains("\u2014"), "Source must not contain U+2014 em-dash: " + p);
            require(!src.toLowerCase(Locale.ROOT).contains("#00" + "5596"),
                    "Source must not contain legacy sapphire hex: " + p);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
