package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.StrataInferenceTelemetryHudFrame.TelemetrySnapshot;
import org.testng.annotations.Test;

/**
 * Deterministic standalone and TestNG assertions for StrataInferenceTelemetryHudFrame.
 */
// assert-justified: verifies neutral node labels, SIGWINCH width bounds, and Caliber color thresholds
public final class StrataInferenceTelemetryHudFrameTest {

    @Test
    public void testWideAndNarrowNeutralHud() {
        // assert-justified: checks neutral WORKSTATION-STRATA and MOBILE-QWEN4B formatting and zero em-dash
        TelemetrySnapshot workstation = new TelemetrySnapshot("WORKSTATION-STRATA", 46.8, 4367, 92.4, 0.78, 7.8);
        String wide = StrataInferenceTelemetryHudFrame.renderHudLine(workstation, 100);
        if (!wide.contains("WORKSTATION-STRATA")
                || !wide.contains("4367/" + StrataInferenceTelemetryHudFrame.WORKSTATION_VRAM_CAP_MIB + " MiB")
                || !wide.contains("RAM+7.8G")) {
            throw new AssertionError("Unexpected wide HUD output: " + wide);
        }

        TelemetrySnapshot mobile = new TelemetrySnapshot("MOBILE-QWEN4B", 29.4, 0, 100.0, 0.0, 9.2);
        String narrow = StrataInferenceTelemetryHudFrame.renderHudLine(mobile, 40);
        if (narrow.length() > 40 || !narrow.contains("MOBILE-QWEN4B")) {
            throw new AssertionError("Narrow HUD violated SIGWINCH cap: " + narrow);
        }

        String color = StrataInferenceTelemetryHudFrame.statusHexColor(workstation);
        if (!"#4ADE32".equals(color)) {
            throw new AssertionError("Expected Caliber accent green #4ADE32, got " + color);
        }
        if (wide.indexOf((char) 0x2014) >= 0 || narrow.indexOf((char) 0x2014) >= 0) {
            throw new AssertionError("Em-dash detected in HUD output");
        }
    }

    @Test
    public void testNullNodeAndDegradedColor() {
        // assert-justified: checks null node fallback and VRAM/RAM margin color degradation
        TelemetrySnapshot degraded = new TelemetrySnapshot(null, 12.0, 5000, 50.0, 0.25, 2.0);
        String line = StrataInferenceTelemetryHudFrame.renderHudLine(degraded, 80);
        if (!line.contains("WORKSTATION-STRATA")) {
            throw new AssertionError("Expected default neutral label, got: " + line);
        }
        String color = StrataInferenceTelemetryHudFrame.statusHexColor(degraded);
        if (!StrataInferenceTelemetryHudFrame.CALIBER_GREEN_HEX.equals(color)) {
            throw new AssertionError("Expected degraded CALIBER_GREEN_HEX, got: " + color);
        }
    }

    @Test
    public void testRejectsNegativeVramAndNonFiniteMetrics() {
        // assert-justified: rejects negative VRAM and NaN/Infinity telemetry doubles
        boolean negThrew = false;
        try {
            new TelemetrySnapshot("WORKSTATION-STRATA", 10.0, -1, 50.0, 0.5, 4.0);
        } catch (IllegalArgumentException expected) {
            negThrew = true;
        }
        if (!negThrew) {
            throw new AssertionError("Negative vramUsedMib must be rejected");
        }

        double[] badVals = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY};
        for (double bad : badVals) {
            for (int field = 0; field < 4; field++) {
                double tok = field == 0 ? bad : 10.0;
                double hit = field == 1 ? bad : 50.0;
                double mtp = field == 2 ? bad : 0.5;
                double ram = field == 3 ? bad : 4.0;
                boolean threw = false;
                try {
                    new TelemetrySnapshot("WORKSTATION-STRATA", tok, 100, hit, mtp, ram);
                } catch (IllegalArgumentException expected) {
                    threw = true;
                }
                if (!threw) {
                    throw new AssertionError("Non-finite metric must throw for field=" + field + " val=" + bad);
                }
            }
        }
    }

    public static void runAllAssertions() {
        StrataInferenceTelemetryHudFrameTest t = new StrataInferenceTelemetryHudFrameTest();
        t.testWideAndNarrowNeutralHud();
        t.testNullNodeAndDegradedColor();
        t.testRejectsNegativeVramAndNonFiniteMetrics();
    }

    public static void main(String[] args) {
        runAllAssertions();
        System.out.println("StrataInferenceTelemetryHudFrameTest: ALL PASSED");
    }
}
