package io.shafthq.chaosterm.server;

import org.testng.annotations.Test;

/**
 * Deterministic pure-JDK and TestNG verification suite for {@link VrCinemaCompanionStreamFrame}.
 */
// assert-justified: verifies VR cinema frame budgets, refresh Hz validation, and host VRAM cap enforcement
public final class VrCinemaCompanionStreamFrameTest {

    @Test
    public void testHealthyAndOverBudgetFrames() {
        // assert-justified: checks 60Hz healthy vs 90Hz degraded frame budget classification
        VrCinemaCompanionStreamFrame healthy60 = new VrCinemaCompanionStreamFrame(
                "cvr-sess-01",
                "Sample_Feature_1080p.AAC5.1.mkv",
                "2D->OU3D+SGSR",
                "TRUE-5.1-HRTF",
                60,
                11.40,
                0,
                true
        );
        if (!healthy60.isRealtimeBudgetHealthy()) {
            throw new AssertionError("Expected 11.40ms @ 60Hz to be healthy");
        }
        String hud = healthy60.formatCompactHudLine();
        if (!hud.contains("[REALTIME-OK]") || !hud.contains("TRUE-5.1-HRTF")) {
            throw new AssertionError("Unexpected HUD output: " + hud);
        }

        VrCinemaCompanionStreamFrame over90 = new VrCinemaCompanionStreamFrame(
                "cvr-sess-02",
                "Course_Workshop_1080p_Stereo.mp4",
                "2D->OU3D+FSR1",
                "CINEMA-7.1-UPMIX",
                90,
                13.20,
                3250,
                true
        );
        if (over90.isRealtimeBudgetHealthy()) {
            throw new AssertionError("Expected 13.20ms @ 90Hz (>11.11ms) to flag degraded");
        }
    }

    @Test
    public void testBoundsAndValidation() {
        // assert-justified: rejects >MAX_HOST_VRAM_MIB, invalid refresh Hz, and non-finite frame times
        VrCinemaCompanionStreamFrame exactCap = new VrCinemaCompanionStreamFrame(
                "cvr-sess-cap",
                "Clip.mkv",
                "2D->OU3D",
                "TRUE-5.1",
                90,
                8.5,
                VrCinemaCompanionStreamFrame.MAX_HOST_VRAM_MIB,
                true
        );
        if (!exactCap.isRealtimeBudgetHealthy()) {
            throw new AssertionError("Expected exact MAX_HOST_VRAM_MIB to be healthy");
        }

        boolean threwVram = false;
        try {
            new VrCinemaCompanionStreamFrame(
                    "cvr-sess-03",
                    "Clip.mkv",
                    "2D->OU3D",
                    "TRUE-5.1",
                    90,
                    8.5,
                    4900,
                    true
            );
        } catch (IllegalArgumentException expected) {
            threwVram = true;
        }
        if (!threwVram) {
            throw new AssertionError("Expected >4740 MiB VRAM to fail fast");
        }

        boolean threwHz = false;
        try {
            new VrCinemaCompanionStreamFrame("cvr-sess-04", "Clip.mkv", "2D", "5.1", 120, 8.0, 100, true);
        } catch (IllegalArgumentException expected) {
            threwHz = true;
        }
        if (!threwHz) {
            throw new AssertionError("Expected unsupported refresh Hz to fail fast");
        }

        boolean threwNan = false;
        try {
            new VrCinemaCompanionStreamFrame("cvr-sess-05", "Clip.mkv", "2D", "5.1", 60, Double.NaN, 100, true);
        } catch (IllegalArgumentException expected) {
            threwNan = true;
        }
        if (!threwNan) {
            throw new AssertionError("Expected NaN frameTimeMs to fail fast");
        }
    }

    @Test
    public void testSanitizesAnsiOsc52C1AndEmDash() {
        // assert-justified: verifies ANSI CSI, OSC-52, C1, DEL, and U+2014 stripping across string fields
        VrCinemaCompanionStreamFrame frame = new VrCinemaCompanionStreamFrame(
                "\u001B[31mcvr-sess\u001B[0m\u201406",
                "Film\u001B]52;c;c2VjcmV0\u0007\u2014HD\u009B1m\u007F",
                "\u009D0;title\u009C2D->OU3D",
                "TRUE\u001B]0;st\u001B\\-5.1\u0085",
                60,
                10.0,
                1024,
                true
        );
        if (!"cvr-sess06".equals(frame.getSessionId())) {
            throw new AssertionError("Unexpected sanitized sessionId: " + frame.getSessionId());
        }
        String hud = frame.formatCompactHudLine();
        if (!hud.contains("FilmHD") || !hud.contains("2D->OU3D") || !hud.contains("TRUE-5.1")) {
            throw new AssertionError("Unexpected sanitized HUD line: " + hud);
        }
        if (hud.indexOf('\u001B') >= 0 || hud.indexOf('\u2014') >= 0 || hud.indexOf('\u009B') >= 0) {
            throw new AssertionError("Control or em-dash leaked into HUD: " + hud);
        }

        boolean threwBlankAfterStrip = false;
        try {
            new VrCinemaCompanionStreamFrame("\u001B[31m\u001B[0m\u2014", "Clip.mkv", "2D", "5.1", 60, 8.0, 0, true);
        } catch (IllegalArgumentException expected) {
            threwBlankAfterStrip = true;
        }
        if (!threwBlankAfterStrip) {
            throw new AssertionError("Field blank after ANSI/em-dash stripping must be rejected");
        }
    }

    public static void runAllAssertions() {
        VrCinemaCompanionStreamFrameTest t = new VrCinemaCompanionStreamFrameTest();
        t.testHealthyAndOverBudgetFrames();
        t.testBoundsAndValidation();
        t.testSanitizesAnsiOsc52C1AndEmDash();
    }

    public static void main(String[] args) {
        runAllAssertions();
        System.out.println("VrCinemaCompanionStreamFrameTest: ALL PASSED");
    }
}
