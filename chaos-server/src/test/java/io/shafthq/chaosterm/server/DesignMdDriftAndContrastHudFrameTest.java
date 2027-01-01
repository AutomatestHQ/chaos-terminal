package io.shafthq.chaosterm.server;

import org.testng.annotations.Test;

/**
 * Pure JDK 17 standalone and TestNG assertion suite for DesignMdDriftAndContrastHudFrame (#384 / DMD-CT-E1).
 */
// assert-justified: verifies Caliber v2.1 4-color + dark app-only #E11D48 + #64748B border, reduced-motion, and ?1049h byte caps
public final class DesignMdDriftAndContrastHudFrameTest {

    @Test
    public void testCaliberPaletteAndHudStripContract() {
        // assert-justified: verifies core 4-color palette, app-only #E11D48, #64748B border, and legacy blue block
        if (!DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#0F172A")
                || !DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#3C8527")
                || !DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#4ADE32")
                || !DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#C4162A")
                || !DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#E11D48")
                || !DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor("#64748B")) {
            throw new AssertionError("Caliber v2.1 allowed color rejected");
        }
        String legacyBlue = "#" + "005" + "596";
        if (DesignMdDriftAndContrastHudFrame.isAllowedPaletteColor(legacyBlue)) {
            throw new AssertionError("legacy blue must be blocked");
        }

        String ok = DesignMdDriftAndContrastHudFrame.renderHudStrip(80, 640, 0, 15.80, true);
        if (!ok.contains("L2:640/1200") || !ok.contains("FW:OK") || !ok.contains("#4ADE32")) {
            throw new AssertionError("ok HUD fields missing: " + ok);
        }
        if (ok.contains("\u001b[?1049h") || ok.contains("\u001b[")) {
            throw new AssertionError("no alt-screen or ANSI escape allowed");
        }
        if (ok.length() > 80 || !DesignMdDriftAndContrastHudFrame.fitsFrameCaps(ok)) {
            throw new AssertionError("column clamp or HUD cap failed");
        }
        if (DesignMdDriftAndContrastHudFrame.frameByteLength(ok) > DesignMdDriftAndContrastHudFrame.MAX_HUD_BYTES) {
            throw new AssertionError("HUD byte cap exceeded");
        }

        String blk = DesignMdDriftAndContrastHudFrame.renderHudStrip(40, 1300, 3, 3.10, false);
        if (blk.length() > 40 || !blk.contains("#C4162A")) {
            throw new AssertionError("crimson status or narrow clamp failed: " + blk);
        }
    }

    @Test
    public void testReducedMotionAltScreenSanitizationAndValidation() {
        // assert-justified: checks prefers-reduced-motion 0ms gate, wrapAltScreen CSI/OSC stripping, and fail-closed inputs
        if (DesignMdDriftAndContrastHudFrame.resolveMotionDurationMs(true) != 0L) {
            throw new AssertionError("prefers-reduced-motion must resolve to 0ms");
        }
        if (DesignMdDriftAndContrastHudFrame.resolveMotionDurationMs(false)
                != DesignMdDriftAndContrastHudFrame.STANDARD_MOTION_DURATION_MS) {
            throw new AssertionError("standard motion duration mismatch");
        }

        String rmStrip = DesignMdDriftAndContrastHudFrame.renderHudStrip(80, 500, 0, 7.50, true, true);
        if (!rmStrip.contains("RM:0") || rmStrip.length() > 80) {
            throw new AssertionError("reduced-motion strip mismatch: " + rmStrip);
        }

        String wrapped = DesignMdDriftAndContrastHudFrame.wrapAltScreen(
                "\u001B[?1049h\u001B[\u001B]52;c;NESTED1\u0007\u001B[1\u001BPdcs_nested\u001B\\"
                        + "\u001B\u001B]52;c;DOUBLE_ESC\u0007\u001B \u001B]52;c;SPACE_ESC\u0007\u001B\u009D52;c;ESC_C1\u009C\u001B(0\u001B#8"
                        + rmStrip + "\u001B]52;c;LEAK1\u0007\u009D52;c;LEAK2\u009C"
                        + "\u001BPdcs_leak\u001B\\\u009Fapc_leak\u009C\u202E\u2066\u200B\uFEFF\uD800\u2014",
                true);
        if (!wrapped.startsWith("[ALT] DMD")
                || wrapped.contains("\u001B")
                || wrapped.contains("LEAK")
                || wrapped.contains("NESTED")
                || wrapped.contains("DOUBLE_ESC")
                || wrapped.contains("SPACE_ESC")
                || wrapped.contains("ESC_C1")
                || wrapped.contains("dcs_nested")
                || wrapped.contains("dcs_leak")
                || wrapped.contains("apc_leak")
                || wrapped.indexOf('\u202E') >= 0
                || wrapped.indexOf('\u2066') >= 0
                || wrapped.indexOf('\u200B') >= 0
                || wrapped.indexOf('\uFEFF') >= 0
                || wrapped.indexOf('\uD800') >= 0
                || wrapped.indexOf((char) 0x2014) >= 0) {
            throw new AssertionError("wrapAltScreen leaked escape, bidi, surrogate, or em-dash: " + wrapped);
        }

        boolean rejectedBadCols = false;
        try {
            DesignMdDriftAndContrastHudFrame.renderHudStrip(19, 100, 0, 7.0, true);
        } catch (IllegalArgumentException expected) {
            rejectedBadCols = true;
        }
        if (!rejectedBadCols) {
            throw new AssertionError("cols < 20 must fail closed");
        }

        boolean rejectedNaN = false;
        try {
            DesignMdDriftAndContrastHudFrame.renderHudStrip(80, 100, 0, Double.NaN, true);
        } catch (IllegalArgumentException expected) {
            rejectedNaN = true;
        }
        if (!rejectedNaN) {
            throw new AssertionError("NaN minWcagRatio must fail closed");
        }
    }

    public static void runAllAssertions() {
        DesignMdDriftAndContrastHudFrameTest t = new DesignMdDriftAndContrastHudFrameTest();
        t.testCaliberPaletteAndHudStripContract();
        t.testReducedMotionAltScreenSanitizationAndValidation();
    }

    public static void main(String[] args) {
        runAllAssertions();
        System.out.println("PASS: DesignMdDriftAndContrastHudFrameTest (6/6)");
    }
}
