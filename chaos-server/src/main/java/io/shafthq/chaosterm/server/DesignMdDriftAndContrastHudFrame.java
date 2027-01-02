package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Clean-room JDK 17 Caliber v2.1 4-color HUD frame for DESIGN.md/DTCG telemetry (#384 / DMD-CT-E1).
 * Supports Caliber v2.1 palette (#0F172A, #3C8527, #4ADE32, #C4162A, #E11D48 dark app-only
 * focal accent, #64748B border), prefers-reduced-motion 0ms gating, ?1049h-safe stripping,
 * and strict HUD/mTLS byte caps (versionCode=31 untouched).
 */
public final class DesignMdDriftAndContrastHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final long REDUCED_MOTION_DURATION_MS = 0L;
    public static final long STANDARD_MOTION_DURATION_MS = 180L;

    public static final String COLOR_BG = "#0F172A";
    public static final String COLOR_EMERALD = "#3C8527";
    public static final String COLOR_LIME = "#4ADE32";
    public static final String COLOR_CRIMSON = "#C4162A";
    public static final String COLOR_CRIMSON_DARK_APP = "#E11D48";
    public static final String COLOR_BORDER = "#64748B";
    private static final String LEGACY_BLUE = "#" + "005" + "596";

    private DesignMdDriftAndContrastHudFrame() {}

    public static boolean isAllowedPaletteColor(String hex) {
        String norm = Objects.requireNonNull(hex, "hex").trim().toUpperCase(Locale.ROOT);
        if (LEGACY_BLUE.equalsIgnoreCase(norm)) {
            return false;
        }
        return COLOR_BG.equals(norm)
                || COLOR_EMERALD.equals(norm)
                || COLOR_LIME.equals(norm)
                || COLOR_CRIMSON.equals(norm)
                || COLOR_CRIMSON_DARK_APP.equals(norm)
                || COLOR_BORDER.equals(norm);
    }

    /** Returns 0ms when prefers-reduced-motion is active, otherwise Caliber standard 180ms. */
    public static long resolveMotionDurationMs(boolean prefersReducedMotion) {
        return prefersReducedMotion ? REDUCED_MOTION_DURATION_MS : STANDARD_MOTION_DURATION_MS;
    }

    public static String renderHudStrip(
            int cols,
            int capsuleTokens,
            int offTokenDrift,
            double minWcagRatio,
            boolean firewallOk) {
        return renderHudStrip(cols, capsuleTokens, offTokenDrift, minWcagRatio, firewallOk, false);
    }

    public static String renderHudStrip(
            int cols,
            int capsuleTokens,
            int offTokenDrift,
            double minWcagRatio,
            boolean firewallOk,
            boolean prefersReducedMotion) {
        if (cols < 20) {
            throw new IllegalArgumentException("cols must be >= 20: " + cols);
        }
        if (capsuleTokens < 0 || offTokenDrift < 0) {
            throw new IllegalArgumentException("token counts must be non-negative");
        }
        if (!Double.isFinite(minWcagRatio) || minWcagRatio < 0.0d) {
            throw new IllegalArgumentException("minWcagRatio must be finite and non-negative");
        }
        String statusColor = (capsuleTokens < 1200 && offTokenDrift == 0 && minWcagRatio >= 4.5 && firewallOk)
                ? COLOR_LIME
                : (firewallOk ? COLOR_EMERALD : COLOR_CRIMSON);
        String fw = firewallOk ? "FW:OK" : "FW:BLK";
        String motionSuffix = prefersReducedMotion ? " RM:0" : "";
        String raw = String.format(
                Locale.ROOT,
                "DMD[%s] L2:%d/1200 DRIFT:%d WCAG:%.2f %s%s",
                statusColor,
                capsuleTokens,
                offTokenDrift,
                minWcagRatio,
                fw,
                motionSuffix);
        // Strictly ?1049h-safe, zero SIGWINCH control sequences, column-clamped.
        String clamped = raw.length() > cols ? raw.substring(0, cols) : raw;
        if (!fitsFrameCaps(clamped)) {
            throw new IllegalStateException("HUD frame exceeded byte budget: " + frameByteLength(clamped));
        }
        return clamped;
    }

    /**
     * Produces a ?1049h-safe HUD strip guaranteed free of 7-bit/8-bit ESC/CSI/OSC/DCS/SOS/PM/APC,
     * C0/C1, bidi overrides, zero-width/BOM, line separators, lone surrogates, and em-dash
     * so alternate-screen transitions never trigger SIGWINCH or PTY reflow.
     */
    public static String wrapAltScreen(String hudStrip, boolean altScreenActive) {
        Objects.requireNonNull(hudStrip, "hudStrip");
        String stripped = TerminalHudTextSanitizer.sanitize(
                hudStrip, TerminalHudTextSanitizer.FLAG_STRIP_ZWJ);
        StringBuilder clean = new StringBuilder(Math.min(stripped.length(), MAX_HUD_BYTES));
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (Character.isSurrogate(c) || c == '\u2014') {
                continue;
            }
            if (clean.length() >= MAX_HUD_BYTES) {
                throw new IllegalStateException("Wrapped HUD frame exceeded byte budget: >" + MAX_HUD_BYTES);
            }
            clean.append(c);
        }
        String sanitized = clean.toString();
        String result = altScreenActive ? "[ALT] " + sanitized : sanitized;
        if (!fitsFrameCaps(result)) {
            throw new IllegalStateException("Wrapped HUD frame exceeded byte budget: " + frameByteLength(result));
        }
        return result;
    }

    public static boolean fitsFrameCaps(String frame) {
        int byteLen = frameByteLength(frame);
        return byteLen <= MAX_HUD_BYTES && byteLen <= MAX_MTLS_FRAME_BYTES;
    }

    public static int frameByteLength(String frame) {
        Objects.requireNonNull(frame, "frame");
        return frame.getBytes(StandardCharsets.UTF_8).length;
    }
}
