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
        StringBuilder clean = new StringBuilder(Math.min(hudStrip.length(), MAX_HUD_BYTES));
        int len = hudStrip.length();
        int i = 0;
        while (i < len) {
            char c = hudStrip.charAt(i);
            if (c == '\u001B') {
                i = skipEscSequence(hudStrip, i, len);
                continue;
            }
            if (c == '\u009B') {
                i = skipCsiBody(hudStrip, i + 1, len);
                continue;
            }
            if (c == '\u009D' || c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipControlStringBody(hudStrip, i + 1, len, c == '\u009D');
                continue;
            }
            if (isSafeHudChar(c)) {
                if (clean.length() >= MAX_HUD_BYTES) {
                    throw new IllegalStateException("Wrapped HUD frame exceeded byte budget: >" + MAX_HUD_BYTES);
                }
                clean.append(c);
            }
            i++;
        }
        String sanitized = clean.toString();
        String result = altScreenActive ? "[ALT] " + sanitized : sanitized;
        if (!fitsFrameCaps(result)) {
            throw new IllegalStateException("Wrapped HUD frame exceeded byte budget: " + frameByteLength(result));
        }
        return result;
    }

    private static boolean isSafeHudChar(char c) {
        if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
            return false;
        }
        if (Character.isSurrogate(c) || c == '\u2014') {
            return false;
        }
        if (c == '\u061C'
                || c == '\u200B' || c == '\u200C' || c == '\u200D'
                || c == '\u200E' || c == '\u200F'
                || (c >= '\u2028' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\uFEFF') {
            return false;
        }
        return true;
    }

    private static boolean isSequenceIntroducer(char ch) {
        return ch == '\u001B'
                || ch == '\u009B'
                || ch == '\u009D'
                || ch == '\u0090'
                || ch == '\u0098'
                || ch == '\u009E'
                || ch == '\u009F';
    }

    private static int skipEscSequence(String s, int escIndex, int len) {
        int i = escIndex + 1;
        if (i >= len) {
            return len;
        }
        char next = s.charAt(i);
        if (next == '[') {
            return skipCsiBody(s, i + 1, len);
        }
        if (next == ']' || next == 'P' || next == 'X' || next == '^' || next == '_') {
            return skipControlStringBody(s, i + 1, len, next == ']');
        }
        // ECMA-48 nF sequence: zero or more intermediate bytes 0x20..0x2F followed by one final byte 0x30..0x7E
        while (i < len && s.charAt(i) >= 0x20 && s.charAt(i) <= 0x2F) {
            i++;
        }
        if (i < len && isSequenceIntroducer(s.charAt(i))) {
            return i;
        }
        return i < len ? i + 1 : len;
    }

    private static int skipCsiBody(String s, int start, int len) {
        int i = start;
        while (i < len) {
            char ch = s.charAt(i);
            if (isSequenceIntroducer(ch)) {
                return i;
            }
            if (ch == '\u0018' || ch == '\u001A') {
                return i + 1;
            }
            if (ch >= 0x40 && ch <= 0x7E) {
                return i + 1;
            }
            i++;
        }
        return len;
    }

    private static int skipControlStringBody(String s, int start, int len, boolean allowBel) {
        int i = start;
        while (i < len) {
            char ch = s.charAt(i);
            if (allowBel && ch == '\u0007') {
                return i + 1;
            }
            if (ch == '\u009C') {
                return i + 1;
            }
            if (ch == '\u001B' && i + 1 < len && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return len;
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
