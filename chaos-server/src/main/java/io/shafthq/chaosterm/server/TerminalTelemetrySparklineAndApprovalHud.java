// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Alt-screen (?1049h) and DEC-2026 synchronized-output safe terminal HUD renderer
 * for 8-level Unicode sparklines, radial percentage gauge bars, and leased
 * ai-tool-approval status strips.
 *
 * <p>Clamps visible line width to {@code max(1, min(240, cols - 1))} to avoid SIGWINCH wrap thrash
 * and strips C0/C1/CSI/OSC/DCS/APC/PM/SOS/BiDi/sparkle sequences from untrusted agent strings.
 * Zero third-party deps.
 */
public final class TerminalTelemetrySparklineAndApprovalHud {

    public static final String ALT_SCREEN_ENTER = "\u001B[?1049h";
    public static final String ALT_SCREEN_EXIT = "\u001B[?1049l";
    public static final String SYNC_START = "\u001B[?2026h";
    public static final String SYNC_END = "\u001B[?2026l";
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MAX_COLUMNS = 240;

    private static final String SPARK_BLOCKS = "\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588";
    private static final Pattern HEX_64 = Pattern.compile("^[0-9a-f]{64}$");

    private TerminalTelemetrySparklineAndApprovalHud() {
    }

    /** Strips C0, C1, DEL, CSI, OSC, DCS, APC, PM, SOS, 2-char ESC, BiDi, tag-block, and sparkles in linear time. */
    public static String sanitizeUntrusted(String raw) {
        return TerminalHudTextSanitizer.sanitize(
                raw,
                TerminalHudTextSanitizer.FLAG_STRIP_DECORATIVE_SPARKLES
                        | TerminalHudTextSanitizer.FLAG_STRIP_STATUS_DINGBATS);
    }

    /** Renders an 8-level Unicode block sparkline for the given series. */
    public static String renderSparkline(double[] values) {
        if (values == null || values.length == 0) {
            return "";
        }
        double min = Double.POSITIVE_INFINITY;
        double max = Double.NEGATIVE_INFINITY;
        for (double v : values) {
            if (Double.isFinite(v)) {
                if (v < min) {
                    min = v;
                }
                if (v > max) {
                    max = v;
                }
            }
        }
        if (!Double.isFinite(min) || !Double.isFinite(max)) {
            return SPARK_BLOCKS.substring(0, 1).repeat(values.length);
        }
        double span = max - min;
        boolean scaleHalf = !Double.isFinite(span);
        double halfMin = scaleHalf ? (min / 2.0) : min;
        double denom = scaleHalf ? ((max / 2.0) - halfMin) : span;
        StringBuilder sb = new StringBuilder(values.length);
        for (double v : values) {
            if (!Double.isFinite(v) || denom == 0.0) {
                sb.append(SPARK_BLOCKS.charAt(0));
            } else {
                double norm = scaleHalf ? ((v / 2.0) - halfMin) / denom : (v - min) / denom;
                int idx = (int) Math.round(norm * (SPARK_BLOCKS.length() - 1));
                idx = Math.max(0, Math.min(SPARK_BLOCKS.length() - 1, idx));
                sb.append(SPARK_BLOCKS.charAt(idx));
            }
        }
        return sb.toString();
    }

    /** Renders a radial/linear percentage gauge bar of the given width clamped to [1, 240]. */
    public static String renderGaugeBar(double pct, int width) {
        int safeWidth = Math.max(1, Math.min(MAX_COLUMNS, width));
        double clamped = Math.max(0.0, Math.min(1.0, Double.isFinite(pct) ? pct : 0.0));
        int filled = (int) Math.round(clamped * safeWidth);
        int pctInt = (int) Math.round(clamped * 100.0);
        return "[" + "#".repeat(filled) + "-".repeat(safeWidth - filled) + "] " + pctInt + "%";
    }

    /** Clamps visible text length to {@code max(1, min(240, cols - 1))} without splitting surrogates/ZWJ. */
    public static String clampLine(String line, int cols) {
        int maxCols = cols <= 1 ? 1 : Math.min(MAX_COLUMNS, cols - 1);
        String clean = Objects.requireNonNullElse(line, "");
        if (clean.length() <= maxCols) {
            return stripTrailingZwjOrHighSurrogate(clean);
        }
        return safePrefix(clean, maxCols);
    }

    /**
     * Renders a complete HUD frame wrapped in alt-screen + DEC-2026 sync markers
     * (or a static plain summary line when {@code reducedMotion} is {@code true}).
     */
    public static String renderFrame(
            double[] series,
            double gaugePct,
            String leaseSha256,
            String label,
            int cols,
            boolean reducedMotion) {
        String safeLabel = sanitizeUntrusted(label);
        String pin = Objects.requireNonNullElse(leaseSha256, "").trim().toLowerCase(Locale.ROOT);
        String leaseTag = HEX_64.matcher(pin).matches()
                ? "LEASE:" + pin.substring(0, 8)
                : "LEASE:UNPINNED";
        String gauge = renderGaugeBar(gaugePct, 8);
        int byteCap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        if (reducedMotion) {
            return clampUtf8Bytes(clampLine(safeLabel + " " + gauge + " " + leaseTag, cols), byteCap);
        }
        String spark = renderSparkline(series);
        String prefix = ALT_SCREEN_ENTER + SYNC_START;
        String suffix = SYNC_END + ALT_SCREEN_EXIT;
        int wrapperBytes = prefix.getBytes(StandardCharsets.UTF_8).length
                + suffix.getBytes(StandardCharsets.UTF_8).length;
        String line = clampUtf8Bytes(
                clampLine(safeLabel + " " + spark + " " + gauge + " " + leaseTag, cols),
                Math.max(0, byteCap - wrapperBytes));
        return prefix + line + suffix;
    }


    private static String safePrefix(String s, int maxChars) {
        if (maxChars <= 0 || s.isEmpty()) {
            return "";
        }
        int end = Math.min(s.length(), maxChars);
        if (end < s.length()
                && Character.isHighSurrogate(s.charAt(end - 1))
                && Character.isLowSurrogate(s.charAt(end))) {
            end--;
        }
        return stripTrailingZwjOrHighSurrogate(s.substring(0, end));
    }

    private static String stripTrailingZwjOrHighSurrogate(String s) {
        int end = s.length();
        while (end > 0) {
            char last = s.charAt(end - 1);
            if (last == '\u200D' || Character.isHighSurrogate(last)) {
                end--;
            } else {
                break;
            }
        }
        return end == s.length() ? s : s.substring(0, end);
    }

    private static String clampUtf8Bytes(String s, int maxBytes) {
        if (s.isEmpty() || maxBytes <= 0) {
            return "";
        }
        if (s.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return s;
        }
        int usedBytes = 0;
        int end = 0;
        int n = s.length();
        while (end < n) {
            int cp = s.codePointAt(end);
            int cpBytes = cp <= 0x7F ? 1 : (cp <= 0x7FF ? 2 : (cp <= 0xFFFF ? 3 : 4));
            if (usedBytes + cpBytes > maxBytes) {
                break;
            }
            usedBytes += cpBytes;
            end += Character.charCount(cp);
        }
        return stripTrailingZwjOrHighSurrogate(s.substring(0, end));
    }
}
