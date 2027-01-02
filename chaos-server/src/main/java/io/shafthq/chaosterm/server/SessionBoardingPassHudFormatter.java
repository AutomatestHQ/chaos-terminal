// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure-JDK 17 ?1049h-safe, zero-SIGWINCH, DEC-2026 Peak-End mTLS Session
 * Boarding Pass HUD formatter using Caliber v2.1 4-color tokens.
 */
public final class SessionBoardingPassHudFormatter {
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 120;
    public static final String DEC_2026_BEGIN = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";

    public static final String TOKEN_INK = "#0F172A";
    public static final String TOKEN_GREEN = "#3C8527";
    public static final String TOKEN_PULSE = "#4ADE32";
    public static final String TOKEN_ALERT = "#C4162A";

    private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;
    private static final Pattern STRICT_HEX = Pattern.compile("^#[0-9A-F]{6}$");
    private static final int MAX_LINE_BYTES = 512;

    private SessionBoardingPassHudFormatter() {
    }

    public record BoardingPass(
            String pairedNode,
            String spkiPinStatus,
            String originWorkspaceRoute,
            double outerRadiusPx,
            double innerRadiusPx,
            double mobileInputFontPx,
            double latencyMs,
            String accentHex
    ) {
    }

    public static String formatDec2026Frame(BoardingPass pass, int columns) {
        if (pass == null) {
            throw new IllegalArgumentException("BoardingPass must not be null");
        }
        requireFiniteNonNegative(pass.outerRadiusPx(), "outerRadiusPx");
        requireFiniteNonNegative(pass.innerRadiusPx(), "innerRadiusPx");
        requireFiniteNonNegative(pass.mobileInputFontPx(), "mobileInputFontPx");
        requireFiniteNonNegative(pass.latencyMs(), "latencyMs");
        if (pass.innerRadiusPx() > pass.outerRadiusPx()) {
            throw new IllegalArgumentException("innerRadiusPx must not exceed outerRadiusPx");
        }
        String accent = sanitizeAccent(pass.accentHex());
        int width = columns < MIN_COLUMNS ? MIN_COLUMNS : Math.min(MAX_COLUMNS, columns);
        StringBuilder sb = new StringBuilder(512);
        sb.append(DEC_2026_BEGIN);
        sb.append(clamp("MTLS SESSION BOARDING PASS [" + accent + "]", width)).append('\n');
        sb.append(clamp("NODE: " + stripSparklesAndControls(pass.pairedNode()), width)).append('\n');
        sb.append(clamp("SPKI: " + stripSparklesAndControls(pass.spkiPinStatus()), width)).append('\n');
        sb.append(clamp("ROUTE: " + stripSparklesAndControls(pass.originWorkspaceRoute()), width)).append('\n');
        sb.append(clamp(
                String.format(
                        Locale.ROOT,
                        "GEOM: %.0fpx/%.0fpx touch=%.0fpx",
                        pass.outerRadiusPx(),
                        pass.innerRadiusPx(),
                        pass.mobileInputFontPx()
                ),
                width
        )).append('\n');
        sb.append(clamp(
                String.format(Locale.ROOT, "RTT: %6.1f ms [tabular-nums]", pass.latencyMs()),
                width
        ));
        sb.append(DEC_2026_END);

        String frame = sb.toString();
        int byteLen = frame.getBytes(StandardCharsets.UTF_8).length;
        if (byteLen > MAX_HUD_BYTES || byteLen > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeded byte budget: " + byteLen);
        }
        return frame;
    }

    private static void requireFiniteNonNegative(double value, String name) {
        if (!Double.isFinite(value) || value < 0.0) {
            throw new IllegalArgumentException(name + " must be finite and non-negative");
        }
    }

    private static String sanitizeAccent(String raw) {
        String val = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (!STRICT_HEX.matcher(val).matches()) {
            throw new IllegalArgumentException("Unsupported Caliber v2.1 accent token: " + raw);
        }
        if (Integer.parseInt(val.substring(1), 16) == LEGACY_BLUE_RGB) {
            throw new IllegalArgumentException("Forbidden legacy blue token rejected");
        }
        if (val.equals(TOKEN_INK) || val.equals(TOKEN_GREEN) || val.equals(TOKEN_PULSE) || val.equals(TOKEN_ALERT)) {
            return val;
        }
        throw new IllegalArgumentException("Unsupported Caliber v2.1 accent token: " + raw);
    }

    private static String stripSparklesAndControls(String raw) {
        return TerminalHudTextSanitizer.sanitize(
                raw, TerminalHudTextSanitizer.FLAG_STRIP_DECORATIVE_SPARKLES);
    }

    private static String clamp(String line, int width) {
        String prefix = line.length() <= width
                ? stripTrailingZwjOrHighSurrogate(line)
                : safePrefix(line, width);
        return clampUtf8Bytes(prefix, MAX_LINE_BYTES);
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
