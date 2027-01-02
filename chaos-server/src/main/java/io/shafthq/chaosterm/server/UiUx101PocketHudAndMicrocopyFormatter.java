// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Clean-room ?1049h-safe column-clamped Caliber v2.1 4-color UI/UX 101 Pocket HUD
 * and front-loaded mobile microcopy formatter.
 */
public final class UiUx101PocketHudAndMicrocopyFormatter {
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_ANDROID_TOUCH_DP = 48;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 240;
    public static final String CALIBER_SLATE = "#0F172A";
    public static final String CALIBER_EMERALD = "#3C8527";
    public static final String CALIBER_VOXEL = "#4ADE32";
    public static final String CALIBER_CRIMSON = "#C4162A";

    private static final List<String> STRIP_PREFIXES =
            List.of("welcome to ", "are you sure you want to ", "successfully completed ", "please note: ");
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private UiUx101PocketHudAndMicrocopyFormatter() {
    }

    public static String frontLoadMicrocopy(String rawMessage, int maxChars) {
        Objects.requireNonNull(rawMessage, "rawMessage");
        if (maxChars < 8) {
            throw new IllegalArgumentException("maxChars must be >= 8");
        }
        String trimmed = sanitize(rawMessage).replaceAll("\\s+", " ").trim();
        String low = trimmed.toLowerCase(Locale.ROOT);
        for (String pref : STRIP_PREFIXES) {
            if (low.startsWith(pref)) {
                trimmed = trimmed.substring(pref.length()).trim();
                if (!trimmed.isEmpty()) {
                    int cp = trimmed.codePointAt(0);
                    int cc = Character.charCount(cp);
                    trimmed = new StringBuilder(trimmed.length())
                            .appendCodePoint(Character.toUpperCase(cp))
                            .append(trimmed, cc, trimmed.length())
                            .toString();
                }
                break;
            }
        }
        String clamped = clampWithEllipsis(trimmed, maxChars);
        return clampUtf8Bytes(clamped, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES));
    }

    public static String renderHudStrip(
            int cols,
            int scoreOutOf10,
            int tokenLeaks,
            double minContrast,
            int latencyMs,
            int touchTargetDp) {
        if (cols < MIN_COLUMNS) {
            throw new IllegalArgumentException("Terminal columns must be >= " + MIN_COLUMNS);
        }
        if (scoreOutOf10 < 0 || scoreOutOf10 > 10) {
            throw new IllegalArgumentException("scoreOutOf10 out of range 0..10: " + scoreOutOf10);
        }
        if (tokenLeaks < 0) {
            throw new IllegalArgumentException("tokenLeaks must be non-negative: " + tokenLeaks);
        }
        if (!Double.isFinite(minContrast) || minContrast < 1.0 || minContrast > 21.0) {
            throw new IllegalArgumentException("minContrast must be finite in [1.0, 21.0]: " + minContrast);
        }
        if (latencyMs < 0) {
            throw new IllegalArgumentException("latencyMs must be non-negative: " + latencyMs);
        }
        if (touchTargetDp < MIN_ANDROID_TOUCH_DP) {
            throw new IllegalArgumentException("Composer touch target below 48dp floor: " + touchTargetDp);
        }
        int safeCols = Math.min(MAX_COLUMNS, cols);
        String stateTag = (scoreOutOf10 == 10 && tokenLeaks == 0 && minContrast >= 4.5) ? "PASS" : "WARN";
        String line = String.format(
                Locale.ROOT,
                "[UX101:%s %02d/10 | leaks:%d | AA:%.2f:1 | %04dms | %ddp]",
                stateTag,
                scoreOutOf10,
                tokenLeaks,
                minContrast,
                latencyMs,
                touchTargetDp);
        line = clampPlain(line, safeCols - 1);
        line = clampUtf8Bytes(line, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES));
        byte[] utf8 = line.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD strip exceeded 16 KiB frame cap: " + utf8.length);
        }
        return line;
    }

    private static String sanitize(String raw) {
        if (raw.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char ch = stripped.charAt(i);
            if (isUnsafeControlOrBidi(ch)
                    || ch == '\u2728'
                    || ch == '\u2726'
                    || ch == '\u2727'
                    || ch == '\u2B50'
                    || ch == '\u2705'
                    || ch == '\u274C'
                    || ch == '\u26A0') {
                continue;
            }
            sb.append(ch);
        }
        return sb.toString();
    }

    private static String clampWithEllipsis(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        if (maxChars <= 3) {
            return clampPlain(text, maxChars);
        }
        int cut = maxChars - 3;
        while (cut > 0 && Character.isWhitespace(text.charAt(cut - 1))) {
            cut--;
        }
        while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
            cut--;
        }
        return text.substring(0, cut) + "...";
    }

    private static String clampPlain(String text, int maxChars) {
        if (maxChars <= 0) {
            return "";
        }
        if (text.length() <= maxChars) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        int cut = maxChars;
        while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
            cut--;
        }
        return text.substring(0, cut);
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingZwjOrHighSurrogate(text.substring(0, endIdx));
    }

    private static String trimTrailingZwjOrHighSurrogate(String text) {
        int end = text.length();
        while (end > 0 && (text.charAt(end - 1) == '\u200D' || Character.isHighSurrogate(text.charAt(end - 1)))) {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF'
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
