package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * SIGWINCH-free (?1049h alt-screen safe) Caliber v2.1 mobile terminal HUD strip for
 * Wave BLS 30-rule pre-render QA, BeatGrid drift, and 3D GLB Digital Twin status.
 */
public final class BloodshotStudioAndTwinHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String BG_OBSIDIAN = "#0F172A";
    public static final String FG_OK_LIGHT = "#3C8527";
    public static final String FG_OK_DARK = "#4ADE32";
    public static final String FG_ALERT = "#C4162A";

    private static final int MIN_COLUMNS = 28;
    private static final int MAX_VRAM_MIB = 4740;
    private static final double MAX_ABS_BEAT_DRIFT_MS = 5.0;
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private BloodshotStudioAndTwinHudFrame() {
    }

    /**
     * Strips ANSI CSI/OSC escape sequences, C0/C1/DEL control characters, and BiDi override controls
     * while preserving {@code U+200D} (ZWJ) for joined scripts and emoji sequences.
     *
     * @param raw untrusted terminal text (must not be {@code null})
     * @return sanitized terminal text with ZWJ preserved
     */
    public static String sanitizeTerminalTextPreservingZwj(String raw) {
        Objects.requireNonNull(raw, "raw");
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c == '\u200D') {
                sb.append(c);
                continue;
            }
            if (isUnsafeControlOrBidi(c)) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    /**
     * Formats a single SIGWINCH-safe HUD status line clamped to {@code max(28, columns)} UTF-16
     * code units without splitting a surrogate pair.
     *
     * @param sceneName scene identifier (must not be {@code null})
     * @param lintFailures pre-render lint failure count ({@code 0} is healthy)
     * @param beatDriftMs BeatGrid drift in milliseconds (finite, {@code |drift| <= 5.0} is healthy)
     * @param bilabialOk whether bilabial closure coverage passed
     * @param vramMib workstation VRAM usage in MiB ({@code 0 <= vramMib <= 4740} is healthy)
     * @param columns terminal column count (floored to 28)
     * @param darkTheme {@code true} for dark theme green accent, {@code false} for light theme
     * @return formatted, sanitized, width-clamped HUD line
     */
    public static String formatHudLine(
            String sceneName,
            int lintFailures,
            double beatDriftMs,
            boolean bilabialOk,
            int vramMib,
            int columns,
            boolean darkTheme) {
        String safeScene = sanitizeTerminalTextPreservingZwj(sceneName);
        int clampedCols = Math.max(MIN_COLUMNS, columns);
        boolean healthy = lintFailures == 0
                && Double.isFinite(beatDriftMs)
                && Math.abs(beatDriftMs) <= MAX_ABS_BEAT_DRIFT_MS
                && bilabialOk
                && vramMib >= 0
                && vramMib <= MAX_VRAM_MIB;
        String accent = healthy ? (darkTheme ? FG_OK_DARK : FG_OK_LIGHT) : FG_ALERT;
        String status = healthy ? "QA:30/30" : ("QA:FAIL(" + lintFailures + ")");
        String twin = bilabialOk ? "TWIN:MM-OK" : "TWIN:MM-GAP";
        String line = String.format(
                Locale.ROOT,
                "[%s|%s] %s %s DRIFT:%.1fms %s VRAM:%d/4740M",
                BG_OBSIDIAN, accent, safeScene, status, beatDriftMs, twin, vramMib);
        if (line.length() > clampedCols) {
            int cut = clampedCols;
            if (cut > 0 && Character.isHighSurrogate(line.charAt(cut - 1))) {
                cut--;
            }
            while (cut > 0 && line.charAt(cut - 1) == '\u200D') {
                cut--;
            }
            line = line.substring(0, cut);
        }
        int maxBytes = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        line = clampUtf8Bytes(line, maxBytes);
        byte[] utf8 = line.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded");
        }
        return line;
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return text;
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = utf8ByteLength(cp);
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        while (endIdx > 0 && text.charAt(endIdx - 1) == '\u200D') {
            endIdx--;
        }
        return text.substring(0, endIdx);
    }

    private static int utf8ByteLength(int codePoint) {
        if (codePoint <= 0x7F) {
            return 1;
        }
        if (codePoint <= 0x7FF) {
            return 2;
        }
        if (codePoint <= 0xFFFF) {
            return 3;
        }
        return 4;
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || (c >= 0x7F && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
