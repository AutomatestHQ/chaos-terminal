// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure JDK 17 DEC-2026 synchronized ?1049h-safe HUD strip formatter for VR console soak sessions.
 */
public final class ConsoleRecompVrSoakHudFormatter {

    public static final String DEC2026_BEGIN = "\u001B[?2026h";
    public static final String DEC2026_END = "\u001B[?2026l";

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 120;
    public static final int MAX_VRAM_MIB = 4740;
    public static final int MAX_STRIKES = 3;

    public static final String COLOR_BG = "#0F172A";
    public static final String COLOR_OK = "#3C8527";
    public static final String COLOR_ACCENT = "#4ADE32";
    public static final String COLOR_ALERT = "#C4162A";

    private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;
    private static final Set<String> VALID_MODES = Set.of("HOST_RELAY", "ANDROID_VD");
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private ConsoleRecompVrSoakHudFormatter() {
    }

    public record HudSnapshot(
            String mode,
            int phase,
            int strikes,
            String dualCrcStatus,
            String topRankedStub,
            long pollFrameDrift,
            int vramMib,
            String byodVerdict,
            String accentHex,
            int columns) {
    }

    public static boolean isForbiddenLegacyColor(String hex) {
        if (hex == null) {
            return false;
        }
        String norm = sanitizeText(hex).toUpperCase(Locale.ROOT);
        if (norm.startsWith("#")) {
            norm = norm.substring(1);
        }
        if (norm.length() != 6) {
            return false;
        }
        try {
            return Integer.parseInt(norm, 16) == LEGACY_BLUE_RGB;
        } catch (NumberFormatException ex) {
            return false;
        }
    }

    public static String sanitizeText(String raw) {
        if (raw == null || raw.isEmpty()) {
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
                    || ch == '\u2B50') {
                continue;
            }
            sb.append(ch);
        }
        return sb.toString().trim();
    }

    private static String clampLine(String line, int width) {
        if (line.length() <= width) {
            return trimTrailingZwj(line);
        }
        if (width <= 3) {
            int cut = width;
            if (cut > 0 && Character.isHighSurrogate(line.charAt(cut - 1))) {
                cut--;
            }
            return trimTrailingZwj(line.substring(0, cut));
        }
        int cut = width - 3;
        if (cut > 0 && Character.isHighSurrogate(line.charAt(cut - 1))) {
            cut--;
        }
        while (cut > 0 && line.charAt(cut - 1) == '\u200D') {
            cut--;
        }
        return line.substring(0, cut) + "...";
    }

    public static String formatHud(HudSnapshot snap) {
        if (snap == null) {
            throw new IllegalArgumentException("snapshot must not be null");
        }
        String mode = sanitizeText(snap.mode()).toUpperCase(Locale.ROOT);
        if (!VALID_MODES.contains(mode)) {
            throw new IllegalArgumentException("unsupported mode: " + mode);
        }
        if (snap.phase() < 0 || snap.phase() > 5) {
            throw new IllegalArgumentException("phase out of range 0..5: " + snap.phase());
        }
        if (snap.strikes() < 0 || snap.strikes() > MAX_STRIKES) {
            throw new IllegalArgumentException("strikes out of range 0..3: " + snap.strikes());
        }
        if (snap.vramMib() < 0) {
            throw new IllegalArgumentException("vramMib must be non-negative: " + snap.vramMib());
        }
        if (isForbiddenLegacyColor(snap.accentHex())) {
            throw new IllegalArgumentException("forbidden legacy color rejected");
        }

        int width = Math.max(MIN_COLUMNS, Math.min(MAX_COLUMNS, snap.columns()));
        String verdict = sanitizeText(snap.byodVerdict());
        String statusHex = (snap.strikes() >= MAX_STRIKES || snap.vramMib() > MAX_VRAM_MIB)
                ? COLOR_ALERT
                : (snap.vramMib() <= MAX_VRAM_MIB && "PASS".equalsIgnoreCase(verdict)
                        ? COLOR_OK
                        : COLOR_ACCENT);

        String line1 = clampLine(
                String.format(
                        Locale.ROOT,
                        "[%s] P%d/5 S:%d/3 CRC:%s",
                        mode,
                        snap.phase(),
                        snap.strikes(),
                        sanitizeText(snap.dualCrcStatus())),
                width);
        String line2 = clampLine(
                String.format(
                        Locale.ROOT,
                        "STUB:%s DRIFT:%04d VRAM:%d/%dMiB",
                        sanitizeText(snap.topRankedStub()),
                        snap.pollFrameDrift(),
                        snap.vramMib(),
                        MAX_VRAM_MIB),
                width);
        String line3 = clampLine(
                String.format(
                        Locale.ROOT,
                        "BYOD:%s BG:%s ST:%s [tabular-nums]",
                        verdict,
                        COLOR_BG,
                        statusHex),
                width);

        int overhead = DEC2026_BEGIN.getBytes(StandardCharsets.UTF_8).length
                + DEC2026_END.getBytes(StandardCharsets.UTF_8).length
                + 3;
        int remaining = Math.max(0, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES) - overhead);
        line1 = clampUtf8Bytes(line1, remaining);
        remaining = Math.max(0, remaining - line1.getBytes(StandardCharsets.UTF_8).length);
        line2 = clampUtf8Bytes(line2, remaining);
        remaining = Math.max(0, remaining - line2.getBytes(StandardCharsets.UTF_8).length);
        line3 = clampUtf8Bytes(line3, remaining);

        String body = line1 + "\n" + line2 + "\n" + line3 + "\n";
        String framed = DEC2026_BEGIN + body + DEC2026_END;

        byte[] encoded = framed.getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_HUD_BYTES || encoded.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD exceeded byte budget: " + encoded.length);
        }
        return framed;
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwj(text);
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
        return trimTrailingZwj(text.substring(0, endIdx));
    }

    private static String trimTrailingZwj(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '\u200D') {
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
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
