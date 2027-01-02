// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure JDK 17 alt-screen-safe (?1049h), SIGWINCH-free HUD drawer formatter.
 * Enforces <= 16,384 UTF-8 bytes and Caliber v2.1 palette tokens.
 */
public final class LongHorizonPipelineHudFormatter {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String BG_HEX = "#0F172A";
    public static final String SURFACE_HEX = "#162033";
    public static final String PASS_BG_HEX = "#3C8527";
    public static final String PASS_FG_HEX = "#4ADE32";
    public static final String FAIL_HEX = "#C4162A";
    public static final String TEXT_HEX = "#F8FAFC";

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    public record HudSnapshot(
            double computeFps,
            double e2eFps,
            String globalSink,
            String shotSink,
            int vramMib,
            int vramLimitMib,
            double tempC,
            double tempLimitC,
            boolean spdxOk,
            boolean smOk) {
    }

    private LongHorizonPipelineHudFormatter() {
    }

    public static String formatDrawer(HudSnapshot snap) {
        if (snap == null) {
            throw new IllegalArgumentException("snap must not be null");
        }
        if (!Double.isFinite(snap.computeFps())
                || !Double.isFinite(snap.e2eFps())
                || !Double.isFinite(snap.tempC())
                || !Double.isFinite(snap.tempLimitC())) {
            throw new IllegalArgumentException("FPS and temperature telemetry must be finite");
        }
        if (snap.computeFps() < 0.0
                || snap.e2eFps() < 0.0
                || snap.vramMib() < 0
                || snap.vramLimitMib() <= 0) {
            throw new IllegalArgumentException("FPS and VRAM telemetry bounds must be valid");
        }
        String spdxColor = snap.spdxOk() ? PASS_FG_HEX : FAIL_HEX;
        String smColor = snap.smOk() ? PASS_FG_HEX : FAIL_HEX;
        String spdxLabel = snap.spdxOk() ? "PASS" : "FAIL";
        String smLabel = snap.smOk() ? "PASS" : "FAIL";
        String raw = String.format(
                Locale.ROOT,
                "HUD bg=%s surface=%s fg=%s | fps=%.2f/%.2f | sink=%s/%s | vram=%d/%d | temp=%.1f/%.1f | SPDX=%s(%s) SM=%s(%s) | pass_bg=%s",
                BG_HEX,
                SURFACE_HEX,
                TEXT_HEX,
                snap.computeFps(),
                snap.e2eFps(),
                sanitize(snap.globalSink()),
                sanitize(snap.shotSink()),
                snap.vramMib(),
                snap.vramLimitMib(),
                snap.tempC(),
                snap.tempLimitC(),
                spdxLabel,
                spdxColor,
                smLabel,
                smColor,
                PASS_BG_HEX);
        int cap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        String bounded = clampUtf8Bytes(raw, cap);
        byte[] bytes = bounded.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_HUD_BYTES || bytes.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + bytes.length);
        }
        return bounded;
    }

    private static String sanitize(String s) {
        if (s == null || s.isEmpty()) {
            return "none";
        }
        String stripped = ANSI_SEQUENCE.matcher(s).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (isUnsafeControlOrBidi(c)) {
                continue;
            }
            sb.append(c);
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? "none" : cleaned;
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
