// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Pure-JDK 17 ?1049h-safe, SIGWINCH-free Caliber v2.1 4-color HUD strip for Dory2.0 elastic loop telemetry
 * (versionCode=31 frozen; <= 16 KiB HUD / <= 48 KiB mTLS frame ceiling).
 */
public final class Dory2ElasticLoopHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int WORKSTATION_VRAM_CAP_MIB = 4_740;
    public static final String COLOR_BG = "#0F172A";
    public static final String COLOR_EMERALD = "#3C8527";
    public static final String COLOR_LIME = "#4ADE32";
    public static final String COLOR_CRIMSON = "#C4162A";

    private static final String LEGACY_BLUE = "#" + "005" + "596";
    private Dory2ElasticLoopHudFrame() {
    }

    public static boolean isAllowedCaliberColor(String hex) {
        String norm = sanitize(Objects.requireNonNull(hex, "hex")).toUpperCase(Locale.ROOT);
        if (LEGACY_BLUE.equalsIgnoreCase(norm)) {
            return false;
        }
        return COLOR_BG.equals(norm)
                || COLOR_EMERALD.equals(norm)
                || COLOR_LIME.equals(norm)
                || COLOR_CRIMSON.equals(norm);
    }

    public static String renderHudStrip(
            int cols,
            int loops,
            String kvMode,
            int draftAcceptPct,
            int vramMib,
            boolean quantSafe) {
        if (cols < 24) {
            throw new IllegalArgumentException("cols must be >= 24: " + cols);
        }
        if (loops < 1 || loops > 4 || vramMib < 0) {
            throw new IllegalArgumentException("Invalid loop count or negative VRAM");
        }
        String mode = sanitize(Objects.requireNonNull(kvMode, "kvMode"));
        if (mode.isEmpty()) {
            mode = "unknown";
        }
        int effDepth = 28 + 24 * loops;
        boolean healthy = quantSafe && vramMib <= WORKSTATION_VRAM_CAP_MIB && "last_loop".equals(mode);
        String badge = healthy ? (draftAcceptPct >= 65 ? COLOR_LIME : COLOR_EMERALD) : COLOR_CRIMSON;
        String qTag = quantSafe ? "Q:OK" : "Q:CLIFF";
        String raw = String.format(
                Locale.ROOT,
                "DRY[%s] K=%d/4(D%d) KV:%s SD:%d%% VRAM:%d/%dMiB %s",
                badge,
                loops,
                effDepth,
                mode,
                Math.max(0, Math.min(100, draftAcceptPct)),
                vramMib,
                WORKSTATION_VRAM_CAP_MIB,
                qTag);
        String clamped = clampWithEllipsis(raw, cols);
        int cap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        clamped = clampUtf8Bytes(clamped, cap);
        byte[] utf8 = clamped.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + utf8.length);
        }
        return clamped;
    }

    private static String clampWithEllipsis(String text, int cols) {
        if (text.length() <= cols) {
            return trimTrailingZwj(text);
        }
        int cut = cols - 3;
        if (cut > 0 && Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        while (cut > 0 && text.charAt(cut - 1) == '\u200D') {
            cut--;
        }
        return text.substring(0, cut) + "...";
    }

    private static String sanitize(String raw) {
        return TerminalHudTextSanitizer.sanitize(raw).trim();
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

}
