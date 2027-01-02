// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure JDK 17 alt-screen-safe (?1049h), SIGWINCH-free Caliber v2.1 4-color HUD strip
 * for LastKV multi-agent concurrency, 3-zone KV footprint, and 4-axis SPDX telemetry.
 * Frozen mobile companion contract: versionCode=31, <= 16,384 UTF-8 bytes.
 */
public final class LastKvConcurrencyAndZoneHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String BG_HEX = "#0F172A";
    public static final String SURFACE_HEX = "#162033";
    public static final String PASS_BG_HEX = "#3C8527";
    public static final String PASS_FG_HEX = "#4ADE32";
    public static final String FAIL_HEX = "#C4162A";
    public static final String TEXT_HEX = "#F8FAFC";

    public record ZoneHudSnapshot(
            int activeAgents,
            int totalAgents,
            int fullKvWallBatch,
            double kibPerToken,
            int vramMib,
            int vramLimitMib,
            boolean coldPrefillCliff,
            boolean spdxAndPatchClean,
            String zoneMode) {
    }

    private LastKvConcurrencyAndZoneHudFrame() {
    }

    public static String formatStrip(ZoneHudSnapshot snap) {
        if (snap == null) {
            throw new IllegalArgumentException("snap must not be null");
        }
        boolean healthy = snap.spdxAndPatchClean()
                && !snap.coldPrefillCliff()
                && snap.activeAgents() >= 0
                && snap.totalAgents() >= 0
                && snap.activeAgents() <= snap.totalAgents()
                && snap.fullKvWallBatch() >= 0
                && Double.isFinite(snap.kibPerToken())
                && snap.kibPerToken() >= 0.0
                && snap.vramMib() >= 0
                && snap.vramLimitMib() > 0
                && snap.vramMib() <= snap.vramLimitMib();
        String badgeHex = healthy ? PASS_FG_HEX : FAIL_HEX;
        String cliffTag = snap.coldPrefillCliff() ? "CLIFF" : "WARM";
        String spdxTag = snap.spdxAndPatchClean() ? "CLEAN" : "QUARANTINED";

        String raw = String.format(
                Locale.ROOT,
                "LKV bg=%s sf=%s fg=%s | agents=%d/%d(wall=B%d) | kv=%.2fKiB/tok(%s) | vram=%d/%dMiB | prefill=%s | spdx=%s(%s) | pbg=%s",
                BG_HEX,
                SURFACE_HEX,
                TEXT_HEX,
                snap.activeAgents(),
                snap.totalAgents(),
                snap.fullKvWallBatch(),
                Double.isFinite(snap.kibPerToken()) ? snap.kibPerToken() : 0.0,
                sanitize(snap.zoneMode()),
                snap.vramMib(),
                snap.vramLimitMib(),
                cliffTag,
                spdxTag,
                badgeHex,
                PASS_BG_HEX);
        int cap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        String bounded = clampUtf8Bytes(raw, cap);
        byte[] utf8 = bounded.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + utf8.length);
        }
        return bounded;
    }

    private static String sanitize(String input) {
        if (input == null || input.isEmpty()) {
            return "FULL_KV";
        }
        String cleaned = TerminalHudTextSanitizer.sanitize(input).trim();
        return cleaned.isEmpty() ? "FULL_KV" : cleaned;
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
