// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Formats a compact single-line skill-hygiene and hook-posture HUD frame
 * safe for mTLS 1.3 terminal transport with zero escape sequences.
 */
public final class SkillHygieneAndHookPostureHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MAX_HEALTHY_SLOTS = 75;
    public static final String BADGE_OK_EMERALD = "#4ADE32";
    public static final String BADGE_ALERT_GARNET = "#C4162A";

    private SkillHygieneAndHookPostureHudFrame() {
    }

    public static String render(
            int activeSlots,
            int slotCap,
            int hostsLoaded,
            int totalHosts,
            boolean grokCompatIsolated,
            boolean worktreeApprovalsIsolated) {
        if (activeSlots < 0 || slotCap <= 0 || activeSlots > slotCap) {
            throw new IllegalArgumentException(
                    "Invalid slot counts: activeSlots=" + activeSlots + ", slotCap=" + slotCap);
        }
        if (totalHosts <= 0 || hostsLoaded < 0 || hostsLoaded > totalHosts) {
            throw new IllegalArgumentException(
                    "Invalid host counts: hostsLoaded=" + hostsLoaded + ", totalHosts=" + totalHosts);
        }

        boolean healthy = activeSlots <= MAX_HEALTHY_SLOTS
                && hostsLoaded == totalHosts
                && grokCompatIsolated
                && worktreeApprovalsIsolated;
        String color = healthy ? BADGE_OK_EMERALD : BADGE_ALERT_GARNET;
        String grokState = (grokCompatIsolated && worktreeApprovalsIsolated)
                ? "ISOLATED"
                : "!COINSTALL_DUP";

        String frame = String.format(
                Locale.ROOT,
                "[%s] SLOTS:%d/%d LOAD:%d/%d GROK:%s",
                color,
                activeSlots,
                slotCap,
                hostsLoaded,
                totalHosts,
                grokState);

        if (frame.indexOf('\u001B') >= 0
                || frame.indexOf('\u009B') >= 0
                || frame.contains("?1049h")) {
            throw new IllegalStateException("Rendered HUD frame contains forbidden escape sequence");
        }
        int byteCap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        if (frame.getBytes(StandardCharsets.UTF_8).length > byteCap) {
            throw new IllegalStateException("Rendered HUD frame exceeds byte cap: " + byteCap);
        }
        return frame;
    }
}
