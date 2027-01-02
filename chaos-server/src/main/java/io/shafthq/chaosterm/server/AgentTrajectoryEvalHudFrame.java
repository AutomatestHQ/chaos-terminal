package io.shafthq.chaosterm.server;

import java.util.Locale;

/**
 * SIGWINCH-safe HUD line formatter for ATQL trajectory verdicts,
 * Merkle prefix-cache hit %, active-second compute ratio, and workstation VRAM.
 * Uses Caliber v2.1 palette constants with zero U+2014 em-dashes.
 */
public final class AgentTrajectoryEvalHudFrame {

    public static final String COLOR_CANVAS = "#0F172A";
    public static final String COLOR_FOREST = "#3C8527";
    public static final String COLOR_SIGNAL = "#4ADE32";
    public static final String COLOR_DANGER = "#C4162A";
    public static final int WORKSTATION_VRAM_CAP_MIB = 4740;
    public static final int MIN_COLUMNS = 24;

    private AgentTrajectoryEvalHudFrame() {}

    public static String stripAnsiAndOsc52(String raw) {
        return TerminalHudTextSanitizer.sanitize(raw, TerminalHudTextSanitizer.FLAG_STRIP_EM_DASH);
    }

    public static String colorForVerdict(String verdict) {
        String cleaned = stripAnsiAndOsc52(verdict).trim();
        if ("PASS".equalsIgnoreCase(cleaned)) {
            return COLOR_SIGNAL;
        }
        if ("LOOP".equalsIgnoreCase(cleaned) || "WARN".equalsIgnoreCase(cleaned)) {
            return COLOR_FOREST;
        }
        return COLOR_DANGER;
    }

    public static String formatHudLine(
            String verdict,
            double cacheHitRatio,
            double activeRatio,
            int vramMib,
            int maxColumns
    ) {
        if (!Double.isFinite(cacheHitRatio) || !Double.isFinite(activeRatio)) {
            throw new IllegalArgumentException("cacheHitRatio and activeRatio must be finite");
        }
        if (vramMib < 0) {
            throw new IllegalArgumentException("vramMib must be non-negative");
        }
        int cols = Math.max(MIN_COLUMNS, maxColumns);
        int cachePct = (int) Math.round(Math.max(0.0, Math.min(1.0, cacheHitRatio)) * 100.0);
        int activePct = (int) Math.round(Math.max(0.0, Math.min(1.0, activeRatio)) * 100.0);
        String vramFlag = vramMib <= WORKSTATION_VRAM_CAP_MIB ? "OK" : "HI";
        String cleaned = stripAnsiAndOsc52(verdict).trim();
        String label = cleaned.isEmpty() ? "DENY" : cleaned.toUpperCase(Locale.ROOT);

        String wide = String.format(
                Locale.ROOT,
                "ATQL:%s | CACHE:%d%% | ACT:%d%% | VRAM:%d/%dMiB(%s)",
                label, cachePct, activePct, vramMib, WORKSTATION_VRAM_CAP_MIB, vramFlag
        );
        if (wide.length() <= cols) {
            return wide;
        }
        String narrow = String.format(Locale.ROOT, "A:%s C:%d%% V:%d%s", label, cachePct, vramMib, vramFlag);
        if (narrow.length() <= cols) {
            return narrow;
        }
        return narrow.substring(0, cols);
    }
}
