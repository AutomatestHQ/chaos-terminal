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
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        int n = raw.length();
        StringBuilder sb = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = raw.charAt(i);
            if (c == 0x1B) {
                if (i + 1 >= n) {
                    break;
                }
                char next = raw.charAt(i + 1);
                if (next == '[') {
                    i += 2;
                    while (i < n && raw.charAt(i) >= 0x20 && raw.charAt(i) <= 0x3F) {
                        i++;
                    }
                    if (i < n && raw.charAt(i) >= 0x40 && raw.charAt(i) <= 0x7E) {
                        i++;
                    }
                    continue;
                }
                if (next == ']') {
                    i += 2;
                    while (i < n) {
                        char oc = raw.charAt(i);
                        if (oc == 0x07 || oc == 0x9C) {
                            i++;
                            break;
                        }
                        if (oc == 0x1B && i + 1 < n && raw.charAt(i + 1) == '\\') {
                            i += 2;
                            break;
                        }
                        i++;
                    }
                    continue;
                }
                i += 2;
                continue;
            }
            if (c == 0x9B) {
                i++;
                while (i < n && raw.charAt(i) >= 0x20 && raw.charAt(i) <= 0x3F) {
                    i++;
                }
                if (i < n && raw.charAt(i) >= 0x40 && raw.charAt(i) <= 0x7E) {
                    i++;
                }
                continue;
            }
            if (c == 0x9D) {
                i++;
                while (i < n) {
                    char oc = raw.charAt(i);
                    if (oc == 0x07 || oc == 0x9C) {
                        i++;
                        break;
                    }
                    if (oc == 0x1B && i + 1 < n && raw.charAt(i + 1) == '\\') {
                        i += 2;
                        break;
                    }
                    i++;
                }
                continue;
            }
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) || c == '\u2014') {
                i++;
                continue;
            }
            sb.append(c);
            i++;
        }
        return sb.toString();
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
