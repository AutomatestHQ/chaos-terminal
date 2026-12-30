package io.shafthq.chaosterm.server;

import java.util.Locale;

/**
 * Compact SIGWINCH-safe HUD line formatter for hybrid MoE inference telemetry.
 * Caliber v2.1 palette: #0F172A, #3C8527, #4ADE32.
 */
public final class StrataInferenceTelemetryHudFrame {

    public static final String CALIBER_BG_HEX = "#0F172A";
    public static final String CALIBER_GREEN_HEX = "#3C8527";
    public static final String CALIBER_ACCENT_HEX = "#4ADE32";
    public static final int WORKSTATION_VRAM_CAP_MIB = 4740;

    public record TelemetrySnapshot(
            String nodeLabel,
            double decodeTokPerSec,
            int vramUsedMib,
            double expertHitRatePct,
            double mtpAcceptRatio,
            double earlyoomMarginGib) {
        public TelemetrySnapshot {
            if (vramUsedMib < 0) {
                throw new IllegalArgumentException("vramUsedMib must be non-negative: " + vramUsedMib);
            }
            if (!Double.isFinite(decodeTokPerSec)
                    || !Double.isFinite(expertHitRatePct)
                    || !Double.isFinite(mtpAcceptRatio)
                    || !Double.isFinite(earlyoomMarginGib)) {
                throw new IllegalArgumentException("Telemetry numeric metrics must be finite");
            }
        }
    }

    private StrataInferenceTelemetryHudFrame() {}

    public static String renderHudLine(TelemetrySnapshot s, int maxColumns) {
        int capCols = Math.max(24, maxColumns);
        String line = String.format(
                Locale.ROOT,
                "[%s] %.1f tok/s | VRAM %d/%d MiB | Hit %.1f%% | MTP %.2f | RAM+%.1fG",
                sanitizeNode(s.nodeLabel()),
                s.decodeTokPerSec(),
                s.vramUsedMib(),
                WORKSTATION_VRAM_CAP_MIB,
                s.expertHitRatePct(),
                s.mtpAcceptRatio(),
                s.earlyoomMarginGib());
        if (line.length() <= capCols) {
            return line;
        }
        String compact = String.format(
                Locale.ROOT,
                "[%s] %.1ft/s %d/%dM %.0f%%",
                sanitizeNode(s.nodeLabel()),
                s.decodeTokPerSec(),
                s.vramUsedMib(),
                WORKSTATION_VRAM_CAP_MIB,
                s.expertHitRatePct());
        return compact.length() <= capCols ? compact : compact.substring(0, capCols);
    }

    public static String statusHexColor(TelemetrySnapshot s) {
        if (s.vramUsedMib() >= 0 && s.vramUsedMib() <= WORKSTATION_VRAM_CAP_MIB && s.earlyoomMarginGib() >= 4.0) {
            return CALIBER_ACCENT_HEX;
        }
        return CALIBER_GREEN_HEX;
    }

    private static String sanitizeNode(String raw) {
        if (raw == null || raw.isBlank()) {
            return "WORKSTATION-STRATA";
        }
        String trimmed = raw.trim().toUpperCase(Locale.ROOT);
        if (trimmed.contains("MOBILE")) {
            return "MOBILE-QWEN4B";
        }
        return "WORKSTATION-STRATA";
    }
}
