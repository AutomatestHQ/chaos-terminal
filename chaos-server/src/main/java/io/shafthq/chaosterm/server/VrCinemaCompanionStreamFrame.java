package io.shafthq.chaosterm.server;

import java.util.Objects;

/**
 * Immutable telemetry and session handoff frame for ChaosTerminal <-> Chaos VR Cinema Mode.
 * Enforces Caliber v2.1 Voxel Emerald tokens (#0F172A, #3C8527, #4ADE32) and 90Hz/60Hz frame budgets.
 */
public final class VrCinemaCompanionStreamFrame {

    public static final String ACCENT_VOXEL_EMERALD_HEX = "#3C8527";
    public static final String ACCENT_LUMINOUS_VOXEL_HEX = "#4ADE32";
    public static final String SURFACE_DARK_SLATE_HEX = "#0F172A";
    public static final int MAX_HOST_VRAM_MIB = 4740;

    private final String sessionId;
    private final String mediaDisplayName;
    private final String stereoBadge;
    private final String surroundBadge;
    private final int targetRefreshHz;
    private final double frameTimeMs;
    private final int vramUsedMib;
    private final boolean directCinemaLocked;

    public VrCinemaCompanionStreamFrame(
            String sessionId,
            String mediaDisplayName,
            String stereoBadge,
            String surroundBadge,
            int targetRefreshHz,
            double frameTimeMs,
            int vramUsedMib,
            boolean directCinemaLocked
    ) {
        this.sessionId = requireNonBlank(sessionId, "sessionId");
        this.mediaDisplayName = requireNonBlank(mediaDisplayName, "mediaDisplayName");
        this.stereoBadge = requireNonBlank(stereoBadge, "stereoBadge");
        this.surroundBadge = requireNonBlank(surroundBadge, "surroundBadge");
        if (targetRefreshHz != 60 && targetRefreshHz != 90) {
            throw new IllegalArgumentException("targetRefreshHz must be 60 or 90");
        }
        if (frameTimeMs <= 0.0 || Double.isNaN(frameTimeMs) || Double.isInfinite(frameTimeMs)) {
            throw new IllegalArgumentException("frameTimeMs must be finite positive");
        }
        if (vramUsedMib < 0 || vramUsedMib > MAX_HOST_VRAM_MIB) {
            throw new IllegalArgumentException("vramUsedMib exceeds 4740 MiB cap");
        }
        this.targetRefreshHz = targetRefreshHz;
        this.frameTimeMs = frameTimeMs;
        this.vramUsedMib = vramUsedMib;
        this.directCinemaLocked = directCinemaLocked;
    }

    private static String requireNonBlank(String val, String field) {
        Objects.requireNonNull(val, field);
        String cleaned = stripAnsiAndOsc52(val).trim();
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException(field + " cannot be blank");
        }
        return cleaned;
    }

    /**
     * Linear O(n) stripper for ANSI CSI/OSC-52 sequences, 8-bit C1 controls
     * (including C1 CSI 0x9B and C1 OSC 0x9D), unknown 2-byte ESC sequences,
     * DEL, C0 controls, and U+2014 em-dashes.
     */
    public static String stripAnsiAndOsc52(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length());
        int i = 0;
        int n = input.length();
        while (i < n) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= n) {
                    i++;
                    continue;
                }
                char next = input.charAt(i + 1);
                if (next == ']') {
                    i += 2;
                    while (i < n) {
                        char oc = input.charAt(i++);
                        if (oc == '\u0007' || oc == '\u009C') {
                            break;
                        }
                        if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                            i++;
                            break;
                        }
                    }
                    continue;
                }
                if (next == '[') {
                    i += 2;
                    while (i < n) {
                        char cc = input.charAt(i++);
                        if (cc >= 0x40 && cc <= 0x7E) {
                            break;
                        }
                    }
                    continue;
                }
                i += 2;
                continue;
            }
            if (c == '\u009B') {
                i++;
                while (i < n) {
                    char cc = input.charAt(i++);
                    if (cc >= 0x40 && cc <= 0x7E) {
                        break;
                    }
                }
                continue;
            }
            if (c == '\u009D') {
                i++;
                while (i < n) {
                    char oc = input.charAt(i++);
                    if (oc == '\u0007' || oc == '\u009C') {
                        break;
                    }
                    if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                        i++;
                        break;
                    }
                }
                continue;
            }
            if (c >= 0x20 && c != 0x7F && (c < 0x80 || c > 0x9F) && c != '\u2014') {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    public boolean isRealtimeBudgetHealthy() {
        double budgetMs = (targetRefreshHz == 90) ? 11.11 : 16.67;
        return directCinemaLocked && frameTimeMs <= budgetMs && vramUsedMib <= MAX_HOST_VRAM_MIB;
    }

    public String formatCompactHudLine() {
        String state = isRealtimeBudgetHealthy() ? "REALTIME-OK" : "DEGRADED";
        return String.format(
                java.util.Locale.ROOT,
                "[%s] %s | %s | %s | %dHz (%.2fms) | VRAM %d/%d MiB",
                state,
                mediaDisplayName,
                stereoBadge,
                surroundBadge,
                targetRefreshHz,
                frameTimeMs,
                vramUsedMib,
                MAX_HOST_VRAM_MIB
        );
    }

    public String getSessionId() {
        return sessionId;
    }
}
