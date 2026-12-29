package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

/**
 * Compact mobile mTLS 1.3 telemetry HUD frame (aaa-sla-hud/v1).
 * Reuses package-local O(n) ANSI/OSC/CSI/DCS/APC/PM/SOS sanitizer.
 * Caliber v2.1 Dark/Light foreground/dot status badges (0% legacy sapphire, 0 SIGWINCH).
 */
public final class AaaSubsystemSlaHudFrame {
    public static final String SCHEMA = "aaa-sla-hud/v1";
    public static final int MAX_UTF8_BYTES = 4096;
    private static final Set<String> ALLOWED_STATUSES = Set.of("OK", "WARN", "ERROR", "FAIL");

    private AaaSubsystemSlaHudFrame() {
    }

    public static String sanitizeTerminalControl(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String stripped = OntologyRcaHypothesisHudInspector.stripAnsiAndControls(raw);
        StringBuilder out = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c == '\r') {
                continue;
            }
            if (c == '\n') {
                out.append(' ');
                continue;
            }
            if (isBidiOrLineSep(c) || c < 0x20 || (c >= 0x7F && c <= 0x9F)) {
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < stripped.length() && Character.isLowSurrogate(stripped.charAt(i + 1))) {
                    out.append(c).append(stripped.charAt(i + 1));
                    i++;
                } else {
                    out.append('\uFFFD');
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static boolean isBidiOrLineSep(char c) {
        return (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C'
                || c == '\u2028'
                || c == '\u2029';
    }

    public static String formatFrame(
            String subsystem,
            double p99Ms,
            String status,
            boolean darkMode) {
        String cleanSub = sanitizeTerminalControl(subsystem);
        String candidateStatus = sanitizeTerminalControl(status).trim().toUpperCase(Locale.ROOT);
        String cleanStatus = ALLOWED_STATUSES.contains(candidateStatus) ? candidateStatus : "ERROR";
        // Foreground/dot status colors matching ThemePalette (WCAG AA >= 4.5:1 on surface; not fill behind white).
        String badgeHex;
        if ("OK".equals(cleanStatus)) {
            badgeHex = darkMode ? "#22C55E" : "#15803D";
        } else if ("WARN".equals(cleanStatus)) {
            badgeHex = darkMode ? "#F59E0B" : "#B45309";
        } else {
            badgeHex = darkMode ? "#F87171" : "#C4162A";
        }
        double safeP99;
        if (!Double.isFinite(p99Ms) || p99Ms < 0.0d) {
            safeP99 = -1.0d;
        } else if (p99Ms == 0.0d) {
            safeP99 = 0.0d; // normalize -0.0d
        } else {
            safeP99 = p99Ms;
        }
        String json = String.format(
                Locale.ROOT,
                "{\"schema\":\"%s\",\"subsystem\":\"%s\",\"p99_ms\":%.2f,\"status\":\"%s\",\"badge\":\"%s\",\"sigwinch\":0}",
                SCHEMA,
                escapeJson(cleanSub),
                safeP99,
                escapeJson(cleanStatus),
                badgeHex);
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_UTF8_BYTES) {
            throw new IllegalArgumentException("aaa-sla-hud/v1 frame exceeds 4096 UTF-8 bytes");
        }
        return json;
    }

    private static String escapeJson(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\':
                    sb.append("\\\\");
                    break;
                case '"':
                    sb.append("\\\"");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                case '\u2028':
                    sb.append("\\u2028");
                    break;
                case '\u2029':
                    sb.append("\\u2029");
                    break;
                default:
                    if (Character.isHighSurrogate(c)) {
                        if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                            sb.append(c).append(s.charAt(i + 1));
                            i++;
                        } else {
                            sb.append("\\uFFFD");
                        }
                    } else if (Character.isLowSurrogate(c)) {
                        sb.append("\\uFFFD");
                    } else if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
