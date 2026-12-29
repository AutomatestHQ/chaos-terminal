/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Compact mTLS 1.3 PBR_LOOKDEV_AUDIT wire frame for ChaosTerminal (&lt;= 4,096 UTF-8 bytes, 0 SIGWINCH).
 * Reuses package-local O(n) ANSI/OSC/CSI/DCS/APC/PM/SOS stripping and emits Caliber v2.1
 * WCAG AA foreground/dot status hex tokens (0% legacy sapphire).
 */
public final class PbrLookdevTelemetryFrame {

    public static final String FRAME_TYPE = "PBR_LOOKDEV_AUDIT";
    public static final int MAX_WIRE_FRAME_BYTES = 4096;
    public static final int MAX_PRIMITIVES = 12;
    public static final int SIGWINCH_COUNT = 0;
    public static final String FROZEN_VERSION = "4.3.5";
    public static final int FROZEN_VERSION_CODE = 31;

    public static final String DEFAULT_SESSION_ID = "sess-lookdev-01";
    public static final String DEFAULT_HOST_ALIAS = "workstation-01";

    public static final String BADGE_PASS_DARK_HEX = "#22C55E";
    public static final String BADGE_PASS_LIGHT_HEX = "#15803D";
    public static final String BADGE_ADVISORY_DARK_HEX = "#F59E0B";
    public static final String BADGE_ADVISORY_LIGHT_HEX = "#B45309";
    public static final String BADGE_DEFECT_DARK_HEX = "#F87171";
    public static final String BADGE_DEFECT_LIGHT_HEX = "#C4162A";

    private static final int MAX_IDENTIFIER_BYTES = 128;
    private static final double MAX_SHADER_P99_MS = 999_999.99d;

    public enum Status {
        PASS(BADGE_PASS_DARK_HEX, BADGE_PASS_LIGHT_HEX),
        FALLBACK_AGX_ADVISORY(BADGE_ADVISORY_DARK_HEX, BADGE_ADVISORY_LIGHT_HEX),
        DEFECT_QUARANTINED(BADGE_DEFECT_DARK_HEX, BADGE_DEFECT_LIGHT_HEX);

        private final String darkBadgeHex;
        private final String lightBadgeHex;

        Status(String darkBadgeHex, String lightBadgeHex) {
            this.darkBadgeHex = darkBadgeHex;
            this.lightBadgeHex = lightBadgeHex;
        }

        public String badgeHex() {
            return lightBadgeHex;
        }

        public String badgeHex(boolean darkMode) {
            return darkMode ? darkBadgeHex : lightBadgeHex;
        }
    }

    public record TelemetryPayload(
            String sessionId,
            String hostAlias,
            String sceneId,
            int activePrimitives,
            Status status,
            String summary,
            String badgeHex,
            int sigwinchCount,
            boolean truncated,
            double shaderP99Ms
    ) {
        public TelemetryPayload {
            String cleanId = stripAnsiAndOsc52(Objects.requireNonNull(sessionId, "sessionId"));
            sessionId = cleanId;
            hostAlias = stripAnsiAndOsc52(Objects.requireNonNull(hostAlias, "hostAlias"));
            sceneId = stripAnsiAndOsc52(Objects.requireNonNull(sceneId, "sceneId"));
            Objects.requireNonNull(status, "status");
            summary = stripAnsiAndOsc52(Objects.requireNonNull(summary, "summary"));
            String normBadge = Objects.requireNonNull(badgeHex, "badgeHex").trim().toUpperCase(Locale.ROOT);
            if (!normBadge.equals(status.badgeHex(true)) && !normBadge.equals(status.badgeHex(false))) {
                throw new IllegalArgumentException("Badge hex " + badgeHex + " does not match status " + status);
            }
            if (sigwinchCount != SIGWINCH_COUNT) {
                throw new IllegalArgumentException("SIGWINCH count must be 0, got: " + sigwinchCount);
            }
            activePrimitives = Math.max(0, Math.min(MAX_PRIMITIVES, activePrimitives));
            badgeHex = normBadge;
            shaderP99Ms = normalizeMetric(shaderP99Ms);
        }
    }

    private PbrLookdevTelemetryFrame() {
    }

    /**
     * Strips ANSI CSI, OSC-52, DCS/SOS/PM/APC, C0/C1, bidi controls, and U+2028/U+2029 in O(n),
     * converting lone UTF-16 surrogates to U+FFFD.
     */
    public static String stripAnsiAndOsc52(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String stripped = OntologyRcaHypothesisHudInspector.stripAnsiAndControls(input);
        int len = stripped.length();
        StringBuilder out = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char c = stripped.charAt(i);
            if (c == '\r') {
                continue;
            }
            if (c == '\n' || c == '\t') {
                out.append(' ');
                continue;
            }
            if (isBidiOrLineSep(c)) {
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(stripped.charAt(i + 1))) {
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
        return out.toString().strip();
    }

    /**
     * Truncates a string to at most maxBytes of UTF-8 without splitting a Unicode code point,
     * replacing lone UTF-16 surrogates with U+FFFD.
     */
    public static String truncateUtf8CodepointSafe(String value, int maxBytes) {
        if (value == null || value.isEmpty() || maxBytes <= 0) {
            return "";
        }
        String safe = replaceLoneSurrogates(value);
        if (safe.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return safe;
        }
        int usedBytes = 0;
        int index = 0;
        int len = safe.length();
        while (index < len) {
            int cp = safe.codePointAt(index);
            int cpBytes = utf8ByteLength(cp);
            if (usedBytes + cpBytes > maxBytes) {
                break;
            }
            usedBytes += cpBytes;
            index += Character.charCount(cp);
        }
        return safe.substring(0, index);
    }

    /**
     * Builds a sanitized, bounded wire payload using light-mode Caliber v2.1 badge hexes.
     */
    public static TelemetryPayload buildPayload(
            String sessionId,
            String hostAlias,
            String sceneId,
            int activePrimitives,
            Status status,
            String rawSummary
    ) {
        return buildPayload(sessionId, hostAlias, sceneId, activePrimitives, status, rawSummary, 0.0d, false);
    }

    /**
     * Builds a sanitized, bounded wire payload with normalized shader p99 metric and polarity-aware badge.
     */
    public static TelemetryPayload buildPayload(
            String sessionId,
            String hostAlias,
            String sceneId,
            int activePrimitives,
            Status status,
            String rawSummary,
            double shaderP99Ms,
            boolean darkMode
    ) {
        Objects.requireNonNull(status, "status");
        String strippedSession = stripAnsiAndOsc52(sessionId);
        String strippedHost = stripAnsiAndOsc52(hostAlias);
        String strippedScene = stripAnsiAndOsc52(sceneId);
        String cleanSummary = stripAnsiAndOsc52(rawSummary);

        String baseSession = strippedSession.isEmpty() ? DEFAULT_SESSION_ID : strippedSession;
        String baseHost = strippedHost.isEmpty() ? DEFAULT_HOST_ALIAS : strippedHost;
        String cleanSession = truncateUtf8CodepointSafe(baseSession, MAX_IDENTIFIER_BYTES);
        String cleanHost = truncateUtf8CodepointSafe(baseHost, MAX_IDENTIFIER_BYTES);
        String cleanScene = truncateUtf8CodepointSafe(strippedScene, MAX_IDENTIFIER_BYTES);
        boolean idTruncated = cleanSession.length() != baseSession.length()
                || cleanHost.length() != baseHost.length()
                || cleanScene.length() != strippedScene.length();

        int clampedPrimitives = Math.max(0, Math.min(MAX_PRIMITIVES, activePrimitives));
        String badgeHex = status.badgeHex(darkMode);
        double safeP99 = normalizeMetric(shaderP99Ms);

        if (!idTruncated) {
            int overheadFalseBytes = encodeJson(
                    cleanSession, cleanHost, cleanScene, clampedPrimitives,
                    status, "", badgeHex, false, safeP99).getBytes(StandardCharsets.UTF_8).length;
            int remainingFalseBytes = MAX_WIRE_FRAME_BYTES - overheadFalseBytes;
            if (remainingFalseBytes >= 0 && fitsJsonUtf8Budget(cleanSummary, remainingFalseBytes)) {
                return new TelemetryPayload(
                        cleanSession, cleanHost, cleanScene, clampedPrimitives,
                        status, cleanSummary, badgeHex, SIGWINCH_COUNT, false, safeP99);
            }
        }

        String overheadJson = encodeJson(
                cleanSession, cleanHost, cleanScene, clampedPrimitives,
                status, "", badgeHex, true, safeP99);
        int remainingBytes = Math.max(0, MAX_WIRE_FRAME_BYTES - overheadJson.getBytes(StandardCharsets.UTF_8).length);
        String truncatedSummary = truncateToJsonUtf8Budget(cleanSummary, remainingBytes);
        return new TelemetryPayload(
                cleanSession, cleanHost, cleanScene, clampedPrimitives,
                status, truncatedSummary, badgeHex, SIGWINCH_COUNT, true, safeP99);
    }

    public static byte[] serializeWireFrame(TelemetryPayload payload) {
        Objects.requireNonNull(payload, "payload");
        String json = encodeJson(
                payload.sessionId(),
                payload.hostAlias(),
                payload.sceneId(),
                payload.activePrimitives(),
                payload.status(),
                payload.summary(),
                payload.badgeHex(),
                payload.truncated(),
                payload.shaderP99Ms()
        );
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_WIRE_FRAME_BYTES) {
            throw new IllegalArgumentException("Wire frame exceeds MAX_WIRE_FRAME_BYTES: " + bytes.length);
        }
        return bytes;
    }

    private static double normalizeMetric(double value) {
        if (!Double.isFinite(value) || value < 0.0d) {
            return -1.0d;
        }
        if (value == 0.0d) {
            return 0.0d;
        }
        return Math.min(value, MAX_SHADER_P99_MS);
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

    private static String replaceLoneSurrogates(String value) {
        int len = value.length();
        StringBuilder out = null;
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(value.charAt(i + 1))) {
                    if (out != null) {
                        out.append(c).append(value.charAt(i + 1));
                    }
                    i++;
                } else {
                    if (out == null) {
                        out = new StringBuilder(len);
                        out.append(value, 0, i);
                    }
                    out.append('\uFFFD');
                }
            } else if (Character.isLowSurrogate(c)) {
                if (out == null) {
                    out = new StringBuilder(len);
                    out.append(value, 0, i);
                }
                out.append('\uFFFD');
            } else if (out != null) {
                out.append(c);
            }
        }
        return out == null ? value : out.toString();
    }

    private static boolean fitsJsonUtf8Budget(String value, int maxEncodedBytes) {
        int usedBytes = 0;
        int index = 0;
        int len = value.length();
        while (index < len) {
            int cp = value.codePointAt(index);
            usedBytes += jsonEscapedUtf8Length(cp);
            if (usedBytes > maxEncodedBytes) {
                return false;
            }
            index += Character.charCount(cp);
        }
        return true;
    }

    private static String truncateToJsonUtf8Budget(String value, int maxEncodedBytes) {
        if (value.isEmpty() || maxEncodedBytes <= 0) {
            return "";
        }
        int usedBytes = 0;
        int index = 0;
        int len = value.length();
        while (index < len) {
            int cp = value.codePointAt(index);
            int cpBytes = jsonEscapedUtf8Length(cp);
            if (usedBytes + cpBytes > maxEncodedBytes) {
                break;
            }
            usedBytes += cpBytes;
            index += Character.charCount(cp);
        }
        return value.substring(0, index);
    }

    private static int jsonEscapedUtf8Length(int codePoint) {
        if (codePoint == '"' || codePoint == '\\' || codePoint == '\b'
                || codePoint == '\f' || codePoint == '\n' || codePoint == '\r' || codePoint == '\t') {
            return 2;
        }
        if (codePoint == '\u2028' || codePoint == '\u2029' || codePoint < 0x20
                || (codePoint >= 0x7F && codePoint <= 0x9F)) {
            return 6;
        }
        if (codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE) {
            return 6;
        }
        return utf8ByteLength(codePoint);
    }

    private static int utf8ByteLength(int codePoint) {
        if (codePoint <= 0x7F) {
            return 1;
        }
        if (codePoint <= 0x7FF) {
            return 2;
        }
        if (codePoint <= 0xFFFF) {
            return 3;
        }
        return 4;
    }

    private static String encodeJson(
            String sessionId,
            String hostAlias,
            String sceneId,
            int activePrimitives,
            Status status,
            String summary,
            String badgeHex,
            boolean truncated,
            double shaderP99Ms
    ) {
        return "{\"type\":\"" + FRAME_TYPE
                + "\",\"version\":\"" + FROZEN_VERSION
                + "\",\"versionCode\":" + FROZEN_VERSION_CODE
                + ",\"sessionId\":\"" + escapeJson(sessionId)
                + "\",\"host\":\"" + escapeJson(hostAlias)
                + "\",\"sceneId\":\"" + escapeJson(sceneId)
                + "\",\"primitives\":" + activePrimitives
                + ",\"status\":\"" + status.name()
                + "\",\"badge\":\"" + badgeHex
                + "\",\"shaderP99Ms\":" + String.format(Locale.ROOT, "%.2f", shaderP99Ms)
                + ",\"sigwinch\":" + SIGWINCH_COUNT
                + ",\"truncated\":" + truncated
                + ",\"summary\":\"" + escapeJson(summary) + "\"}";
    }

    private static String escapeJson(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        int len = s.length();
        StringBuilder sb = new StringBuilder(len + 8);
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\u2028' -> sb.append("\\u2028");
                case '\u2029' -> sb.append("\\u2029");
                default -> {
                    if (Character.isHighSurrogate(c)) {
                        if (i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1))) {
                            sb.append(c).append(s.charAt(++i));
                        } else {
                            sb.append("\\uFFFD");
                        }
                    } else if (Character.isLowSurrogate(c)) {
                        sb.append("\\uFFFD");
                    } else if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }
}
