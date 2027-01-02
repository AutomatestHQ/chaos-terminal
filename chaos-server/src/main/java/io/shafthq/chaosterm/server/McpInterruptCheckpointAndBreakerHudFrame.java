// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Pure JDK 17 HUD frame formatter, UTF-8 safe 256 KiB payload truncator, process-group
 * reaper registry, and session auth cache for MCP interrupt/checkpoint/breaker telemetry.
 */
public final class McpInterruptCheckpointAndBreakerHudFrame {

    public static final int MAX_PRETTY_PRINT_BYTES = 262_144;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 20;
    public static final int MAX_COLUMNS = 240;

    public static final String CALIBER_BG_DARK = "#0F172A";
    public static final String CALIBER_VOXEL_DARK = "#3C8527";
    public static final String CALIBER_VOXEL_LIGHT = "#4ADE32";
    public static final String CALIBER_ALERT_RED = "#C4162A";
    public static final String CALIBER_SIGNAL_CYAN = "#61D4FF";

    private static final String TRUNCATION_SUFFIX = "...[TRUNCATED_256KIB]";
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)"
                    + "|\u001B[ -/]*[0-~]");

    private final Set<Long> trackedProcessGroups = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<String, String> authCache = new ConcurrentHashMap<>();

    public McpInterruptCheckpointAndBreakerHudFrame() {
    }

    public static String renderHudStrip(
            int columns,
            String threadId,
            String stepId,
            String interruptId,
            String durabilityMode,
            String breakerState,
            int pooledSessions) {
        if (pooledSessions < 0) {
            throw new IllegalArgumentException("pooledSessions must be >= 0");
        }
        int safeCols = Math.max(MIN_COLUMNS, Math.min(MAX_COLUMNS, columns));
        String formatted = String.format(
                Locale.ROOT,
                "AMX[%s|%s|int=%s|dur=%s|cb=%s|pool=%d]",
                sanitizeField(threadId),
                sanitizeField(stepId),
                sanitizeField(interruptId),
                sanitizeField(durabilityMode),
                sanitizeField(breakerState),
                pooledSessions);
        String result;
        if (formatted.length() > safeCols) {
            int target = Math.max(0, safeCols - 3);
            result = trimTrailingBoundary(formatted.substring(0, target)) + "...";
        } else {
            result = trimTrailingBoundary(formatted);
        }
        int byteLen = result.getBytes(StandardCharsets.UTF_8).length;
        if (byteLen > MAX_HUD_BYTES || byteLen > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + byteLen);
        }
        return result;
    }

    public static String truncatePayload(String payload) {
        if (payload == null) {
            return "";
        }
        if (payload.getBytes(StandardCharsets.UTF_8).length <= MAX_PRETTY_PRINT_BYTES) {
            return payload;
        }
        int suffixBytes = TRUNCATION_SUFFIX.getBytes(StandardCharsets.UTF_8).length;
        int budget = MAX_PRETTY_PRINT_BYTES - suffixBytes;
        int used = 0;
        int endIdx = 0;
        int len = payload.length();
        while (endIdx < len) {
            int cp = payload.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > budget) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingBoundary(payload.substring(0, endIdx)) + TRUNCATION_SUFFIX;
    }

    public void registerProcessGroup(long pgid) {
        if (pgid <= 0) {
            throw new IllegalArgumentException("pgid must be positive");
        }
        trackedProcessGroups.add(pgid);
    }

    public int reapAllProcessGroups() {
        int reaped = 0;
        Iterator<Long> it = trackedProcessGroups.iterator();
        while (it.hasNext()) {
            Long pgid = it.next();
            if (trackedProcessGroups.remove(pgid)) {
                reaped++;
            }
        }
        return reaped;
    }

    public int activeProcessGroupCount() {
        return trackedProcessGroups.size();
    }

    public void cacheSessionAuth(String sessionId, String tokenHash) {
        if (sessionId == null || sessionId.isBlank()) {
            throw new IllegalArgumentException("sessionId must not be blank");
        }
        if (tokenHash == null || tokenHash.isBlank()) {
            throw new IllegalArgumentException("tokenHash must not be blank");
        }
        authCache.put(sessionId, tokenHash);
    }

    public void revokeSession(String sessionId) {
        if (sessionId != null) {
            authCache.remove(sessionId);
        }
    }

    public boolean isSessionAuthorized(String sessionId) {
        return sessionId != null && !sessionId.isBlank() && authCache.containsKey(sessionId);
    }

    private static String sanitizeField(String raw) {
        if (raw == null) {
            return "-";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c == '\r' || c == '\n') {
                sb.append(' ');
                continue;
            }
            if (isUnsafeOrDingbat(c)) {
                continue;
            }
            sb.append(c);
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? "-" : cleaned;
    }

    private static String trimTrailingBoundary(String text) {
        int end = text.length();
        while (end > 0) {
            char tail = text.charAt(end - 1);
            if (Character.isHighSurrogate(tail) || tail == '\u200D') {
                end--;
            } else {
                break;
            }
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeOrDingbat(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || c == '\u061C'
                || c == '\u200B'
                || c == '\u200C'
                || c == '\u200E'
                || c == '\u200F'
                || (c >= '\u2028' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\uFEFF'
                || c == '\u2728'
                || c == '\u2726'
                || c == '\u2727'
                || c == '\u2B50'
                || c == '\u2705'
                || c == '\u274C'
                || c == '\u26A0';
    }
}
