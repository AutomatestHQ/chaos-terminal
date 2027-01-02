// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Pure JDK 17 PTY CLI grammar completion, SIGWINCH-free turn state classifier,
 * and Caliber v2.1 4-color JSON HUD strip builder (frozen versionCode=31).
 */
public final class MicroGenPtyGrammarAndTurnHudFrame {

    public static final int FROZEN_VERSION_CODE = 31;
    public static final long POST_SIGWINCH_GUARD_MS = 1_500L;
    public static final long SETTLE_TIMEOUT_MS = 6_000L;
    public static final long BEL_QUIESCENCE_MS = 600L;
    public static final int MAX_HUD_SNAPSHOT_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final List<String> CALIBER_4COLOR_KEYS = List.of("#4ADE32", "#F59E0B", "#C4162A", "#94A3B8");

    private MicroGenPtyGrammarAndTurnHudFrame() {
    }

    public static String completeCliFlag(String command, String prefix) {
        if (command == null || prefix == null) {
            return "";
        }
        if ("git".equals(command) && prefix.startsWith("--")) {
            return ("--s".equals(prefix) || "--st".equals(prefix)) ? "--stat" : "--short";
        }
        if ("pytest".equals(command) && prefix.startsWith("-")) {
            return "-q";
        }
        return "";
    }

    public static String classifyTurnState(
            long sinceSigwinchMs,
            long idleMs,
            boolean belSeen,
            long belIdleMs) {
        if (sinceSigwinchMs < 0 || idleMs < 0 || belIdleMs < 0) {
            throw new IllegalArgumentException("durations must be >= 0");
        }
        if (sinceSigwinchMs < POST_SIGWINCH_GUARD_MS) {
            return "GUARD_SIGWINCH";
        }
        if (belSeen && belIdleMs >= BEL_QUIESCENCE_MS) {
            return "TURN_DONE_BEL";
        }
        if (idleMs >= SETTLE_TIMEOUT_MS) {
            return "TURN_DONE_SETTLE";
        }
        return "ACTIVE";
    }

    public static String buildHudStrip(String state, String activeSession) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(activeSession, "activeSession");
        String cleanState = sanitize(state).trim();
        if (cleanState.isEmpty()) {
            throw new IllegalArgumentException("state must not be blank");
        }
        String cleanSession = sanitize(activeSession);
        int colorIdx = switch (cleanState) {
            case "TURN_DONE_BEL", "TURN_DONE_SETTLE" -> 0;
            case "GUARD_SIGWINCH" -> 1;
            case "ERROR" -> 2;
            default -> 3;
        };
        String json = "{\"versionCode\":" + FROZEN_VERSION_CODE
                + ",\"state\":\"" + escapeJson(cleanState)
                + "\",\"color\":\"" + CALIBER_4COLOR_KEYS.get(colorIdx)
                + "\",\"session\":\"" + escapeJson(cleanSession)
                + "\",\"sigwinchFree\":true}";
        int bytes = json.getBytes(StandardCharsets.UTF_8).length;
        if (bytes > Math.min(MAX_HUD_SNAPSHOT_BYTES, MAX_MTLS_FRAME_BYTES)) {
            throw new IllegalStateException("HUD snapshot exceeded byte cap: " + bytes);
        }
        return json;
    }

    public static boolean fitsMtlsFrame(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        return payload.length <= MAX_MTLS_FRAME_BYTES;
    }

    private static String sanitize(String input) {
        return TerminalHudTextSanitizer.sanitize(input);
    }

    private static String escapeJson(String input) {
        StringBuilder sb = new StringBuilder(input.length() + 8);
        int len = input.length();
        for (int i = 0; i < len; i++) {
            char c = input.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else if (Character.isHighSurrogate(c)) {
                        if (i + 1 < len && Character.isLowSurrogate(input.charAt(i + 1))) {
                            sb.append(c).append(input.charAt(++i));
                        } else {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        }
                    } else if (Character.isLowSurrogate(c)) {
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
