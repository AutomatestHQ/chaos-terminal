// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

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

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)"
                    + "|\u001B[ -/]*[0-~]");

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
        if (input.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(input).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (!isUnsafeControlOrBidi(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String escapeJson(String input) {
        StringBuilder sb = new StringBuilder(input.length() + 8);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean isUnsafeControlOrBidi(char c) {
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
                || c == '\uFEFF';
    }
}
