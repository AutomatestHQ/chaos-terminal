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
        if (input.isEmpty()) {
            return "";
        }
        int len = input.length();
        StringBuilder sb = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= len) {
                    break;
                }
                char next = input.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(input, i + 2);
                } else if (next == ']') {
                    i = skipStringSequence(input, i + 2, true);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringSequence(input, i + 2, false);
                } else {
                    i = skipEscFinal(input, i + 1);
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(input, i + 1);
                continue;
            }
            if (c == '\u009D') {
                i = skipStringSequence(input, i + 1, true);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequence(input, i + 1, false);
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(input.charAt(i + 1))) {
                    int cp = Character.toCodePoint(c, input.charAt(i + 1));
                    if (cp < 0xE0000 || cp > 0xE007F) {
                        sb.append(c).append(input.charAt(i + 1));
                    }
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                i++;
                continue;
            }
            if (!isUnsafeControlOrBidi(c)) {
                sb.append(c);
            }
            i++;
        }
        return sb.toString();
    }

    private static int skipCsi(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c >= 0x40 && c <= 0x7E) {
                return i + 1;
            }
            if (c < 0x20 || c > 0x3F) {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int skipStringSequence(String s, int i, boolean allowBel) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (allowBel && c == '\u0007') {
                return i + 1;
            }
            if (c == '\u009C') {
                return i + 1;
            }
            if (c == '\u001B' && i + 1 < len && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return len;
    }

    private static int skipEscFinal(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c >= 0x20 && c <= 0x2F) {
                i++;
                continue;
            }
            if (c >= 0x30 && c <= 0x7E) {
                return i + 1;
            }
            return i;
        }
        return len;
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
