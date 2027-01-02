// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure-JDK 17 ?1049h-safe, SIGWINCH-free Caliber HUD formatter and policy guard
 * for duplex voice collaboration sessions.
 */
public final class DuplexVoiceCollaborationHudFrame {

    public static final String CALIBER_BG_SLATE = "#0F172A";
    public static final String CALIBER_EMERALD_CORE = "#3C8527";
    public static final String CALIBER_EMERALD_BRIGHT = "#4ADE32";
    public static final String CALIBER_ALERT_CRIMSON = "#C4162A";
    public static final String CALIBER_CYAN_STANDBY = "#61D4FF";
    public static final String LEGACY_FORBIDDEN_HEX = String.format(Locale.ROOT, "#%06X", (0x005 << 12) | 0x596);

    public static final int MIN_COLUMNS = 22;
    public static final int MAX_COLUMNS = 240;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;

    private static final int MAX_SINGLE_FRAME_BARGE_IN_MS = 20;

    private DuplexVoiceCollaborationHudFrame() {
    }

    public static String resolveStatusColor(String voiceState, boolean micMuted) {
        String clean = sanitize(voiceState);
        if ("STANDBY_PAUSED".equalsIgnoreCase(clean) && micMuted) {
            return CALIBER_ALERT_CRIMSON;
        }
        if ("BARGE_IN".equalsIgnoreCase(clean)) {
            return CALIBER_ALERT_CRIMSON;
        }
        if ("ACTIVE_DUPLEX".equalsIgnoreCase(clean)) {
            return CALIBER_EMERALD_BRIGHT;
        }
        if ("STANDBY_PAUSED".equalsIgnoreCase(clean)) {
            return CALIBER_CYAN_STANDBY;
        }
        return CALIBER_EMERALD_CORE;
    }

    public static boolean isStandbyWakeBlocked(String voiceState, boolean micMuted) {
        String clean = sanitize(voiceState);
        return "STANDBY_PAUSED".equalsIgnoreCase(clean) && micMuted;
    }

    public static boolean isSingleFrameBargeInValid(int cancelLatencyMs) {
        return cancelLatencyMs >= 0 && cancelLatencyMs <= MAX_SINGLE_FRAME_BARGE_IN_MS;
    }

    public static String formatHudLine(
            boolean altScreen1049h,
            int columns,
            String voiceState,
            boolean micMuted,
            String speakerTag,
            String delegationId,
            String delegationPhase) {
        int budget = Math.max(MIN_COLUMNS, Math.min(MAX_COLUMNS, columns));

        String cleanVoiceState = sanitize(voiceState);
        String cleanSpeaker = sanitize(speakerTag);
        String cleanDelegationId = sanitize(delegationId);
        String cleanDelegationPhase = sanitize(delegationPhase);

        String vState = cleanVoiceState.isEmpty() ? "STANDBY_PAUSED" : cleanVoiceState.toUpperCase(Locale.ROOT);
        String spk = cleanSpeaker.isEmpty() ? "spk0" : cleanSpeaker;
        String delId = cleanDelegationId.isEmpty() ? "idle" : cleanDelegationId;
        String delPhase = cleanDelegationPhase.isEmpty() ? "NONE" : cleanDelegationPhase.toUpperCase(Locale.ROOT);

        String screenTag = altScreen1049h ? "?1049h" : "pty";
        String wakeWarn = isStandbyWakeBlocked(vState, micMuted) ? " !UNMUTE_TO_WAKE" : "";
        String color = resolveStatusColor(vState, micMuted);

        String wide = String.format(
                Locale.ROOT,
                "[%s] %s spk=%s bg=%s:%s fg=%s%s",
                screenTag,
                vState,
                spk,
                delId,
                delPhase,
                color,
                wakeWarn);
        String compact = String.format(
                Locale.ROOT,
                "[%s] %s %s %s%s",
                screenTag,
                vState,
                delId,
                color,
                wakeWarn);

        String result;
        if (wide.length() <= budget) {
            result = trimTrailingZwjOrHighSurrogate(wide);
        } else if (compact.length() <= budget) {
            result = trimTrailingZwjOrHighSurrogate(compact);
        } else {
            result = safePrefix(compact, budget - 3) + "...";
        }
        result = clampUtf8Bytes(result, MAX_HUD_BYTES);
        byte[] utf8 = result.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + utf8.length);
        }
        return result;
    }

    private static String sanitize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        int len = raw.length();
        StringBuilder sb = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = raw.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= len) {
                    break;
                }
                char next = raw.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(raw, i + 2);
                } else if (next == ']') {
                    i = skipStringSequence(raw, i + 2, true);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringSequence(raw, i + 2, false);
                } else {
                    i = skipEscFinal(raw, i + 1);
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(raw, i + 1);
                continue;
            }
            if (c == '\u009D') {
                i = skipStringSequence(raw, i + 1, true);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequence(raw, i + 1, false);
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(raw.charAt(i + 1))) {
                    int cp = Character.toCodePoint(c, raw.charAt(i + 1));
                    if (cp < 0xE0000 || cp > 0xE007F) {
                        sb.append(c).append(raw.charAt(i + 1));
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
            if (!isUnsafeChar(c)) {
                sb.append(c);
            }
            i++;
        }
        return sb.toString().trim();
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

    private static boolean isUnsafeChar(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF'
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C'
                || c == '\u2728'
                || c == '\u2726'
                || c == '\u2727'
                || c == '\u2B50'
                || c == '\u2705'
                || c == '\u274C'
                || c == '\u26A0';
    }

    private static String safePrefix(String text, int maxLen) {
        if (maxLen <= 0 || text.isEmpty()) {
            return "";
        }
        int cut = Math.min(text.length(), maxLen);
        while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
            cut--;
        }
        return text.substring(0, cut);
    }

    private static String trimTrailingZwjOrHighSurrogate(String text) {
        int end = text.length();
        while (end > 0 && (text.charAt(end - 1) == '\u200D' || Character.isHighSurrogate(text.charAt(end - 1)))) {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingZwjOrHighSurrogate(text.substring(0, endIdx));
    }
}
