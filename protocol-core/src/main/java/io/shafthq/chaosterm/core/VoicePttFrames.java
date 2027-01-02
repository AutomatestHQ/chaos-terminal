package io.shafthq.chaosterm.core;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Framed mTLS voice PTT codecs. Idle sessions emit zero audio frames; chunks are size-capped and
 * fail closed on malformed payloads.
 */
public final class VoicePttFrames {

    public static final String TYPE_START = "VOICE_PTT_START";
    public static final String TYPE_CHUNK = "VOICE_PCM_OPUS_CHUNK";
    public static final String TYPE_END = "VOICE_PTT_END";
    public static final String TYPE_BARGE_IN = "VOICE_BARGE_IN_ABORT";
    public static final String TYPE_STATUS = "CC_SESSION_STATUS_DELTA";
    public static final String TYPE_TRANSCRIPT_PREVIEW = "VOICE_TRANSCRIPT_PREVIEW";
    public static final int MAX_OPUS_CHUNK_BYTES = 4_096;
    public static final int MAX_JSON_CHARS = 8_192;
    public static final int MAX_TRANSCRIPT_CHARS = 2_048;
    public static final int SAMPLE_RATE_HZ = 16_000;

    public record Frame(String type, String sessionId, long seq, byte[] opus, String statusText) {}

    private VoicePttFrames() {}

    public static String encode(Frame frame) {
        Objects.requireNonNull(frame, "frame");
        String type = requireType(frame.type());
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("type", type);
        if (frame.sessionId() != null && !frame.sessionId().trim().isEmpty()) {
            map.put("sessionId", frame.sessionId().trim());
        }
        map.put("seq", Long.valueOf(frame.seq()));
        if (TYPE_CHUNK.equals(type)) {
            byte[] opus = frame.opus() == null ? new byte[0] : frame.opus();
            if (opus.length == 0 || opus.length > MAX_OPUS_CHUNK_BYTES) {
                throw new IllegalArgumentException("opus chunk size out of bounds");
            }
            map.put("opusHex", AguiSignatureVerifier.bytesToHex(opus));
        }
        if (TYPE_STATUS.equals(type) && frame.statusText() != null) {
            map.put("status", SensitiveTokenRedactor.redact(frame.statusText()));
        }
        if (TYPE_TRANSCRIPT_PREVIEW.equals(type)) {
            map.put("transcript", sanitizeStagedTranscript(frame.statusText()));
        }
        String json = AguiCanonicalJson.canonicalize(map);
        if (json.length() > MAX_JSON_CHARS) {
            throw new IllegalArgumentException("voice frame exceeds JSON cap");
        }
        return json;
    }

    public static Frame decode(String json) {
        String bounded = AguiCanonicalJson.requireBounded(json, MAX_JSON_CHARS);
        Map<String, Object> map = StrictJson.parseObjectRejectingDuplicateKeys(
                bounded, MAX_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
        String type = requireType(StrictJson.reqString(map, "type"));
        String sessionId = StrictJson.optString(map, "sessionId");
        Long seq = StrictJson.optLong(map, "seq");
        byte[] opus = new byte[0];
        if (TYPE_CHUNK.equals(type)) {
            String hex = StrictJson.reqString(map, "opusHex");
            opus = AguiSignatureVerifier.hexToBytes(hex);
            if (opus.length == 0 || opus.length > MAX_OPUS_CHUNK_BYTES) {
                throw new IllegalArgumentException("opus chunk size out of bounds");
            }
        }
        String status = TYPE_TRANSCRIPT_PREVIEW.equals(type)
                ? sanitizeStagedTranscript(StrictJson.optString(map, "transcript"))
                : StrictJson.optString(map, "status");
        return new Frame(type, sessionId, seq == null ? 0L : seq.longValue(), opus, status);
    }

    /**
     * Stages a voice transcript for mobile composer preview with zero raw CR/LF, ANSI/C1 escapes,
     * or Bidi overrides. Controls are stripped BEFORE secret redaction so split/control-injected
     * credentials cannot evade {@link SensitiveTokenRedactor}.
     */
    public static String sanitizeStagedTranscript(String rawTranscript) {
        if (rawTranscript == null || rawTranscript.isEmpty()) {
            return "";
        }
        String stripped = stripControlsAndNormalizeWhitespace(rawTranscript);
        if (stripped.isEmpty()) {
            return "";
        }
        String redacted = SensitiveTokenRedactor.redact(stripped);
        String finalClean = stripControlsAndNormalizeWhitespace(redacted);
        return clampSurrogateSafe(finalClean, MAX_TRANSCRIPT_CHARS);
    }

    private static String stripControlsAndNormalizeWhitespace(String raw) {
        int len = raw.length();
        StringBuilder out = new StringBuilder(Math.min(len, MAX_TRANSCRIPT_CHARS * 2));
        boolean pendingSpace = false;
        int i = 0;
        while (i < len) {
            char c = raw.charAt(i);
            // 7-bit ESC sequences (CSI, OSC, or 2-char ESC)
            if (c == 0x1B) {
                i = skipEscSequence(raw, i);
                continue;
            }
            // 8-bit CSI (U+009B)
            if (c == 0x9B) {
                i = skipCsiParameters(raw, i + 1);
                continue;
            }
            // 8-bit OSC (U+009D ... BEL / ST)
            if (c == 0x9D) {
                i = skipStringSequence(raw, i + 1, true);
                continue;
            }
            // 8-bit DCS/SOS/PM/APC (U+0090, U+0098, U+009E, U+009F ... ST only)
            if (c == 0x90 || c == 0x98 || c == 0x9E || c == 0x9F) {
                i = skipStringSequence(raw, i + 1, false);
                continue;
            }
            // Line breaks & horizontal whitespace -> single space
            if (c == '\r' || c == '\n' || c == '\t' || c == ' '
                    || c == '\u0085' || c == '\u2028' || c == '\u2029') {
                if (out.length() > 0) {
                    pendingSpace = true;
                }
                i++;
                continue;
            }
            // Remaining C0, DEL, C1, Bidi, and invisible Cf format controls dropped without inserting space
            if (isUnsafeControlOrInvisible(c)) {
                i++;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(raw.charAt(i + 1))) {
                    char low = raw.charAt(i + 1);
                    int cp = Character.toCodePoint(c, low);
                    if ((cp < 0xE0000 || cp > 0xE007F) && Character.getType(cp) != Character.FORMAT) {
                        if (pendingSpace) {
                            out.append(' ');
                            pendingSpace = false;
                        }
                        out.append(c).append(low);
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
            if (pendingSpace) {
                out.append(' ');
                pendingSpace = false;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static int skipEscSequence(String s, int escIdx) {
        int len = s.length();
        int next = escIdx + 1;
        if (next >= len) {
            return len;
        }
        char lead = s.charAt(next);
        if (lead == '[') {
            return skipCsiParameters(s, next + 1);
        }
        if (lead == ']') {
            return skipStringSequence(s, next + 1, true);
        }
        if (lead == 'P' || lead == 'X' || lead == '^' || lead == '_') {
            return skipStringSequence(s, next + 1, false);
        }
        return skipEscFinal(s, next);
    }

    private static int skipCsiParameters(String s, int start) {
        int len = s.length();
        int i = start;
        while (i < len) {
            char c = s.charAt(i);
            if (c == 0x18 || c == 0x1A) {
                return i + 1;
            }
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

    private static int skipStringSequence(String s, int start, boolean allowBel) {
        int len = s.length();
        int i = start;
        while (i < len) {
            char c = s.charAt(i);
            if (allowBel && c == 0x07) {
                return i + 1;
            }
            if (c == 0x9C || c == 0x18 || c == 0x1A) {
                return i + 1;
            }
            if (c == 0x1B) {
                return (i + 1 < len && s.charAt(i + 1) == '\\') ? i + 2 : i;
            }
            if (c == 0x90 || c == 0x98 || c == 0x9B
                    || c == 0x9D || c == 0x9E || c == 0x9F) {
                return i;
            }
            if (c == '\r' || c == '\n') {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int skipEscFinal(String s, int start) {
        int len = s.length();
        int i = start;
        while (i < len) {
            char c = s.charAt(i);
            if (c == 0x18 || c == 0x1A) {
                return i + 1;
            }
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

    private static boolean isUnsafeControlOrInvisible(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || c == '\u00AD'
                || c == '\u061C'
                || c == '\u180E'
                || (c >= '\u200B' && c <= '\u200F')
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2060' && c <= '\u206F')
                || c == '\uFEFF'
                || Character.getType(c) == Character.FORMAT;
    }

    private static String clampSurrogateSafe(String s, int maxChars) {
        if (s.length() <= maxChars) {
            return s;
        }
        int end = maxChars;
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end);
    }

    public static int idleAudioFramesEmitted(boolean pttPressed, int attemptedChunks) {
        if (!pttPressed) {
            return 0;
        }
        return Math.max(0, attemptedChunks);
    }

    private static String requireType(String type) {
        if (type == null) {
            throw new IllegalArgumentException("voice frame type is required");
        }
        String normalized = type.trim().toUpperCase(Locale.ROOT);
        if (!TYPE_START.equals(normalized)
                && !TYPE_CHUNK.equals(normalized)
                && !TYPE_END.equals(normalized)
                && !TYPE_BARGE_IN.equals(normalized)
                && !TYPE_STATUS.equals(normalized)
                && !TYPE_TRANSCRIPT_PREVIEW.equals(normalized)) {
            throw new IllegalArgumentException("unsupported voice frame type");
        }
        return normalized;
    }
}
