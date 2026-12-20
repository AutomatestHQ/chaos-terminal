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
    public static final int MAX_OPUS_CHUNK_BYTES = 4_096;
    public static final int MAX_JSON_CHARS = 8_192;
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
        String status = StrictJson.optString(map, "status");
        return new Frame(type, sessionId, seq == null ? 0L : seq.longValue(), opus, status);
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
                && !TYPE_STATUS.equals(normalized)) {
            throw new IllegalArgumentException("unsupported voice frame type");
        }
        return normalized;
    }
}
