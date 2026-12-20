package io.shafthq.chaosterm.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Out-of-band emergency STOP frames. Control-lane {@code CC_EMERGENCY_STOP} bypasses PTY stdout
 * backpressure, bumps {@code generation_epoch}, and returns a signed {@code STOP_ACK}.
 */
public final class EmergencyStopFrames {

    public static final String TYPE_STOP = "CC_EMERGENCY_STOP";
    public static final String TYPE_ACK = "STOP_ACK";
    public static final int MAX_JSON_CHARS = 4_096;
    public static final long MAX_ACK_LATENCY_MS = 12L;

    public record Stop(String requestId, String nonce, long generationEpoch) {}

    public record Ack(
            String requestId, String nonce, long generationEpoch, long latencyMs, String signatureHex) {}

    private EmergencyStopFrames() {}

    public static String encodeStop(Stop stop) {
        Objects.requireNonNull(stop, "stop");
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("generation_epoch", Long.valueOf(stop.generationEpoch()));
        map.put("nonce", requireToken("nonce", stop.nonce()));
        map.put("requestId", requireToken("requestId", stop.requestId()));
        map.put("type", TYPE_STOP);
        return AguiCanonicalJson.canonicalize(map);
    }

    public static String encodeAck(Ack ack) {
        Objects.requireNonNull(ack, "ack");
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("generation_epoch", Long.valueOf(ack.generationEpoch()));
        map.put("latency_ms", Long.valueOf(ack.latencyMs()));
        map.put("nonce", requireToken("nonce", ack.nonce()));
        map.put("requestId", requireToken("requestId", ack.requestId()));
        if (ack.signatureHex() != null && !ack.signatureHex().trim().isEmpty()) {
            map.put("signature", ack.signatureHex().trim());
        }
        map.put("type", TYPE_ACK);
        return AguiCanonicalJson.canonicalize(map);
    }

    public static Stop decodeStop(String json) {
        Map<String, Object> map = parse(json);
        if (!TYPE_STOP.equals(StrictJson.reqString(map, "type"))) {
            throw new IllegalArgumentException("expected CC_EMERGENCY_STOP");
        }
        Long epoch = StrictJson.optLong(map, "generation_epoch");
        return new Stop(
                requireToken("requestId", StrictJson.reqString(map, "requestId")),
                requireToken("nonce", StrictJson.reqString(map, "nonce")),
                epoch == null ? 0L : epoch.longValue());
    }

    public static Ack decodeAck(String json) {
        Map<String, Object> map = parse(json);
        if (!TYPE_ACK.equals(StrictJson.reqString(map, "type"))) {
            throw new IllegalArgumentException("expected STOP_ACK");
        }
        Long epoch = StrictJson.optLong(map, "generation_epoch");
        Long latency = StrictJson.optLong(map, "latency_ms");
        return new Ack(
                requireToken("requestId", StrictJson.reqString(map, "requestId")),
                requireToken("nonce", StrictJson.reqString(map, "nonce")),
                epoch == null ? 0L : epoch.longValue(),
                latency == null ? 0L : latency.longValue(),
                StrictJson.optString(map, "signature"));
    }

    public static long bumpGeneration(AtomicLong epoch) {
        Objects.requireNonNull(epoch, "epoch");
        return epoch.incrementAndGet();
    }

    public static boolean isPriorityControlType(String type) {
        return TYPE_STOP.equals(type) || TYPE_ACK.equals(type);
    }

    private static Map<String, Object> parse(String json) {
        String bounded = AguiCanonicalJson.requireBounded(json, MAX_JSON_CHARS);
        return StrictJson.parseObjectRejectingDuplicateKeys(
                bounded, MAX_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
    }

    private static String requireToken(String field, String raw) {
        if (raw == null || raw.trim().isEmpty() || raw.trim().length() > 128) {
            throw new IllegalArgumentException(field + " is required");
        }
        return raw.trim();
    }
}
