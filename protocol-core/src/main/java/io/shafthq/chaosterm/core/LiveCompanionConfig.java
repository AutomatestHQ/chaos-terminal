package io.shafthq.chaosterm.core;

/**
 * Zero-AAR Gemini Live companion contract: 48 KiB frame cap, surface-specific
 * {@code thinking_level} casing, ZDR resumption gate, and 7-class error scrub.
 * Android minSdk 29: no {@code isBlank}/{@code strip}/{@code List.of}/{@code Map.of}.
 */
public final class LiveCompanionConfig {

    public static final int MAX_FRAME_BYTES = 48 * 1024;
    public static final int MAX_ZERO_PCM_PREFIX = 4;
    public static final long KEEPALIVE_INTERVAL_MS = 250L;
    public static final int KEEPALIVE_PCM_BYTES = 8_000;
    public static final String SURFACE_LIVE_INTERACTIONS = "LiveInteractions";
    public static final String SURFACE_BIDI_GENERATE_CONTENT = "BidiGenerateContent";
    public static final String DEFAULT_MODEL = "models/gemini-2.0-flash-live-001";
    public static final String DEFAULT_THINKING_LEVEL = "minimal";
    public static final String AUDIO_PCM_MIME = "audio/pcm;rate=16000";
    public static final String VIDEO_JPEG_MIME = "image/jpeg";

    private LiveCompanionConfig() {}

    public static boolean isLiveInteractions(String surface) {
        return SURFACE_LIVE_INTERACTIONS.equals(trimToEmpty(surface));
    }

    public static String normalizeSurface(String surface) {
        String raw = trimToEmpty(surface);
        if (SURFACE_LIVE_INTERACTIONS.equalsIgnoreCase(raw)) {
            return SURFACE_LIVE_INTERACTIONS;
        }
        return SURFACE_BIDI_GENERATE_CONTENT;
    }

    public static String thinkingLevel(String surface, String level) {
        String normalized = normalizeThinkingLevel(level);
        if (isLiveInteractions(normalizeSurface(surface))) {
            return normalized;
        }
        return normalized.toUpperCase(java.util.Locale.ROOT);
    }

    public static String normalizeThinkingLevel(String level) {
        String raw = trimToEmpty(level).toLowerCase(java.util.Locale.ROOT);
        if ("low".equals(raw) || "medium".equals(raw) || "high".equals(raw) || "minimal".equals(raw)) {
            return raw;
        }
        return DEFAULT_THINKING_LEVEL;
    }

    public static boolean frameExceedsCap(int byteCount) {
        return byteCount > MAX_FRAME_BYTES;
    }

    public static boolean mayPersistResumption(boolean zdrMode) {
        return !zdrMode;
    }

    public static byte[] stripLeadingZeroPcm(byte[] pcm) {
        if (pcm == null || pcm.length == 0) {
            return new byte[0];
        }
        int strip = 0;
        int limit = Math.min(MAX_ZERO_PCM_PREFIX, pcm.length);
        while (strip < limit && pcm[strip] == 0) {
            strip++;
        }
        if (strip == 0) {
            return pcm;
        }
        byte[] out = new byte[pcm.length - strip];
        System.arraycopy(pcm, strip, out, 0, out.length);
        return out;
    }

    public static byte[] keepaliveZeroPcm() {
        return new byte[KEEPALIVE_PCM_BYTES];
    }

    public static String setupJson(
            String surface, String model, String thinkingLevel, boolean thinkingEnabled) {
        return setupJson(surface, model, thinkingLevel, thinkingEnabled, false, "");
    }

    public static String setupJson(
            String surface,
            String model,
            String thinkingLevel,
            boolean thinkingEnabled,
            boolean enableResumption,
            String resumptionHandle) {
        String surf = normalizeSurface(surface);
        String modelName = trimToEmpty(model);
        if (modelName.isEmpty()) {
            modelName = DEFAULT_MODEL;
        }
        String level = thinkingLevel(surf, thinkingLevel);
        StringBuilder sb = new StringBuilder(320);
        sb.append("{\"setup\":{\"model\":");
        StrictJson.appendEscapedString(sb, modelName);
        sb.append(",\"generationConfig\":{\"thinkingConfig\":{\"thinking_level\":");
        StrictJson.appendEscapedString(sb, level);
        sb.append("}}");
        if (isLiveInteractions(surf)) {
            sb.append(",\"speech_config\":[{\"voiceConfig\":{\"prebuiltVoiceConfig\":{\"voiceName\":\"Aoede\"}}}]");
        } else {
            sb.append(",\"speechConfig\":{\"voiceConfig\":{\"prebuiltVoiceConfig\":{\"voiceName\":\"Aoede\"}}}");
        }
        if (thinkingEnabled) {
            sb.append(",\"tools\":[{\"functionDeclarations\":[{\"name\":\"terminal_tool\",\"behavior\":\"NON_BLOCKING\"}]}]");
        }
        if (enableResumption) {
            sb.append(",\"sessionResumption\":{");
            String handle = trimToEmpty(resumptionHandle);
            if (!handle.isEmpty()) {
                sb.append("\"handle\":");
                StrictJson.appendEscapedString(sb, handle);
            }
            sb.append('}');
        }
        sb.append("}}");
        return sb.toString();
    }

    public static String realtimeAudioJson(byte[] pcm) {
        return realtimeBlobJson("audio", pcm, AUDIO_PCM_MIME);
    }

    public static String realtimeVideoJson(byte[] jpeg) {
        return realtimeBlobJson("video", jpeg, VIDEO_JPEG_MIME);
    }

    private static String realtimeBlobJson(String field, byte[] payload, String mimeType) {
        byte[] raw = payload == null ? new byte[0] : payload;
        StringBuilder sb = new StringBuilder(64 + ((raw.length + 2) / 3) * 4);
        sb.append("{\"realtimeInput\":{\"");
        sb.append(field);
        sb.append("\":{\"data\":");
        StrictJson.appendEscapedString(sb, java.util.Base64.getEncoder().encodeToString(raw));
        sb.append(",\"mimeType\":");
        StrictJson.appendEscapedString(sb, mimeType);
        sb.append("}}}");
        return sb.toString();
    }

    public static String scrubError(String message, String secret) {
        String text = message == null ? "" : message;
        if (secret != null && !secret.isEmpty()) {
            text = text.replace(secret, "[REDACTED]");
        }
        String lowered = text.toLowerCase(java.util.Locale.ROOT);
        String klass = "internal";
        if (containsAny(lowered, "unauth", "api key", "401")) {
            klass = "auth";
        } else if (containsAny(lowered, "quota", "429")) {
            klass = "quota";
        } else if (lowered.contains("timeout")) {
            klass = "timeout";
        } else if (containsAny(lowered, "network", "dns")) {
            klass = "network";
        } else if (containsAny(lowered, "invalid", "400")) {
            klass = "invalid";
        } else if (lowered.contains("cancel")) {
            klass = "cancelled";
        }
        return klass;
    }

    public static String toolCancellationJson(String callId) {
        StringBuilder sb = new StringBuilder(64);
        sb.append("{\"tool_call_cancellation\":{\"id\":");
        StrictJson.appendEscapedString(sb, trimToEmpty(callId));
        sb.append("}}");
        return sb.toString();
    }

    public static boolean isInterruptedEvent(String json) {
        if (json == null) {
            return false;
        }
        return json.contains("output.interrupted")
                || json.contains("\"interrupted\":true")
                || json.contains("sc.interrupted");
    }

    public static boolean isRequiresReconnection(String json) {
        return json != null && (json.contains("requires_reconnection") || json.contains("goAway"));
    }

    public static boolean isToolCallCancellation(String json) {
        return json != null && json.contains("tool_call_cancellation");
    }

    static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }

    private static boolean containsAny(String haystack, String a, String b) {
        return haystack.contains(a) || haystack.contains(b);
    }

    private static boolean containsAny(String haystack, String a, String b, String c) {
        return haystack.contains(a) || haystack.contains(b) || haystack.contains(c);
    }
}
