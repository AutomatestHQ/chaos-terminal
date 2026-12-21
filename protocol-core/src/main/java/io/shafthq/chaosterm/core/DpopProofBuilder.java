package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * RFC 9449 DPoP proof helper. {@code jti} is a 128-bit CSPRNG value (never a hash of the auth
 * code). Signatures are IEEE P1363 {@code R||S}. Replay of a seen {@code jti} is rejected.
 */
public final class DpopProofBuilder {

    public static final String TYP = "dpop+jwt";
    public static final int JTI_BYTES = 16;

    private final SecureRandom random;
    private final Map<String, Long> seenJti = new LinkedHashMap<>();
    private final long replayTtlMs;

    public DpopProofBuilder() {
        this(new SecureRandom(), 300_000L);
    }

    public DpopProofBuilder(SecureRandom random, long replayTtlMs) {
        this.random = Objects.requireNonNull(random, "random");
        this.replayTtlMs = Math.max(1_000L, replayTtlMs);
    }

    public String newJti() {
        byte[] raw = new byte[JTI_BYTES];
        random.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public synchronized boolean acceptJti(String jti, long nowMs) {
        if (jti == null || jti.trim().isEmpty()) {
            return false;
        }
        prune(nowMs);
        if (seenJti.containsKey(jti)) {
            return false;
        }
        seenJti.put(jti, nowMs);
        return true;
    }

    public String signingInput(String htm, String htu, long iatEpochSec, String jti, String ath) {
        return signingInput(htm, htu, iatEpochSec, jti, ath, null);
    }

    public String signingInput(
            String htm, String htu, long iatEpochSec, String jti, String ath, String nonce) {
        String headerJson = "{\"typ\":\"" + TYP + "\",\"alg\":\"ES256\"}";
        StringBuilder payload = new StringBuilder(192);
        payload.append("{\"htm\":\"").append(escape(htm)).append("\",");
        payload.append("\"htu\":\"").append(escape(htu)).append("\",");
        payload.append("\"iat\":").append(iatEpochSec).append(',');
        payload.append("\"jti\":\"").append(escape(jti)).append('"');
        if (ath != null && !ath.trim().isEmpty()) {
            payload.append(",\"ath\":\"").append(escape(ath)).append('"');
        }
        if (nonce != null && !nonce.trim().isEmpty()) {
            payload.append(",\"nonce\":\"").append(escape(nonce.trim())).append('"');
        }
        payload.append('}');
        return b64(headerJson) + "." + b64(payload.toString());
    }

    public static String accessTokenHash(String accessToken) {
        if (accessToken == null) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(accessToken.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String compact(String signingInput, byte[] p1363Signature) {
        Objects.requireNonNull(signingInput, "signingInput");
        if (p1363Signature == null || p1363Signature.length != AguiSignatureVerifier.P1363_LEN) {
            throw new IllegalArgumentException("DPoP signature must be 64-byte IEEE P1363");
        }
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(p1363Signature);
    }

    public static byte[] p1363FromDer(byte[] der) {
        return AguiSignatureVerifier.p1363FromDer(der);
    }

    private void prune(long nowMs) {
        seenJti.entrySet().removeIf(e -> (nowMs - e.getValue()) > replayTtlMs);
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String escape(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public static String normalizeHtm(String method) {
        return method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
    }
}
