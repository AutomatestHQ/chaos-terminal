package io.shafthq.chaosterm.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Optional ChaosControl relay HTTP hop that attaches an RFC 9449 DPoP proof and retries
 * exactly once when the relay answers {@code 401} {@code use_dpop_nonce}.
 */
public final class RelayDpopHttp {

    public interface ProofSigner {
        String sign(String htm, String htu, String accessToken, String nonce) throws Exception;
    }

    public record Response(int status, String body, String dpopNonce) {}

    private RelayDpopHttp() {}

    public static Response execute(
            String method,
            String htu,
            String accessToken,
            byte[] body,
            ProofSigner signer,
            int timeoutMs) throws IOException {
        Objects.requireNonNull(signer, "signer");
        Response first = send(method, htu, accessToken, body, signer, null, timeoutMs);
        if (first.status() == 401 && first.dpopNonce() != null && !first.dpopNonce().trim().isEmpty()) {
            return send(method, htu, accessToken, body, signer, first.dpopNonce().trim(), timeoutMs);
        }
        return first;
    }

    private static Response send(
            String method,
            String htu,
            String accessToken,
            byte[] body,
            ProofSigner signer,
            String nonce,
            int timeoutMs) throws IOException {
        String htm = DpopProofBuilder.normalizeHtm(method);
        URL url = URI.create(htu).toURL();
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        try {
            int timeout = timeoutMs > 0 ? timeoutMs : 8_000;
            conn.setConnectTimeout(timeout);
            conn.setReadTimeout(timeout);
            conn.setRequestMethod(htm);
            conn.setUseCaches(false);
            conn.setRequestProperty("Accept", "application/json");
            if (accessToken != null && !accessToken.trim().isEmpty()) {
                conn.setRequestProperty("Authorization", "DPoP " + accessToken.trim());
            }
            String proof;
            try {
                proof = signer.sign(htm, htu, accessToken, nonce);
            } catch (Exception e) {
                throw new IOException("DPoP proof failed", e);
            }
            conn.setRequestProperty("DPoP", proof);
            if (nonce != null && !nonce.isEmpty()) {
                conn.setRequestProperty("DPoP-Nonce", nonce);
            }
            if (body != null && body.length > 0) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setFixedLengthStreamingMode(body.length);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body);
                }
            }
            int status = conn.getResponseCode();
            String www = conn.getHeaderField("WWW-Authenticate");
            String headerNonce = conn.getHeaderField("DPoP-Nonce");
            if ((headerNonce == null || headerNonce.trim().isEmpty())
                    && www != null
                    && www.toLowerCase(Locale.ROOT).contains("use_dpop_nonce")) {
                headerNonce = extractNonce(www);
            }
            InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String responseBody = readFully(stream);
            return new Response(status, responseBody, headerNonce);
        } finally {
            conn.disconnect();
        }
    }

    private static String extractNonce(String wwwAuthenticate) {
        String raw = wwwAuthenticate;
        int idx = raw.toLowerCase(Locale.ROOT).indexOf("nonce=");
        if (idx < 0) {
            return "";
        }
        String rest = raw.substring(idx + 6).trim();
        if (rest.startsWith("\"")) {
            int end = rest.indexOf('"', 1);
            return end > 1 ? rest.substring(1, end) : rest.substring(1);
        }
        int comma = rest.indexOf(',');
        return comma < 0 ? rest : rest.substring(0, comma).trim();
    }

    private static String readFully(InputStream stream) throws IOException {
        if (stream == null) {
            return "";
        }
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = stream.read(buf)) >= 0) {
            if (n > 0) {
                out.write(buf, 0, n);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
