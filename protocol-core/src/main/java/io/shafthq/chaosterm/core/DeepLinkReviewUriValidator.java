package io.shafthq.chaosterm.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Fail-closed {@code chaosterm://review/<review_id>}, {@code chaosterm://local}, and
 * {@code chaosterm://connect?...} validator. Rejects traversal, control chars, homoglyphs,
 * duplicate query keys, fragments, and oversized identifiers before any UI bind.
 */
public final class DeepLinkReviewUriValidator {

    public static final int MAX_URI_CHARS = 512;
    public static final int MIN_REVIEW_ID_CHARS = 8;
    public static final int MAX_REVIEW_ID_CHARS = 64;

    public record ReviewLink(String reviewId, String nonce, long expiresAtEpochMs) {}

    public record LocalLink(String cwd, String label) {}

    public record ConnectLink(
            String host,
            int port,
            String serverSpkiSha256Hex,
            String nextServerSpkiSha256Hex,
            String internetEndpoint,
            String displayName,
            String osFamily) {}

    private DeepLinkReviewUriValidator() {}

    public static ReviewLink parse(String raw) {
        return parse(raw, System.currentTimeMillis());
    }

    public static ReviewLink parse(String raw, long nowEpochMs) {
        Objects.requireNonNull(raw, "uri");
        if (raw.length() > MAX_URI_CHARS) {
            throw new IllegalArgumentException("review URI exceeds length cap");
        }
        rejectDangerousChars(raw);
        URI uri;
        try {
            uri = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("review URI is malformed");
        }
        if (!"chaosterm".equalsIgnoreCase(uri.getScheme()) || !"review".equalsIgnoreCase(uri.getHost())) {
            throw new IllegalArgumentException("review URI must be chaosterm://review/<review_id>");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("review URI must not carry a fragment");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("review URI must not carry userinfo");
        }
        String path = uri.getPath();
        if (path == null || path.length() < 2 || path.charAt(0) != '/') {
            throw new IllegalArgumentException("review_id path is required");
        }
        String reviewId = path.substring(1);
        if (reviewId.indexOf('/') >= 0) {
            throw new IllegalArgumentException("review_id must be a single path segment");
        }
        rejectReviewId(reviewId);
        String nonce = "";
        long expires = 0L;
        String query = uri.getRawQuery();
        if (query != null && !query.isEmpty()) {
            boolean sawNonce = false;
            boolean sawExp = false;
            String[] parts = query.split("&");
            for (int i = 0; i < parts.length; i++) {
                String part = parts[i];
                int eq = part.indexOf('=');
                String key = (eq < 0 ? part : part.substring(0, eq)).toLowerCase(Locale.ROOT);
                String value = eq < 0 ? "" : part.substring(eq + 1);
                if ("nonce".equals(key)) {
                    if (sawNonce) {
                        throw new IllegalArgumentException("duplicate query key");
                    }
                    sawNonce = true;
                    nonce = value;
                    rejectReviewId(nonce);
                } else if ("expires_at".equals(key)) {
                    if (sawExp) {
                        throw new IllegalArgumentException("duplicate query key");
                    }
                    sawExp = true;
                    try {
                        expires = Long.parseLong(value);
                    } catch (NumberFormatException ex) {
                        throw new IllegalArgumentException("expires_at must be epoch millis");
                    }
                } else {
                    throw new IllegalArgumentException("unsupported review query key");
                }
            }
        }
        if (expires > 0L && nowEpochMs > expires) {
            throw new IllegalArgumentException("review link expired");
        }
        return new ReviewLink(reviewId, nonce, expires);
    }

    public static boolean isSafe(String raw) {
        try {
            parse(raw);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public static LocalLink parseLocal(String raw) {
        Objects.requireNonNull(raw, "uri");
        if (raw.length() > MAX_URI_CHARS) {
            throw new IllegalArgumentException("local URI exceeds length cap");
        }
        rejectDangerousChars(raw);
        URI uri;
        try {
            uri = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("local URI is malformed");
        }
        if (!"chaosterm".equalsIgnoreCase(uri.getScheme()) || !"local".equalsIgnoreCase(uri.getHost())) {
            throw new IllegalArgumentException("local URI must be chaosterm://local");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("local URI must not carry a fragment");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("local URI must not carry userinfo");
        }
        String path = uri.getPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            throw new IllegalArgumentException("local URI must not carry unexpected path segments");
        }
        String cwd = "";
        String label = "";
        String query = uri.getRawQuery();
        if (query != null && !query.isEmpty()) {
            boolean sawCwd = false;
            boolean sawLabel = false;
            String[] parts = query.split("&");
            for (int i = 0; i < parts.length; i++) {
                String part = parts[i];
                int eq = part.indexOf('=');
                String key = (eq < 0 ? part : part.substring(0, eq)).toLowerCase(Locale.ROOT);
                String value = eq < 0 ? "" : decodeQueryValue(part.substring(eq + 1));
                if ("cwd".equals(key)) {
                    if (sawCwd) {
                        throw new IllegalArgumentException("duplicate query key");
                    }
                    sawCwd = true;
                    rejectDangerousChars(value);
                    if (value.contains("..") || value.contains("\\") || value.length() > 256) {
                        throw new IllegalArgumentException("unsafe local cwd parameter");
                    }
                    if (!value.isEmpty() && !value.startsWith("/")) {
                        throw new IllegalArgumentException("local cwd must be an absolute path");
                    }
                    cwd = value;
                } else if ("label".equals(key)) {
                    if (sawLabel) {
                        throw new IllegalArgumentException("duplicate query key");
                    }
                    sawLabel = true;
                    rejectDangerousChars(value);
                    if (value.length() > 48) {
                        throw new IllegalArgumentException("local label exceeds 48 chars");
                    }
                    label = value.trim();
                } else {
                    throw new IllegalArgumentException("unsupported local query key");
                }
            }
        }
        return new LocalLink(cwd, label);
    }

    public static boolean isLocalUri(String raw) {
        try {
            parseLocal(raw);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public static ConnectLink parseConnect(String raw) {
        Objects.requireNonNull(raw, "uri");
        if (raw.length() > MAX_URI_CHARS) {
            throw new IllegalArgumentException("connect URI exceeds length cap");
        }
        rejectDangerousChars(raw);
        URI uri;
        try {
            uri = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("connect URI is malformed");
        }
        if (!"chaosterm".equalsIgnoreCase(uri.getScheme()) || !"connect".equalsIgnoreCase(uri.getHost())) {
            throw new IllegalArgumentException("connect URI must be chaosterm://connect?...");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("connect URI must not carry a fragment");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("connect URI must not carry userinfo");
        }
        String query = uri.getRawQuery();
        if (query == null || query.isEmpty()) {
            throw new IllegalArgumentException("connect URI requires query parameters");
        }
        String host = "";
        int port = 9443;
        String spki = "";
        String nextSpki = "";
        String wss = "";
        String name = "";
        String osFamily = "linux";
        java.util.HashSet<String> seenKeys = new java.util.HashSet<>();
        String[] parts = query.split("&");
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            int eq = part.indexOf('=');
            String key = (eq < 0 ? part : part.substring(0, eq)).toLowerCase(Locale.ROOT);
            String value = eq < 0 ? "" : decodeQueryValue(part.substring(eq + 1)).trim();
            if (!seenKeys.add(key)) {
                throw new IllegalArgumentException("duplicate query key");
            }
            rejectDangerousChars(value);
            switch (key) {
                case "host":
                    host = value;
                    break;
                case "port":
                    try {
                        port = Integer.parseInt(value);
                    } catch (NumberFormatException ex) {
                        throw new IllegalArgumentException("connect port must be numeric");
                    }
                    if (port < 1 || port > 65535) {
                        throw new IllegalArgumentException("connect port out of range");
                    }
                    break;
                case "spki":
                    spki = validateHex64(value, "spki");
                    break;
                case "next_spki":
                    nextSpki = value.isEmpty() ? "" : validateHex64(value, "next_spki");
                    break;
                case "wss":
                    if (!value.isEmpty()) {
                        if (value.length() > 512) {
                            throw new IllegalArgumentException("connect wss endpoint exceeds 512 chars");
                        }
                        URI wssUri;
                        try {
                            wssUri = URI.create(value);
                        } catch (IllegalArgumentException ex) {
                            throw new IllegalArgumentException("connect wss endpoint is malformed");
                        }
                        if (!"wss".equalsIgnoreCase(wssUri.getScheme())
                                || wssUri.getHost() == null
                                || wssUri.getHost().isEmpty()
                                || wssUri.getRawUserInfo() != null
                                || wssUri.getRawFragment() != null) {
                            throw new IllegalArgumentException(
                                    "connect wss endpoint must be a valid wss://host URI without userinfo or fragment");
                        }
                    }
                    wss = value;
                    break;
                case "name":
                    if (value.length() > 48) {
                        throw new IllegalArgumentException("connect name exceeds 48 chars");
                    }
                    name = value;
                    break;
                case "os":
                    String normOs = value.toLowerCase(Locale.ROOT);
                    if (!"linux".equals(normOs) && !"macos".equals(normOs) && !"windows".equals(normOs)) {
                        throw new IllegalArgumentException("unsupported connect os family");
                    }
                    osFamily = normOs;
                    break;
                default:
                    throw new IllegalArgumentException("unsupported connect query key");
            }
        }
        if (host.isEmpty() || SingleQrPairingCodec.isWildcardHost(host) || host.length() > 128) {
            throw new IllegalArgumentException("connect host is required and must be valid");
        }
        if (spki.isEmpty()) {
            throw new IllegalArgumentException("connect spki is required");
        }
        return new ConnectLink(host, port, spki, nextSpki, wss, name, osFamily);
    }

    public static boolean isConnectUri(String raw) {
        try {
            parseConnect(raw);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    private static String decodeQueryValue(String raw) {
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8.name());
        } catch (Exception ex) {
            throw new IllegalArgumentException("invalid percent encoding in query");
        }
    }

    private static String validateHex64(String raw, String field) {
        String lower = raw.toLowerCase(Locale.ROOT);
        if (lower.length() != 64) {
            throw new IllegalArgumentException(field + " must be 64 hex chars");
        }
        for (int i = 0; i < 64; i++) {
            char c = lower.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                throw new IllegalArgumentException(field + " contains non-hex char");
            }
        }
        return lower;
    }

    private static void rejectReviewId(String reviewId) {
        if (reviewId.length() < MIN_REVIEW_ID_CHARS || reviewId.length() > MAX_REVIEW_ID_CHARS) {
            throw new IllegalArgumentException("review_id length out of bounds");
        }
        String lower = reviewId.toLowerCase(Locale.ROOT);
        if (lower.contains("%2e") || lower.contains("%2f") || lower.contains("..") || lower.contains("\\")) {
            throw new IllegalArgumentException("review_id path traversal rejected");
        }
        for (int i = 0; i < reviewId.length(); i++) {
            char c = reviewId.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_'
                    || c == '-';
            if (!ok) {
                throw new IllegalArgumentException("review_id contains illegal characters");
            }
        }
    }

    private static void rejectDangerousChars(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c <= 0x1f || c == 0x7f) {
                throw new IllegalArgumentException("review URI contains control characters");
            }
            if (c == '\u202A'
                    || c == '\u202B'
                    || c == '\u202C'
                    || c == '\u202D'
                    || c == '\u202E'
                    || c == '\u2066'
                    || c == '\u2067'
                    || c == '\u2068'
                    || c == '\u2069') {
                throw new IllegalArgumentException("review URI contains bidi override");
            }
            if (c > 0x7e) {
                throw new IllegalArgumentException("review URI contains non-ASCII homoglyphs");
            }
        }
    }
}
