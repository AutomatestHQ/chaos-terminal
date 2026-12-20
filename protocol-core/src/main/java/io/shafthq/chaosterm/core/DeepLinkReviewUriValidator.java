package io.shafthq.chaosterm.core;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/**
 * Fail-closed {@code chaosterm://review/<review_id>} validator. Rejects traversal, control chars,
 * homoglyphs, duplicate query keys, fragments, and oversized identifiers before any UI bind.
 */
public final class DeepLinkReviewUriValidator {

    public static final int MAX_URI_CHARS = 512;
    public static final int MIN_REVIEW_ID_CHARS = 8;
    public static final int MAX_REVIEW_ID_CHARS = 64;

    public record ReviewLink(String reviewId, String nonce, long expiresAtEpochMs) {}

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
