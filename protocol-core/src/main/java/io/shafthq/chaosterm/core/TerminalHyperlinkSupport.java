package io.shafthq.chaosterm.core;

import java.net.URI;
import java.util.Locale;

/**
 * OSC 8 and plain {@code http(s)} URL helpers. Activation is fail-closed: only http and https
 * schemes are allowed.
 */
public final class TerminalHyperlinkSupport {

    public static final int MAX_URI_CHARS = 2_048;

    private TerminalHyperlinkSupport() {}

    public record UrlHit(int startCol0, int endCol0, String uri) {}

    public static String sanitizeOsc8Uri(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_URI_CHARS) {
            return "";
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return "";
            }
        }
        return isAllowedHttpUri(trimmed) ? trimmed : "";
    }

    public static boolean isAllowedHttpUri(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(raw.trim());
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            return ("https".equals(scheme) || "http".equals(scheme))
                    && uri.getHost() != null
                    && !uri.getHost().trim().isEmpty();
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public static String stripTrailingPunctuation(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        int end = raw.length();
        while (end > 0) {
            char c = raw.charAt(end - 1);
            if (".,;:!?)]}>\"'`".indexOf(c) >= 0) {
                end--;
            } else {
                break;
            }
        }
        return raw.substring(0, end);
    }

    public static UrlHit findHttpUrlAcrossWrap(java.util.List<String> lines, int row1Based, int col1Based) {
        if (lines == null || row1Based < 1 || row1Based > lines.size()) {
            return null;
        }
        String line = lines.get(row1Based - 1);
        if (row1Based > 1) {
            String prev = lines.get(row1Based - 2);
            boolean canJoinPrev =
                    prev != null
                            && line != null
                            && !prev.isEmpty()
                            && !line.isEmpty()
                            && !Character.isWhitespace(prev.charAt(prev.length() - 1))
                            && !Character.isWhitespace(line.charAt(0));
            if (canJoinPrev) {
                String joined = prev + line;
                UrlHit wrapped = findHttpUrlAt(joined, prev.length() + col1Based);
                if (wrapped != null && wrapped.startCol0() < prev.length()) {
                    return wrapped;
                }
            }
        }
        boolean canJoin =
                line != null
                        && !line.isEmpty()
                        && row1Based < lines.size()
                        && lines.get(row1Based) != null
                        && !lines.get(row1Based).isEmpty()
                        && !Character.isWhitespace(line.charAt(line.length() - 1))
                        && !Character.isWhitespace(lines.get(row1Based).charAt(0));
        if (canJoin) {
            String joined = line + lines.get(row1Based);
            UrlHit wrapped = findHttpUrlAt(joined, col1Based);
            if (wrapped != null && wrapped.endCol0() > line.length()) {
                return wrapped;
            }
        }
        return findHttpUrlAt(line, col1Based);
    }

    public static UrlHit findHttpUrlAt(String line, int col1Based) {
        if (line == null || line.isEmpty() || col1Based < 1) {
            return null;
        }
        int idx = Math.min(line.length() - 1, Math.max(0, col1Based - 1));
        int start = idx;
        while (start > 0 && !Character.isWhitespace(line.charAt(start - 1))) {
            start--;
        }
        int end = idx;
        while (end + 1 < line.length() && !Character.isWhitespace(line.charAt(end + 1))) {
            end++;
        }
        String token = stripTrailingPunctuation(line.substring(start, end + 1));
        if (!isAllowedHttpUri(token)) {
            return null;
        }
        return new UrlHit(start, start + token.length(), token);
    }
}
