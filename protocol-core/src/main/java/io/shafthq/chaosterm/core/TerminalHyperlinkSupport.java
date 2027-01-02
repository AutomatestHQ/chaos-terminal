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

    /** Outcome of the OSC 8 safe-open policy. Only {@link #ALLOW} may be handed to a browser. */
    public enum OpenDecision {
        ALLOW,
        BLOCK_EMPTY,
        BLOCK_RELATIVE,
        BLOCK_SCHEME,
        BLOCK_INVALID,
        BLOCK_DECEPTIVE_CHARS
    }

    /**
     * Confirmation-sheet preview. {@code host} is the lower-case ASCII (punycode) host shown
     * prominently; {@code displayUri} has BiDi controls and zero-width characters removed.
     */
    public record LinkPreview(
            String host, String displayUri, boolean hiddenCharsRemoved, boolean hasUserInfo, OpenDecision decision) {
        public boolean openable() {
            return decision == OpenDecision.ALLOW;
        }
    }

    private static final String[] MEDIA_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".avif", ".heic", ".ico",
        ".mp4", ".webm", ".mov", ".mkv", ".m4v", ".avi", ".mp3", ".wav", ".ogg", ".oga",
        ".m4a", ".flac", ".aac", ".opus"
    };

    /** True for BiDi embedding/override/isolate/mark controls and zero-width/invisible format chars. */
    public static boolean isHiddenOrBidiChar(char c) {
        return (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2066 && c <= 0x2069)
                || c == 0x200E || c == 0x200F || c == 0x061C
                || (c >= 0x200B && c <= 0x200D)
                || c == 0x2060 || c == 0xFEFF || c == 0x180E || c == 0x00AD;
    }

    public static String stripHiddenAndBidiChars(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = null;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (isHiddenOrBidiChar(c)) {
                if (sb == null) {
                    sb = new StringBuilder(raw.length());
                    sb.append(raw, 0, i);
                }
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb == null ? raw : sb.toString();
    }

    /**
     * OSC 8 safe-open policy: only absolute {@code http}/{@code https} URIs with a host are
     * openable. {@code file:}, {@code javascript:}, {@code data:}, custom/intent schemes, relative
     * paths and executables are blocked; URIs carrying hidden/BiDi characters are blocked.
     */
    public static OpenDecision classifyForOpen(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return OpenDecision.BLOCK_EMPTY;
        }
        String trimmed = raw.trim();
        if (trimmed.length() > MAX_URI_CHARS) {
            return OpenDecision.BLOCK_INVALID;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (isHiddenOrBidiChar(c)) {
                return OpenDecision.BLOCK_DECEPTIVE_CHARS;
            }
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
                return OpenDecision.BLOCK_INVALID;
            }
        }
        int colon = trimmed.indexOf(':');
        int slash = trimmed.indexOf('/');
        if (colon <= 0 || (slash >= 0 && slash < colon)) {
            return OpenDecision.BLOCK_RELATIVE;
        }
        String scheme = trimmed.substring(0, colon).toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return OpenDecision.BLOCK_SCHEME;
        }
        return isAllowedHttpUri(trimmed) ? OpenDecision.ALLOW : OpenDecision.BLOCK_INVALID;
    }

    public static boolean isSafeToOpen(String raw) {
        return classifyForOpen(raw) == OpenDecision.ALLOW;
    }

    /**
     * Builds the confirmation preview: hidden/BiDi characters stripped, host extracted from the
     * authority (userinfo and port removed), converted to ASCII/punycode and lower-cased.
     */
    public static LinkPreview previewForConfirmation(String raw) {
        OpenDecision decision = classifyForOpen(raw);
        String cleaned = stripHiddenAndBidiChars(raw == null ? "" : raw.trim());
        boolean hidden = raw != null && cleaned.length() != raw.trim().length();
        StringBuilder display = new StringBuilder(Math.min(cleaned.length(), MAX_URI_CHARS));
        for (int i = 0; i < cleaned.length() && display.length() < MAX_URI_CHARS; i++) {
            char c = cleaned.charAt(i);
            display.append((c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) ? '\uFFFD' : c);
        }
        String host = "";
        boolean userInfo = false;
        int schemeSep = cleaned.indexOf("://");
        if (schemeSep > 0) {
            int start = schemeSep + 3;
            int end = start;
            while (end < cleaned.length() && "/?#\\".indexOf(cleaned.charAt(end)) < 0) {
                end++;
            }
            String authority = cleaned.substring(start, end);
            int at = authority.lastIndexOf('@');
            if (at >= 0) {
                userInfo = true;
                authority = authority.substring(at + 1);
            }
            if (authority.startsWith("[")) {
                int close = authority.indexOf(']');
                host = close > 0 ? authority.substring(0, close + 1) : "";
            } else {
                int portSep = authority.lastIndexOf(':');
                host = portSep >= 0 ? authority.substring(0, portSep) : authority;
                try {
                    host = java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED);
                } catch (IllegalArgumentException ex) {
                    host = "";
                    decision = decision == OpenDecision.ALLOW ? OpenDecision.BLOCK_INVALID : decision;
                }
            }
            host = host.toLowerCase(Locale.ROOT);
        }
        return new LinkPreview(host, display.toString(), hidden, userInfo, decision);
    }

    /**
     * Media shield: remote links are never prefetched or auto-opened (no tracking-pixel / IP leak).
     * Fail-closed: every link, openable or not, needs an explicit user tap plus confirmation.
     */
    public static boolean requiresExplicitTap(String raw) {
        return true;
    }

    /** Never prefetch link targets (media shield); kept as an explicit API so callers cannot guess. */
    public static boolean mayPrefetch(String raw) {
        return false;
    }

    /** True when an openable http(s) URI path ends in a common image/audio/video extension. */
    public static boolean isLikelyMedia(String raw) {
        if (!isSafeToOpen(raw)) {
            return false;
        }
        try {
            String path = URI.create(raw.trim()).getPath();
            if (path == null || path.isEmpty()) {
                return false;
            }
            String lower = path.toLowerCase(Locale.ROOT);
            for (String ext : MEDIA_EXTENSIONS) {
                if (lower.endsWith(ext)) {
                    return true;
                }
            }
            return false;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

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

    public record PathHit(String posixPath, int startCol0, int endCol0) {}

    public static PathHit findPosixPathAcrossWrap(
            java.util.List<String> lines, int row1Based, int col1Based) {
        if (lines == null || row1Based < 1 || row1Based > lines.size()) {
            return null;
        }
        int rowIdx = row1Based - 1;
        String cur = lines.get(rowIdx);
        if (cur == null || cur.isEmpty()) {
            return null;
        }
        final int maxWrappedRows = 4;
        int first = rowIdx;
        int last = rowIdx;
        while (first > 0 && (last - first + 1) < maxWrappedRows) {
            String prev = lines.get(first - 1);
            String head = lines.get(first);
            if (prev != null && !prev.isEmpty()
                    && head != null && !head.isEmpty()
                    && !Character.isWhitespace(prev.charAt(prev.length() - 1))
                    && !Character.isWhitespace(head.charAt(0))) {
                first--;
            } else {
                break;
            }
        }
        while (last + 1 < lines.size() && (last - first + 1) < maxWrappedRows) {
            String tail = lines.get(last);
            String next = lines.get(last + 1);
            if (tail != null && !tail.isEmpty()
                    && next != null && !next.isEmpty()
                    && !Character.isWhitespace(tail.charAt(tail.length() - 1))
                    && !Character.isWhitespace(next.charAt(0))) {
                last++;
            } else {
                break;
            }
        }
        if (first == last) {
            return findPosixPathAt(cur, col1Based);
        }
        StringBuilder joined = new StringBuilder();
        int curOffset = 0;
        for (int r = first; r <= last; r++) {
            if (r == rowIdx) {
                curOffset = joined.length();
            }
            joined.append(lines.get(r));
        }
        return findPosixPathAt(joined.toString(), curOffset + col1Based);
    }

    public static PathHit findPosixPathAt(String line, int col1Based) {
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
        String rawToken = line.substring(start, end + 1);
        String cleaned = stripHiddenAndBidiChars(rawToken);
        if (cleaned.length() != rawToken.length()) {
            return null;
        }
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
                return null;
            }
        }
        String token = stripTrailingPunctuation(cleaned);
        int trimmedLen = token.length();
        String lower = token.toLowerCase(Locale.ROOT);
        if (lower.contains("://")
                || lower.startsWith("file:")
                || lower.startsWith("http:")
                || lower.startsWith("https:")
                || lower.startsWith("javascript:")
                || lower.startsWith("data:")
                || lower.startsWith("intent:")) {
            return null;
        }
        int prefixOffset = 0;
        int slashIdx = token.indexOf('/');
        if (slashIdx > 0 && token.charAt(0) != '~' && token.charAt(0) != '.') {
            int colonPath = token.indexOf(":/");
            if (colonPath >= 0) {
                String prefix = token.substring(0, colonPath);
                if (!isDiagnosticPathPrefix(prefix)) {
                    return null;
                }
                prefixOffset = colonPath + 1;
                token = token.substring(prefixOffset);
            }
        }
        if (!(token.startsWith("/") || token.startsWith("~/") || token.startsWith("./"))) {
            return null;
        }
        if (token.startsWith("//") || token.length() < 3) {
            return null;
        }
        for (String seg : token.split("/", -1)) {
            if ("..".equals(seg)) {
                return null;
            }
        }
        return new PathHit(token, start + prefixOffset, start + trimmedLen);
    }

    private static boolean isDiagnosticPathPrefix(String prefix) {
        if (prefix == null || prefix.length() < 2) {
            return false;
        }
        String lower = prefix.toLowerCase(Locale.ROOT);
        if (lower.equals("http")
                || lower.equals("https")
                || lower.equals("file")
                || lower.equals("javascript")
                || lower.equals("data")
                || lower.equals("intent")) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            char c = prefix.charAt(i);
            boolean ok =
                    (c >= 'a' && c <= 'z')
                            || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9')
                            || c == '.'
                            || c == '_'
                            || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    public static final int MAX_URL_WRAP_ROWS = 6;

    public static UrlHit findHttpUrlAcrossWrap(java.util.List<String> lines, int row1Based, int col1Based) {
        return findHttpUrlAcrossWrap(lines, row1Based, col1Based, null);
    }

    /**
     * Resolves an {@code http(s)} URL that may soft-wrap across up to {@link #MAX_URL_WRAP_ROWS}
     * contiguous rows (e.g. 69-column portrait mobile grids). When {@code isRowSoftWrappedToNext}
     * is provided, adjacency strictly honors explicit soft-wrap flags for 0-based row indices;
     * otherwise a conservative edge-token heuristic (supporting pure 40-hex SHA middle rows) avoids
     * false-joining unrelated short lines.
     */
    public static UrlHit findHttpUrlAcrossWrap(
            java.util.List<String> lines,
            int row1Based,
            int col1Based,
            java.util.function.IntPredicate isRowSoftWrappedToNext) {
        if (lines == null || row1Based < 1 || row1Based > lines.size() || col1Based < 1) {
            return null;
        }
        int targetIdx = row1Based - 1;
        String current = lines.get(targetIdx);
        if (current == null || current.isEmpty()) {
            return null;
        }
        int clampedCol1 = Math.min(current.length(), col1Based);
        int clampedCol0 = clampedCol1 - 1;

        int startRow = targetIdx;
        if (!hasWhitespaceBefore(current, clampedCol0)) {
            while (startRow > 0
                    && (targetIdx - startRow + 1) < MAX_URL_WRAP_ROWS
                    && canJoinWrappedUrlRows(lines, startRow - 1, isRowSoftWrappedToNext)) {
                startRow--;
                String rowText = lines.get(startRow);
                if (rowText != null && containsAnyWhitespace(rowText)) {
                    break;
                }
            }
        }
        int endRow = targetIdx;
        if (!hasWhitespaceFrom(current, clampedCol0)) {
            while (endRow + 1 < lines.size()
                    && (endRow - startRow + 1) < MAX_URL_WRAP_ROWS
                    && canJoinWrappedUrlRows(lines, endRow, isRowSoftWrappedToNext)) {
                endRow++;
                String rowText = lines.get(endRow);
                if (rowText != null && containsAnyWhitespace(rowText)) {
                    break;
                }
            }
        }
        if (startRow == endRow) {
            return findHttpUrlAt(current, col1Based);
        }
        StringBuilder joined = new StringBuilder();
        int targetOffset = 0;
        for (int r = startRow; r <= endRow; r++) {
            String rowText = lines.get(r);
            if (rowText == null) {
                rowText = "";
            }
            if (r == targetIdx) {
                targetOffset = joined.length();
            }
            joined.append(rowText);
        }
        int joinedCol1Based = targetOffset + clampedCol1;
        UrlHit joinedHit = findHttpUrlAt(joined.toString(), joinedCol1Based);
        if (joinedHit != null) {
            return joinedHit;
        }
        return findHttpUrlAt(current, col1Based);
    }

    private static boolean hasWhitespaceBefore(String s, int col0) {
        int limit = Math.min(col0, s.length());
        for (int i = 0; i < limit; i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasWhitespaceFrom(String s, int col0) {
        for (int i = Math.max(0, col0); i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAnyWhitespace(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isStandaloneProseWord(String token) {
        if (token.length() < 2) {
            return false;
        }
        char first = token.charAt(0);
        if (first < 'A' || first > 'Z') {
            return false;
        }
        int end = token.length();
        char last = token.charAt(end - 1);
        boolean hasSentencePunct =
                last == '.' || last == '!' || last == '?' || last == ':' || last == ';';
        if (!hasSentencePunct) {
            return false;
        }
        end--;
        if (end < 2) {
            return false;
        }
        for (int i = 1; i < end; i++) {
            char c = token.charAt(i);
            if (c < 'a' || c > 'z') {
                return false;
            }
        }
        return true;
    }

    private static boolean canJoinWrappedUrlRows(
            java.util.List<String> lines,
            int upperRowIdx,
            java.util.function.IntPredicate isRowSoftWrappedToNext) {
        String upper = lines.get(upperRowIdx);
        String lower = lines.get(upperRowIdx + 1);
        if (upper == null || lower == null || upper.isEmpty() || lower.isEmpty()) {
            return false;
        }
        if (Character.isWhitespace(upper.charAt(upper.length() - 1))
                || Character.isWhitespace(lower.charAt(0))) {
            return false;
        }
        if (isRowSoftWrappedToNext != null) {
            return isRowSoftWrappedToNext.test(upperRowIdx);
        }
        int ws = 0;
        while (ws < lower.length() && !Character.isWhitespace(lower.charAt(ws))) {
            ws++;
        }
        String firstToken = lower.substring(0, ws);
        String lowerFirst = firstToken.toLowerCase(Locale.ROOT);
        if (lowerFirst.startsWith("http://") || lowerFirst.startsWith("https://")) {
            return false;
        }
        if (isStandaloneProseWord(firstToken)) {
            return false;
        }
        int lastWs = upper.length() - 1;
        while (lastWs >= 0 && !Character.isWhitespace(upper.charAt(lastWs))) {
            lastWs--;
        }
        String tailToken = upper.substring(lastWs + 1);
        for (int i = 0; i < tailToken.length(); i++) {
            char c = tailToken.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                return false;
            }
        }
        return upper.length() >= 16 && !tailToken.isEmpty();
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
