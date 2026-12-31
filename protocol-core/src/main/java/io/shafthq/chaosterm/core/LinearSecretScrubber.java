package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Zero-dependency, zero-regex, Android minSdk 29 zero-desugar safe strict {@code O(n)} linear-time
 * secret scrubber for terminal captures, diff hunks, and diagnostic logs.
 *
 * <p>Scrubs PEM private key blocks, JWT/JWE tokens, prefixed provider API keys, HTTP
 * {@code Authorization} (all standard and custom schemes plus raw tokens), standalone
 * {@code Bearer} tokens, {@code Cookie} / {@code Set-Cookie} headers, {@code X-API-Key} headers,
 * and RFC 3986 URL credentials ({@code scheme://userinfo@host}, including bracketed IPv6 hosts)
 * in bounded linear time with zero regex backtracking and 1:1 Unicode char-offset safety.
 */
public final class LinearSecretScrubber {

    public static final String DEFAULT_REDACTED_TAG = "[REDACTED_TOKEN]";

    private static final String[] KEY_PREFIXES = {
        "sk-ant-", "sk-or-", "sk-proj-", "sk-",
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "AKIA", "ASIA", "AIza"
    };

    private static final String[] AUTH_SCHEMES = {
        "bearer", "basic", "token", "apikey", "digest"
    };

    private LinearSecretScrubber() {
    }

    /** Linear-time scrubber using {@value #DEFAULT_REDACTED_TAG} for all secret categories. */
    public static String scrubSecrets(String raw) {
        return scrubSecretsWithTags(raw, DEFAULT_REDACTED_TAG, DEFAULT_REDACTED_TAG, DEFAULT_REDACTED_TAG);
    }

    /** Shared zero-regex {@code O(n)} scrubber preserving 1:1 char offsets (safe with non-ASCII). */
    public static String scrubSecretsWithTags(
            String raw, String jwtTag, String keyTag, String headerTag) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String effJwt = (jwtTag == null || jwtTag.isEmpty()) ? DEFAULT_REDACTED_TAG : jwtTag;
        String effKey = (keyTag == null || keyTag.isEmpty()) ? DEFAULT_REDACTED_TAG : keyTag;
        String effHeader = (headerTag == null || headerTag.isEmpty()) ? DEFAULT_REDACTED_TAG : headerTag;
        String step0 = scrubPemBlocksLinear(raw, effKey);
        String step1 = scrubJwtsLinear(step0, effJwt);
        String step2 = scrubPrefixedKeysLinear(step1, effKey);
        return scrubAuthHeadersLinear(step2, effHeader);
    }

    /**
     * Strict {@code O(n)} zero-regex scrubber for {@code Authorization}, {@code Bearer},
     * {@code Cookie} / {@code Set-Cookie}, {@code X-API-Key}, and RFC 3986 URL credentials
     * ({@code scheme://user:pass@host} and bracketed IPv6 {@code scheme://user:pass@[::1]:port}).
     */
    public static String scrubAuthHeadersLinear(String s, String headerTag) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        String effTag = (headerTag == null || headerTag.isEmpty()) ? DEFAULT_REDACTED_TAG : headerTag;
        String urlScrubbed = scrubUrlCredentialsLinear(s, effTag);
        int n = urlScrubbed.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            if (isValidLeftBoundary(urlScrubbed, i)) {
                int next = tryMatchHeaderOrBearer(urlScrubbed, i, n, out, effTag);
                if (next > i) {
                    i = next;
                    continue;
                }
            }
            out.append(urlScrubbed.charAt(i));
            i++;
        }
        return out.toString();
    }

    /**
     * Strict {@code O(n)} single-pass URL userinfo scrubber replacing {@code user:pass} or
     * {@code token} in {@code scheme://userinfo@host} (including IPv6 bracketed hosts) without
     * backtracking. Stops on whitespace, quotes, path/query delimiters, and prose delimiters
     * ({@code ,}, {@code ;}) to avoid false-positive redaction across adjacent CSV/log fields.
     */
    static String scrubUrlCredentialsLinear(String s, String headerTag) {
        if (s == null || s.isEmpty() || s.indexOf("://") < 0 || s.indexOf('@') < 0) {
            return s == null ? "" : s;
        }
        int n = s.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int pos = 0;
        while (pos < n) {
            int sep = s.indexOf("://", pos);
            if (sep < 0) {
                break;
            }
            int authStart = sep + 3;
            if (!hasValidUrlSchemeBefore(s, sep)) {
                pos = authStart;
                continue;
            }
            int p = authStart;
            int lastAt = -1;
            boolean bracketedIpv6Host = false;
            while (p < n) {
                char c = s.charAt(p);
                if (c == '[' && lastAt > authStart && p == lastAt + 1) {
                    int closeBracket = scanBracketedIpv6Host(s, p, n);
                    if (closeBracket > p + 1) {
                        bracketedIpv6Host = true;
                        p = closeBracket + 1;
                        if (p < n && s.charAt(p) == ':') {
                            p++;
                            while (p < n && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                                p++;
                            }
                        }
                    }
                    break;
                }
                if (c <= ' ' || c == '\u007F'
                        || c == '/' || c == '?' || c == '#'
                        || c == '"' || c == '\'' || c == '<' || c == '>'
                        || c == '{' || c == '}' || c == '[' || c == ']'
                        || c == ')' || c == ',' || c == ';') {
                    break;
                }
                if (isLiteralEscapedWhitespace(s, p, n)) {
                    break;
                }
                if (c == ':' && p + 2 < n && s.charAt(p + 1) == '/' && s.charAt(p + 2) == '/') {
                    break;
                }
                if (c == '@') {
                    lastAt = p;
                }
                p++;
            }
            if (lastAt > authStart && (bracketedIpv6Host || lastAt + 1 < p)) {
                if (out == null) {
                    out = new StringBuilder(n);
                }
                out.append(s, copiedUpTo, authStart).append(headerTag);
                copiedUpTo = lastAt;
            }
            pos = Math.max(p, authStart);
        }
        if (out == null) {
            return s;
        }
        out.append(s, copiedUpTo, n);
        return out.toString();
    }

    private static int scanBracketedIpv6Host(String s, int openBracketIdx, int n) {
        int p = openBracketIdx + 1;
        boolean sawColon = false;
        while (p < n) {
            char c = s.charAt(p);
            if (c == ']') {
                return sawColon ? p : -1;
            }
            if (c == ':') {
                sawColon = true;
                p++;
                continue;
            }
            if (isAsciiHex(c) || c == '.' || c == '%' || c == '_' || c == '-' || isAsciiAlphaNum(c)) {
                p++;
                continue;
            }
            return -1;
        }
        return -1;
    }

    private static boolean hasValidUrlSchemeBefore(String s, int sep) {
        if (sep <= 0) {
            return false;
        }
        int start = sep;
        int minStart = Math.max(0, sep - 32);
        while (start > minStart && isUrlSchemeChar(s.charAt(start - 1))) {
            start--;
        }
        if (start == sep) {
            return false;
        }
        if (start + 1 < sep
                && (s.charAt(start) == 'n' || s.charAt(start) == 'r' || s.charAt(start) == 't')
                && hasOddPrecedingBackslashes(s, start)) {
            start++;
        }
        if (start >= sep || !isAsciiAlpha(s.charAt(start))) {
            return false;
        }
        return isValidLeftBoundary(s, start);
    }

    private static String scrubPemBlocksLinear(String s, String keyTag) {
        int idx = s.indexOf("-----BEGIN ");
        if (idx < 0) {
            return s;
        }
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int pos = 0;
        while (idx >= 0) {
            int headerEnd = -1;
            int limit = Math.min(n, idx + 81);
            for (int k = idx + 11; k < limit; k++) {
                char c = s.charAt(k);
                if (c == '\n' || c == '\r') {
                    break;
                }
                if (c == '-' && s.startsWith("-----", k)) {
                    headerEnd = k;
                    break;
                }
            }
            if (headerEnd >= 0) {
                String label = s.substring(idx + 11, headerEnd);
                if (label.contains("PRIVATE KEY")) {
                    out.append(s, pos, idx);
                    out.append(keyTag);
                    String endMarker = "-----END " + label + "-----";
                    int endIdx = s.indexOf(endMarker, headerEnd + 5);
                    pos = (endIdx >= 0) ? endIdx + endMarker.length() : n;
                    idx = s.indexOf("-----BEGIN ", pos);
                    continue;
                }
            }
            out.append(s, pos, idx + 11);
            pos = idx + 11;
            idx = s.indexOf("-----BEGIN ", pos);
        }
        out.append(s, pos, n);
        return out.toString();
    }

    private static String scrubJwtsLinear(String s, String jwtTag) {
        if (!s.contains("eyJ")) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            if (isJwtRunChar(s.charAt(i))) {
                int j = i;
                while (j < n && isJwtRunChar(s.charAt(j))) {
                    j++;
                }
                out.append(redactJwtRun(s, i, j, jwtTag));
                i = j;
            } else {
                out.append(s.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    private static String redactJwtRun(String full, int runStart, int runEnd, String jwtTag) {
        String run = full.substring(runStart, runEnd);
        if (!run.contains("eyJ")) {
            return run;
        }
        String[] segs = run.split("\\.", -1);
        List<String> out = new ArrayList<>(segs.length);
        int i = 0;
        int segOffset = runStart;
        while (i < segs.length) {
            String seg = segs[i];
            int pos = seg.indexOf("eyJ");
            boolean matched = false;
            while (pos != -1) {
                boolean leftBoundaryOk = isValidLeftBoundary(full, segOffset + pos);
                if (leftBoundaryOk && seg.length() - pos - 3 >= 8) {
                    boolean isJwe5 = i + 4 < segs.length
                            && (segs[i + 1].isEmpty() || segs[i + 1].length() >= 8)
                            && segs[i + 2].length() >= 8
                            && segs[i + 3].length() >= 8
                            && segs[i + 4].length() >= 8;
                    boolean isJws3 = i + 2 < segs.length
                            && segs[i + 1].length() >= 8
                            && segs[i + 2].length() >= 8;
                    boolean isUnsignedJws = i + 2 < segs.length
                            && segs[i + 1].length() >= 8
                            && segs[i + 2].isEmpty();
                    if (isJwe5) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        int consume = 5;
                        while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                            consume++;
                        }
                        for (int c = 0; c < consume; c++) {
                            segOffset += segs[i + c].length() + 1;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                    if (isJws3) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        int consume = 3;
                        while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                            consume++;
                        }
                        for (int c = 0; c < consume; c++) {
                            segOffset += segs[i + c].length() + 1;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                    if (isUnsignedJws) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        for (int c = 0; c < 3; c++) {
                            segOffset += segs[i + c].length() + 1;
                        }
                        i += 3;
                        matched = true;
                        break;
                    }
                }
                pos = seg.indexOf("eyJ", pos + 1);
            }
            if (!matched) {
                out.add(seg);
                segOffset += seg.length() + 1;
                i++;
            }
        }
        return String.join(".", out);
    }

    private static String scrubPrefixedKeysLinear(String s, String keyTag) {
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            int matchedEnd = -1;
            if (isValidLeftBoundary(s, i)) {
                for (String prefix : KEY_PREFIXES) {
                    if (s.startsWith(prefix, i)) {
                        int j = i + prefix.length();
                        while (j < n && isKeyChar(s.charAt(j))) {
                            j++;
                        }
                        if (j - (i + prefix.length()) >= 8) {
                            matchedEnd = j;
                            break;
                        }
                    }
                }
            }
            if (matchedEnd >= 0) {
                out.append(keyTag);
                i = matchedEnd;
                continue;
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static int tryMatchHeaderOrBearer(
            String s, int start, int n, StringBuilder out, String headerTag) {
        if (s.regionMatches(true, start, "x-api-key", 0, 9)) {
            int p = skipOptionalQuote(s, start + 9, n);
            p = skipHorizontalWs(s, p, n);
            if (p < n && s.charAt(p) == ':') {
                p = skipHorizontalWs(s, p + 1, n);
                int quoteMode = detectQuoteMode(s, p, n);
                int valStart = p + quoteAdvance(quoteMode);
                int valEnd = scanAuthValue(s, valStart, n, quoteMode);
                if (valEnd > valStart) {
                    out.append(s, start, valStart).append(headerTag);
                    return valEnd;
                }
                out.append(s, start, valStart);
                return valStart;
            }
            out.append(s, start, p);
            return p;
        }
        if (s.regionMatches(true, start, "set-cookie", 0, 10)) {
            return matchCookieHeader(s, start, 10, n, out, headerTag);
        }
        if (s.regionMatches(true, start, "cookie", 0, 6)
                && (start == 0 || s.charAt(start - 1) != '-')) {
            return matchCookieHeader(s, start, 6, n, out, headerTag);
        }
        if (s.regionMatches(true, start, "authorization", 0, 13)) {
            int p = skipOptionalQuote(s, start + 13, n);
            p = skipHorizontalWs(s, p, n);
            if (p < n && s.charAt(p) == ':') {
                p = skipHorizontalWs(s, p + 1, n);
                int outerQuote = detectQuoteMode(s, p, n);
                int valOrigin = p + quoteAdvance(outerQuote);
                if (outerQuote == 0 && startsWithHeaderKeywordColon(s, valOrigin, n)) {
                    out.append(s, start, valOrigin);
                    return valOrigin;
                }
                int schemeLen = matchKnownAuthScheme(s, valOrigin, n);
                if (schemeLen > 0) {
                    boolean isDigest = (schemeLen == 6 && s.regionMatches(true, valOrigin, "digest", 0, 6));
                    boolean isMultiParamCapable =
                            (schemeLen == 5 && s.regionMatches(true, valOrigin, "token", 0, 5))
                                    || (schemeLen == 6 && s.regionMatches(true, valOrigin, "apikey", 0, 6));
                    int afterScheme = valOrigin + schemeLen;
                    int afterWs = skipHorizontalWs(s, afterScheme, n);
                    if (afterWs > afterScheme) {
                        int quoteMode = (outerQuote != 0) ? outerQuote : detectQuoteMode(s, afterWs, n);
                        int valStart = (outerQuote != 0) ? afterWs : (afterWs + quoteAdvance(quoteMode));
                        int valEnd = scanAuthCredentialValue(
                                s, valStart, n, quoteMode, isDigest, isMultiParamCapable);
                        if (valEnd > valStart) {
                            out.append(s, start, valStart).append(headerTag);
                            return valEnd;
                        }
                        out.append(s, start, valStart);
                        return valStart;
                    }
                    out.append(s, start, afterWs);
                    return afterWs;
                }
                int firstTokEnd = scanAuthValue(s, valOrigin, n, outerQuote);
                if (firstTokEnd > valOrigin) {
                    int afterFirstWs = skipHorizontalWs(s, firstTokEnd, n);
                    if (afterFirstWs > firstTokEnd
                            && looksLikeCustomAuthScheme(s, valOrigin, firstTokEnd)
                            && !startsWithHeaderKeywordColon(s, afterFirstWs, n)) {
                        int credQuote = (outerQuote != 0)
                                ? outerQuote
                                : detectQuoteMode(s, afterFirstWs, n);
                        int credStart = (outerQuote != 0)
                                ? afterFirstWs
                                : (afterFirstWs + quoteAdvance(credQuote));
                        int credEnd = scanAuthCredentialValue(
                                s, credStart, n, credQuote, false, true);
                        if (credEnd > credStart) {
                            out.append(s, start, credStart).append(headerTag);
                            return credEnd;
                        }
                        out.append(s, start, credStart);
                        return credStart;
                    }
                    out.append(s, start, valOrigin).append(headerTag);
                    return firstTokEnd;
                }
                out.append(s, start, valOrigin);
                return valOrigin;
            }
            out.append(s, start, p);
            return p;
        }
        if (s.regionMatches(true, start, "bearer", 0, 6)) {
            int afterScheme = start + 6;
            int afterWs = skipHorizontalWs(s, afterScheme, n);
            if (afterWs > afterScheme) {
                int quoteMode = detectQuoteMode(s, afterWs, n);
                int valStart = afterWs + quoteAdvance(quoteMode);
                int valEnd = scanAuthValue(s, valStart, n, quoteMode);
                if (looksLikeBearerToken(s, valStart, valEnd)) {
                    out.append(s, start, valStart).append(headerTag);
                    return valEnd;
                }
            }
            out.append(s, start, afterWs);
            return afterWs;
        }
        return start;
    }

    private static boolean startsWithHeaderKeywordColon(String s, int pos, int n) {
        int kwLen;
        if (s.regionMatches(true, pos, "authorization", 0, 13)) {
            kwLen = 13;
        } else if (s.regionMatches(true, pos, "x-api-key", 0, 9)) {
            kwLen = 9;
        } else if (s.regionMatches(true, pos, "set-cookie", 0, 10)) {
            kwLen = 10;
        } else if (s.regionMatches(true, pos, "cookie", 0, 6)) {
            kwLen = 6;
        } else {
            return false;
        }
        int p = skipOptionalQuote(s, pos + kwLen, n);
        p = skipHorizontalWs(s, p, n);
        return p < n && s.charAt(p) == ':';
    }

    private static int scanAuthCredentialValue(
            String s,
            int credStart,
            int n,
            int quoteMode,
            boolean forceMultiParam,
            boolean allowMultiParamUpgrade) {
        if (forceMultiParam) {
            return scanLineOrQuotedHeaderValue(s, credStart, n, quoteMode);
        }
        int singleEnd = scanAuthValue(s, credStart, n, quoteMode);
        if (!allowMultiParamUpgrade || singleEnd <= credStart) {
            return singleEnd;
        }
        boolean multiParam = containsChar(s, credStart, singleEnd, '=')
                || containsChar(s, credStart, singleEnd, ':')
                || (singleEnd < n && (s.charAt(singleEnd) == ',' || s.charAt(singleEnd) == ';'));
        return multiParam
                ? scanLineOrQuotedHeaderValue(s, credStart, n, quoteMode)
                : singleEnd;
    }

    private static boolean looksLikeCustomAuthScheme(String s, int start, int end) {
        int len = end - start;
        if (len < 1 || len > 24 || !isAsciiAlphaNum(s.charAt(start))) {
            return false;
        }
        for (int k = start + 1; k < end; k++) {
            char c = s.charAt(k);
            if (!isAsciiAlphaNum(c) && c != '-' && c != '_' && c != '/' && c != '.' && c != '+') {
                return false;
            }
        }
        return true;
    }

    private static boolean containsChar(String s, int start, int end, char needle) {
        for (int k = start; k < end; k++) {
            if (s.charAt(k) == needle) {
                return true;
            }
        }
        return false;
    }

    private static int matchCookieHeader(
            String s, int start, int nameLen, int n, StringBuilder out, String headerTag) {
        int p = skipOptionalQuote(s, start + nameLen, n);
        p = skipHorizontalWs(s, p, n);
        if (p < n && s.charAt(p) == ':') {
            p = skipHorizontalWs(s, p + 1, n);
            int quoteMode = detectQuoteMode(s, p, n);
            int valStart = p + quoteAdvance(quoteMode);
            int valEnd = scanLineOrQuotedHeaderValue(s, valStart, n, quoteMode);
            if (valEnd > valStart) {
                out.append(s, start, valStart).append(headerTag);
                return valEnd;
            }
            out.append(s, start, valStart);
            return valStart;
        }
        out.append(s, start, p);
        return p;
    }

    private static int matchKnownAuthScheme(String s, int p, int n) {
        for (String scheme : AUTH_SCHEMES) {
            int len = scheme.length();
            if (p + len <= n && s.regionMatches(true, p, scheme, 0, len)) {
                int after = p + len;
                if (after == n) {
                    return len;
                }
                char c = s.charAt(after);
                if (c <= ' ' || c == '\u007F' || c == '"' || c == '\''
                        || c == ',' || c == ';' || c == '}' || c == '{'
                        || c == ']' || c == '[' || c == ')' || c == '<' || c == '>') {
                    return len;
                }
            }
        }
        return 0;
    }

    /** 0 = unquoted, 1 = ", 2 = ', 3 = \", 4 = \'. */
    private static int detectQuoteMode(String s, int p, int n) {
        if (p >= n) {
            return 0;
        }
        char c = s.charAt(p);
        if (c == '"') {
            return 1;
        }
        if (c == '\'') {
            return 2;
        }
        if (c == '\\' && p + 1 < n) {
            char next = s.charAt(p + 1);
            if (next == '"') {
                return 3;
            }
            if (next == '\'') {
                return 4;
            }
        }
        return 0;
    }

    private static int quoteAdvance(int quoteMode) {
        return quoteMode == 0 ? 0 : (quoteMode <= 2 ? 1 : 2);
    }

    private static int skipOptionalQuote(String s, int p, int n) {
        return p + quoteAdvance(detectQuoteMode(s, p, n));
    }

    private static int skipHorizontalWs(String s, int p, int n) {
        while (p < n && (s.charAt(p) == ' ' || s.charAt(p) == '\t')) {
            p++;
        }
        return p;
    }

    private static int scanAuthValue(String s, int p, int n, int quoteMode) {
        while (p < n) {
            char c = s.charAt(p);
            if (c <= ' ' || c == '\u007F' || isLiteralEscapedWhitespace(s, p, n)) {
                break;
            }
            if (quoteMode == 1 || quoteMode == 2) {
                char q = (quoteMode == 1) ? '"' : '\'';
                if (c == q) {
                    break;
                }
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == q || s.charAt(p + 1) == '\\')) {
                    p += 2;
                    continue;
                }
            } else if (quoteMode == 3 || quoteMode == 4) {
                char q = (quoteMode == 3) ? '"' : '\'';
                if (c == '\\') {
                    int bs = 1;
                    while (p + bs < n && s.charAt(p + bs) == '\\') {
                        bs++;
                    }
                    if (p + bs < n && s.charAt(p + bs) == q) {
                        if ((bs & 3) == 1) {
                            return p + bs - 1;
                        }
                        p += bs + 1;
                        continue;
                    }
                    p += bs;
                    continue;
                }
            } else {
                if (c == '"' || c == '\'' || c == ',' || c == ';' || c == '}' || c == '{'
                        || c == ']' || c == '[' || c == ')' || c == '<' || c == '>') {
                    break;
                }
            }
            p++;
        }
        return p;
    }

    /**
     * Scans a multi-token header value (such as {@code Cookie}, {@code Set-Cookie},
     * {@code Authorization: Digest}, or {@code Authorization: AWS4-HMAC-SHA256}) linearly up to
     * its closing quote or line break.
     */
    private static int scanLineOrQuotedHeaderValue(String s, int start, int n, int quoteMode) {
        int p = start;
        while (p < n) {
            char c = s.charAt(p);
            if (c == '\r' || c == '\n' || c == '\u0000' || isLiteralEscapedWhitespace(s, p, n)) {
                break;
            }
            if (quoteMode == 1 || quoteMode == 2) {
                char q = (quoteMode == 1) ? '"' : '\'';
                if (c == q) {
                    break;
                }
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == q || s.charAt(p + 1) == '\\')) {
                    p += 2;
                    continue;
                }
            } else if (quoteMode == 3 || quoteMode == 4) {
                char q = (quoteMode == 3) ? '"' : '\'';
                if (c == '\\') {
                    int bs = 1;
                    while (p + bs < n && s.charAt(p + bs) == '\\') {
                        bs++;
                    }
                    if (p + bs < n && s.charAt(p + bs) == q) {
                        if ((bs & 3) == 1) {
                            return p + bs - 1;
                        }
                        p += bs + 1;
                        continue;
                    }
                    p += bs;
                    continue;
                }
            } else {
                if (c == '}' || c == ']' || c == '<' || c == '>') {
                    break;
                }
            }
            p++;
        }
        if (quoteMode == 0) {
            while (p > start && (s.charAt(p - 1) == ' ' || s.charAt(p - 1) == '\t')) {
                p--;
            }
        }
        return p;
    }

    private static boolean looksLikeBearerToken(String s, int start, int end) {
        int len = end - start;
        if (len < 8) {
            return false;
        }
        if (len >= 20) {
            return true;
        }
        for (int k = start; k < end; k++) {
            char c = s.charAt(k);
            if ((c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
                    || c == '+' || c == '/' || c == '=') {
                return true;
            }
        }
        return false;
    }

    private static boolean isLiteralEscapedWhitespace(String s, int p, int n) {
        if (s.charAt(p) != '\\' || p + 1 >= n) {
            return false;
        }
        char next = s.charAt(p + 1);
        return (next == 'n' || next == 'r' || next == 't') && hasOddPrecedingBackslashes(s, p + 1);
    }

    private static boolean isValidLeftBoundary(String s, int i) {
        if (i <= 0) {
            return true;
        }
        char prev = s.charAt(i - 1);
        if (!isAsciiAlphaNum(prev)) {
            return true;
        }
        return (prev == 'n' || prev == 'r' || prev == 't') && hasOddPrecedingBackslashes(s, i - 1);
    }

    private static boolean hasOddPrecedingBackslashes(String s, int idx) {
        int bs = 0;
        int k = idx - 1;
        while (k >= 0 && s.charAt(k) == '\\') {
            bs++;
            k--;
        }
        return (bs & 1) == 1;
    }

    private static boolean isAsciiAlpha(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    private static boolean isAsciiHex(char c) {
        return (c >= '0' && c <= '9')
                || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F');
    }

    private static boolean isAsciiAlphaNum(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9');
    }

    private static boolean isUrlSchemeChar(char c) {
        return isAsciiAlphaNum(c) || c == '+' || c == '-' || c == '.';
    }

    private static boolean isKeyChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-';
    }

    private static boolean isJwtRunChar(char c) {
        return isKeyChar(c) || c == '.';
    }
}
