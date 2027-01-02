package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Arrays;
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
    public static final int DEFAULT_MIN_PREFIXED_KEY_SUFFIX_LEN = 8;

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

    /**
     * Exact {@code O(n)} redaction result pairing scrubbed text with each output character's origin
     * index in the input string ({@code -1} for characters inserted by a redaction tag).
     */
    public static final class TrackedScrubResult {
        private final String text;
        private final int[] sourceIndices;

        TrackedScrubResult(String text, int[] sourceIndices) {
            this.text = text;
            this.sourceIndices = sourceIndices;
        }

        public String text() {
            return text;
        }

        /**
         * Returns the exact input index for output offset {@code index}, or {@code -1} if that
         * character was emitted by a redaction tag.
         */
        public int sourceIndexAt(int index) {
            return sourceIndices == null ? index : sourceIndices[index];
        }

        int[] rawSourceIndices() {
            return sourceIndices;
        }
    }

    private static final class TrackedBuilder {
        final StringBuilder sb;
        int[] map;
        int len;

        TrackedBuilder(int capacity) {
            this.sb = new StringBuilder(capacity);
            this.map = new int[Math.max(16, capacity)];
        }

        void appendFrom(String src, int[] srcMap, int start, int end) {
            int count = end - start;
            if (count <= 0) {
                return;
            }
            sb.append(src, start, end);
            ensureCapacity(len + count);
            if (srcMap == null) {
                for (int k = 0; k < count; k++) {
                    map[len + k] = start + k;
                }
            } else {
                System.arraycopy(srcMap, start, map, len, count);
            }
            len += count;
        }

        void appendCharFrom(char c, int[] srcMap, int idx) {
            sb.append(c);
            ensureCapacity(len + 1);
            map[len++] = (srcMap == null) ? idx : srcMap[idx];
        }

        void appendTag(String tag) {
            int count = tag.length();
            if (count <= 0) {
                return;
            }
            sb.append(tag);
            ensureCapacity(len + count);
            Arrays.fill(map, len, len + count, -1);
            len += count;
        }

        TrackedScrubResult build() {
            return new TrackedScrubResult(sb.toString(), map);
        }

        private void ensureCapacity(int minCap) {
            if (minCap <= map.length) {
                return;
            }
            int next = Math.max(minCap, map.length + (map.length >> 1) + 16);
            map = Arrays.copyOf(map, next);
        }
    }

    /** Linear-time scrubber using {@value #DEFAULT_REDACTED_TAG} for all secret categories. */
    public static String scrubSecrets(String raw) {
        return scrubSecretsWithTags(raw, DEFAULT_REDACTED_TAG, DEFAULT_REDACTED_TAG, DEFAULT_REDACTED_TAG);
    }

    /** Shared zero-regex {@code O(n)} scrubber preserving 1:1 char offsets (safe with non-ASCII). */
    public static String scrubSecretsWithTags(
            String raw, String jwtTag, String keyTag, String headerTag) {
        return scrubSecretsWithTagsTracked(raw, jwtTag, keyTag, headerTag).text();
    }

    /**
     * Shared zero-regex {@code O(n)} scrubber with caller-configurable prefixed-key minimum suffix
     * length and bare-{@code Bearer} token heuristic.
     */
    public static String scrubSecretsWithTags(
            String raw,
            String jwtTag,
            String keyTag,
            String headerTag,
            int minPrefixedKeySuffixLen,
            boolean redactAllLength8BareBearerTokens) {
        return scrubSecretsWithTagsTracked(
                raw,
                jwtTag,
                keyTag,
                headerTag,
                minPrefixedKeySuffixLen,
                redactAllLength8BareBearerTokens).text();
    }

    /**
     * Exact {@code O(n)} scrubber returning both scrubbed text and per-character origin offsets
     * across all redaction passes without using sentinel tags or substring searching.
     */
    public static TrackedScrubResult scrubSecretsWithTagsTracked(
            String raw, String jwtTag, String keyTag, String headerTag) {
        return scrubSecretsWithTagsTracked(
                raw,
                jwtTag,
                keyTag,
                headerTag,
                DEFAULT_MIN_PREFIXED_KEY_SUFFIX_LEN,
                false);
    }

    /**
     * Exact {@code O(n)} scrubber returning both scrubbed text and per-character origin offsets
     * across all redaction passes with caller-configurable prefixed-key suffix threshold and
     * bare-{@code Bearer} heuristic.
     */
    public static TrackedScrubResult scrubSecretsWithTagsTracked(
            String raw,
            String jwtTag,
            String keyTag,
            String headerTag,
            int minPrefixedKeySuffixLen,
            boolean redactAllLength8BareBearerTokens) {
        if (raw == null || raw.isEmpty()) {
            return new TrackedScrubResult("", null);
        }
        String effJwt = (jwtTag == null || jwtTag.isEmpty()) ? DEFAULT_REDACTED_TAG : jwtTag;
        String effKey = (keyTag == null || keyTag.isEmpty()) ? DEFAULT_REDACTED_TAG : keyTag;
        String effHeader = (headerTag == null || headerTag.isEmpty()) ? DEFAULT_REDACTED_TAG : headerTag;
        int effMinKey = Math.max(1, minPrefixedKeySuffixLen);
        TrackedScrubResult step0 = scrubPemBlocksLinear(new TrackedScrubResult(raw, null), effKey);
        TrackedScrubResult step1 = scrubAuthHeadersTracked(
                step0, effHeader, effKey, effJwt, redactAllLength8BareBearerTokens);
        TrackedScrubResult step2 = scrubJwtsLinear(step1, effJwt);
        return scrubPrefixedKeysLinear(step2, effKey, effMinKey);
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
        return scrubAuthHeadersTracked(
                new TrackedScrubResult(s, null),
                effTag,
                effTag,
                effTag,
                false).text();
    }

    private static TrackedScrubResult scrubAuthHeadersTracked(
            TrackedScrubResult input,
            String effTag,
            String keyTag,
            String jwtTag,
            boolean redactAllLength8BareBearerTokens) {
        TrackedScrubResult urlScrubbed = scrubUrlCredentialsTracked(input, effTag);
        String s = urlScrubbed.text();
        int[] srcMap = urlScrubbed.rawSourceIndices();
        int n = s.length();
        TrackedBuilder out = new TrackedBuilder(n);
        int[] activeQuoteRef = new int[1]; // 0=none, 1=", 2=', 3=\", 4=\'
        int i = 0;
        while (i < n) {
            if (isValidLeftBoundary(s, i)) {
                int next = tryMatchHeaderOrBearer(
                        s, srcMap, i, n, out, effTag, keyTag, jwtTag,
                        redactAllLength8BareBearerTokens, activeQuoteRef);
                if (next > i) {
                    i = next;
                    continue;
                }
            }
            i = advanceQuoteState(s, srcMap, i, n, out, activeQuoteRef);
        }
        return out.build();
    }

    private static int advanceQuoteState(
            String s, int[] srcMap, int i, int n, TrackedBuilder out, int[] activeQuoteRef) {
        char c = s.charAt(i);
        if (c == '\r' || c == '\n' || c == '\u0000') {
            activeQuoteRef[0] = 0;
            out.appendCharFrom(c, srcMap, i);
            return i + 1;
        }
        if (c == '\\') {
            int bs = 1;
            while (i + bs < n && s.charAt(i + bs) == '\\') {
                bs++;
            }
            if (i + bs < n) {
                char after = s.charAt(i + bs);
                if ((after == 'n' || after == 'r') && (bs & 1) == 1) {
                    activeQuoteRef[0] = 0;
                    out.appendFrom(s, srcMap, i, i + bs + 1);
                    return i + bs + 1;
                }
                if (after == '"' || after == '\'') {
                    int aq = activeQuoteRef[0];
                    if (aq == 0) {
                        if ((bs & 3) == 1) {
                            activeQuoteRef[0] = (after == '"') ? 3 : 4;
                        }
                    } else if (aq == 1 || aq == 2) {
                        char openQ = (aq == 1) ? '"' : '\'';
                        if (after == openQ && (bs & 1) == 0) {
                            activeQuoteRef[0] = 0;
                        }
                    } else {
                        char openQ = (aq == 3) ? '"' : '\'';
                        if (after == openQ && (bs & 3) == 1) {
                            activeQuoteRef[0] = 0;
                        }
                    }
                    out.appendFrom(s, srcMap, i, i + bs + 1);
                    return i + bs + 1;
                }
            }
            out.appendFrom(s, srcMap, i, i + bs);
            return i + bs;
        }
        if (c == '"') {
            if (activeQuoteRef[0] == 0) {
                activeQuoteRef[0] = 1;
            } else if (activeQuoteRef[0] == 1) {
                activeQuoteRef[0] = 0;
            }
            out.appendCharFrom(c, srcMap, i);
            return i + 1;
        }
        if (c == '\'') {
            if (activeQuoteRef[0] == 0) {
                if (!isEnglishApostrophe(s, i, n)) {
                    activeQuoteRef[0] = 2;
                }
            } else if (activeQuoteRef[0] == 2) {
                activeQuoteRef[0] = 0;
            }
            out.appendCharFrom(c, srcMap, i);
            return i + 1;
        }
        out.appendCharFrom(c, srcMap, i);
        return i + 1;
    }

    private static boolean isEnglishApostrophe(String s, int i, int n) {
        if (i <= 0 || i + 1 >= n || !isAsciiAlpha(s.charAt(i - 1))) {
            return false;
        }
        char c1 = s.charAt(i + 1);
        if (c1 == 's' || c1 == 't' || c1 == 'm' || c1 == 'd') {
            return i + 2 >= n || !isAsciiAlphaNum(s.charAt(i + 2));
        }
        if (i + 2 < n) {
            char c2 = s.charAt(i + 2);
            if ((c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')) {
                return i + 3 >= n || !isAsciiAlphaNum(s.charAt(i + 3));
            }
        }
        return false;
    }

    /**
     * Strict {@code O(n)} single-pass URL userinfo scrubber replacing {@code user:pass} or
     * {@code token} in {@code scheme://userinfo@host} (including IPv6 bracketed hosts) without
     * backtracking. Stops on whitespace, quotes, path/query delimiters, and prose delimiters
     * ({@code ,}, {@code ;}) to avoid false-positive redaction across adjacent CSV/log fields.
     */
    static String scrubUrlCredentialsLinear(String s, String headerTag) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return scrubUrlCredentialsTracked(new TrackedScrubResult(s, null), headerTag).text();
    }

    private static TrackedScrubResult scrubUrlCredentialsTracked(
            TrackedScrubResult input, String headerTag) {
        String s = input.text();
        if (s.indexOf("://") < 0 || s.indexOf('@') < 0) {
            return input;
        }
        int[] srcMap = input.rawSourceIndices();
        int n = s.length();
        TrackedBuilder out = null;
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
                    out = new TrackedBuilder(n);
                }
                out.appendFrom(s, srcMap, copiedUpTo, authStart);
                out.appendTag(headerTag);
                copiedUpTo = lastAt;
            }
            pos = Math.max(p, authStart);
        }
        if (out == null) {
            return input;
        }
        out.appendFrom(s, srcMap, copiedUpTo, n);
        return out.build();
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

    private static TrackedScrubResult scrubPemBlocksLinear(TrackedScrubResult input, String keyTag) {
        String s = input.text();
        int idx = s.indexOf("-----BEGIN ");
        if (idx < 0) {
            return input;
        }
        int[] srcMap = input.rawSourceIndices();
        int n = s.length();
        TrackedBuilder out = new TrackedBuilder(n);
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
                    out.appendFrom(s, srcMap, pos, idx);
                    out.appendTag(keyTag);
                    String endMarker = "-----END " + label + "-----";
                    int endIdx = s.indexOf(endMarker, headerEnd + 5);
                    pos = (endIdx >= 0) ? endIdx + endMarker.length() : n;
                    idx = s.indexOf("-----BEGIN ", pos);
                    continue;
                }
            }
            out.appendFrom(s, srcMap, pos, idx + 11);
            pos = idx + 11;
            idx = s.indexOf("-----BEGIN ", pos);
        }
        out.appendFrom(s, srcMap, pos, n);
        return out.build();
    }

    private static TrackedScrubResult scrubJwtsLinear(TrackedScrubResult input, String jwtTag) {
        String s = input.text();
        if (!s.contains("eyJ")) {
            return input;
        }
        int[] srcMap = input.rawSourceIndices();
        TrackedBuilder out = new TrackedBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            if (isJwtRunChar(s.charAt(i))) {
                int j = i;
                while (j < n && isJwtRunChar(s.charAt(j))) {
                    j++;
                }
                redactJwtRun(s, srcMap, i, j, jwtTag, out);
                i = j;
            } else {
                out.appendCharFrom(s.charAt(i), srcMap, i);
                i++;
            }
        }
        return out.build();
    }

    private static void redactJwtRun(
            String full, int[] srcMap, int runStart, int runEnd, String jwtTag, TrackedBuilder out) {
        String run = full.substring(runStart, runEnd);
        if (!run.contains("eyJ")) {
            out.appendFrom(full, srcMap, runStart, runEnd);
            return;
        }
        String[] segs = run.split("\\.", -1);
        int i = 0;
        int segOffset = runStart;
        boolean firstOut = true;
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
                    if (isJwe5 || isJws3 || isUnsignedJws) {
                        if (!firstOut) {
                            out.appendCharFrom('.', srcMap, segOffset - 1);
                        }
                        firstOut = false;
                        out.appendFrom(full, srcMap, segOffset, segOffset + pos);
                        out.appendTag(jwtTag);
                        int consume;
                        if (isJwe5) {
                            consume = 5;
                            while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                                consume++;
                            }
                        } else if (isJws3) {
                            consume = 3;
                            while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                                consume++;
                            }
                        } else {
                            consume = 3;
                        }
                        for (int c = 0; c < consume; c++) {
                            segOffset += segs[i + c].length() + 1;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                }
                pos = seg.indexOf("eyJ", pos + 1);
            }
            if (!matched) {
                if (!firstOut) {
                    out.appendCharFrom('.', srcMap, segOffset - 1);
                }
                firstOut = false;
                out.appendFrom(full, srcMap, segOffset, segOffset + seg.length());
                segOffset += seg.length() + 1;
                i++;
            }
        }
    }

    private static TrackedScrubResult scrubPrefixedKeysLinear(
            TrackedScrubResult input, String keyTag, int minPrefixedKeySuffixLen) {
        String s = input.text();
        int[] srcMap = input.rawSourceIndices();
        int n = s.length();
        TrackedBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < n) {
            int matchedEnd = -1;
            if (isValidLeftBoundary(s, i)) {
                for (String prefix : KEY_PREFIXES) {
                    if (s.startsWith(prefix, i)) {
                        int j = i + prefix.length();
                        while (j < n && isKeyChar(s.charAt(j))) {
                            j++;
                        }
                        if (j - (i + prefix.length()) >= minPrefixedKeySuffixLen) {
                            matchedEnd = j;
                            break;
                        }
                    }
                }
            }
            if (matchedEnd >= 0) {
                if (out == null) {
                    out = new TrackedBuilder(n);
                }
                out.appendFrom(s, srcMap, copiedUpTo, i);
                out.appendTag(keyTag);
                copiedUpTo = matchedEnd;
                i = matchedEnd;
                continue;
            }
            i++;
        }
        if (out == null) {
            return input;
        }
        out.appendFrom(s, srcMap, copiedUpTo, n);
        return out.build();
    }

    private static int tryMatchHeaderOrBearer(
            String s,
            int[] srcMap,
            int start,
            int n,
            TrackedBuilder out,
            String headerTag,
            String keyTag,
            String jwtTag,
            boolean redactAllLength8BareBearerTokens,
            int[] activeQuoteRef) {
        if (s.regionMatches(true, start, "x-api-key", 0, 9)) {
            int keyCloseQ = detectQuoteMode(s, start + 9, n);
            int afterKey = start + 9 + quoteAdvance(keyCloseQ);
            int p = skipHorizontalWs(s, afterKey, n);
            if (p < n && s.charAt(p) == ':') {
                if (keyCloseQ != 0 && keyCloseQ == activeQuoteRef[0]) {
                    activeQuoteRef[0] = 0;
                }
                p = skipHorizontalWs(s, p + 1, n);
                return matchSingleTokenHeaderValue(
                        s, srcMap, start, p, n, out, headerTag, keyTag, jwtTag, activeQuoteRef, false, false);
            }
            out.appendFrom(s, srcMap, start, start + 9);
            return start + 9;
        }
        if (s.regionMatches(true, start, "set-cookie", 0, 10)) {
            return matchCookieHeader(s, srcMap, start, 10, n, out, headerTag, keyTag, jwtTag, activeQuoteRef);
        }
        if (s.regionMatches(true, start, "cookie", 0, 6)
                && (start == 0 || s.charAt(start - 1) != '-')) {
            return matchCookieHeader(s, srcMap, start, 6, n, out, headerTag, keyTag, jwtTag, activeQuoteRef);
        }
        if (s.regionMatches(true, start, "authorization", 0, 13)) {
            int keyCloseQ = detectQuoteMode(s, start + 13, n);
            int afterKey = start + 13 + quoteAdvance(keyCloseQ);
            int p = skipHorizontalWs(s, afterKey, n);
            if (p < n && s.charAt(p) == ':') {
                if (keyCloseQ != 0 && keyCloseQ == activeQuoteRef[0]) {
                    activeQuoteRef[0] = 0;
                }
                p = skipHorizontalWs(s, p + 1, n);
                int enclosing = activeQuoteRef[0];
                int qAtP = detectQuoteMode(s, p, n);
                if (enclosing != 0 && qAtP == enclosing) {
                    int afterClose = p + quoteAdvance(enclosing);
                    if (isClosingQuoteRightBoundary(s, afterClose, n, true)) {
                        out.appendFrom(s, srcMap, start, p);
                        return p;
                    }
                    // Bash concatenation ("Authorization: "value): outer quote closes here.
                    activeQuoteRef[0] = 0;
                    enclosing = 0;
                    p = afterClose;
                    qAtP = detectQuoteMode(s, p, n);
                }
                int outerQuote;
                int valOrigin;
                boolean openedAtP = false;
                boolean innerQuoteInsideEnclosing = false;
                if (enclosing == 0) {
                    if (qAtP != 0) {
                        int afterQ = p + quoteAdvance(qAtP);
                        if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                            int afterEmpty = afterQ + quoteAdvance(qAtP);
                            if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                                out.appendFrom(s, srcMap, start, afterEmpty);
                                return afterEmpty;
                            }
                            int concatEnd = scanConcatContinuationEnd(
                                    s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                            out.appendFrom(s, srcMap, start, p);
                            out.appendTag(headerTag);
                            return concatEnd;
                        }
                        outerQuote = qAtP;
                        valOrigin = skipHorizontalWs(s, afterQ, n);
                        openedAtP = true;
                        if (hasMatchingClosingQuote(s, valOrigin, n, qAtP)) {
                            int afterEmpty = valOrigin + quoteAdvance(qAtP);
                            if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                                out.appendFrom(s, srcMap, start, afterEmpty);
                                return afterEmpty;
                            }
                        }
                    } else {
                        outerQuote = 0;
                        valOrigin = peelTripleEscapedQuote(s, p, n);
                    }
                } else {
                    if (qAtP != 0) {
                        int afterQ = p + quoteAdvance(qAtP);
                        if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                            int afterEmpty = afterQ + quoteAdvance(qAtP);
                            if (afterEmpty >= n
                                    || isClosingQuoteRightBoundary(s, afterEmpty, n, true)
                                    || hasMatchingClosingQuote(s, afterEmpty, n, enclosing)) {
                                out.appendFrom(s, srcMap, start, afterEmpty);
                                return afterEmpty;
                            }
                        }
                        outerQuote = qAtP;
                        valOrigin = skipHorizontalWs(s, afterQ, n);
                        innerQuoteInsideEnclosing = true;
                    } else {
                        outerQuote = enclosing;
                        valOrigin = peelTripleEscapedQuote(s, p, n);
                    }
                }
                if (qAtP == 0 && startsWithHeaderKeywordColon(s, valOrigin, n)) {
                    out.appendFrom(s, srcMap, start, valOrigin);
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
                        return matchAuthCredentialAfterScheme(
                                s, srcMap, start, afterWs, n, out, headerTag, keyTag, jwtTag,
                                activeQuoteRef, enclosing, outerQuote, openedAtP,
                                innerQuoteInsideEnclosing, isDigest, isMultiParamCapable);
                    }
                    if (openedAtP) {
                        activeQuoteRef[0] = outerQuote;
                    }
                    out.appendFrom(s, srcMap, start, afterWs);
                    return afterWs;
                }
                int firstTokEnd = scanAuthValue(s, valOrigin, n, outerQuote, headerTag, keyTag, jwtTag);
                if (firstTokEnd > valOrigin) {
                    int afterFirstWs = skipHorizontalWs(s, firstTokEnd, n);
                    if (afterFirstWs > firstTokEnd
                            && looksLikeCustomAuthScheme(s, valOrigin, firstTokEnd)
                            && !startsWithHeaderKeywordColon(s, afterFirstWs, n)) {
                        return matchAuthCredentialAfterScheme(
                                s, srcMap, start, afterFirstWs, n, out, headerTag, keyTag, jwtTag,
                                activeQuoteRef, enclosing, outerQuote, openedAtP,
                                innerQuoteInsideEnclosing, false, true);
                    }
                    if (enclosing != 0 && !innerQuoteInsideEnclosing
                            && !hasMatchingClosingQuote(s, firstTokEnd, n, outerQuote)) {
                        int unquotedEnd = scanAuthValue(s, valOrigin, n, 0, headerTag, keyTag, jwtTag);
                        if (unquotedEnd > valOrigin) {
                            firstTokEnd = unquotedEnd;
                        }
                    }
                    if (enclosing == 0) {
                        if (openedAtP && hasMatchingClosingQuote(s, firstTokEnd, n, outerQuote)) {
                            int afterClose = firstTokEnd + quoteAdvance(outerQuote);
                            if (startsConcatSegment(s, afterClose, n, headerTag, keyTag, jwtTag)) {
                                int concatEnd = scanConcatContinuationEnd(
                                        s, afterClose, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                                out.appendFrom(s, srcMap, start, p);
                                out.appendTag(headerTag);
                                return concatEnd;
                            }
                            activeQuoteRef[0] = outerQuote;
                        } else if (openedAtP) {
                            activeQuoteRef[0] = outerQuote;
                        } else if (outerQuote == 0 && startsConcatSegment(s, firstTokEnd, n, headerTag, keyTag, jwtTag)) {
                            int concatEnd = scanConcatContinuationEnd(
                                    s, firstTokEnd, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                            out.appendFrom(s, srcMap, start, valOrigin);
                            out.appendTag(headerTag);
                            return concatEnd;
                        }
                    }
                    out.appendFrom(s, srcMap, start, valOrigin);
                    out.appendTag(headerTag);
                    return firstTokEnd;
                }
                if (openedAtP) {
                    activeQuoteRef[0] = outerQuote;
                }
                out.appendFrom(s, srcMap, start, valOrigin);
                return valOrigin;
            }
            out.appendFrom(s, srcMap, start, start + 13);
            return start + 13;
        }
        if (s.regionMatches(true, start, "bearer", 0, 6)) {
            int afterScheme = start + 6;
            int afterWs = skipHorizontalWs(s, afterScheme, n);
            if (afterWs > afterScheme) {
                return matchSingleTokenHeaderValue(
                        s, srcMap, start, afterWs, n, out, headerTag, keyTag, jwtTag, activeQuoteRef,
                        true, redactAllLength8BareBearerTokens);
            }
            out.appendFrom(s, srcMap, start, afterWs);
            return afterWs;
        }
        return start;
    }

    private static int peelTripleEscapedQuote(String s, int p, int n) {
        if (p + 3 < n
                && s.charAt(p) == '\\'
                && s.charAt(p + 1) == '\\'
                && s.charAt(p + 2) == '\\'
                && (s.charAt(p + 3) == '"' || s.charAt(p + 3) == '\'')) {
            return p + 4;
        }
        return p;
    }

    private static int matchSingleTokenHeaderValue(
            String s,
            int[] srcMap,
            int start,
            int p,
            int n,
            TrackedBuilder out,
            String headerTag,
            String keyTag,
            String jwtTag,
            int[] activeQuoteRef,
            boolean isBareBearer,
            boolean redactAllLength8BareBearerTokens) {
        int enclosing = activeQuoteRef[0];
        int qAtP = detectQuoteMode(s, p, n);
        if (enclosing != 0 && qAtP == enclosing) {
            int afterClose = p + quoteAdvance(enclosing);
            if (isClosingQuoteRightBoundary(s, afterClose, n, true)) {
                out.appendFrom(s, srcMap, start, p);
                return p;
            }
            // Bash concatenation ("X-API-Key: "value / "Bearer "value): outer quote closes here.
            activeQuoteRef[0] = 0;
            enclosing = 0;
            p = afterClose;
            qAtP = detectQuoteMode(s, p, n);
        }
        if (enclosing == 0) {
            if (qAtP != 0) {
                int afterQ = p + quoteAdvance(qAtP);
                if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                    int afterEmpty = afterQ + quoteAdvance(qAtP);
                    if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                        out.appendFrom(s, srcMap, start, afterEmpty);
                        return afterEmpty;
                    }
                    int concatEnd = scanConcatContinuationEnd(
                            s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                    if (!isBareBearer || looksLikeBearerToken(
                            s, afterEmpty, concatEnd, redactAllLength8BareBearerTokens)) {
                        out.appendFrom(s, srcMap, start, p);
                        out.appendTag(headerTag);
                        return concatEnd;
                    }
                    out.appendFrom(s, srcMap, start, concatEnd);
                    return concatEnd;
                }
                int tokStart = skipHorizontalWs(s, afterQ, n);
                if (hasMatchingClosingQuote(s, tokStart, n, qAtP)) {
                    int afterEmpty = tokStart + quoteAdvance(qAtP);
                    if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                        out.appendFrom(s, srcMap, start, afterEmpty);
                        return afterEmpty;
                    }
                }
                int valEnd = scanAuthValue(s, tokStart, n, qAtP, headerTag, keyTag, jwtTag);
                if (hasMatchingClosingQuote(s, valEnd, n, qAtP)) {
                    int afterClose = valEnd + quoteAdvance(qAtP);
                    if (startsConcatSegment(s, afterClose, n, headerTag, keyTag, jwtTag)) {
                        int concatEnd = scanConcatContinuationEnd(
                                s, afterClose, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                        if (!isBareBearer || looksLikeBearerToken(
                                s, tokStart, concatEnd, redactAllLength8BareBearerTokens)) {
                            out.appendFrom(s, srcMap, start, p);
                            out.appendTag(headerTag);
                            return concatEnd;
                        }
                        out.appendFrom(s, srcMap, start, concatEnd);
                        return concatEnd;
                    }
                }
                if (valEnd > tokStart && (!isBareBearer || looksLikeBearerToken(
                        s, tokStart, valEnd, redactAllLength8BareBearerTokens))) {
                    activeQuoteRef[0] = qAtP;
                    out.appendFrom(s, srcMap, start, afterQ);
                    out.appendTag(headerTag);
                    return valEnd;
                }
                activeQuoteRef[0] = qAtP;
                out.appendFrom(s, srcMap, start, afterQ);
                return afterQ;
            }
            int valEnd = scanAuthValue(s, p, n, 0, headerTag, keyTag, jwtTag);
            if (valEnd > p) {
                if (startsConcatSegment(s, valEnd, n, headerTag, keyTag, jwtTag)) {
                    int concatEnd = scanConcatContinuationEnd(
                            s, valEnd, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                    if (!isBareBearer || looksLikeBearerToken(
                            s, p, concatEnd, redactAllLength8BareBearerTokens)) {
                        out.appendFrom(s, srcMap, start, p);
                        out.appendTag(headerTag);
                        return concatEnd;
                    }
                    out.appendFrom(s, srcMap, start, concatEnd);
                    return concatEnd;
                }
                if (!isBareBearer || looksLikeBearerToken(
                        s, p, valEnd, redactAllLength8BareBearerTokens)) {
                    out.appendFrom(s, srcMap, start, p);
                    out.appendTag(headerTag);
                    return valEnd;
                }
            }
            out.appendFrom(s, srcMap, start, p);
            return p;
        }
        // enclosing != 0 and qAtP != enclosing
        if (qAtP != 0) {
            int afterQ = p + quoteAdvance(qAtP);
            if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                int afterEmpty = afterQ + quoteAdvance(qAtP);
                if (afterEmpty >= n
                        || isClosingQuoteRightBoundary(s, afterEmpty, n, true)
                        || hasMatchingClosingQuote(s, afterEmpty, n, enclosing)) {
                    out.appendFrom(s, srcMap, start, afterEmpty);
                    return afterEmpty;
                }
                int afterSeg = scanAuthValue(s, afterEmpty, n, enclosing, headerTag, keyTag, jwtTag);
                if (afterSeg > afterEmpty && (!isBareBearer || looksLikeBearerToken(
                        s, afterEmpty, afterSeg, redactAllLength8BareBearerTokens))) {
                    out.appendFrom(s, srcMap, start, afterEmpty);
                    out.appendTag(headerTag);
                    return afterSeg;
                }
                out.appendFrom(s, srcMap, start, afterEmpty);
                return afterEmpty;
            }
            int tokStart = skipHorizontalWs(s, afterQ, n);
            int valEnd = scanAuthValue(s, tokStart, n, qAtP, headerTag, keyTag, jwtTag);
            if (!hasMatchingClosingQuote(s, valEnd, n, qAtP)) {
                int fallbackEnd = scanAuthValue(s, tokStart, n, enclosing, headerTag, keyTag, jwtTag);
                if (fallbackEnd > tokStart) {
                    valEnd = fallbackEnd;
                }
            }
            if (valEnd > tokStart && (!isBareBearer || looksLikeBearerToken(
                    s, tokStart, valEnd, redactAllLength8BareBearerTokens))) {
                out.appendFrom(s, srcMap, start, afterQ);
                out.appendTag(headerTag);
                return valEnd;
            }
            out.appendFrom(s, srcMap, start, afterQ);
            return afterQ;
        }
        int valEnd = scanAuthValue(s, p, n, enclosing, headerTag, keyTag, jwtTag);
        if (!hasMatchingClosingQuote(s, valEnd, n, enclosing)) {
            int unquotedEnd = scanAuthValue(s, p, n, 0, headerTag, keyTag, jwtTag);
            if (unquotedEnd > p) {
                valEnd = unquotedEnd;
            }
        }
        if (valEnd > p && (!isBareBearer || looksLikeBearerToken(
                s, p, valEnd, redactAllLength8BareBearerTokens))) {
            out.appendFrom(s, srcMap, start, p);
            out.appendTag(headerTag);
            return valEnd;
        }
        out.appendFrom(s, srcMap, start, p);
        return p;
    }

    private static int matchAuthCredentialAfterScheme(
            String s,
            int[] srcMap,
            int start,
            int afterWs,
            int n,
            TrackedBuilder out,
            String headerTag,
            String keyTag,
            String jwtTag,
            int[] activeQuoteRef,
            int enclosing,
            int outerQuote,
            boolean openedAtP,
            boolean innerQuoteInsideEnclosing,
            boolean isDigest,
            boolean isMultiParamCapable) {
        int valStart = afterWs;
        int quoteMode = outerQuote;
        boolean openedInnerAtCred = false;
        boolean innerCredInsideEnclosing = false;
        if (outerQuote == 0) {
            int innerQ = detectQuoteMode(s, afterWs, n);
            if (innerQ != 0) {
                int afterInnerQ = afterWs + quoteAdvance(innerQ);
                if (hasMatchingClosingQuote(s, afterInnerQ, n, innerQ)) {
                    int afterEmpty = afterInnerQ + quoteAdvance(innerQ);
                    if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                        out.appendFrom(s, srcMap, start, afterEmpty);
                        return afterEmpty;
                    }
                    int concatEnd = scanConcatContinuationEnd(
                            s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                    out.appendFrom(s, srcMap, start, afterWs);
                    out.appendTag(headerTag);
                    return concatEnd;
                }
                quoteMode = innerQ;
                valStart = afterInnerQ;
                openedInnerAtCred = true;
            }
        } else if (enclosing != 0 && !innerQuoteInsideEnclosing) {
            int innerQ = detectQuoteMode(s, afterWs, n);
            if (innerQ == enclosing) {
                int afterClose = afterWs + quoteAdvance(enclosing);
                if (isClosingQuoteRightBoundary(s, afterClose, n, true)) {
                    out.appendFrom(s, srcMap, start, afterWs);
                    return afterWs;
                }
                // Bash concat ("Authorization: Bearer "val or "Authorization: Digest "val)
                activeQuoteRef[0] = 0;
                enclosing = 0;
                outerQuote = 0;
                valStart = afterClose;
                int nextQ = detectQuoteMode(s, valStart, n);
                if (nextQ != 0) {
                    int afterNextQ = valStart + quoteAdvance(nextQ);
                    if (hasMatchingClosingQuote(s, afterNextQ, n, nextQ)) {
                        int afterEmpty = afterNextQ + quoteAdvance(nextQ);
                        if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                            out.appendFrom(s, srcMap, start, afterEmpty);
                            return afterEmpty;
                        }
                        int concatEnd = scanConcatContinuationEnd(
                                s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                        out.appendFrom(s, srcMap, start, valStart);
                        out.appendTag(headerTag);
                        return concatEnd;
                    }
                    quoteMode = nextQ;
                    valStart = afterNextQ;
                    openedInnerAtCred = true;
                } else {
                    quoteMode = 0;
                }
            } else if (innerQ != 0) {
                int afterInnerQ = afterWs + quoteAdvance(innerQ);
                if (hasMatchingClosingQuote(s, afterInnerQ, n, innerQ)) {
                    int afterEmpty = afterInnerQ + quoteAdvance(innerQ);
                    if (afterEmpty >= n
                            || isClosingQuoteRightBoundary(s, afterEmpty, n, true)
                            || hasMatchingClosingQuote(s, afterEmpty, n, enclosing)) {
                        out.appendFrom(s, srcMap, start, afterEmpty);
                        return afterEmpty;
                    }
                }
                quoteMode = innerQ;
                valStart = afterInnerQ;
                innerCredInsideEnclosing = true;
            }
        }
        int scanStart = (openedInnerAtCred || innerCredInsideEnclosing)
                ? skipHorizontalWs(s, valStart, n)
                : valStart;
        if (openedInnerAtCred && hasMatchingClosingQuote(s, scanStart, n, quoteMode)) {
            int afterEmpty = scanStart + quoteAdvance(quoteMode);
            if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                out.appendFrom(s, srcMap, start, afterEmpty);
                return afterEmpty;
            }
        }
        int valEnd = scanAuthCredentialValue(
                s, scanStart, n, quoteMode, isDigest, isMultiParamCapable,
                headerTag, keyTag, jwtTag);
        if (enclosing != 0 && !innerQuoteInsideEnclosing && !innerCredInsideEnclosing
                && !isDigest && !hasMatchingClosingQuote(s, valEnd, n, quoteMode)) {
            int unquotedEnd = scanAuthCredentialValue(
                    s, scanStart, n, 0, false, isMultiParamCapable,
                    headerTag, keyTag, jwtTag);
            if (unquotedEnd > scanStart) {
                valEnd = unquotedEnd;
            }
        }
        if (enclosing == 0 && !isDigest) {
            if (openedInnerAtCred && hasMatchingClosingQuote(s, valEnd, n, quoteMode)) {
                int afterClose = valEnd + quoteAdvance(quoteMode);
                if (startsConcatSegment(s, afterClose, n, headerTag, keyTag, jwtTag)) {
                    int concatEnd = scanConcatContinuationEnd(
                            s, afterClose, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                    out.appendFrom(s, srcMap, start, afterWs);
                    out.appendTag(headerTag);
                    return concatEnd;
                }
                activeQuoteRef[0] = quoteMode;
            } else if (openedInnerAtCred) {
                activeQuoteRef[0] = quoteMode;
            } else if (openedAtP) {
                activeQuoteRef[0] = outerQuote;
            } else if (quoteMode == 0 && valEnd > scanStart && startsConcatSegment(s, valEnd, n, headerTag, keyTag, jwtTag)) {
                int concatEnd = scanConcatContinuationEnd(
                        s, valEnd, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                out.appendFrom(s, srcMap, start, valStart);
                out.appendTag(headerTag);
                return concatEnd;
            }
        } else if (openedAtP) {
            activeQuoteRef[0] = outerQuote;
        }
        if (valEnd > scanStart) {
            out.appendFrom(s, srcMap, start, valStart);
            out.appendTag(headerTag);
            return valEnd;
        }
        out.appendFrom(s, srcMap, start, valStart);
        return valStart;
    }

    private static boolean startsConcatSegment(
            String s, int pos, int n, String headerTag, String keyTag, String jwtTag) {
        if (pos >= n) {
            return false;
        }
        if (detectQuoteMode(s, pos, n) != 0 || matchedTagLen(s, pos, headerTag, keyTag, jwtTag) > 0) {
            return true;
        }
        char c = s.charAt(pos);
        if (c <= ' ' || c == '\u007F' || isLiteralEscapedWhitespace(s, pos, n)) {
            return false;
        }
        return c != ',' && c != ';' && c != '}' && c != '{'
                && c != ']' && c != '[' && c != ')' && c != '<' && c != '>'
                && c != '|' && c != '&';
    }

    private static int scanConcatContinuationEnd(
            String s,
            int pos,
            int n,
            String headerTag,
            String keyTag,
            String jwtTag,
            int[] activeQuoteRef) {
        int end = pos;
        while (end < n) {
            int segQ = detectQuoteMode(s, end, n);
            if (segQ != 0) {
                int afterQ = end + quoteAdvance(segQ);
                int closePos = scanQuotedSegmentClose(s, afterQ, n, segQ);
                if (hasMatchingClosingQuote(s, closePos, n, segQ)) {
                    end = closePos + quoteAdvance(segQ);
                    continue;
                }
                activeQuoteRef[0] = 0;
                return closePos;
            }
            if (startsConcatSegment(s, end, n, headerTag, keyTag, jwtTag)) {
                int next = scanAuthValue(s, end, n, 0, headerTag, keyTag, jwtTag);
                if (next <= end) {
                    break;
                }
                end = next;
                continue;
            }
            break;
        }
        activeQuoteRef[0] = 0;
        return end;
    }

    private static int scanQuotedSegmentClose(String s, int p, int n, int quoteMode) {
        while (p < n) {
            char c = s.charAt(p);
            if (c == '\r' || c == '\n' || c == '\u0000' || isLiteralEscapedWhitespace(s, p, n)) {
                return p;
            }
            if (quoteMode == 1 || quoteMode == 2) {
                char q = (quoteMode == 1) ? '"' : '\'';
                if (c == q) {
                    return p;
                }
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == q || s.charAt(p + 1) == '\\')) {
                    p += 2;
                    continue;
                }
            } else {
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
            }
            p++;
        }
        return n;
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
            boolean allowMultiParamUpgrade,
            String headerTag,
            String keyTag,
            String jwtTag) {
        if (forceMultiParam) {
            return scanLineOrQuotedHeaderValue(s, credStart, n, quoteMode, headerTag, keyTag, jwtTag);
        }
        int singleEnd = scanAuthValue(s, credStart, n, quoteMode, headerTag, keyTag, jwtTag);
        if (!allowMultiParamUpgrade || singleEnd <= credStart) {
            return singleEnd;
        }
        boolean multiParam = containsChar(s, credStart, singleEnd, '=')
                || containsChar(s, credStart, singleEnd, ':')
                || (singleEnd < n && (s.charAt(singleEnd) == ',' || s.charAt(singleEnd) == ';'));
        return multiParam
                ? scanLineOrQuotedHeaderValue(s, credStart, n, quoteMode, headerTag, keyTag, jwtTag)
                : singleEnd;
    }

    private static boolean looksLikeCustomAuthScheme(String s, int start, int end) {
        int len = end - start;
        if (len < 1 || len > 24 || !isAsciiAlpha(s.charAt(start))) {
            return false;
        }
        for (String prefix : KEY_PREFIXES) {
            if (len > prefix.length() && s.startsWith(prefix, start)) {
                return false;
            }
        }
        if (len >= 12 && s.startsWith("eyJ", start) && containsChar(s, start + 3, end, '.')) {
            return false;
        }
        int slashIdx = -1;
        int digitCount = 0;
        for (int k = start + 1; k < end; k++) {
            char c = s.charAt(k);
            if (c == '/') {
                if (slashIdx >= 0 || digitCount > 0 || k + 1 >= end) {
                    return false;
                }
                slashIdx = k;
                continue;
            }
            if (slashIdx >= 0) {
                if (c >= '0' && c <= '9') {
                    digitCount++;
                    continue;
                }
                if (c == '.' && k > slashIdx + 1 && k + 1 < end && s.charAt(k - 1) != '.') {
                    continue;
                }
                return false;
            }
            if (c >= '0' && c <= '9') {
                digitCount++;
                continue;
            }
            if (!isAsciiAlpha(c) && c != '-') {
                return false;
            }
        }
        if (slashIdx >= 0) {
            return (end - slashIdx - 1) <= 6 && digitCount >= 1;
        }
        return digitCount <= 4;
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
            String s,
            int[] srcMap,
            int start,
            int nameLen,
            int n,
            TrackedBuilder out,
            String headerTag,
            String keyTag,
            String jwtTag,
            int[] activeQuoteRef) {
        int keyCloseQ = detectQuoteMode(s, start + nameLen, n);
        int afterKey = start + nameLen + quoteAdvance(keyCloseQ);
        int p = skipHorizontalWs(s, afterKey, n);
        if (p < n && s.charAt(p) == ':') {
            if (keyCloseQ != 0 && keyCloseQ == activeQuoteRef[0]) {
                activeQuoteRef[0] = 0;
            }
            p = skipHorizontalWs(s, p + 1, n);
            int enclosing = activeQuoteRef[0];
            int qAtP = detectQuoteMode(s, p, n);
            if (enclosing != 0 && qAtP == enclosing) {
                int afterClose = p + quoteAdvance(enclosing);
                if (isClosingQuoteRightBoundary(s, afterClose, n, true)) {
                    out.appendFrom(s, srcMap, start, p);
                    return p;
                }
                // Bash concat ("Cookie: "sid=...): close outer quote, scan single shell arg token.
                activeQuoteRef[0] = 0;
                int nextQ = detectQuoteMode(s, afterClose, n);
                if (nextQ != 0) {
                    int afterNextQ = afterClose + quoteAdvance(nextQ);
                    if (hasMatchingClosingQuote(s, afterNextQ, n, nextQ)) {
                        int afterEmpty = afterNextQ + quoteAdvance(nextQ);
                        if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                            out.appendFrom(s, srcMap, start, afterEmpty);
                            return afterEmpty;
                        }
                        int concatEnd = scanConcatContinuationEnd(
                                s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                        out.appendFrom(s, srcMap, start, afterClose);
                        out.appendTag(headerTag);
                        return concatEnd;
                    }
                    int valEnd = scanLineOrQuotedHeaderValue(
                            s, afterNextQ, n, nextQ, headerTag, keyTag, jwtTag);
                    if (hasMatchingClosingQuote(s, valEnd, n, nextQ)) {
                        int afterSegClose = valEnd + quoteAdvance(nextQ);
                        if (startsConcatSegment(s, afterSegClose, n, headerTag, keyTag, jwtTag)) {
                            int concatEnd = scanConcatContinuationEnd(
                                    s, afterSegClose, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                            out.appendFrom(s, srcMap, start, afterClose);
                            out.appendTag(headerTag);
                            return concatEnd;
                        }
                    }
                    activeQuoteRef[0] = nextQ;
                    if (valEnd > afterNextQ) {
                        out.appendFrom(s, srcMap, start, afterNextQ);
                        out.appendTag(headerTag);
                        return valEnd;
                    }
                    out.appendFrom(s, srcMap, start, afterNextQ);
                    return afterNextQ;
                }
                int tokEnd = scanAuthValue(s, afterClose, n, 0, headerTag, keyTag, jwtTag);
                if (tokEnd > afterClose) {
                    if (startsConcatSegment(s, tokEnd, n, headerTag, keyTag, jwtTag)) {
                        tokEnd = scanConcatContinuationEnd(
                                s, tokEnd, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                    }
                    out.appendFrom(s, srcMap, start, afterClose);
                    out.appendTag(headerTag);
                    return tokEnd;
                }
                out.appendFrom(s, srcMap, start, afterClose);
                return afterClose;
            }
            if (enclosing == 0) {
                if (qAtP != 0) {
                    int afterQ = p + quoteAdvance(qAtP);
                    if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                        int afterEmpty = afterQ + quoteAdvance(qAtP);
                        int afterEmptyWs = skipHorizontalWs(s, afterEmpty, n);
                        if (afterEmptyWs < n && s.charAt(afterEmptyWs) == ';') {
                            int valEnd = scanLineOrQuotedHeaderValue(
                                    s, afterEmptyWs, n, 0, headerTag, keyTag, jwtTag);
                            out.appendFrom(s, srcMap, start, p);
                            out.appendTag(headerTag);
                            return valEnd;
                        }
                        if (!startsConcatSegment(s, afterEmpty, n, headerTag, keyTag, jwtTag)) {
                            out.appendFrom(s, srcMap, start, afterEmpty);
                            return afterEmpty;
                        }
                        int concatEnd = scanConcatContinuationEnd(
                                s, afterEmpty, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                        concatEnd = scanLineOrQuotedHeaderValue(
                                s, concatEnd, n, 0, headerTag, keyTag, jwtTag);
                        out.appendFrom(s, srcMap, start, p);
                        out.appendTag(headerTag);
                        return concatEnd;
                    }
                    int valEnd = scanLineOrQuotedHeaderValue(
                            s, afterQ, n, qAtP, headerTag, keyTag, jwtTag);
                    if (hasMatchingClosingQuote(s, valEnd, n, qAtP)) {
                        int afterInnerClose = valEnd + quoteAdvance(qAtP);
                        int afterInnerWs = skipHorizontalWs(s, afterInnerClose, n);
                        if (afterInnerWs < n && s.charAt(afterInnerWs) == ';') {
                            int fullEnd = scanLineOrQuotedHeaderValue(
                                    s, afterInnerWs, n, 0, headerTag, keyTag, jwtTag);
                            out.appendFrom(s, srcMap, start, p);
                            out.appendTag(headerTag);
                            return fullEnd;
                        }
                        if (startsConcatSegment(s, afterInnerClose, n, headerTag, keyTag, jwtTag)) {
                            int concatEnd = scanConcatContinuationEnd(
                                    s, afterInnerClose, n, headerTag, keyTag, jwtTag, activeQuoteRef);
                            concatEnd = scanLineOrQuotedHeaderValue(
                                    s, concatEnd, n, 0, headerTag, keyTag, jwtTag);
                            out.appendFrom(s, srcMap, start, p);
                            out.appendTag(headerTag);
                            return concatEnd;
                        }
                    }
                    activeQuoteRef[0] = qAtP;
                    if (valEnd > afterQ) {
                        out.appendFrom(s, srcMap, start, afterQ);
                        out.appendTag(headerTag);
                        return valEnd;
                    }
                    out.appendFrom(s, srcMap, start, afterQ);
                    return afterQ;
                }
                int valEnd = scanLineOrQuotedHeaderValue(s, p, n, 0, headerTag, keyTag, jwtTag);
                if (valEnd > p) {
                    out.appendFrom(s, srcMap, start, p);
                    out.appendTag(headerTag);
                    return valEnd;
                }
                out.appendFrom(s, srcMap, start, p);
                return p;
            }
            // enclosing != 0 and qAtP != enclosing
            if (qAtP != 0) {
                int afterQ = p + quoteAdvance(qAtP);
                if (hasMatchingClosingQuote(s, afterQ, n, qAtP)) {
                    int afterEmpty = afterQ + quoteAdvance(qAtP);
                    int afterEmptyWs = skipHorizontalWs(s, afterEmpty, n);
                    if (afterEmptyWs >= n
                            || s.charAt(afterEmptyWs) == '\r'
                            || s.charAt(afterEmptyWs) == '\n'
                            || s.charAt(afterEmptyWs) == '\u0000'
                            || isLiteralEscapedWhitespace(s, afterEmptyWs, n)
                            || hasMatchingClosingQuote(s, afterEmptyWs, n, enclosing)) {
                        out.appendFrom(s, srcMap, start, afterEmpty);
                        return afterEmpty;
                    }
                }
            }
            int valEnd = scanLineOrQuotedHeaderValue(
                    s, p, n, enclosing, headerTag, keyTag, jwtTag);
            if (valEnd > p) {
                out.appendFrom(s, srcMap, start, p);
                out.appendTag(headerTag);
                return valEnd;
            }
            out.appendFrom(s, srcMap, start, p);
            return p;
        }
        out.appendFrom(s, srcMap, start, start + nameLen);
        return start + nameLen;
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

    private static boolean isClosingQuoteRightBoundary(
            String s, int afterQ, int n, boolean allowHorizontalWs) {
        if (afterQ >= n) {
            return true;
        }
        char c = s.charAt(afterQ);
        if (c == '\r' || c == '\n' || c == '\u0000' || c == '\u007F'
                || isLiteralEscapedWhitespace(s, afterQ, n)) {
            return true;
        }
        if (allowHorizontalWs && (c == ' ' || c == '\t')) {
            return true;
        }
        return c == ',' || c == ';' || c == '}' || c == ']'
                || c == ')' || c == '>' || c == '|' || c == '&';
    }

    private static boolean hasMatchingClosingQuote(String s, int valEnd, int n, int quoteMode) {
        if (quoteMode == 1) {
            return valEnd < n && s.charAt(valEnd) == '"';
        }
        if (quoteMode == 2) {
            return valEnd < n && s.charAt(valEnd) == '\'';
        }
        if (quoteMode == 3) {
            return valEnd + 1 < n && s.charAt(valEnd) == '\\' && s.charAt(valEnd + 1) == '"';
        }
        if (quoteMode == 4) {
            return valEnd + 1 < n && s.charAt(valEnd) == '\\' && s.charAt(valEnd + 1) == '\'';
        }
        return false;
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

    private static int scanAuthValue(
            String s, int p, int n, int quoteMode, String headerTag, String keyTag, String jwtTag) {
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
                int skipTagLen = matchedTagLen(s, p, headerTag, keyTag, jwtTag);
                if (skipTagLen > 0) {
                    p += skipTagLen;
                    continue;
                }
                if (c == '\\') {
                    int bs = 1;
                    while (p + bs < n && s.charAt(p + bs) == '\\') {
                        bs++;
                    }
                    if (p + bs < n && (s.charAt(p + bs) == '"' || s.charAt(p + bs) == '\'')) {
                        if ((bs & 1) == 0) {
                            return p + bs;
                        }
                        if ((bs & 3) == 1) {
                            if (isClosingQuoteRightBoundary(s, p + bs + 1, n, true)) {
                                return p + bs - 1;
                            }
                            p += bs + 1;
                            continue;
                        }
                        p += bs + 1;
                        continue;
                    }
                    p += bs;
                    continue;
                }
                if (c == '"' || c == '\'' || c == ',' || c == ';' || c == '}' || c == '{'
                        || c == ']' || c == '[' || c == ')' || c == '<' || c == '>'
                        || c == '|' || c == '&') {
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
    private static int scanLineOrQuotedHeaderValue(
            String s, int start, int n, int quoteMode, String headerTag, String keyTag, String jwtTag) {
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
                int skipTagLen = matchedTagLen(s, p, headerTag, keyTag, jwtTag);
                if (skipTagLen > 0) {
                    p += skipTagLen;
                    continue;
                }
                if (c == '"' || c == '\'') {
                    if (p > start && s.charAt(p - 1) == '=') {
                        p = scanQuotedParamEnd(s, p, n, c);
                        continue;
                    }
                    break;
                }
                if (c == '\\') {
                    int bs = 1;
                    while (p + bs < n && s.charAt(p + bs) == '\\') {
                        bs++;
                    }
                    if (p + bs < n && (s.charAt(p + bs) == '"' || s.charAt(p + bs) == '\'')) {
                        if ((bs & 1) == 0) {
                            return p + bs;
                        }
                        if ((bs & 3) == 1) {
                            if (p > start && s.charAt(p - 1) == '=') {
                                p = scanEscapedQuotedParamEnd(s, p + bs - 1, n, s.charAt(p + bs));
                                continue;
                            }
                            if (isClosingQuoteRightBoundary(s, p + bs + 1, n, true)) {
                                return p + bs - 1;
                            }
                            p += bs + 1;
                            continue;
                        }
                        p += bs + 1;
                        continue;
                    }
                    p += bs;
                    continue;
                }
                if (p > start && (s.charAt(p - 1) == ' ' || s.charAt(p - 1) == '\t')
                        && startsCliFlagOrUrl(s, p, n)) {
                    break;
                }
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

    private static int scanQuotedParamEnd(String s, int openPos, int n, char q) {
        int p = openPos + 1;
        while (p < n) {
            char c = s.charAt(p);
            if (c == '\r' || c == '\n' || c == '\u0000' || isLiteralEscapedWhitespace(s, p, n)) {
                return p;
            }
            if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == q || s.charAt(p + 1) == '\\')) {
                p += 2;
                continue;
            }
            if (c == q) {
                return p + 1;
            }
            p++;
        }
        return n;
    }

    private static int scanEscapedQuotedParamEnd(String s, int openBsPos, int n, char q) {
        int p = openBsPos + 2;
        while (p < n) {
            char c = s.charAt(p);
            if (c == '\r' || c == '\n' || c == '\u0000' || isLiteralEscapedWhitespace(s, p, n)) {
                return p;
            }
            if (c == '\\') {
                int bs = 1;
                while (p + bs < n && s.charAt(p + bs) == '\\') {
                    bs++;
                }
                if (p + bs < n && s.charAt(p + bs) == q) {
                    if ((bs & 3) == 1) {
                        return p + bs + 1;
                    }
                    p += bs + 1;
                    continue;
                }
                p += bs;
                continue;
            }
            p++;
        }
        return n;
    }

    private static boolean startsCliFlagOrUrl(String s, int p, int n) {
        char c = s.charAt(p);
        if (c == '-') {
            if (p + 1 < n && isAsciiAlpha(s.charAt(p + 1))) {
                return true;
            }
            return p + 2 < n && s.charAt(p + 1) == '-' && isAsciiAlpha(s.charAt(p + 2));
        }
        return s.regionMatches(true, p, "https://", 0, 8)
                || s.regionMatches(true, p, "http://", 0, 7);
    }

    private static int matchedTagLen(String s, int p, String headerTag, String keyTag, String jwtTag) {
        if (headerTag != null && !headerTag.isEmpty() && s.startsWith(headerTag, p)) {
            return headerTag.length();
        }
        if (keyTag != null && !keyTag.isEmpty() && s.startsWith(keyTag, p)) {
            return keyTag.length();
        }
        if (jwtTag != null && !jwtTag.isEmpty() && s.startsWith(jwtTag, p)) {
            return jwtTag.length();
        }
        if (s.startsWith("[EMAIL_REDACTED]", p)) {
            return 16;
        }
        return 0;
    }

    private static boolean looksLikeBearerToken(
            String s, int start, int end, boolean redactAllLength8BareBearerTokens) {
        int len = end - start;
        if (len < 8) {
            return false;
        }
        if (redactAllLength8BareBearerTokens || len >= 20) {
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
