package io.shafthq.chaosterm.core;

import java.util.regex.Pattern;

/**
 * Pure Java 17 / Android API 29 zero-desugar, strict linear-time zero-PII redaction utility shared
 * by server ({@code ServerRetrospectiveStore}) and Android ({@code DiagnosticRetrospectiveStore}).
 *
 * <p>Uses O(N) scanners for JWTs, secret key-value assignments, bearer tokens, emails, and IPv6
 * literals alongside bounded non-backtracking classic Java 8 regexes to eliminate polynomial
 * ReDoS risk.
 */
public final class SensitiveTokenRedactor {

    public static final int DEFAULT_MAX_INPUT_CHARS = 8_192;
    public static final int DEFAULT_MAX_OUTPUT_CHARS = 512;

    private static final String REDACTED_JWT = "<redacted-jwt>";
    private static final String REDACTED_URL = "<redacted-url>";
    private static final String REDACTED_EMAIL = "<redacted-email>";
    private static final String REDACTED_MAC = "<redacted-mac>";
    private static final String REDACTED_IP = "<redacted-ip>";
    private static final String REDACTED_HEX = "<redacted-hex>";
    private static final String REDACTED_TOKEN = "<redacted-token>";
    private static final String REDACTED_SECRET = "<redacted-secret>";
    private static final String TRUNCATED_MARKER = "<truncated>";

    private static final int MAX_SECRET_KEY_LEN = 128;

    private static final Pattern ENDPOINT_URL_REDACT_PATTERN =
            Pattern.compile("(?i)\\b(?:wss|https|ws|http)://[^\\s\"')\\]]++");
    private static final Pattern MAC_REDACT_PATTERN =
            Pattern.compile("(?i)\\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\\b");
    private static final Pattern IPV4_REDACT_PATTERN =
            Pattern.compile("(?<![0-9])(?:\\d{1,3}\\.){3}\\d{1,3}(?![0-9])");
    private static final String APOSTROPHE = "['\\u2019]";
    private static final String USERNAME_WORD_CORE = "[\\p{L}\\p{M}0-9._\\-]++";
    private static final String USERNAME_WORD =
            USERNAME_WORD_CORE + "(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+";
    private static final String USERNAME_LOWER_CORE = "[\\p{Ll}\\p{M}0-9._\\-]++";
    private static final String USERNAME_LOWER_WORD =
            "[\\p{Ll}][\\p{Ll}\\p{M}0-9._\\-]*+(?:" + APOSTROPHE + USERNAME_LOWER_CORE + ")*+";
    private static final String USERNAME_UPPER_WORD =
            "[\\p{Lu}][\\p{L}\\p{M}0-9._\\-]*+(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+";
    private static final String USERNAME_CASELESS_CORE = "[\\p{Lo}\\p{M}0-9._\\-]++";
    private static final String USERNAME_CASELESS_WORD =
            "[\\p{Lo}][\\p{Lo}\\p{M}0-9._\\-]*+(?:" + APOSTROPHE + USERNAME_CASELESS_CORE + ")*+";
    // Non-ASCII Unicode \p{Z} separators (excludes U+0020 ASCII space used between multi-word names;
    // U+2028/U+2029 are already listed in the line-break lookahead class).
    private static final String NON_ASCII_Z = "\\u00A0\\u1680\\u2000-\\u200A\\u202F\\u205F\\u3000";
    private static final Pattern HOME_PATH_REDACT_PATTERN =
            Pattern.compile(
                    "/(?:home|Users)/(?:"
                            + "[^/\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+(?: " + USERNAME_WORD + "){0,3}+(?=/)"
                            + "|[^/\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+(?: " + USERNAME_WORD + "){1,3}+(?=[\"'\\u2019,;:)\\]\\r\\n\\t\\x0B\\f\\u0085\\u2028\\u2029" + NON_ASCII_Z + "])"
                            + "|" + USERNAME_LOWER_WORD + "(?: " + USERNAME_LOWER_WORD + "){1,2}+(?=$)"
                            + "|" + USERNAME_UPPER_WORD + "(?: " + USERNAME_UPPER_WORD + "(?![\\p{L}\\p{M}0-9._\\-:=])){1,3}+"
                            + "|" + USERNAME_CASELESS_WORD + "(?: " + USERNAME_CASELESS_WORD + "(?![\\p{L}\\p{M}0-9._\\-:=])){1,3}+"
                            + "|[^/\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+)");
    private static final Pattern WINDOWS_USERS_REDACT_PATTERN =
            Pattern.compile(
                    "(?i)(?<![A-Za-z0-9])[A-Z]:(?:\\\\\\\\|\\\\)Users(?:\\\\\\\\|\\\\)(?:"
                            + "[^\\\\\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+(?: " + USERNAME_WORD + "){0,3}+(?=\\\\)"
                            + "|[^\\\\\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+(?: " + USERNAME_WORD + "){1,3}+(?=[\"'\\u2019,;:)\\]\\r\\n\\t\\x0B\\f\\u0085\\u2028\\u2029" + NON_ASCII_Z + "])"
                            + "|(?-i:" + USERNAME_LOWER_WORD + "(?: " + USERNAME_LOWER_WORD + "){1,2}+)(?=$)"
                            + "|(?-i:" + USERNAME_UPPER_WORD + "(?: " + USERNAME_UPPER_WORD + "(?![\\p{L}\\p{M}0-9._\\-:=])){1,3}+)"
                            + "|(?-i:" + USERNAME_CASELESS_WORD + "(?: " + USERNAME_CASELESS_WORD + "(?![\\p{L}\\p{M}0-9._\\-:=])){1,3}+)"
                            + "|[^\\\\\\s\\u0085\\u2028\\u2029" + NON_ASCII_Z + "\"'\\u2019,;:)\\]]++(?:" + APOSTROPHE + USERNAME_WORD_CORE + ")*+)");
    private static final Pattern LONG_HEX_REDACT_PATTERN =
            Pattern.compile("(?<![0-9a-fA-F])[0-9a-fA-F]{32,}+(?![0-9a-fA-F])");

    private SensitiveTokenRedactor() {
    }

    /**
     * Redacts all supported sensitive tokens and PII from {@code raw} in strict O(N) time without
     * truncating the input length.
     */
    public static String redact(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = normalizeNewlines(raw).trim();
        if (s.isEmpty()) {
            return "";
        }
        return redactNormalized(s);
    }

    /**
     * Redacts {@code raw} using the default server retrospective bounds ({@value
     * #DEFAULT_MAX_INPUT_CHARS} input chars, whitespace-safe cut before redaction; {@value
     * #DEFAULT_MAX_OUTPUT_CHARS} output chars).
     */
    public static String redactBounded(String raw) {
        return redactBounded(raw, DEFAULT_MAX_INPUT_CHARS, DEFAULT_MAX_OUTPUT_CHARS);
    }

    /**
     * Redacts {@code raw} after cutting oversized input on a whitespace boundary at or before
     * {@code maxInputChars} so tokens spanning the boundary are never partially leaked, then caps
     * the redacted output to {@code maxOutputChars} (surrogate-safe).
     */
    public static String redactBounded(String raw, int maxInputChars, int maxOutputChars) {
        if (maxInputChars < 1) {
            throw new IllegalArgumentException("maxInputChars must be >= 1");
        }
        if (maxOutputChars < 1) {
            throw new IllegalArgumentException("maxOutputChars must be >= 1");
        }
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = normalizeNewlines(raw).trim();
        if (s.isEmpty()) {
            return "";
        }
        boolean truncatedInput = false;
        if (s.length() > maxInputChars) {
            truncatedInput = true;
            int cut = maxInputChars;
            if (!Character.isWhitespace(s.charAt(cut))) {
                int lastWs = cut - 1;
                while (lastWs >= 0 && !Character.isWhitespace(s.charAt(lastWs))) {
                    lastWs--;
                }
                cut = Math.max(0, lastWs);
            }
            while (cut > 0 && Character.isWhitespace(s.charAt(cut - 1))) {
                cut--;
            }
            if (cut > 0 && Character.isHighSurrogate(s.charAt(cut - 1))) {
                cut--;
            }
            s = s.substring(0, cut);
        }
        s = s.isEmpty() ? "" : redactNormalized(s);
        if (truncatedInput) {
            String markerWithSpace = " " + TRUNCATED_MARKER;
            if (maxOutputChars <= TRUNCATED_MARKER.length()) {
                return clampSurrogateSafe(TRUNCATED_MARKER, maxOutputChars);
            }
            int maxBody = maxOutputChars - markerWithSpace.length();
            if (s.length() > maxBody) {
                s = clampSurrogateSafe(s, Math.max(0, maxBody));
            }
            return s.isEmpty() ? TRUNCATED_MARKER : s + markerWithSpace;
        }
        return clampSurrogateSafe(s, maxOutputChars);
    }

    private static String redactNormalized(String input) {
        String s = redactJwtsLinear(input);
        if (s.indexOf("://") >= 0) {
            s = ENDPOINT_URL_REDACT_PATTERN.matcher(s).replaceAll(REDACTED_URL);
        }
        if (s.length() >= 14 && s.indexOf(':') >= 0 && (s.indexOf('a') >= 0 || s.indexOf('A') >= 0)) {
            s = redactAuthorizationHeadersLinear(s);
        }
        if (s.length() >= 8 && (s.indexOf('b') >= 0 || s.indexOf('B') >= 0)) {
            s = redactBearerTokensLinear(s);
        }
        if (s.indexOf('=') >= 0 || s.indexOf(':') >= 0) {
            s = redactSecretKeyValuesLinear(s);
        }
        if (s.indexOf('@') >= 0) {
            s = redactEmailsLinear(s);
        }
        if (s.indexOf(':') >= 0) {
            s = redactIpv6Linear(s);
        }
        if (s.indexOf(':') >= 0 || s.indexOf('-') >= 0) {
            s = MAC_REDACT_PATTERN.matcher(s).replaceAll(REDACTED_MAC);
        }
        if (s.indexOf('.') >= 0) {
            s = IPV4_REDACT_PATTERN.matcher(s).replaceAll(REDACTED_IP);
        }
        if (s.indexOf('/') >= 0) {
            s = HOME_PATH_REDACT_PATTERN.matcher(s).replaceAll("~");
        }
        if (s.indexOf('\\') >= 0) {
            s = WINDOWS_USERS_REDACT_PATTERN.matcher(s).replaceAll("~");
        }
        if (s.length() >= 32) {
            s = LONG_HEX_REDACT_PATTERN.matcher(s).replaceAll(REDACTED_HEX);
        }
        return s;
    }

    private static String normalizeNewlines(String raw) {
        return raw.replace("\r\n", "\n").replace('\r', '\n');
    }

    private static String clampSurrogateSafe(String s, int maxChars) {
        if (s.length() <= maxChars) {
            return s;
        }
        int end = maxChars;
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end);
    }

    /**
     * Strict O(N) linear-time JWT redactor avoiding polynomial regex backtracking on repeated
     * {@code eyJ-} / {@code beyJ} inputs.
     */
    static String redactJwtsLinear(String input) {
        if (input == null || input.length() < 7 || input.indexOf("eyJ") < 0) {
            return input == null ? "" : input;
        }
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            int hit = input.indexOf("eyJ", i);
            if (hit < 0) {
                break;
            }
            if (hit > 0 && isBase64UrlChar(input.charAt(hit - 1))) {
                int skip = hit + 3;
                while (skip < len && isBase64UrlChar(input.charAt(skip))) {
                    skip++;
                }
                i = skip;
                continue;
            }
            int p1 = hit + 3;
            while (p1 < len && isBase64UrlChar(input.charAt(p1))) {
                p1++;
            }
            if (p1 <= hit + 3 || p1 >= len || input.charAt(p1) != '.') {
                i = p1;
                continue;
            }
            int p2 = p1 + 1;
            while (p2 < len && isBase64UrlChar(input.charAt(p2))) {
                p2++;
            }
            if (p2 <= p1 + 1 || p2 >= len || input.charAt(p2) != '.') {
                i = p1 + 1;
                continue;
            }
            int p3 = p2 + 1;
            while (p3 < len && isBase64UrlChar(input.charAt(p3))) {
                p3++;
            }
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(input, copiedUpTo, hit).append(REDACTED_JWT);
            copiedUpTo = p3;
            i = p3;
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    /**
     * Strict O(N) linear-time redactor for {@code Authorization:} headers covering {@code Bearer},
     * {@code Basic}, {@code Token}, {@code ApiKey}, {@code Digest}, and raw header values
     * (case-insensitive, plain or JSON-escaped quotes).
     */
    static String redactAuthorizationHeadersLinear(String input) {
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            if (!isIdentChar(input.charAt(i))) {
                i++;
                continue;
            }
            int keyEnd = i + 1;
            while (keyEnd < len && isIdentChar(input.charAt(keyEnd))) {
                keyEnd++;
            }
            if (keyEnd - i != 13 || !input.regionMatches(true, i, "authorization", 0, 13)) {
                i = keyEnd;
                continue;
            }
            int pos = consumeOptionalKeyClosingQuote(input, i, keyEnd);
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len || input.charAt(pos) != ':') {
                i = keyEnd;
                continue;
            }
            pos++;
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len) {
                break;
            }
            int[] quoted = scanQuotedValueSpan(input, pos);
            int credStart;
            int credEnd;
            int nextCursor;
            if (quoted != null) {
                int valStart = quoted[0];
                int valEnd = quoted[1];
                nextCursor = quoted[2];
                int schemeEnd = headerSchemeEnd(input, valStart, valEnd);
                credStart = schemeEnd >= 0 ? schemeEnd : valStart;
                credEnd = valEnd;
                while (credEnd > credStart
                        && (input.charAt(credEnd - 1) == ' ' || input.charAt(credEnd - 1) == '\t')) {
                    credEnd--;
                }
            } else {
                int[] unquoted = selectUnquotedHeaderValueSpan(input, pos, len);
                if (unquoted == null) {
                    // Repeated scheme keyword like "Authorization: Bearer Bearer <tok>" -> let bearer pass handle it.
                    int repeatPos = headerSchemeEnd(input, pos, len);
                    i = repeatPos >= 0 ? repeatPos : pos;
                    continue;
                }
                credStart = unquoted[0];
                credEnd = unquoted[1];
                nextCursor = unquoted[2];
            }
            if (credEnd > credStart && !isKnownRedactedPlaceholder(input, credStart, credEnd)) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(input, copiedUpTo, credStart).append(REDACTED_TOKEN);
                copiedUpTo = credEnd;
            }
            i = Math.max(nextCursor, pos);
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    /**
     * Strict O(N) linear-time secret key-value redactor for {@code TUNNEL_TOKEN},
     * {@code client_secret}, {@code refresh_token}, {@code id_token}, {@code password}, and
     * {@code CHAOSTERM_*PASSWORD} assignments (plain/JSON-escaped quotes, multiline quoted values,
     * or unquoted values, with {@code =} or {@code :}).
     */
    static String redactSecretKeyValuesLinear(String input) {
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            if (!isIdentChar(input.charAt(i))) {
                i++;
                continue;
            }
            int keyEnd = i + 1;
            while (keyEnd < len && isIdentChar(input.charAt(keyEnd))) {
                keyEnd++;
            }
            if (!isSecretKeyName(input, i, keyEnd)) {
                i = keyEnd;
                continue;
            }
            int pos = consumeOptionalKeyClosingQuote(input, i, keyEnd);
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len || (input.charAt(pos) != '=' && input.charAt(pos) != ':')) {
                i = keyEnd;
                continue;
            }
            pos++;
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len) {
                break;
            }
            int[] quoted = scanQuotedValueSpan(input, pos);
            int valStart;
            int valEnd;
            int nextCursor;
            if (quoted != null) {
                valStart = quoted[0];
                valEnd = quoted[1];
                nextCursor = quoted[2];
            } else {
                valStart = pos;
                valEnd = valStart;
                while (valEnd < len && !isSecretValueTerminator(input.charAt(valEnd))) {
                    valEnd++;
                }
                nextCursor = valEnd;
            }
            if (valEnd > valStart && !isKnownRedactedPlaceholder(input, valStart, valEnd)) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(input, copiedUpTo, valStart).append(REDACTED_SECRET);
                copiedUpTo = valEnd;
            }
            i = Math.max(nextCursor, pos);
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    private static int consumeOptionalKeyClosingQuote(String s, int keyStart, int keyEnd) {
        int len = s.length();
        if (keyStart >= 2
                && s.charAt(keyStart - 2) == '\\'
                && (s.charAt(keyStart - 1) == '"' || s.charAt(keyStart - 1) == '\'')) {
            char q = s.charAt(keyStart - 1);
            if (keyEnd + 1 < len && s.charAt(keyEnd) == '\\' && s.charAt(keyEnd + 1) == q) {
                return keyEnd + 2;
            }
        } else if (keyStart >= 1
                && (s.charAt(keyStart - 1) == '"' || s.charAt(keyStart - 1) == '\'')) {
            char q = s.charAt(keyStart - 1);
            if (keyEnd < len && s.charAt(keyEnd) == q) {
                return keyEnd + 1;
            }
        }
        return keyEnd;
    }

    private static int[] scanQuotedValueSpan(String s, int pos) {
        int len = s.length();
        if (pos >= len) {
            return null;
        }
        boolean escapedQuote = false;
        char quote;
        int valStart;
        if (pos + 1 < len
                && s.charAt(pos) == '\\'
                && (s.charAt(pos + 1) == '"' || s.charAt(pos + 1) == '\'')) {
            escapedQuote = true;
            quote = s.charAt(pos + 1);
            valStart = pos + 2;
        } else if (s.charAt(pos) == '"' || s.charAt(pos) == '\'') {
            quote = s.charAt(pos);
            valStart = pos + 1;
        } else {
            return null;
        }
        // Scan linearly to closing unescaped quote (or EOF so unclosed secret tails never leak).
        int valEnd = valStart;
        int nextCursor = len;
        while (valEnd < len) {
            char vc = s.charAt(valEnd);
            if (escapedQuote) {
                if (vc == '\\') {
                    int bs = 1;
                    while (valEnd + bs < len && s.charAt(valEnd + bs) == '\\') {
                        bs++;
                    }
                    if (valEnd + bs < len && s.charAt(valEnd + bs) == quote) {
                        // In JSON-escaped strings, a closing quote has 1, 5, 9, ... leading backslashes;
                        // 3, 7, ... represents an escaped inner quote (\\\" -> literal \").
                        if ((bs & 3) == 1) {
                            valEnd = valEnd + bs - 1;
                            nextCursor = valEnd + 2;
                            break;
                        }
                        valEnd += bs + 1;
                        continue;
                    }
                    valEnd += bs;
                    continue;
                }
                valEnd++;
            } else {
                if (vc == '\\' && valEnd + 1 < len) {
                    valEnd += 2;
                    continue;
                }
                if (vc == quote) {
                    nextCursor = valEnd + 1;
                    break;
                }
                valEnd++;
            }
        }
        return new int[]{valStart, valEnd, nextCursor};
    }

    private static int[] selectUnquotedHeaderValueSpan(String input, int pos, int len) {
        int schemeEnd = headerSchemeEnd(input, pos, len);
        int credStart = schemeEnd >= 0 ? schemeEnd : pos;
        if (schemeEnd >= 0 && input.regionMatches(true, pos, "digest", 0, 6)) {
            int credEnd = scanDigestHeaderValueEnd(input, credStart, len);
            return new int[]{credStart, credEnd, credEnd};
        }
        int[] quotedCred = scanQuotedValueSpan(input, credStart);
        if (quotedCred != null) {
            return quotedCred;
        }
        int credEnd = credStart;
        while (credEnd < len && !isBearerTokenTerminator(input.charAt(credEnd))) {
            credEnd++;
        }
        if (credEnd - credStart == 6
                && input.regionMatches(true, credStart, "bearer", 0, 6)
                && credEnd < len
                && (input.charAt(credEnd) == ' ' || input.charAt(credEnd) == '\t')) {
            return null;
        }
        return new int[]{credStart, credEnd, credEnd};
    }

    private static int scanDigestHeaderValueEnd(String input, int start, int len) {
        int credEnd = start;
        boolean inQuote = false;
        while (credEnd < len) {
            char c = input.charAt(credEnd);
            if (inQuote) {
                if (c == '\\' && credEnd + 1 < len) {
                    credEnd += 2;
                    continue;
                }
                if (c == '"') {
                    inQuote = false;
                }
                credEnd++;
                continue;
            }
            if (c == '"') {
                inQuote = true;
                credEnd++;
                continue;
            }
            if (isDigestValueTerminator(c)) {
                break;
            }
            credEnd++;
        }
        while (credEnd > start
                && (input.charAt(credEnd - 1) == ' ' || input.charAt(credEnd - 1) == '\t')) {
            credEnd--;
        }
        return credEnd;
    }

    private static int headerSchemeEnd(String s, int start, int limit) {
        String[] schemes = {"bearer", "basic", "token", "apikey", "digest"};
        for (int idx = 0; idx < schemes.length; idx++) {
            String scheme = schemes[idx];
            int slen = scheme.length();
            if (limit - start > slen
                    && s.regionMatches(true, start, scheme, 0, slen)
                    && (s.charAt(start + slen) == ' ' || s.charAt(start + slen) == '\t')) {
                int p = start + slen;
                while (p < limit && (s.charAt(p) == ' ' || s.charAt(p) == '\t')) {
                    p++;
                }
                return p;
            }
        }
        return -1;
    }

    /**
     * Strict O(N) linear-time redactor for {@code Authorization: Bearer <token>} and bare
     * {@code Bearer <token>} (case-insensitive).
     */
    static String redactBearerTokensLinear(String input) {
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            if (!isIdentChar(input.charAt(i))) {
                i++;
                continue;
            }
            int wordEnd = i + 1;
            while (wordEnd < len && isIdentChar(input.charAt(wordEnd))) {
                wordEnd++;
            }
            if (wordEnd - i != 6 || !input.regionMatches(true, i, "bearer", 0, 6)) {
                i = wordEnd;
                continue;
            }
            int pos = wordEnd;
            if (pos >= len || (input.charAt(pos) != ' ' && input.charAt(pos) != '\t')) {
                i = wordEnd;
                continue;
            }
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            int[] quotedTok = scanQuotedValueSpan(input, pos);
            int tokStart;
            int tokEnd;
            int nextCursor;
            if (quotedTok != null) {
                tokStart = quotedTok[0];
                tokEnd = quotedTok[1];
                nextCursor = quotedTok[2];
            } else {
                tokStart = pos;
                tokEnd = pos;
                while (tokEnd < len && !isBearerTokenTerminator(input.charAt(tokEnd))) {
                    tokEnd++;
                }
                nextCursor = tokEnd;
            }
            if (tokEnd <= tokStart) {
                i = Math.max(nextCursor, pos);
                continue;
            }
            if (quotedTok == null
                    && tokEnd - tokStart == 6
                    && input.regionMatches(true, tokStart, "bearer", 0, 6)) {
                i = tokStart;
                continue;
            }
            if (!isKnownRedactedPlaceholder(input, tokStart, tokEnd)) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(input, copiedUpTo, tokStart).append(REDACTED_TOKEN);
                copiedUpTo = tokEnd;
            }
            i = Math.max(nextCursor, pos);
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    /**
     * Strict O(N) linear-time email redactor avoiding polynomial regex backtracking on long runs
     * of {@code '%'} or {@code '.'} without {@code '@'}.
     */
    static String redactEmailsLinear(String input) {
        if (input == null || input.indexOf('@') < 0) {
            return input == null ? "" : input;
        }
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int searchFrom = 0;
        while (searchFrom < len) {
            int atIdx = input.indexOf('@', searchFrom);
            if (atIdx < 0) {
                break;
            }
            int localStart = atIdx;
            while (localStart > copiedUpTo && isEmailLocalChar(input.charAt(localStart - 1))) {
                localStart--;
            }
            int domEnd = atIdx + 1;
            while (domEnd < len && isEmailDomainChar(input.charAt(domEnd))) {
                domEnd++;
            }
            while (domEnd > atIdx + 1) {
                char tail = input.charAt(domEnd - 1);
                if (tail == '.' || tail == '-') {
                    domEnd--;
                } else {
                    break;
                }
            }
            boolean validEmail = false;
            if (localStart < atIdx && domEnd > atIdx + 3) {
                int lastDot = -1;
                for (int k = atIdx + 1; k < domEnd; k++) {
                    if (input.charAt(k) == '.') {
                        lastDot = k;
                    }
                }
                if (lastDot > atIdx + 1 && (domEnd - lastDot - 1) >= 2) {
                    boolean allAlphaTld = true;
                    for (int k = lastDot + 1; k < domEnd; k++) {
                        if (!isAsciiAlpha(input.charAt(k))) {
                            allAlphaTld = false;
                            break;
                        }
                    }
                    validEmail = allAlphaTld;
                }
            }
            if (validEmail) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(input, copiedUpTo, localStart).append(REDACTED_EMAIL);
                copiedUpTo = domEnd;
                searchFrom = domEnd;
            } else {
                searchFrom = atIdx + 1;
            }
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    /**
     * Strict O(N) linear-time RFC 4291 IPv6 literal redactor supporting compressed {@code ::},
     * IPv4-mapped/embedded tails, and RFC 6874 zone IDs ({@code %eth0}) without false positives on
     * bare timestamps ({@code 12:34:56}), host:port pairs, MAC addresses, or scope operators
     * ({@code Foo::bar}).
     */
    static String redactIpv6Linear(String input) {
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            if (!isIpv6ScanChar(input.charAt(i))) {
                i++;
                continue;
            }
            int spanStart = i;
            int spanEnd = i + 1;
            while (spanEnd < len && isIpv6ScanChar(input.charAt(spanEnd))) {
                spanEnd++;
            }
            int effectiveEnd = spanEnd;
            if (spanEnd < len && isIdentChar(input.charAt(spanEnd))) {
                int trim = spanEnd;
                while (trim > spanStart && isAsciiHexDigit(input.charAt(trim - 1))) {
                    trim--;
                }
                if (trim <= spanStart) {
                    i = spanEnd;
                    continue;
                }
                char delim = input.charAt(trim - 1);
                boolean singleColon = delim == ':'
                        && (trim - 1 == spanStart || input.charAt(trim - 2) != ':');
                boolean dot = delim == '.';
                if (!singleColon && !dot) {
                    i = spanEnd;
                    continue;
                }
                effectiveEnd = trim - 1;
            }
            int candStart = spanStart;
            while (candStart < effectiveEnd && input.charAt(candStart) == '.') {
                candStart++;
            }
            if (candStart == spanStart && candStart > 0 && isIdentChar(input.charAt(candStart - 1))) {
                int firstColon = input.indexOf(':', candStart);
                if (firstColon < 0 || firstColon >= effectiveEnd) {
                    i = spanEnd;
                    continue;
                }
                if (firstColon + 1 < effectiveEnd && input.charAt(firstColon + 1) != ':') {
                    candStart = firstColon + 1;
                } else if (firstColon + 2 < effectiveEnd
                        && input.charAt(firstColon + 1) == ':'
                        && input.charAt(firstColon + 2) == ':') {
                    candStart = firstColon + 1;
                } else {
                    // Scope operator like Foo::bar or schema::1
                    i = spanEnd;
                    continue;
                }
            }
            if (effectiveEnd <= candStart) {
                i = spanEnd;
                continue;
            }
            int candEnd = effectiveEnd;
            if (candEnd - candStart >= 2
                    && input.charAt(candEnd - 1) == ':'
                    && input.charAt(candEnd - 2) != ':') {
                candEnd--;
            }
            while (candEnd - candStart >= 2 && input.charAt(candEnd - 1) == '.') {
                candEnd--;
            }
            if (!isValidIpv6Literal(input, candStart, candEnd)) {
                i = spanEnd;
                continue;
            }
            int replaceEnd = candEnd;
            if (replaceEnd < len && input.charAt(replaceEnd) == '%') {
                int zEnd = replaceEnd + 1;
                while (zEnd < len && isIpv6ZoneChar(input.charAt(zEnd))) {
                    zEnd++;
                }
                while (zEnd > replaceEnd + 1 && input.charAt(zEnd - 1) == '.') {
                    zEnd--;
                }
                if (zEnd > replaceEnd + 1) {
                    replaceEnd = zEnd;
                }
            }
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(input, copiedUpTo, candStart).append(REDACTED_IP);
            copiedUpTo = replaceEnd;
            i = Math.max(spanEnd, replaceEnd);
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    private static boolean isValidIpv6Literal(String s, int start, int end) {
        if (end - start < 3 || s.indexOf(':', start) < 0 || s.indexOf(':', start) >= end) {
            return false;
        }
        boolean hasDoubleColon = false;
        boolean afterDoubleColon = false;
        int leftGroups = 0;
        int rightGroups = 0;
        boolean leftHasDigit = false;
        int pos = start;

        if (s.charAt(pos) == ':') {
            if (pos + 1 >= end || s.charAt(pos + 1) != ':') {
                return false;
            }
            hasDoubleColon = true;
            afterDoubleColon = true;
            pos += 2;
            if (pos == end) {
                return false; // bare "::"
            }
        }

        while (pos < end) {
            int segStart = pos;
            boolean hasDot = false;
            while (pos < end && s.charAt(pos) != ':') {
                if (s.charAt(pos) == '.') {
                    hasDot = true;
                }
                pos++;
            }
            int segLen = pos - segStart;
            if (segLen == 0) {
                return false;
            }
            if (hasDot) {
                if (pos != end || !isValidStrictIpv4(s, segStart, pos)) {
                    return false;
                }
                if (afterDoubleColon) {
                    rightGroups += 2;
                } else {
                    leftGroups += 2;
                    leftHasDigit = true;
                }
            } else {
                if (segLen > 4) {
                    return false;
                }
                boolean segHasDigit = false;
                for (int k = segStart; k < pos; k++) {
                    char c = s.charAt(k);
                    if (!isAsciiHexDigit(c)) {
                        return false;
                    }
                    if (c >= '0' && c <= '9') {
                        segHasDigit = true;
                    }
                }
                if (afterDoubleColon) {
                    rightGroups++;
                } else {
                    leftGroups++;
                    if (segHasDigit) {
                        leftHasDigit = true;
                    }
                }
            }

            if (pos == end) {
                break;
            }
            if (pos + 1 < end && s.charAt(pos + 1) == ':') {
                if (hasDoubleColon) {
                    return false;
                }
                hasDoubleColon = true;
                afterDoubleColon = true;
                pos += 2;
            } else {
                pos++;
                if (pos == end) {
                    return false;
                }
            }
        }

        int totalGroups = leftGroups + rightGroups;
        if (hasDoubleColon) {
            if (totalGroups == 0 || totalGroups >= 8) {
                return false;
            }
            if (rightGroups == 0 && leftGroups == 1 && !leftHasDigit) {
                return false; // avoid bare hex-letter words like "cafe::"
            }
            return true;
        }
        return totalGroups == 8;
    }

    private static boolean isValidStrictIpv4(String s, int start, int end) {
        int octets = 0;
        int pos = start;
        while (pos < end) {
            int val = 0;
            int digits = 0;
            while (pos < end && s.charAt(pos) != '.') {
                char c = s.charAt(pos);
                if (c < '0' || c > '9') {
                    return false;
                }
                val = val * 10 + (c - '0');
                digits++;
                if (digits > 3 || val > 255) {
                    return false;
                }
                pos++;
            }
            if (digits == 0) {
                return false;
            }
            octets++;
            if (pos == end) {
                break;
            }
            pos++;
            if (pos == end) {
                return false;
            }
        }
        return octets == 4;
    }

    private static boolean isSecretKeyName(String s, int start, int end) {
        int keyLen = end - start;
        if (keyLen == 12 && s.regionMatches(true, start, "TUNNEL_TOKEN", 0, 12)) {
            return true;
        }
        if (keyLen == 13 && s.regionMatches(true, start, "client_secret", 0, 13)) {
            return true;
        }
        if (keyLen == 13 && s.regionMatches(true, start, "refresh_token", 0, 13)) {
            return true;
        }
        if (keyLen == 8 && s.regionMatches(true, start, "id_token", 0, 8)) {
            return true;
        }
        if (keyLen == 8 && s.regionMatches(true, start, "password", 0, 8)) {
            return true;
        }
        return keyLen >= 18
                && keyLen <= MAX_SECRET_KEY_LEN
                && s.regionMatches(true, start, "CHAOSTERM_", 0, 10)
                && s.regionMatches(true, end - 8, "PASSWORD", 0, 8);
    }

    private static boolean isKnownRedactedPlaceholder(String s, int start, int end) {
        int len = end - start;
        return (len == REDACTED_JWT.length() && s.regionMatches(false, start, REDACTED_JWT, 0, len))
                || (len == REDACTED_URL.length() && s.regionMatches(false, start, REDACTED_URL, 0, len))
                || (len == REDACTED_EMAIL.length() && s.regionMatches(false, start, REDACTED_EMAIL, 0, len))
                || (len == REDACTED_MAC.length() && s.regionMatches(false, start, REDACTED_MAC, 0, len))
                || (len == REDACTED_IP.length() && s.regionMatches(false, start, REDACTED_IP, 0, len))
                || (len == REDACTED_HEX.length() && s.regionMatches(false, start, REDACTED_HEX, 0, len))
                || (len == REDACTED_TOKEN.length() && s.regionMatches(false, start, REDACTED_TOKEN, 0, len))
                || (len == REDACTED_SECRET.length() && s.regionMatches(false, start, REDACTED_SECRET, 0, len))
                || (len == TRUNCATED_MARKER.length() && s.regionMatches(false, start, TRUNCATED_MARKER, 0, len));
    }

    private static boolean isDigestValueTerminator(char c) {
        return c == '\n' || c == '\r' || c == ';' || c == '}' || c == ']' || c == ')' || c == '|';
    }

    private static boolean isSecretValueTerminator(char c) {
        return Character.isWhitespace(c)
                || c == ','
                || c == ';'
                || c == '}'
                || c == ']'
                || c == '&'
                || c == ')'
                || c == '"'
                || c == '\'';
    }

    private static boolean isBearerTokenTerminator(char c) {
        return Character.isWhitespace(c)
                || c == ','
                || c == ';'
                || c == '}'
                || c == ']'
                || c == ')'
                || c == '"'
                || c == '\'';
    }

    private static boolean isIdentChar(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9') || c == '_';
    }

    private static boolean isBase64UrlChar(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9') || c == '_' || c == '-';
    }

    private static boolean isEmailLocalChar(char c) {
        return isAsciiAlpha(c)
                || (c >= '0' && c <= '9')
                || c == '.'
                || c == '_'
                || c == '%'
                || c == '+'
                || c == '-';
    }

    private static boolean isEmailDomainChar(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9') || c == '.' || c == '-';
    }

    private static boolean isIpv6ScanChar(char c) {
        return isAsciiHexDigit(c) || c == ':' || c == '.';
    }

    private static boolean isIpv6ZoneChar(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    }

    private static boolean isAsciiHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isAsciiAlpha(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }
}
