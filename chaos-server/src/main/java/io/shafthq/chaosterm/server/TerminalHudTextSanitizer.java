// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

/**
 * Single shared pure-JDK 17 strict {@code O(n)} terminal escape, VT500 control, BiDi, and
 * invisible Unicode format-character sanitizer for {@code chaos-server} HUD formatters and
 * security evaluators.
 *
 * <p>Handles 7-bit/8-bit CSI, OSC (BEL/ST), DCS/SOS/PM/APC (ST-only), generic ECMA-48 ESC
 * sequences, VT500 {@code CAN} ({@code 0x18}) and {@code SUB} ({@code 0x1A}) abort without
 * swallowing subsequent payload text, C0/DEL/C1 controls, line/paragraph separators, BiDi
 * overrides/isolates/marks, {@code Cf} invisible format characters (including {@code U+200B},
 * {@code U+200C}, {@code U+200E}, {@code U+200F}, {@code U+2060}, {@code U+00AD}, {@code U+FEFF},
 * {@code U+061C}, {@code U+202A..U+202E}, {@code U+2066..U+2069}), Unicode Tag block
 * ({@code U+E0000..U+E007F}), and lone UTF-16 surrogates.
 */
public final class TerminalHudTextSanitizer {

    public static final int FLAG_PRESERVE_LF = 1;
    public static final int FLAG_PRESERVE_CR = 1 << 1;
    public static final int FLAG_PRESERVE_TAB = 1 << 2;
    public static final int FLAG_STRIP_ZWJ = 1 << 3;
    public static final int FLAG_REPLACE_LONE_SURROGATES = 1 << 4;
    public static final int FLAG_SKIP_SINGLE_SHIFT = 1 << 5;
    public static final int FLAG_STRIP_DECORATIVE_SPARKLES = 1 << 6;
    public static final int FLAG_STRIP_STATUS_DINGBATS = 1 << 7;
    public static final int FLAG_CRLF_TO_SPACE = 1 << 8;
    public static final int FLAG_LF_TO_SPACE = 1 << 9;
    public static final int FLAG_TAB_TO_SPACE = 1 << 10;
    public static final int FLAG_STRIP_EM_DASH = 1 << 11;
    public static final int FLAG_BREAK_STRING_ON_NEWLINE = 1 << 12;
    private static final int INTERNAL_FLAG_PRESERVE_FORMAT = 1 << 30;

    private TerminalHudTextSanitizer() {
    }

    /**
     * Sanitizes untrusted terminal text for single-line HUD display while preserving emoji ZWJ
     * ({@code U+200D}).
     */
    public static String sanitize(String input) {
        return sanitize(input, 0);
    }

    /**
     * Sanitizes untrusted terminal text for security matching (destructive-command guard and
     * secret redaction), preserving line/tab structure while stripping {@code U+200D} (ZWJ) and
     * all other invisible obfuscation characters.
     */
    public static String sanitizeSecurityText(String input) {
        return sanitize(
                input,
                FLAG_PRESERVE_LF | FLAG_PRESERVE_CR | FLAG_PRESERVE_TAB | FLAG_STRIP_ZWJ);
    }

    /**
     * Package-private variant that strips ANSI/VT500 escape sequences and C0/DEL/C1/surrogate
     * controls identically to {@link #sanitize(String, int)} while keeping {@code Cf} / Unicode
     * Tag characters intact so callers can preserve format-char word boundaries before stripping
     * them.
     */
    static String sanitizePreservingFormat(String input, int flags) {
        return sanitize(input, flags | INTERNAL_FLAG_PRESERVE_FORMAT);
    }

    public static String sanitize(String input, int flags) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        boolean preserveLf = (flags & FLAG_PRESERVE_LF) != 0;
        boolean preserveCr = (flags & FLAG_PRESERVE_CR) != 0;
        boolean preserveTab = (flags & FLAG_PRESERVE_TAB) != 0;
        boolean stripZwj = (flags & FLAG_STRIP_ZWJ) != 0;
        boolean replaceLoneSurrogates = (flags & FLAG_REPLACE_LONE_SURROGATES) != 0;
        boolean skipSingleShift = (flags & FLAG_SKIP_SINGLE_SHIFT) != 0;
        boolean stripSparkles = (flags & FLAG_STRIP_DECORATIVE_SPARKLES) != 0;
        boolean stripDingbats = (flags & FLAG_STRIP_STATUS_DINGBATS) != 0;
        boolean crlfToSpace = (flags & FLAG_CRLF_TO_SPACE) != 0;
        boolean lfToSpace = (flags & FLAG_LF_TO_SPACE) != 0;
        boolean tabToSpace = (flags & FLAG_TAB_TO_SPACE) != 0;
        boolean stripEmDash = (flags & FLAG_STRIP_EM_DASH) != 0;
        boolean breakStringOnNewline = (flags & FLAG_BREAK_STRING_ON_NEWLINE) != 0;
        boolean preserveFormat = (flags & INTERNAL_FLAG_PRESERVE_FORMAT) != 0;

        int len = input.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= len) {
                    break;
                }
                char next = input.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(input, i + 2);
                } else if (next == ']') {
                    i = skipStringSequence(input, i + 2, true, breakStringOnNewline);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringSequence(input, i + 2, false, breakStringOnNewline);
                } else if (skipSingleShift && (next == 'N' || next == 'O')) {
                    i = skipSingleShift(input, i + 2);
                } else {
                    i = skipEscFinal(input, i + 1);
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(input, i + 1);
                continue;
            }
            if (c == '\u009D') {
                i = skipStringSequence(input, i + 1, true, breakStringOnNewline);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequence(input, i + 1, false, breakStringOnNewline);
                continue;
            }
            if (skipSingleShift && (c == '\u008E' || c == '\u008F')) {
                i = skipSingleShift(input, i + 1);
                continue;
            }
            if (c == '\n') {
                if (preserveLf) {
                    out.append('\n');
                } else if (crlfToSpace || lfToSpace) {
                    out.append(' ');
                }
                i++;
                continue;
            }
            if (c == '\r') {
                if (preserveCr) {
                    out.append('\r');
                } else if (crlfToSpace) {
                    out.append(' ');
                }
                i++;
                continue;
            }
            if (c == '\t') {
                if (preserveTab) {
                    out.append('\t');
                } else if (tabToSpace) {
                    out.append(' ');
                }
                i++;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(input.charAt(i + 1))) {
                    char low = input.charAt(i + 1);
                    int cp = Character.toCodePoint(c, low);
                    if (preserveFormat
                            || ((cp < 0xE0000 || cp > 0xE007F)
                                    && Character.getType(cp) != Character.FORMAT)) {
                        out.append(c).append(low);
                    }
                    i += 2;
                } else {
                    if (replaceLoneSurrogates) {
                        out.append('\uFFFD');
                    }
                    i++;
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                if (replaceLoneSurrogates) {
                    out.append('\uFFFD');
                }
                i++;
                continue;
            }
            if (preserveFormat
                    ? isHardControlOnly(c)
                    : isUnsafeControlOrInvisible(c, stripZwj)) {
                i++;
                continue;
            }
            if (stripSparkles && isDecorativeSparkle(c)) {
                i++;
                continue;
            }
            if (stripDingbats && isStatusDingbat(c)) {
                i++;
                continue;
            }
            if (stripEmDash && c == '\u2014') {
                i++;
                continue;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static boolean isHardControlOnly(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || c == '\u2028'
                || c == '\u2029';
    }

    public static boolean isUnsafeControlOrInvisible(char c, boolean stripZwj) {
        if (c == '\u200D') {
            return stripZwj;
        }
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || c == '\u00AD'
                || c == '\u061C'
                || c == '\u180E'
                || (c >= '\u200B' && c <= '\u200F')
                || (c >= '\u2028' && c <= '\u202E')
                || (c >= '\u2060' && c <= '\u206F')
                || c == '\uFEFF'
                || Character.getType(c) == Character.FORMAT;
    }

    public static boolean isDecorativeSparkle(char c) {
        return c == '\u2728' || c == '\u2726' || c == '\u2727' || c == '\u2B50';
    }

    public static boolean isStatusDingbat(char c) {
        return c == '\u2705' || c == '\u274C' || c == '\u26A0';
    }

    private static int skipCsi(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c == '\u0018' || c == '\u001A') {
                return i + 1;
            }
            if (c >= 0x40 && c <= 0x7E) {
                return i + 1;
            }
            if (c < 0x20 || c > 0x3F) {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int skipStringSequence(String s, int i, boolean allowBel, boolean breakOnNewline) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (allowBel && c == '\u0007') {
                return i + 1;
            }
            if (c == '\u009C' || c == '\u0018' || c == '\u001A') {
                return i + 1;
            }
            if (c == '\u001B') {
                return (i + 1 < len && s.charAt(i + 1) == '\\') ? i + 2 : i;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009B'
                    || c == '\u009D' || c == '\u009E' || c == '\u009F') {
                return i;
            }
            if (breakOnNewline && (c == '\n' || c == '\r')) {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int skipEscFinal(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c == '\u0018' || c == '\u001A') {
                return i + 1;
            }
            if (c >= 0x20 && c <= 0x2F) {
                i++;
                continue;
            }
            if (c >= 0x30 && c <= 0x7E) {
                return i + 1;
            }
            return i;
        }
        return len;
    }

    private static int skipSingleShift(String s, int i) {
        if (i < s.length()) {
            char c = s.charAt(i);
            if ((c >= 0x20 && c <= 0x7E) || (c >= 0xA0 && c <= 0xFF)) {
                return i + 1;
            }
        }
        return i;
    }
}
