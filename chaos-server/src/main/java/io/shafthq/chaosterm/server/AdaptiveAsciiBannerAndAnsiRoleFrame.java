package io.shafthq.chaosterm.server;

import java.util.Map;

/**
 * Mobile drawer 54-col Tier-2 ASCII banner clamp, semantic 4-bit ANSI role
 * remapper, and zero-SIGWINCH DEC mode 2026 frame boundary validator.
 *
 * <p>Reuses {@link OntologyRcaHypothesisHudInspector#stripAnsiAndControls(String)} for linear
 * O(n) ANSI/OSC/CSI/control stripping with zero regexes.
 *
 * <p>Invariant: zero U+2014 em-dashes, zero legacy sapphire, and zero SIGWINCH resize reflows.
 */
public final class AdaptiveAsciiBannerAndAnsiRoleFrame {

    public static final int MOBILE_DRAWER_DEFAULT_COLS = 54;
    public static final String DEC_2026_START = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";
    public static final String ANSI_RESET = "\u001B[0m";

    private static final Map<String, String> DARK_ROLES = Map.of(
            "brand_primary", "\u001B[92m",
            "brand_accent", "\u001B[96m",
            "text", "\u001B[97m",
            "muted", "\u001B[90m"
    );

    private static final Map<String, String> LIGHT_ROLES = Map.of(
            "brand_primary", "\u001B[32m",
            "brand_accent", "\u001B[36m",
            "text", "\u001B[30m",
            "muted", "\u001B[37m"
    );

    private AdaptiveAsciiBannerAndAnsiRoleFrame() {
    }

    /** Map semantic role name to 4-bit ANSI SGR code for Dark or Light theme. */
    public static String mapSemanticRoleSgr(String role, boolean darkTheme) {
        if (role == null) {
            throw new IllegalArgumentException("Unknown semantic ANSI role: null");
        }
        Map<String, String> table = darkTheme ? DARK_ROLES : LIGHT_ROLES;
        String code = table.get(role);
        if (code == null) {
            throw new IllegalArgumentException("Unknown semantic ANSI role: " + sanitizeText(role));
        }
        return code;
    }

    /**
     * Strip ANSI/control/bidi/line-sep sequences linearly, replace lone UTF-16 surrogates with
     * U+FFFD, flatten CR/LF/TAB runs to a single space, and clamp a single banner line to
     * {@code Math.max(0, columns - 1)} display columns without splitting grapheme clusters or
     * UTF-16 surrogate pairs.
     */
    public static String clampLineWidthMinusOne(String line, int columns) {
        if (line == null || line.isEmpty() || columns <= 1) {
            return "";
        }
        String clean = sanitizeText(line);
        if (clean.isEmpty()) {
            return "";
        }
        int limit = columns - 1;
        int usedCols = 0;
        int cut = 0;
        int len = clean.length();
        int i = 0;
        while (i < len) {
            int firstCp = clean.codePointAt(i);
            i += Character.charCount(firstCp);
            int clusterWidth = codePointDisplayWidth(firstCp);
            while (i < len) {
                int nextCp = clean.codePointAt(i);
                if (isCombiningOrJoiner(nextCp)) {
                    i += Character.charCount(nextCp);
                } else {
                    break;
                }
            }
            if (clusterWidth > 0 && usedCols + clusterWidth > limit) {
                break;
            }
            usedCols += clusterWidth;
            cut = i;
        }
        return clean.substring(0, cut);
    }

    /**
     * Wrap frame payload in DEC mode 2026 synchronized output guards.
     * Rejects payloads containing embedded/obfuscated DEC-2026 markers or unclosed ESC/C1
     * string-terminated introducers.
     */
    public static String wrapDec2026Frame(String payload) {
        String safePayload = (payload == null) ? "" : payload;
        if (hasForbiddenDec2026PayloadSequence(safePayload, 0, safePayload.length())) {
            throw new IllegalArgumentException(
                    "Payload must not contain nested/obfuscated DEC mode 2026 markers or unclosed introducers");
        }
        return DEC_2026_START + safePayload + DEC_2026_END;
    }

    /**
     * Validate balanced, non-nested DEC mode 2026 frame boundaries with a linear O(n) state scan
     * rejecting unclosed ESC/C1 string introducers, C1 CSI, leading-zero/multi-param, and
     * VT500 C0-interleaved DEC-2026 sequences inside the payload.
     */
    public static boolean hasValidDec2026Boundaries(String frame) {
        if (frame == null
                || frame.length() < DEC_2026_START.length() + DEC_2026_END.length()
                || !frame.startsWith(DEC_2026_START)
                || !frame.endsWith(DEC_2026_END)) {
            return false;
        }
        return !hasForbiddenDec2026PayloadSequence(
                frame,
                DEC_2026_START.length(),
                frame.length() - DEC_2026_END.length());
    }

    private static String sanitizeText(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String prepared = prepareForControlStrip(raw);
        String stripped = OntologyRcaHypothesisHudInspector.stripAnsiAndControls(prepared);
        StringBuilder out = new StringBuilder(stripped.length());
        boolean prevBreakWs = false;
        int len = stripped.length();
        for (int i = 0; i < len; i++) {
            char c = stripped.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                if (!prevBreakWs) {
                    out.append(' ');
                    prevBreakWs = true;
                }
                continue;
            }
            prevBreakWs = false;
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(stripped.charAt(i + 1))) {
                    out.append(c).append(stripped.charAt(i + 1));
                    i++;
                } else {
                    out.append('\uFFFD');
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                continue;
            }
            if (isStrippedControlOrBidi(c)) {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static String prepareForControlStrip(String raw) {
        int n = raw.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = raw.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= n) {
                    break;
                }
                char next = raw.charAt(i + 1);
                if (next == '[') {
                    int end = scanCsiEnd(raw, i + 2, n);
                    out.append(raw, i, end);
                    i = end;
                } else if (next == ']') {
                    int end = findStringTerminator(raw, i + 2, n, true);
                    if (end < 0) {
                        break;
                    }
                    out.append(raw, i, end);
                    i = end;
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    int end = findStringTerminator(raw, i + 2, n, false);
                    if (end < 0) {
                        break;
                    }
                    out.append(raw, i, end);
                    i = end;
                } else if (next >= 0x20 && next <= 0x2F) {
                    int j = i + 2;
                    while (j < n && raw.charAt(j) >= 0x20 && raw.charAt(j) <= 0x2F) {
                        j++;
                    }
                    if (j < n && raw.charAt(j) >= 0x30 && raw.charAt(j) <= 0x7E) {
                        out.append(raw, i, j + 1);
                        i = j + 1;
                    } else {
                        i = j;
                    }
                } else if (next >= 0x30 && next <= 0x7E) {
                    out.append(c).append(next);
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            if (c == '\u009B') {
                int end = scanCsiEnd(raw, i + 1, n);
                out.append(raw, i, end);
                i = end;
                continue;
            }
            if (c == '\u009D') {
                int end = findStringTerminator(raw, i + 1, n, true);
                if (end < 0) {
                    break;
                }
                out.append(raw, i, end);
                i = end;
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                int end = findStringTerminator(raw, i + 1, n, false);
                if (end < 0) {
                    break;
                }
                out.append(raw, i, end);
                i = end;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < n && Character.isLowSurrogate(raw.charAt(i + 1))) {
                    out.append(c).append(raw.charAt(i + 1));
                    i += 2;
                } else {
                    out.append('\uFFFD');
                    i++;
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (isStrippedControlOrBidi(c)) {
                i++;
                continue;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static boolean isStrippedControlOrBidi(char c) {
        return (c < 0x20 && c != '\r' && c != '\n' && c != '\t')
                || (c >= 0x7F && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C'
                || c == '\u2028'
                || c == '\u2029';
    }

    private static boolean isCombiningOrJoiner(int cp) {
        int type = Character.getType(cp);
        return type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || type == Character.COMBINING_SPACING_MARK
                || type == Character.FORMAT
                || (cp >= 0xFE00 && cp <= 0xFE0F)
                || (cp >= 0xE0100 && cp <= 0xE01EF);
    }

    private static int codePointDisplayWidth(int cp) {
        if (isCombiningOrJoiner(cp)) {
            return 0;
        }
        if ((cp >= 0x1100 && cp <= 0x115F)
                || cp == 0x2329
                || cp == 0x232A
                || (cp >= 0x2E80 && cp <= 0x303E)
                || (cp >= 0x3040 && cp <= 0xA4CF)
                || (cp >= 0xAC00 && cp <= 0xD7A3)
                || (cp >= 0xF900 && cp <= 0xFAFF)
                || (cp >= 0xFE10 && cp <= 0xFE19)
                || (cp >= 0xFE30 && cp <= 0xFE6F)
                || (cp >= 0xFF00 && cp <= 0xFF60)
                || (cp >= 0xFFE0 && cp <= 0xFFE6)
                || (cp >= 0x1F1E6 && cp <= 0x1F1FF)
                || (cp >= 0x1F300 && cp <= 0x1FAFF)
                || (cp >= 0x20000 && cp <= 0x2FFFD)
                || (cp >= 0x30000 && cp <= 0x3FFFD)) {
            return 2;
        }
        return 1;
    }

    private static boolean hasForbiddenDec2026PayloadSequence(String s, int from, int to) {
        int i = from;
        while (i < to) {
            char c = s.charAt(i);
            if (c == '\u001B') {
                // VT500 escape state ignores C0/DEL except CAN/SUB (cancel), ESC (re-enter), and C1 (dispatch).
                int j = i + 1;
                while (j < to) {
                    char cc = s.charAt(j);
                    if (cc == 0x1B || cc == 0x18 || cc == 0x1A) {
                        break;
                    }
                    if (cc < 0x20 || cc == 0x7F) {
                        j++;
                        continue;
                    }
                    break;
                }
                if (j >= to) {
                    return true;
                }
                char next = s.charAt(j);
                if (next == 0x18 || next == 0x1A) {
                    i = j + 1;
                    continue;
                }
                if (next == '\u001B' || (next >= 0x80 && next <= 0x9F)) {
                    i = j;
                    continue;
                }
                if (next == '[') {
                    int[] nextIdx = {j + 1};
                    if (scanCsiIsDec2026(s, nextIdx, to)) {
                        return true;
                    }
                    i = nextIdx[0];
                    continue;
                }
                if (next == ']') {
                    int end = findDec2026SafeStringTerminator(s, j + 1, to, true);
                    if (end < 0) {
                        return true;
                    }
                    i = end;
                    continue;
                }
                if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    int end = findDec2026SafeStringTerminator(s, j + 1, to, false);
                    if (end < 0) {
                        return true;
                    }
                    i = end;
                    continue;
                }
                i = j + 1;
                continue;
            }
            if (c == '\u009B') {
                int[] nextIdx = {i + 1};
                if (scanCsiIsDec2026(s, nextIdx, to)) {
                    return true;
                }
                i = nextIdx[0];
                continue;
            }
            if (c == '\u009D') {
                int end = findDec2026SafeStringTerminator(s, i + 1, to, true);
                if (end < 0) {
                    return true;
                }
                i = end;
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                int end = findDec2026SafeStringTerminator(s, i + 1, to, false);
                if (end < 0) {
                    return true;
                }
                i = end;
                continue;
            }
            i++;
        }
        return false;
    }

    private static boolean scanCsiIsDec2026(String s, int[] idx, int to) {
        int i = idx[0];
        boolean hasPrivateQuestion = false;
        boolean saw2026Param = false;
        boolean hasDigit = false;
        int currentParam = 0;
        while (i < to) {
            char cc = s.charAt(i);
            if (cc == '\u001B' || (cc >= 0x80 && cc <= 0x9F)) {
                idx[0] = i;
                return false;
            }
            i++;
            if (cc == 0x18 || cc == 0x1A) {
                idx[0] = i;
                return false;
            }
            if (cc < 0x20 || cc == 0x7F) {
                continue;
            }
            if (cc == '?') {
                hasPrivateQuestion = true;
                if (hasDigit && currentParam == 2026) {
                    saw2026Param = true;
                }
                currentParam = 0;
                hasDigit = false;
            } else if (cc >= '0' && cc <= '9') {
                currentParam = Math.min(1_000_000, currentParam * 10 + (cc - '0'));
                hasDigit = true;
            } else if (cc == ';' || cc == ':' || cc == '<' || cc == '=' || cc == '>') {
                if (hasDigit && currentParam == 2026) {
                    saw2026Param = true;
                }
                currentParam = 0;
                hasDigit = false;
            } else if (cc >= 0x40 && cc <= 0x7E) {
                if (hasDigit && currentParam == 2026) {
                    saw2026Param = true;
                }
                idx[0] = i;
                return hasPrivateQuestion && saw2026Param && (cc == 'h' || cc == 'l');
            }
        }
        idx[0] = i;
        return false;
    }

    private static int scanCsiEnd(String s, int i, int to) {
        while (i < to) {
            char cc = s.charAt(i);
            if (cc == '\u001B' || cc == '\u0090' || cc == '\u0098'
                    || cc == '\u009B' || cc == '\u009D' || cc == '\u009E' || cc == '\u009F') {
                return i;
            }
            i++;
            if (cc >= 0x40 && cc <= 0x7E) {
                break;
            }
        }
        return i;
    }

    private static int findDec2026SafeStringTerminator(String s, int i, int to, boolean allowBel) {
        while (i < to) {
            char cc = s.charAt(i);
            if (cc == '\u009C' || (allowBel && cc == '\u0007')) {
                return i + 1;
            }
            if (cc == '\u001B') {
                if (i + 1 < to && s.charAt(i + 1) == '\\') {
                    return i + 2;
                }
                // Fail closed on raw ESC inside OSC/DCS/SOS/PM/APC (VT500 re-entry smuggling).
                return -1;
            }
            if (cc == 0x18 || cc == 0x1A || (cc >= 0x80 && cc <= 0x9F)) {
                // Fail closed on CAN/SUB/C1 string abort/re-entry bytes.
                return -1;
            }
            i++;
        }
        return -1;
    }

    private static int findStringTerminator(String s, int i, int to, boolean allowBel) {
        while (i < to) {
            char cc = s.charAt(i);
            if (cc == '\u009C' || (allowBel && cc == '\u0007')) {
                return i + 1;
            }
            if (cc == '\u001B' && i + 1 < to && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return -1;
    }

    /**
     * Render mobile-safe Chaos Terminal banner without emitting SIGWINCH.
     * Auto-skips color and animation for --screen-reader or NO_COLOR.
     */
    public static String renderDrawerBanner(
            int columns,
            boolean darkTheme,
            boolean screenReader,
            boolean noColor,
            boolean syncFrame) {
        if (screenReader || noColor) {
            return "[Chaos Terminal] Caliber v2.1 | tier=5 | semantic-header";
        }
        int tier = (columns >= 88) ? 1 : (columns >= MOBILE_DRAWER_DEFAULT_COLS ? 2 : 3);
        String header = clampLineWidthMinusOne("Chaos Terminal | Caliber v2.1 | tier=" + tier, columns);
        String rule = clampLineWidthMinusOne("-".repeat(header.length()), columns);
        String sgr = mapSemanticRoleSgr("brand_primary", darkTheme);
        String accent = mapSemanticRoleSgr("brand_accent", darkTheme);
        String body = sgr + header + ANSI_RESET + "\n" + accent + rule + ANSI_RESET;
        return syncFrame ? wrapDec2026Frame(body) : body;
    }
}
