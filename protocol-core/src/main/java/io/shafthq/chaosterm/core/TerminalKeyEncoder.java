package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java ECMA-48 / VT100 / VT220 / xterm / CSI-u terminal key wire encoder, bracketed and raw
 * paste-jacking sanitizer, and actionable CLI token extractor.
 */
public final class TerminalKeyEncoder {

    public enum SpecialKey {
        ESCAPE, TAB, ENTER, BACKSPACE,
        INSERT, DELETE, HOME, END, PAGE_UP, PAGE_DOWN,
        UP, DOWN, LEFT, RIGHT,
        F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12
    }

    private static final int MAX_ACTIONABLE_TOKENS = 6;

    private static final Pattern BACKTICK_PATTERN = Pattern.compile("`([^`\\r\\n]{1,160})`");
    private static final Pattern URL_PATTERN =
            Pattern.compile("https?://[^\\s\"'<>()\\[\\]`]+");
    private static final Pattern OTP_CODE_PATTERN =
            Pattern.compile("\\b[A-Z0-9]{6,12}\\b");
    private static final Pattern POSIX_PATH_PATTERN =
            Pattern.compile("(?<![\\w:/])(?:/[\\w.@+-]+(?:/[\\w.*@+-]*)*|~/[\\w.*@+/-]+)");
    private static final Pattern GIT_SHA_PATTERN =
            Pattern.compile("\\b[0-9a-f]{7,40}\\b");

    private TerminalKeyEncoder() {}

    public static int applyUsQwertyShift(int codePoint) {
        if (codePoint >= 'a' && codePoint <= 'z') {
            return codePoint - 'a' + 'A';
        }
        return switch (codePoint) {
            case '1' -> '!';
            case '2' -> '@';
            case '3' -> '#';
            case '4' -> '$';
            case '5' -> '%';
            case '6' -> '^';
            case '7' -> '&';
            case '8' -> '*';
            case '9' -> '(';
            case '0' -> ')';
            case '`' -> '~';
            case '-' -> '_';
            case '=' -> '+';
            case '[' -> '{';
            case ']' -> '}';
            case '\\' -> '|';
            case ';' -> ':';
            case '\'' -> '"';
            case ',' -> '<';
            case '.' -> '>';
            case '/' -> '?';
            default -> (codePoint > 0x7F && Character.isLetter(codePoint))
                    ? Character.toUpperCase(codePoint)
                    : codePoint;
        };
    }

    public static int mapToC0Byte(int codePoint) {
        if (codePoint >= 'a' && codePoint <= 'z') {
            return (codePoint - 'a') + 1;
        }
        if (codePoint >= 'A' && codePoint <= 'Z') {
            return (codePoint - 'A') + 1;
        }
        return switch (codePoint) {
            case '@', ' ', '2', '`' -> 0x00;
            case '[', '3' -> 0x1B;
            case '\\', '4', '|' -> 0x1C;
            case ']', '5' -> 0x1D;
            case '^', '6', '~' -> 0x1E;
            case '_', '7', '/', '-' -> 0x1F;
            case '?', '8' -> 0x7F;
            default -> -1;
        };
    }

    public static String encodeSpecialKey(
            SpecialKey key, ModifierStateMachine.Chord chord, boolean applicationCursorKeys) {
        return encodeSpecialKey(key, chord, applicationCursorKeys, 0);
    }

    public static String encodeSpecialKey(
            SpecialKey key,
            ModifierStateMachine.Chord chord,
            boolean applicationCursorKeys,
            int kittyKeyboardFlags) {
        Objects.requireNonNull(key, "key");
        ModifierStateMachine.Chord eff =
                (chord == null) ? ModifierStateMachine.Chord.NONE : chord;
        int mod = eff.xtermModParam();
        boolean kittyDisambiguate = (kittyKeyboardFlags & 0x1) != 0;

        return switch (key) {
            case UP -> encodeCursorOrHomeEnd('A', mod, applicationCursorKeys);
            case DOWN -> encodeCursorOrHomeEnd('B', mod, applicationCursorKeys);
            case RIGHT -> encodeCursorOrHomeEnd('C', mod, applicationCursorKeys);
            case LEFT -> encodeCursorOrHomeEnd('D', mod, applicationCursorKeys);
            case HOME -> encodeCursorOrHomeEnd('H', mod, applicationCursorKeys);
            case END -> encodeCursorOrHomeEnd('F', mod, applicationCursorKeys);
            case INSERT -> encodeTildeKey(2, mod);
            case DELETE -> encodeTildeKey(3, mod);
            case PAGE_UP -> encodeTildeKey(5, mod);
            case PAGE_DOWN -> encodeTildeKey(6, mod);
            case F1 -> encodeSs3FunctionKey('P', mod);
            case F2 -> encodeSs3FunctionKey('Q', mod);
            case F3 -> encodeSs3FunctionKey('R', mod);
            case F4 -> encodeSs3FunctionKey('S', mod);
            case F5 -> encodeTildeKey(15, mod);
            case F6 -> encodeTildeKey(17, mod);
            case F7 -> encodeTildeKey(18, mod);
            case F8 -> encodeTildeKey(19, mod);
            case F9 -> encodeTildeKey(20, mod);
            case F10 -> encodeTildeKey(21, mod);
            case F11 -> encodeTildeKey(23, mod);
            case F12 -> encodeTildeKey(24, mod);
            case ESCAPE -> {
                if (kittyDisambiguate) {
                    yield (mod == 1) ? "\033[27u" : ("\033[27;" + mod + "u");
                }
                yield switch (mod) {
                    case 1 -> "\033";
                    case 3 -> "\033\033";
                    default -> "\033[27;" + mod + "u";
                };
            }
            case TAB -> {
                if (kittyDisambiguate && mod > 1) {
                    yield "\033[9;" + mod + "u";
                }
                yield switch (mod) {
                    case 1 -> "\t";
                    case 2 -> "\033[Z";
                    case 3 -> "\033\t";
                    case 4 -> "\033\033[Z";
                    default -> "\033[9;" + mod + "u";
                };
            }
            case ENTER -> {
                if (kittyDisambiguate && mod > 1) {
                    yield "\033[13;" + mod + "u";
                }
                yield switch (mod) {
                    case 1 -> "\r";
                    case 3 -> "\033\r";
                    default -> "\033[13;" + mod + "u";
                };
            }
            case BACKSPACE -> {
                if (kittyDisambiguate && mod > 1) {
                    yield "\033[127;" + mod + "u";
                }
                yield switch (mod) {
                    case 1, 2 -> "\u007F";
                    case 3, 4 -> "\033\u007F";
                    case 5 -> "\u0008";
                    case 6 -> "\u0017";
                    case 7 -> "\033\u0008";
                    default -> "\033\u0017";
                };
            }
        };
    }

    private static String encodeCursorOrHomeEnd(char finalChar, int mod, boolean decckm) {
        if (mod == 1) {
            return (decckm ? "\033O" : "\033[") + finalChar;
        }
        return "\033[1;" + mod + finalChar;
    }

    private static String encodeSs3FunctionKey(char finalChar, int mod) {
        if (mod == 1) {
            return "\033O" + finalChar;
        }
        return "\033[1;" + mod + finalChar;
    }

    private static String encodeTildeKey(int code, int mod) {
        if (mod == 1) {
            return "\033[" + code + "~";
        }
        return "\033[" + code + ";" + mod + "~";
    }

    public static String encodeCodePoint(
            int codePoint, ModifierStateMachine.Chord chord, int kittyKeyboardFlags) {
        if (codePoint < 0 || !Character.isValidCodePoint(codePoint)) {
            return "";
        }
        ModifierStateMachine.Chord eff =
                (chord == null) ? ModifierStateMachine.Chord.NONE : chord;
        if (!eff.anyActive()) {
            return new String(Character.toChars(codePoint));
        }
        if (!eff.ctrl() && !eff.alt() && eff.shift()) {
            return new String(Character.toChars(applyUsQwertyShift(codePoint)));
        }

        int mod = eff.xtermModParam();
        boolean kittyDisambiguate = (kittyKeyboardFlags & 0x1) != 0;
        if (kittyDisambiguate && (eff.ctrl() || eff.alt())) {
            int lowerBase = Character.toLowerCase(codePoint);
            return "\033[" + lowerBase + ";" + mod + "u";
        }

        if (!eff.ctrl() && eff.alt()) {
            int effCp = eff.shift() ? applyUsQwertyShift(codePoint) : codePoint;
            return "\033" + new String(Character.toChars(effCp));
        }

        int candidateCp = eff.shift() ? applyUsQwertyShift(codePoint) : codePoint;
        int c0 = mapToC0Byte(candidateCp);
        if (c0 < 0) {
            c0 = mapToC0Byte(codePoint);
        }
        if (c0 >= 0) {
            return eff.alt() ? ("\033" + (char) c0) : String.valueOf((char) c0);
        }
        int lowerBase = Character.toLowerCase(codePoint);
        return "\033[" + lowerBase + ";" + mod + "u";
    }

    /**
     * Encodes a left-button mouse click (press + release pair) at 1-based terminal coordinates.
     * Uses DEC SGR ({@code ?1006h}) when {@code sgrEncoding} is true, or legacy X10 encoding for
     * ASCII-safe coordinates {@code <= 95} (avoiding 2-byte UTF-8 expansion of bytes {@code >= 0x80}).
     * Returns an empty array when coordinates are out of range.
     */
    public static String[] encodeMouseLeftClick(
            int col1Based, int row1Based, boolean sgrEncoding) {
        if (col1Based < 1 || row1Based < 1) {
            return new String[0];
        }
        if (sgrEncoding) {
            return new String[] {
                "\033[<0;" + col1Based + ";" + row1Based + "M",
                "\033[<0;" + col1Based + ";" + row1Based + "m"
            };
        }
        if (col1Based > 95 || row1Based > 95) {
            return new String[0];
        }
        char cbPress = (char) 32;
        char cbRelease = (char) (32 + 3);
        char cx = (char) (32 + col1Based);
        char cy = (char) (32 + row1Based);
        return new String[] {
            "\033[M" + cbPress + cx + cy,
            "\033[M" + cbRelease + cx + cy
        };
    }

    public static String encodeMouseWheel(int col1Based, int row1Based, boolean scrollUp, boolean sgrEncoding) {
        if (col1Based < 1 || row1Based < 1) {
            return "";
        }
        int button = scrollUp ? 64 : 65;
        if (sgrEncoding) {
            return "\033[<" + button + ";" + col1Based + ";" + row1Based + "M";
        }
        if (col1Based > 95 || row1Based > 95) {
            return "";
        }
        char cb = (char) (32 + button);
        char cx = (char) (32 + col1Based);
        char cy = (char) (32 + row1Based);
        return "\033[M" + cb + cx + cy;
    }

    public static String sanitizePastePayload(CharSequence text) {
        if (text == null || text.length() == 0) {
            return "";
        }
        int len = text.length();
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            if (c < 0x20) {
                if (c == '\t' || c == '\n' || c == '\r') {
                    sb.append(c);
                }
                continue;
            }
            if (c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    public static String encodePaste(CharSequence text, boolean bracketedPasteActive) {
        if (text == null || text.length() == 0) {
            return "";
        }
        String sanitized = sanitizePastePayload(text);
        if (!bracketedPasteActive) {
            return neutralizeUnbracketedPasteControls(sanitized);
        }
        return "\033[200~" + sanitized + "\033[201~";
    }

    /** CVE-2026-26982: unbracketed paste treats CR like LF so a pasted CR cannot submit a command. */
    static String neutralizeUnbracketedPasteControls(String sanitized) {
        if (sanitized == null || sanitized.isEmpty() || sanitized.indexOf('\r') < 0) {
            return sanitized == null ? "" : sanitized;
        }
        StringBuilder sb = new StringBuilder(sanitized.length());
        int n = sanitized.length();
        for (int i = 0; i < n; i++) {
            char c = sanitized.charAt(i);
            if (c == '\r') {
                if (i + 1 < n && sanitized.charAt(i + 1) == '\n') {
                    i++;
                }
                sb.append('\n');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * Sanitizes unsafe C0/C1 control bytes (preserving {@code \t} and line breaks), normalizes
     * {@code \r\n} and {@code \r} to real {@code \n} ({@code 0x0A}) newlines, and strips trailing
     * {@code \n} characters at the end of a {@code ⏎ Line} composer draft. Unlike
     * {@link #encodeComposerPromptToSingleEscapedLine(String)}, internal {@code \n} newlines are
     * preserved verbatim so multi-line shell commands, comments, and heredocs execute intact.
     */
    public static String normalizeComposerDraft(CharSequence rawText) {
        if (rawText == null || rawText.length() == 0) {
            return "";
        }
        String sanitized = sanitizePastePayload(rawText);
        if (sanitized.isEmpty()) {
            return "";
        }
        int len = sanitized.length();
        StringBuilder normalized = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char c = sanitized.charAt(i);
            if (c == '\r') {
                if (i + 1 < len && sanitized.charAt(i + 1) == '\n') {
                    i++;
                }
                normalized.append('\n');
            } else {
                normalized.append(c);
            }
        }
        int trimmedLen = normalized.length();
        while (trimmedLen > 0 && normalized.charAt(trimmedLen - 1) == '\n') {
            trimmedLen--;
        }
        return trimmedLen == 0 ? "" : normalized.substring(0, trimmedLen);
    }

    /**
     * Normalizes {@code \r\n} and {@code \r} line breaks to {@code \n}, strips trailing {@code \n}
     * characters at the end of the composer draft (returning {@code ""} when empty or newline-only),
     * and encodes every remaining internal {@code \n} ({@code 0x0A}) as the literal two-character
     * escaped sequence {@code "\\n"} ({@code \} + {@code n}). Guaranteed to contain zero raw
     * {@code 0x0A} ({@code \n}) or {@code 0x0D} ({@code \r}) control characters.
     */
    public static String encodeComposerPromptToSingleEscapedLine(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        int len = rawText.length();
        StringBuilder normalized = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char c = rawText.charAt(i);
            if (c == '\r') {
                if (i + 1 < len && rawText.charAt(i + 1) == '\n') {
                    i++;
                }
                normalized.append('\n');
            } else {
                normalized.append(c);
            }
        }
        int trimmedLen = normalized.length();
        while (trimmedLen > 0 && normalized.charAt(trimmedLen - 1) == '\n') {
            trimmedLen--;
        }
        if (trimmedLen == 0) {
            return "";
        }
        StringBuilder escaped = new StringBuilder(trimmedLen + 16);
        for (int i = 0; i < trimmedLen; i++) {
            char c = normalized.charAt(i);
            if (c == '\n') {
                escaped.append('\\').append('n');
            } else {
                escaped.append(c);
            }
        }
        return escaped.toString();
    }

    public static List<String> extractActionableTokens(String plainLine) {
        if (isBlankString(plainLine)) {
            return Collections.emptyList();
        }
        LinkedHashSet<String> extracted = new LinkedHashSet<>();
        List<int[]> claimedRanges = new ArrayList<>();

        Matcher backticks = BACKTICK_PATTERN.matcher(plainLine);
        while (backticks.find() && extracted.size() < MAX_ACTIONABLE_TOKENS) {
            String inner = backticks.group(1).trim();
            if (!inner.isEmpty()) {
                extracted.add(inner);
                claimedRanges.add(new int[] {backticks.start(), backticks.end()});
            }
        }

        Matcher urls = URL_PATTERN.matcher(plainLine);
        while (urls.find() && extracted.size() < MAX_ACTIONABLE_TOKENS) {
            if (overlapsAny(claimedRanges, urls.start(), urls.end())) {
                continue;
            }
            String url = stripTrailingSentencePunct(urls.group());
            if (url.length() > 8) {
                extracted.add(url);
                claimedRanges.add(new int[] {urls.start(), urls.start() + url.length()});
            }
        }

        Matcher otps = OTP_CODE_PATTERN.matcher(plainLine);
        while (otps.find() && extracted.size() < MAX_ACTIONABLE_TOKENS) {
            if (overlapsAny(claimedRanges, otps.start(), otps.end())) {
                continue;
            }
            String candidate = otps.group();
            if (hasAsciiUpperAndDigit(candidate)) {
                extracted.add(candidate);
                claimedRanges.add(new int[] {otps.start(), otps.end()});
            }
        }

        Matcher paths = POSIX_PATH_PATTERN.matcher(plainLine);
        while (paths.find() && extracted.size() < MAX_ACTIONABLE_TOKENS) {
            if (overlapsAny(claimedRanges, paths.start(), paths.end())) {
                continue;
            }
            String path = stripTrailingSentencePunct(paths.group());
            if (path.length() >= 2) {
                extracted.add(path);
                claimedRanges.add(new int[] {paths.start(), paths.start() + path.length()});
            }
        }

        Matcher shas = GIT_SHA_PATTERN.matcher(plainLine);
        while (shas.find() && extracted.size() < MAX_ACTIONABLE_TOKENS) {
            if (overlapsAny(claimedRanges, shas.start(), shas.end())) {
                continue;
            }
            String sha = shas.group();
            if (sha.length() == 40 || hasHexLetter(sha)) {
                extracted.add(sha);
                claimedRanges.add(new int[] {shas.start(), shas.end()});
            }
        }

        if (extracted.isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(new ArrayList<>(extracted));
    }

    private static boolean isBlankString(String s) {
        if (s == null || s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (!Character.isWhitespace(cp)) {
                return false;
            }
            i += Character.charCount(cp);
        }
        return true;
    }

    private static boolean overlapsAny(List<int[]> ranges, int start, int end) {
        for (int[] r : ranges) {
            if (start < r[1] && end > r[0]) {
                return true;
            }
        }
        return false;
    }

    private static String stripTrailingSentencePunct(String token) {
        int end = token.length();
        while (end > 0) {
            char c = token.charAt(end - 1);
            if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' || c == '?') {
                end--;
            } else {
                break;
            }
        }
        return token.substring(0, end);
    }

    private static boolean hasAsciiUpperAndDigit(String s) {
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                hasLetter = true;
            } else if (c >= '0' && c <= '9') {
                hasDigit = true;
            }
        }
        return hasLetter && hasDigit;
    }

    private static boolean hasHexLetter(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'a' && c <= 'f') {
                return true;
            }
        }
        return false;
    }
}
