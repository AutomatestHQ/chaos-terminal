package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shell-aware terminal copy formatting engine.
 *
 * <p>Strips TUI Unicode box-drawing gutters while preserving ASCII {@code |} shell pipes, unwraps
 * unescaped trailing POSIX {@code \} line continuations, collapses multi-space soft-wrap and
 * continuation-indent padding seams (including inside wrapped quoted flag values), and trims
 * outer leading/trailing spaces and line breaks.
 */
public final class TerminalCopyFormatter {

    public enum Mode {
        /** Joins the selected command/log block onto a single shell-ready line ("Copy without line breaks"). */
        SINGLE_LINE("Copy without line breaks"),
        /** Unwraps soft-wrapped, TUI-boxed, and backslash-continued lines while keeping intentional line breaks. */
        SMART_MULTILINE("Smart multiline"),
        /** Preserves line breaks per row while stripping TUI box gutters and trailing padding. */
        PRESERVE_LINE_BREAKS("Preserve line breaks");

        private final String displayLabel;

        Mode(String displayLabel) {
            this.displayLabel = displayLabel;
        }

        public String displayLabel() {
            return displayLabel;
        }
    }

    private static final String GUTTER_CHARS = "\u2502\u2503\u258E\u258F\u258D\u254E\u254F\u2551\u2506\u2507\u250A\u250B";
    private static final Pattern LEADING_GUTTER_RE =
            Pattern.compile("^[ \\t]*[" + GUTTER_CHARS + "]+");
    private static final Pattern TRAILING_GUTTER_RE =
            Pattern.compile("[" + GUTTER_CHARS + "]+[ \\t]*$");

    private TerminalCopyFormatter() {}

    public static StyledLine plainStyledLine(long lineId, String text, boolean softWrapped) {
        List<StyledSpan> spans =
                (text == null || text.isEmpty())
                        ? Collections.emptyList()
                        : Collections.singletonList(
                                new StyledSpan(
                                        text,
                                        AnsiTerminalBuffer.DEFAULT_FG_ARGB,
                                        AnsiTerminalBuffer.DEFAULT_BG_ARGB,
                                        false,
                                        false,
                                        false,
                                        false,
                                        false));
        return new StyledLine(lineId, spans, false, "", softWrapped);
    }


    private record CleanedRow(
            String rawContent,
            boolean hadGutter,
            boolean pureBoxBorder,
            boolean softWrapped,
            boolean commandBubble) {}

    /**
     * Formats raw multiline terminal text according to {@code mode}.
     */
    public static String format(String rawText, Mode mode) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        String normalized = rawText.replace("\r\n", "\n").replace('\r', '\n');
        String[] split = normalized.split("\n", -1);
        List<StyledLine> synthetic = new ArrayList<>(split.length);
        for (int i = 0; i < split.length; i++) {
            synthetic.add(plainStyledLine(i, split[i], false));
        }
        return formatLines(synthetic, 0, synthetic.size() - 1, 80, mode);
    }

    /**
     * Auto-expands an anchor row index upward and downward across contiguous soft-wrapped,
     * full-width wrapped, TUI-guttered wrapped, or trailing-{@code \} backslash-continued rows.
     */
    public static int[] findCommandBlockRange(
            List<StyledLine> lines, int anchorIndex, int terminalCols) {
        if (lines == null || lines.isEmpty()) {
            return new int[] {0, 0};
        }
        int clamped = Math.max(0, Math.min(lines.size() - 1, anchorIndex));
        int start = clamped;
        int end = clamped;

        while (start > 0 && isLogicalContinuation(lines.get(start - 1), lines.get(start), terminalCols)) {
            start--;
        }
        while (end + 1 < lines.size()
                && isLogicalContinuation(lines.get(end), lines.get(end + 1), terminalCols)) {
            end++;
        }
        return new int[] {start, end};
    }

    /**
     * Formats the inclusive range {@code [startIdx, endIdx]} of {@code lines} according to {@code mode}.
     */
    public static String formatLines(
            List<StyledLine> lines,
            int startIdx,
            int endIdx,
            int terminalCols,
            Mode mode) {
        if (lines == null || lines.isEmpty()) {
            return "";
        }
        Mode effectiveMode = (mode != null) ? mode : Mode.SINGLE_LINE;
        int lo = Math.max(0, Math.min(startIdx, endIdx));
        int hi = Math.min(lines.size() - 1, Math.max(startIdx, endIdx));
        if (lo > hi) {
            return "";
        }

        List<CleanedRow> cleaned = new ArrayList<>(hi - lo + 1);
        for (int i = lo; i <= hi; i++) {
            StyledLine sl = lines.get(i);
            String plain = (sl != null && sl.plainText() != null) ? stripCrLf(sl.plainText()) : "";
            CleanedRow cr = cleanSingleRow(plain, sl != null && sl.softWrapped(), sl != null && sl.isCommandBubble());
            if (cr.pureBoxBorder) {
                continue;
            }
            cleaned.add(cr);
        }
        if (cleaned.isEmpty()) {
            return "";
        }

        if (effectiveMode == Mode.PRESERVE_LINE_BREAKS) {
            int firstNonBlank = 0;
            while (firstNonBlank < cleaned.size()
                    && cleaned.get(firstNonBlank).rawContent.trim().isEmpty()) {
                firstNonBlank++;
            }
            int lastNonBlank = cleaned.size() - 1;
            while (lastNonBlank >= firstNonBlank
                    && cleaned.get(lastNonBlank).rawContent.trim().isEmpty()) {
                lastNonBlank--;
            }
            if (firstNonBlank > lastNonBlank) {
                return "";
            }
            int minGutterIndent = Integer.MAX_VALUE;
            boolean allGuttered = true;
            for (int i = firstNonBlank; i <= lastNonBlank; i++) {
                CleanedRow r = cleaned.get(i);
                if (!r.rawContent.trim().isEmpty()) {
                    if (!r.hadGutter) {
                        allGuttered = false;
                        break;
                    }
                    minGutterIndent = Math.min(minGutterIndent, countLeadingSpaces(r.rawContent));
                }
            }
            int stripPrefix = (allGuttered && minGutterIndent < Integer.MAX_VALUE) ? minGutterIndent : 0;
            StringBuilder sb = new StringBuilder(cleaned.size() * 64);
            for (int i = firstNonBlank; i <= lastNonBlank; i++) {
                if (i > firstNonBlank) {
                    sb.append('\n');
                }
                String rowTxt = stripTrailingWhitespace(cleaned.get(i).rawContent);
                if (stripPrefix > 0 && rowTxt.length() >= stripPrefix) {
                    rowTxt = rowTxt.substring(stripPrefix);
                }
                sb.append(rowTxt);
            }
            return stripWhitespace(sb.toString());
        }

        StringBuilder out = new StringBuilder(cleaned.size() * 64);
        boolean hasEmittedToken = false;
        char activeQuote = 0;

        for (int i = 0; i < cleaned.size(); i++) {
            CleanedRow cur = cleaned.get(i);
            String curTrimmed = cur.rawContent.trim();
            if (curTrimmed.isEmpty()) {
                if (effectiveMode == Mode.SMART_MULTILINE
                        && hasEmittedToken
                        && out.length() > 0
                        && out.charAt(out.length() - 1) != '\n') {
                    out.append('\n');
                }
                continue;
            }

            boolean hasNext = false;
            int nextIdx = i + 1;
            while (nextIdx < cleaned.size() && cleaned.get(nextIdx).rawContent.trim().isEmpty()) {
                if (effectiveMode == Mode.SMART_MULTILINE) {
                    break;
                }
                nextIdx++;
            }
            hasNext = nextIdx < cleaned.size() && !cleaned.get(nextIdx).rawContent.trim().isEmpty();

            boolean backslashCont = hasUnescapedTrailingBackslash(cur.rawContent);
            String piece =
                    backslashCont
                            ? stripUnescapedTrailingBackslash(cur.rawContent).trim()
                            : curTrimmed;

            activeQuote = advanceShellQuoteState(activeQuote, piece);
            out.append(piece);
            hasEmittedToken = true;

            if (!hasNext) {
                continue;
            }

            CleanedRow nxt = cleaned.get(nextIdx);
            boolean joinOnSameLine;
            if (effectiveMode == Mode.SINGLE_LINE) {
                joinOnSameLine = true;
                i = nextIdx - 1;
            } else {
                joinOnSameLine =
                        backslashCont
                                || activeQuote != 0
                                || isWrappedContinuationRowPair(cur, nxt, terminalCols);
            }

            if (joinOnSameLine) {
                boolean exactMidTokenSplice =
                        !backslashCont
                                && isExactCellWrapWithoutWhitespace(
                                        cur, nxt, terminalCols);
                if (!exactMidTokenSplice && out.length() > 0 && out.charAt(out.length() - 1) != ' ') {
                    out.append(' ');
                }
            } else {
                out.append('\n');
            }
        }

        return out.toString().trim();
    }

    public static boolean isLogicalContinuation(
            StyledLine prev, StyledLine next, int terminalCols) {
        if (prev == null || next == null) {
            return false;
        }
        if (prev.isCommandBubble() || next.isCommandBubble()) {
            return false;
        }
        CleanedRow cPrev = cleanSingleRow(
                prev.plainText() != null ? stripCrLf(prev.plainText()) : "",
                prev.softWrapped(),
                prev.isCommandBubble());
        CleanedRow cNext = cleanSingleRow(
                next.plainText() != null ? stripCrLf(next.plainText()) : "",
                next.softWrapped(),
                next.isCommandBubble());
        if (cPrev.pureBoxBorder || cNext.pureBoxBorder) {
            return cPrev.hadGutter || cNext.hadGutter || cPrev.pureBoxBorder || cNext.pureBoxBorder;
        }
        if (hasUnescapedTrailingBackslash(cPrev.rawContent)) {
            return true;
        }
        return isWrappedContinuationRowPair(cPrev, cNext, terminalCols);
    }

    private static boolean isWrappedContinuationRowPair(
            CleanedRow prev, CleanedRow next, int terminalCols) {
        if (prev.commandBubble || next.commandBubble) {
            return false;
        }
        String prevTrim = stripTrailingWhitespace(prev.rawContent);
        String nextTrim = next.rawContent.trim();
        if (prevTrim.isEmpty() || nextTrim.isEmpty()) {
            return false;
        }
        if (prev.softWrapped) {
            return true;
        }
        // Continuation-indented wrapped line (e.g. TUI box or terminal command indent >= 2 spaces
        // where next line doesn't start a fresh shell prompt `$ ` / `# ` / `❯ `).
        int prevIndent = countLeadingSpaces(prev.rawContent);
        int nextIndent = countLeadingSpaces(next.rawContent);
        if ((prev.hadGutter && next.hadGutter && nextIndent >= prevIndent && !looksLikeFreshPrompt(nextTrim))
                || (nextIndent >= Math.max(2, prevIndent + 2) && !looksLikeFreshPrompt(nextTrim))) {
            return true;
        }
        int minFullWidth = (terminalCols > 16) ? (terminalCols - 2) : 60;
        if (displayColumnWidth(prevTrim) >= minFullWidth) {
            int lastCp = prevTrim.codePointBefore(prevTrim.length());
            int firstNextCp = next.rawContent.codePointAt(0);
            if (!Character.isWhitespace(lastCp) && !Character.isWhitespace(firstNextCp)) {
                return true;
            }
        }
        return false;
    }


    private static char advanceShellQuoteState(char initialQuote, String segment) {
        char q = initialQuote;
        for (int i = 0, n = segment.length(); i < n; i++) {
            char c = segment.charAt(i);
            if (q == 0) {
                if (c == '\\') {
                    i++;
                } else if (c == '"' || c == '\'') {
                    q = c;
                }
            } else if (q == '"') {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    q = 0;
                }
            } else if (c == q) {
                q = 0;
            }
        }
        return q;
    }

    private static boolean looksLikeFreshPrompt(String trimmed) {
        return trimmed.startsWith("$ ")
                || trimmed.startsWith("# ")
                || trimmed.startsWith("❯ ")
                || trimmed.startsWith(">>> ");
    }

    private static boolean isExactCellWrapWithoutWhitespace(
            CleanedRow prev, CleanedRow next, int terminalCols) {
        if (prev.hadGutter || next.hadGutter) {
            return false;
        }
        if (prev.rawContent.isEmpty() || next.rawContent.isEmpty()) {
            return false;
        }
        int lastCp = prev.rawContent.codePointBefore(prev.rawContent.length());
        int firstNextCp = next.rawContent.codePointAt(0);
        if (Character.isWhitespace(lastCp) || Character.isWhitespace(firstNextCp)) {
            return false;
        }
        if (prev.softWrapped) {
            return true;
        }
        int minFullWidth = (terminalCols > 16) ? (terminalCols - 2) : 60;
        return displayColumnWidth(prev.rawContent) >= minFullWidth;
    }

    private static CleanedRow cleanSingleRow(
            String line, boolean softWrapped, boolean commandBubble) {
        if (line == null || line.isEmpty()) {
            return new CleanedRow("", false, false, softWrapped, commandBubble);
        }
        if (isPureUnicodeBoxBorderLine(line)) {
            return new CleanedRow("", true, true, false, commandBubble);
        }
        boolean hadGutter = false;
        String working = line;
        Matcher mLead = LEADING_GUTTER_RE.matcher(working);
        if (mLead.find()) {
            hadGutter = true;
            working = working.substring(mLead.end());
        }
        Matcher mTrail = TRAILING_GUTTER_RE.matcher(working);
        if (mTrail.find()) {
            hadGutter = true;
            working = working.substring(0, mTrail.start());
        }
        return new CleanedRow(working, hadGutter, false, softWrapped, commandBubble);
    }

    public static boolean isPureUnicodeBoxBorderLine(String line) {
        if (line == null) {
            return false;
        }
        boolean sawBoxChar = false;
        for (int i = 0, n = line.length(); i < n; ) {
            int cp = line.codePointAt(i);
            i += Character.charCount(cp);
            if (Character.isWhitespace(cp)) {
                continue;
            }
            // Unicode Box Drawing U+2500..U+257F & Block Elements U+2580..U+259F (never ASCII '|')
            if (cp >= 0x2500 && cp <= 0x259F) {
                sawBoxChar = true;
            } else {
                return false;
            }
        }
        return sawBoxChar;
    }

    public static boolean hasUnescapedTrailingBackslash(String line) {
        if (line == null || line.isEmpty()) {
            return false;
        }
        String trimmedRight = stripTrailingWhitespace(line);
        if (trimmedRight.isEmpty() || trimmedRight.charAt(trimmedRight.length() - 1) != '\\') {
            return false;
        }
        int backslashes = 0;
        for (int i = trimmedRight.length() - 1; i >= 0 && trimmedRight.charAt(i) == '\\'; i--) {
            backslashes++;
        }
        return (backslashes & 1) == 1;
    }

    private static String stripUnescapedTrailingBackslash(String line) {
        String trimmedRight = stripTrailingWhitespace(line);
        if (!hasUnescapedTrailingBackslash(trimmedRight)) {
            return trimmedRight;
        }
        return stripTrailingWhitespace(trimmedRight.substring(0, trimmedRight.length() - 1));
    }

    private static int countLeadingSpaces(String s) {
        int count = 0;
        for (int i = 0, n = s.length(); i < n; i++) {
            char c = s.charAt(i);
            if (c == ' ') {
                count++;
            } else if (c == '\t') {
                count += 4;
            } else {
                break;
            }
        }
        return count;
    }

    /**
     * Computes terminal monospace display column width of {@code text}, accounting for East Asian
     * Wide / Fullwidth / CJK / Hangul / Emoji 2-cell glyphs, zero-width combining marks, VS16
     * emoji presentation widening, and ZWJ sequences.
     */
    public static int displayColumnWidth(CharSequence text) {
        if (text == null || text.length() == 0) {
            return 0;
        }
        int totalCols = 0;
        int prevBaseWidth = 0;
        boolean afterZwj = false;
        int i = 0;
        int len = text.length();
        while (i < len) {
            int cp = Character.codePointAt(text, i);
            i += Character.charCount(cp);
            if (cp == 0x200D) {
                afterZwj = true;
                continue;
            }
            if (cp == 0xFE0F) {
                if (prevBaseWidth == 1) {
                    totalCols += 1;
                    prevBaseWidth = 2;
                }
                continue;
            }
            int w = codePointColumnWidth(cp);
            if (w == 0) {
                continue;
            }
            if (afterZwj) {
                afterZwj = false;
                continue;
            }
            totalCols += w;
            prevBaseWidth = w;
        }
        return totalCols;
    }

    public static int codePointColumnWidth(int cp) {
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            return 0;
        }
        if ((cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F)
                || cp == 0xFEFF
                || (cp >= 0xFE00 && cp <= 0xFE0F)
                || (cp >= 0xE0100 && cp <= 0xE01EF)
                || (cp >= 0x1F3FB && cp <= 0x1F3FF)) {
            return 0;
        }
        int charType = Character.getType(cp);
        if (charType == Character.NON_SPACING_MARK
                || charType == Character.ENCLOSING_MARK
                || charType == Character.COMBINING_SPACING_MARK
                || charType == Character.FORMAT) {
            return 0;
        }
        return isWideCodePoint(cp) ? 2 : 1;
    }

    private static boolean isWideCodePoint(int cp) {
        return (cp >= 0x1100 && cp <= 0x115F)
                || cp == 0x2329
                || cp == 0x232A
                || (cp >= 0x2E80 && cp <= 0x303E)
                || (cp >= 0x3040 && cp <= 0xA4CF && cp != 0x303F)
                || (cp >= 0xAC00 && cp <= 0xD7A3)
                || (cp >= 0xF900 && cp <= 0xFAFF)
                || (cp >= 0xFE10 && cp <= 0xFE19)
                || (cp >= 0xFE30 && cp <= 0xFE6F)
                || (cp >= 0xFF01 && cp <= 0xFF60)
                || (cp >= 0xFFE0 && cp <= 0xFFE6)
                || (cp >= 0x1F1E6 && cp <= 0x1F1FF)
                || (cp >= 0x1F300 && cp <= 0x1FAFF)
                || (cp >= 0x20000 && cp <= 0x3FFFD);
    }

    public static int countLineBreaks(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                count++;
            }
        }
        return count;
    }

    public static String stripTrailingWhitespace(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        int end = s.length();
        while (end > 0) {
            int cp = Character.codePointBefore(s, end);
            if (!Character.isWhitespace(cp)) {
                break;
            }
            end -= Character.charCount(cp);
        }
        return (end == s.length()) ? s : s.substring(0, end);
    }

    static String stripWhitespace(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        int start = 0;
        int len = s.length();
        while (start < len) {
            int cp = Character.codePointAt(s, start);
            if (!Character.isWhitespace(cp)) {
                break;
            }
            start += Character.charCount(cp);
        }
        int end = len;
        while (end > start) {
            int cp = Character.codePointBefore(s, end);
            if (!Character.isWhitespace(cp)) {
                break;
            }
            end -= Character.charCount(cp);
        }
        return (start == 0 && end == len) ? s : s.substring(start, end);
    }

    private static String stripCrLf(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        if (s.indexOf('\r') < 0 && s.indexOf('\n') < 0) {
            return s;
        }
        return s.replace("\r", "").replace("\n", "");
    }
}
