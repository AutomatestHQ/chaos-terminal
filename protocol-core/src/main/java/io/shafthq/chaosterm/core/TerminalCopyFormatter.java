package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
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

    private static final Pattern NUMBERED_LIST_PREFIX_RE =
            Pattern.compile("^\\d+[.)]\\s+");
    private static final Pattern BULLET_OR_NUMBERED_PREFIX_RE =
            Pattern.compile("^(?:[-*+\\u2022\\u25E6]|\\d+[.)])\\s+");
    private static final Pattern ENV_PREFIX_ONLY_RE =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*=\\S*(?:\\s+[A-Za-z_][A-Za-z0-9_]*=\\S*)*$");
    private static final Pattern ENV_PREFIX_CMD_RE =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*=\\S*\\s+\\S");
    private static final Pattern GENERIC_CLI_FLAG_CMD_RE =
            Pattern.compile("^[a-z][a-z0-9._-]*\\s+-[A-Za-z-]");
    private static final Pattern UNAMBIGUOUS_WRAPPER_RE =
            Pattern.compile(
                    "^(?:sudo|nohup|xargs|exec|strace|setsid|stdbuf|chrt|taskset|unbuffer|ssh|npx|"
                            + "(?:uv|poetry|pipenv|podman|docker)\\s+run|"
                            + "(?:docker|kubectl|pnpm)\\s+exec|"
                            + "(?:ba|z)?sh\\s+-c)(?:\\s|$)");
    private static final Pattern DISAMBIGUATED_WRAPPER_RE =
            Pattern.compile(
                    "^(?:env\\s+(?:-|[A-Za-z_][A-Za-z0-9_]*=)|"
                            + "nice\\s+-|ionice\\s+-|watch\\s+-|"
                            + "timeout\\s+(?:-|\\d)|"
                            + "time(?:\\s*$|\\s+(?:-[a-z]|[A-Za-z_][A-Za-z0-9_]*=|"
                            + "(?:git|gh|pytest|uv|cargo|npm|pnpm|mvn|gradle|python3?|bash|sh|make|go|\\./|/))))");
    private static final Pattern SHELL_COLON_ARG_RE =
            Pattern.compile(
                    "^(?:scp|rsync|sftp)\\s+.*\\S:$|"
                            + "^rclone\\s+(?:copy|sync|move|ls|lsf|lsd|cat|check|mkdir|purge|delete)\\s+.*\\S:$|"
                            + "^(?:docker|podman)\\s+(?:run|create|exec)\\s+(?:.*\\s)?(?:-v|--volume)\\s+\\S+:$");
    private static final Pattern UNAMBIGUOUS_CMD_START_RE =
            Pattern.compile(
                    "^(?:git|gh|pytest|uv|helm|docker|podman|kubectl|cargo|npm|pnpm|yarn|mvn|"
                            + "gradle|python3?|pip3?|ruff|mypy|bash|sh|zsh|curl|wget|ssh|scp|"
                            + "rsync|sudo|awk|sed|jq|tar|ls|rm|cp|mv|mkdir|rmdir|chmod|chown|"
                            + "df|du|ps|kill|rg|grep|systemctl|journalctl|tmux|adb|rclone|node|"
                            + "npx|eslint|tsc|javac?|cmake|cd|echo|cat|wc|uniq|uname)(?:\\s|$)");
    private static final Pattern DISAMBIGUATED_WORD_CMD_RE =
            Pattern.compile(
                    "^(?:make\\s+(?:-|[A-Za-z_][A-Za-z0-9_]*=)|"
                            + "go\\s+(?:test|build|run|mod|get|vet|fmt|install|generate|tool)(?:\\s|$)|"
                            + "find\\s+[-./~])");
    private static final Pattern CLI_OPT_REQUIRING_ARG_RE =
            Pattern.compile(
                    "(?:^|\\s)(?:-[CcfmoOpPuUieL]|--(?:cwd|config|file|format|message|output|path|"
                            + "target|repo|branch|namespace|context|project|env|dir|root|input|"
                            + "header|data|url|tag|image|profile|region|user|host|port|key|cert|"
                            + "token|secret))$");
    private static final Pattern YAML_KEY_LINE_RE =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_.-]*:\\s+");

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


    private record PendingHeredoc(String delimiter, boolean stripTabs) {}

    private record CleanedRow(
            String rawContent,
            boolean hadGutter,
            boolean hadLeadingGutter,
            boolean hadTrailingGutter,
            boolean pureBoxBorder,
            boolean softWrapped,
            boolean commandBubble) {}

    /** 1-tap copy of the last paired OSC 133 C→D command output. */
    public static String copyLastCommandOutput(AnsiTerminalBuffer buffer) {
        if (buffer == null) {
            return "";
        }
        return format(buffer.lastCommandOutput(), Mode.PRESERVE_LINE_BREAKS);
    }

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

        int maxObservedRowWidth = 0;
        for (int i = 0; i < cleaned.size(); i++) {
            int w = displayColumnWidth(stripTrailingWhitespace(cleaned.get(i).rawContent));
            if (w > maxObservedRowWidth) {
                maxObservedRowWidth = w;
            }
        }

        StringBuilder out = new StringBuilder(cleaned.size() * 64);
        boolean hasEmittedToken = false;
        char activeQuote = 0;
        Deque<PendingHeredoc> pendingHeredocs =
                (effectiveMode == Mode.SINGLE_LINE) ? new ArrayDeque<>() : null;
        boolean inHeredocBody = false;
        int heredocGutterMargin = 0;
        int activeArithDepth = 0;
        boolean openerAllLeftGuttered = true;
        int openerMinGutterSpaces = Integer.MAX_VALUE;

        for (int i = 0; i < cleaned.size(); i++) {
            CleanedRow cur = cleaned.get(i);
            if (inHeredocBody) {
                String heredocLine = stripTrailingWhitespace(cur.rawContent);
                if (heredocGutterMargin > 0 && cur.hadLeadingGutter) {
                    heredocLine = stripLeadingSpacesUpTo(heredocLine, heredocGutterMargin);
                }
                out.append(heredocLine);
                hasEmittedToken = true;
                PendingHeredoc head = pendingHeredocs.peekFirst();
                String candidate =
                        (head != null && head.stripTabs)
                                ? stripLeadingTabs(heredocLine)
                                : heredocLine;
                if (head != null && candidate.equals(head.delimiter)) {
                    pendingHeredocs.pollFirst();
                    if (pendingHeredocs.isEmpty()) {
                        inHeredocBody = false;
                        heredocGutterMargin = 0;
                        openerAllLeftGuttered = true;
                        openerMinGutterSpaces = Integer.MAX_VALUE;
                        int nextNonEmpty = i + 1;
                        while (nextNonEmpty < cleaned.size()
                                && cleaned.get(nextNonEmpty).rawContent.trim().isEmpty()) {
                            nextNonEmpty++;
                        }
                        if (nextNonEmpty < cleaned.size()) {
                            out.append('\n');
                            i = nextNonEmpty - 1;
                        }
                        continue;
                    }
                }
                if (i + 1 < cleaned.size()) {
                    out.append('\n');
                }
                continue;
            }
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
            boolean shellOpCont = false;
            String piece =
                    backslashCont
                            ? stripUnescapedTrailingBackslash(cur.rawContent).trim()
                            : curTrimmed;

            char prevActiveQuote = activeQuote;
            activeQuote = advanceShellQuoteState(activeQuote, piece);
            if (pendingHeredocs != null) {
                if (cur.hadLeadingGutter) {
                    openerMinGutterSpaces =
                            Math.min(openerMinGutterSpaces, countLeadingSpacesOnly(cur.rawContent));
                } else {
                    openerAllLeftGuttered = false;
                }
                activeArithDepth =
                        enqueueHeredocOpeners(
                                piece, prevActiveQuote, activeArithDepth, pendingHeredocs);
            }
            out.append(piece);
            hasEmittedToken = true;

            if (pendingHeredocs != null
                    && !backslashCont
                    && !cur.softWrapped
                    && activeQuote == 0) {
                activeArithDepth = 0;
                if (!pendingHeredocs.isEmpty()) {
                    if (i + 1 < cleaned.size()) {
                        out.append('\n');
                        inHeredocBody = true;
                        heredocGutterMargin =
                                openerAllLeftGuttered
                                        ? computeHeredocGutterMargin(
                                                cleaned,
                                                i + 1,
                                                pendingHeredocs,
                                                openerMinGutterSpaces)
                                        : 0;
                    }
                    continue;
                }
                openerAllLeftGuttered = true;
                openerMinGutterSpaces = Integer.MAX_VALUE;
            }

            if (!hasNext) {
                continue;
            }

            CleanedRow nxt = cleaned.get(nextIdx);
            shellOpCont = !backslashCont && isShellOperatorContinuationPair(cur, nxt);
            boolean joinOnSameLine;
            if (effectiveMode == Mode.SINGLE_LINE) {
                joinOnSameLine = true;
                i = nextIdx - 1;
            } else {
                joinOnSameLine =
                        backslashCont
                                || shellOpCont
                                || activeQuote != 0
                                || isWrappedContinuationRowPair(cur, nxt, terminalCols);
            }

            if (joinOnSameLine) {
                boolean exactMidTokenSplice =
                        !backslashCont
                                && !shellOpCont
                                && shouldSpliceMidTokenWithoutSpace(
                                        cur, nxt, terminalCols, maxObservedRowWidth, activeQuote);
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
            return false;
        }
        if (hasUnescapedTrailingBackslash(cPrev.rawContent)) {
            return true;
        }
        if (isShellOperatorContinuationPair(cPrev, cNext)) {
            return true;
        }
        return isWrappedContinuationRowPair(cPrev, cNext, terminalCols);
    }

    private static boolean isShellOperatorContinuationPair(CleanedRow prev, CleanedRow next) {
        String nextTrim = next.rawContent.trim();
        return hasExplicitShellOperatorContinuation(prev.rawContent)
                && !nextTrim.isEmpty()
                && !looksLikeFreshBlockBoundary(nextTrim);
    }

    private static boolean isWrappedContinuationRowPair(
            CleanedRow prev, CleanedRow next, int terminalCols) {
        if (prev.commandBubble || next.commandBubble) {
            return false;
        }
        String prevTrim = stripTrailingWhitespace(prev.rawContent);
        String prevNoIndent = prevTrim.trim();
        String nextTrim = next.rawContent.trim();
        if (prevNoIndent.isEmpty() || nextTrim.isEmpty()) {
            return false;
        }
        if (prev.softWrapped) {
            return true;
        }
        // Continuation-indented wrapped line (e.g. TUI box or terminal command indent >= 2 spaces
        // where next line doesn't start a fresh shell prompt `$ ` / `# ` / `❯ `).
        int prevIndent = countLeadingSpaces(prev.rawContent);
        int nextIndent = countLeadingSpaces(next.rawContent);
        // Never fuse a heading/label ending in ':' into a deeper-indented block (except remote/
        // volume shell args like `scp ... user@host:`), nor non-shell prose/flags into an indented
        // command (including equal-indent TUI-guttered boxes).
        if (nextIndent > prevIndent
                && prevNoIndent.endsWith(":")
                && !SHELL_COLON_ARG_RE.matcher(prevNoIndent).find()) {
            return false;
        }
        boolean indentedOrGuttered =
                (nextIndent >= Math.max(2, prevIndent + 2))
                        || (prev.hadGutter && next.hadGutter && nextIndent >= prevIndent);
        if (indentedOrGuttered
                && !looksLikeFreshPrompt(nextTrim)
                && looksLikeIndentedCommandStart(nextTrim)
                && !isShellContinuationSource(prevNoIndent)) {
            return false;
        }
        if ((prev.hadGutter && next.hadGutter && nextIndent >= prevIndent && !looksLikeFreshPrompt(nextTrim))
                || (nextIndent >= Math.max(2, prevIndent + 2) && !looksLikeFreshPrompt(nextTrim))) {
            return true;
        }
        int minFullWidth = (terminalCols > 16) ? (terminalCols - 2) : 60;
        if (prevIndent >= 2
                && nextIndent == prevIndent
                && !looksLikeFreshBlockBoundary(nextTrim)
                && !looksLikeStructuredLineBoundary(nextTrim)) {
            if (isIndentedShellContinuationPair(prevNoIndent, nextTrim)) {
                return true;
            }
            int firstNextWordCols = displayColumnWidth(extractFirstWhitespaceToken(nextTrim));
            if (displayColumnWidth(prevTrim) + 1 + firstNextWordCols >= minFullWidth
                    && !endsWithTerminalSentenceStop(prevNoIndent)) {
                return true;
            }
        }
        if (looksLikeFreshBlockBoundary(nextTrim) || looksLikeStructuredLineBoundary(nextTrim)) {
            return false;
        }
        int pairMaxWidth =
                Math.max(
                        displayColumnWidth(prevTrim),
                        displayColumnWidth(stripTrailingWhitespace(next.rawContent)));
        if (shouldSpliceMidTokenWithoutSpace(prev, next, terminalCols, pairMaxWidth, (char) 0)) {
            return true;
        }
        if (displayColumnWidth(prevTrim) >= minFullWidth) {
            int lastCp = prevTrim.codePointBefore(prevTrim.length());
            int firstNextCp = next.rawContent.codePointAt(0);
            if (!Character.isWhitespace(lastCp) && !Character.isWhitespace(firstNextCp)) {
                return true;
            }
        }
        return false;
    }

    public static boolean hasExplicitShellOperatorContinuation(String line) {
        if (line == null || line.isEmpty()) {
            return false;
        }
        String trimmedRight = stripTrailingWhitespace(line);
        String trimmed = trimmedRight.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return false;
        }
        // Exclude Markdown table rows (e.g. "| col1 | col2 |") and standalone pipe borders.
        if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
            return false;
        }
        if (trimmed.endsWith("&&") || trimmed.endsWith("||")) {
            return true;
        }
        return trimmed.endsWith("|") && !trimmed.endsWith("|=");
    }

    private static boolean looksLikeFreshBlockBoundary(String nextTrim) {
        if (nextTrim == null || nextTrim.isEmpty()) {
            return true;
        }
        if (looksLikeFreshPrompt(nextTrim)) {
            return true;
        }
        if (nextTrim.startsWith("- ")
                || nextTrim.startsWith("* ")
                || nextTrim.startsWith("+ ")
                || nextTrim.startsWith("\u2022 ")
                || nextTrim.startsWith("\u25E6 ")) {
            return true;
        }
        if (NUMBERED_LIST_PREFIX_RE.matcher(nextTrim).find()) {
            return true;
        }
        if (nextTrim.startsWith("#")
                || nextTrim.startsWith("```")
                || nextTrim.startsWith("> ")) {
            return true;
        }
        return nextTrim.startsWith("|")
                || nextTrim.startsWith("\u250C")
                || nextTrim.startsWith("\u256D")
                || nextTrim.startsWith("\u251C")
                || nextTrim.startsWith("\u2514")
                || nextTrim.startsWith("\u2570");
    }

    private static boolean endsWithTerminalSentenceStop(String trimmed) {
        if (trimmed == null || trimmed.isEmpty()) {
            return false;
        }
        char last = trimmed.charAt(trimmed.length() - 1);
        return last == '.' || last == '!' || last == '?' || last == ':';
    }

    private static boolean looksLikeStructuredLineBoundary(String nextTrim) {
        if (YAML_KEY_LINE_RE.matcher(nextTrim).find()) {
            return true;
        }
        String[] keywords = {
            "return ", "if ", "elif ", "else:", "for ", "while ", "def ", "class ",
            "import ", "from ", "try:", "except ", "finally:", "with ", "raise ", "assert "
        };
        for (int i = 0; i < keywords.length; i++) {
            if (nextTrim.startsWith(keywords[i])) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIndentedShellContinuationPair(String prevNoIndent, String nextTrim) {
        boolean prevIsFlagRow = startsWithCliFlag(prevNoIndent);
        boolean prevIsPathRow = startsWithPathPrefix(prevNoIndent);
        boolean nextIsFlagRow = startsWithCliFlag(nextTrim);
        boolean nextIsPathRow = startsWithPathPrefix(nextTrim);
        // Never merge consecutive standalone flag lists ("--all" / "--cached") or path lists ("/etc/a" / "/etc/b").
        if ((prevIsFlagRow && nextIsFlagRow) || (prevIsPathRow && nextIsPathRow)) {
            return false;
        }
        if (!prevIsFlagRow
                && looksLikeShellCommandInvocation(prevNoIndent)
                && CLI_OPT_REQUIRING_ARG_RE.matcher(prevNoIndent).find()
                && !startsWithKnownTopLevelCommand(nextTrim)) {
            return true;
        }
        boolean nextIsFlagPathOrOp =
                nextIsFlagRow
                        || nextIsPathRow
                        || nextTrim.startsWith("&& ")
                        || nextTrim.startsWith("|| ")
                        || nextTrim.startsWith("| ");
        if (looksLikeShellCommandInvocation(prevNoIndent)
                && nextIsFlagPathOrOp
                && !startsWithKnownTopLevelCommand(nextTrim)) {
            return true;
        }
        if (prevIsPathRow || prevIsFlagRow) {
            if (nextTrim.startsWith("&& ")
                    || nextTrim.startsWith("|| ")
                    || nextTrim.startsWith("| ")) {
                return true;
            }
            if (startsWithKnownTopLevelCommand(nextTrim)) {
                return false;
            }
            return nextTrim.indexOf('/') >= 0
                    || nextTrim.contains(" --")
                    || nextTrim.contains(" && ")
                    || nextTrim.contains(" || ")
                    || nextTrim.contains(" | ")
                    || Character.isLowerCase(nextTrim.codePointAt(0));
        }
        return false;
    }

    private static boolean startsWithCliFlag(String s) {
        if (s.length() < 2 || s.charAt(0) != '-') {
            return false;
        }
        char second = s.charAt(1);
        return second == '-' || Character.isLetter(second);
    }

    private static boolean startsWithPathPrefix(String s) {
        return s.startsWith("/")
                || s.startsWith("./")
                || s.startsWith("../")
                || s.startsWith("~/");
    }

    private static boolean looksLikeShellCommandInvocation(String s) {
        String[] prefixes = {
            "git ", "docker ", "kubectl ", "mvn ", "gradle ", "python ", "python3 ",
            "bash ", "sh ", "curl ", "adb ", "npm ", "pnpm ", "cargo ",
            "go ", "./", "/"
        };
        for (int i = 0; i < prefixes.length; i++) {
            if (s.startsWith(prefixes[i])) {
                return true;
            }
        }
        return s.contains(" --")
                || s.contains(" && ")
                || s.contains(" || ")
                || s.contains(" | ");
    }

    private static boolean startsWithKnownTopLevelCommand(String s) {
        String first = extractFirstWhitespaceToken(s);
        String[] cmds = {
            "cd", "bash", "sh", "zsh", "python", "python3", "pip", "pip3", "pytest", "mypy",
            "ruff", "black", "java", "javac", "mvn", "gradle", "make", "cmake", "git", "gh",
            "curl", "wget", "ssh", "scp", "rsync", "sudo", "echo", "cat", "head", "tail", "wc",
            "sort", "uniq", "diff", "rg", "grep", "find", "awk", "sed", "jq", "tar", "ls", "rm",
            "cp", "mv", "mkdir", "rmdir", "ln", "touch", "chmod", "chown", "df", "du", "ps",
            "kill", "htop", "date", "uname", "timeout", "nice", "export", "env", "source",
            "rclone", "adb", "tmux", "systemctl", "journalctl", "docker", "podman", "kubectl",
            "helm", "node", "npx", "npm", "pnpm", "yarn", "eslint", "tsc", "cargo", "go", "uv"
        };
        for (int i = 0; i < cmds.length; i++) {
            if (cmds[i].equals(first)) {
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
                } else if (c == '#' && (i == 0 || Character.isWhitespace(segment.charAt(i - 1)))) {
                    break;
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

    private static int enqueueHeredocOpeners(
            String line,
            char initialQuote,
            int initialArithDepth,
            Deque<PendingHeredoc> pendingHeredocs) {
        char q = initialQuote;
        int arithDepth = initialArithDepth;
        for (int i = 0, n = line.length(); i < n; i++) {
            char c = line.charAt(i);
            if (q == 0) {
                if (c == '\\') {
                    i++;
                    continue;
                }
                if (c == '\'' || c == '"') {
                    q = c;
                    continue;
                }
                if (arithDepth > 0) {
                    if (c == '(') {
                        arithDepth++;
                    } else if (c == ')') {
                        arithDepth--;
                    }
                    continue;
                }
                if (c == '#' && (i == 0 || Character.isWhitespace(line.charAt(i - 1)))) {
                    break;
                }
                if (c == '$'
                        && i + 2 < n
                        && line.charAt(i + 1) == '('
                        && line.charAt(i + 2) == '(') {
                    arithDepth = 2;
                    i += 2;
                    continue;
                }
                if (c == '('
                        && i + 1 < n
                        && line.charAt(i + 1) == '('
                        && (i == 0
                                || isArithOpenBoundary(line.charAt(i - 1))
                                || isForKeywordBeforeParen(line, i))) {
                    arithDepth = 2;
                    i++;
                    continue;
                }
                if (c == '<' && i + 1 < n && line.charAt(i + 1) == '<') {
                    if (i + 2 < n && line.charAt(i + 2) == '<') {
                        while (i + 1 < n && line.charAt(i + 1) == '<') {
                            i++;
                        }
                        continue;
                    }
                    int p = i + 2;
                    boolean stripTabs = false;
                    if (p < n && line.charAt(p) == '-') {
                        stripTabs = true;
                        p++;
                    }
                    while (p < n && (line.charAt(p) == ' ' || line.charAt(p) == '\t')) {
                        p++;
                    }
                    if (p >= n || line.charAt(p) == '#') {
                        break;
                    }
                    StringBuilder delim = new StringBuilder();
                    char wq = 0;
                    boolean sawQuoteOrEscape = false;
                    boolean validWord = true;
                    while (p < n) {
                        char wc = line.charAt(p);
                        if (wq == 0) {
                            if (isHeredocWordBoundary(wc)) {
                                break;
                            }
                            if (wc == '\\') {
                                if (p + 1 >= n) {
                                    validWord = false;
                                    break;
                                }
                                sawQuoteOrEscape = true;
                                delim.append(line.charAt(++p));
                                p++;
                                continue;
                            }
                            if (wc == '\'' || wc == '"') {
                                sawQuoteOrEscape = true;
                                wq = wc;
                                p++;
                                continue;
                            }
                            if (isHeredocUnquotedChar(wc)) {
                                delim.append(wc);
                                p++;
                                continue;
                            }
                            validWord = false;
                            break;
                        } else if (wq == '"') {
                            if (wc == '\\' && p + 1 < n) {
                                char nxt = line.charAt(p + 1);
                                if (nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`') {
                                    delim.append(nxt);
                                    p += 2;
                                    continue;
                                }
                            }
                            if (wc == '"') {
                                wq = 0;
                                p++;
                                continue;
                            }
                            delim.append(wc);
                            p++;
                        } else {
                            if (wc == '\'') {
                                wq = 0;
                                p++;
                                continue;
                            }
                            delim.append(wc);
                            p++;
                        }
                    }
                    if (validWord && wq == 0 && delim.length() > 0) {
                        boolean accept = sawQuoteOrEscape || hasHeredocWordAnchor(delim);
                        if (accept) {
                            pendingHeredocs.addLast(new PendingHeredoc(delim.toString(), stripTabs));
                            i = p - 1;
                            continue;
                        }
                    }
                    i++;
                }
            } else if (q == '"') {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    q = 0;
                }
            } else if (c == '\'') {
                q = 0;
            }
        }
        return arithDepth;
    }

    private static int computeHeredocGutterMargin(
            List<CleanedRow> cleaned,
            int bodyStartIdx,
            Deque<PendingHeredoc> pendingHeredocs,
            int openerMinMargin) {
        Deque<PendingHeredoc> sim = new ArrayDeque<>(pendingHeredocs);
        int minMargin = openerMinMargin;
        for (int j = bodyStartIdx; j < cleaned.size() && !sim.isEmpty(); j++) {
            CleanedRow r = cleaned.get(j);
            String right = stripTrailingWhitespace(r.rawContent);
            if (right.trim().isEmpty()) {
                continue;
            }
            if (!r.hadLeadingGutter) {
                return 0;
            }
            minMargin = Math.min(minMargin, countLeadingSpacesOnly(right));
            PendingHeredoc head = sim.peekFirst();
            String stripped =
                    (minMargin > 0 && minMargin < Integer.MAX_VALUE)
                            ? stripLeadingSpacesUpTo(right, minMargin)
                            : right;
            String candidate =
                    (head != null && head.stripTabs) ? stripLeadingTabs(stripped) : stripped;
            if (head != null && candidate.equals(head.delimiter)) {
                sim.pollFirst();
            }
        }
        return (minMargin < Integer.MAX_VALUE) ? minMargin : 0;
    }

    private static boolean isForKeywordBeforeParen(String line, int parenIdx) {
        return parenIdx >= 3
                && line.regionMatches(parenIdx - 3, "for", 0, 3)
                && (parenIdx == 3 || isArithOpenBoundary(line.charAt(parenIdx - 4)));
    }

    private static boolean isArithOpenBoundary(char prev) {
        return Character.isWhitespace(prev) || prev == ';' || prev == '&' || prev == '|';
    }

    private static boolean isHeredocUnquotedChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_'
                || c == '.'
                || c == '-'
                || c == '#';
    }

    private static boolean hasHeredocWordAnchor(CharSequence delim) {
        for (int i = 0, n = delim.length(); i < n; i++) {
            char c = delim.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
                return true;
            }
        }
        return false;
    }

    private static boolean isHeredocWordBoundary(char c) {
        return Character.isWhitespace(c)
                || c == ';'
                || c == '&'
                || c == '|'
                || c == ')'
                || c == '>'
                || c == '<'
                || c == '`';
    }

    private static String stripLeadingTabs(String s) {
        int i = 0;
        int n = s.length();
        while (i < n && s.charAt(i) == '\t') {
            i++;
        }
        return i == 0 ? s : s.substring(i);
    }

    private static int countLeadingSpacesOnly(String s) {
        int i = 0;
        int n = s.length();
        while (i < n && s.charAt(i) == ' ') {
            i++;
        }
        return i;
    }

    private static String stripLeadingSpacesUpTo(String s, int maxSpaces) {
        int i = 0;
        int n = s.length();
        while (i < n && i < maxSpaces && s.charAt(i) == ' ') {
            i++;
        }
        return i == 0 ? s : s.substring(i);
    }

    private static boolean looksLikeFreshPrompt(String trimmed) {
        return trimmed.startsWith("$ ")
                || trimmed.startsWith("# ")
                || trimmed.startsWith("% ")
                || trimmed.startsWith("\u276F")
                || trimmed.startsWith("\u203A")
                || trimmed.startsWith(">>> ")
                || trimmed.startsWith("PS ");
    }

    private static final Pattern KNOWN_FILE_EXT_TOKEN_RE =
            Pattern.compile(
                    "(?i)^[A-Za-z0-9._-]+\\.(?:py|sh|bash|zsh|ps1|js|mjs|cjs|ts|tsx|jsx|java|kt|kts|"
                            + "json|jsonl|yml|yaml|toml|xml|html|css|scss|md|txt|log|csv|tsv|sql|db|"
                            + "apk|aab|jar|war|zip|gz|tgz|xz|bz2|tar|7z|p12|pfx|jks|keystore|pem|crt|"
                            + "cer|key|pub|service|socket|timer|conf|cfg|ini|env|properties|lock|"
                            + "gradle|rb|go|rs|c|cc|cpp|h|hpp|swift|php|pl|lua|r|ipynb|pdf|png|jpg|"
                            + "jpeg|webp|svg|gif|mp4|mov|wav|mp3|bin|out|so(?:\\.\\d+)*|elf|o)(?:[:#?].*)?$");

    private static final Pattern HEX_OR_DIGEST_FRAGMENT_RE =
            Pattern.compile("^(?:sha(?:256|384|512)-)?[0-9a-fA-F-]{8,}$");

    private static final Pattern LONG_HEX_DIGEST_PREFIX_RE =
            Pattern.compile(
                    "^(?:(?i:sha(?:256|384|512)[-_:])|(?:[A-Za-z_][A-Za-z0-9_]*=))?[0-9a-fA-F][0-9a-fA-F-]{11,}$");

    private static final Pattern SHA_DIGEST_PREFIX_RE =
            Pattern.compile("^(?i)sha(?:256|384|512)[-_:]");

    private static final Pattern KV_HEX_PREFIX_RE =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*=");

    private static final Pattern HEX_CONTINUATION_TAIL_RE =
            Pattern.compile("^[0-9a-fA-F]+(?:-[0-9a-fA-F]+)*$");

    private static final Pattern VERSION_SEGMENT_TAIL_RE =
            Pattern.compile(
                    "^\\.\\d+(?:\\.\\d+)*(?:-[A-Za-z0-9.]+)?(?:\\+[A-Za-z0-9.-]+)?(?:/[A-Za-z0-9._-]*)*$");

    private static final Pattern VERSION_AFTER_DOT_PATH_RE =
            Pattern.compile("^\\d+(?:\\.\\d+)+(?:[/-].*)?$");

    private static final Pattern CAPITALIZED_SENTENCE_STARTER_RE =
            Pattern.compile("^(?:[A-Z][a-z][a-z':-]*|[A-Z]{2,6}|[AI])[.?!:]*$");

    private static final Pattern HYPHEN_DIGIT_PATH_TAIL_RE =
            Pattern.compile("^-\\d+[./][A-Za-z0-9._/-]*$");

    private static final Pattern IDENTIFIER_OR_PATH_TAIL_RE =
            Pattern.compile("^[A-Za-z0-9._/~:-]{2,}$");

    private static final Pattern LOWERCASE_ALNUM_CONT_TAIL_RE =
            Pattern.compile("^[a-z0-9][A-Za-z0-9._-]*$");

    private static final Pattern SINGLE_ALNUM_CHAR_RE = Pattern.compile("^[A-Za-z0-9]$");

    private static boolean shouldSpliceMidTokenWithoutSpace(
            CleanedRow prev,
            CleanedRow next,
            int terminalCols,
            int maxObservedRowWidth,
            char activeQuote) {
        if (prev.rawContent.isEmpty() || next.rawContent.isEmpty()) {
            return false;
        }
        String prevRight = stripTrailingWhitespace(prev.rawContent);
        String nextTrim = next.rawContent.trim();
        if (prevRight.isEmpty() || nextTrim.isEmpty()) {
            return false;
        }

        int minFullWidth = (terminalCols > 16) ? (terminalCols - 2) : 60;
        boolean prevHadTrailingSpace = prev.rawContent.length() > prevRight.length();
        int nextLeadSpaces = countLeadingSpaces(next.rawContent);

        if (!prev.hadGutter && !next.hadGutter && !prevHadTrailingSpace && nextLeadSpaces == 0) {
            if (prev.softWrapped) {
                return true;
            }
            if (displayColumnWidth(prevRight) >= minFullWidth) {
                return true;
            }
        }
        if (prev.softWrapped && prevHadTrailingSpace) {
            return false;
        }

        int effectiveWrapCols =
                (maxObservedRowWidth >= 28)
                        ? Math.min(minFullWidth, maxObservedRowWidth)
                        : minFullWidth;
        int prevWidth = displayColumnWidth(prevRight);
        String lastTok = extractLastWhitespaceToken(prevRight);
        String firstTok = extractFirstWhitespaceToken(nextTrim);
        String cleanLastTok = stripLeadingWrapperPunct(lastTok);
        String cleanFirstTok = stripTrailingWrapperPunct(firstTok);
        String prevNoIndent = prevRight.trim();
        int prevLeadSpaces = countLeadingSpaces(prev.rawContent);
        boolean hangingPathWrap =
                !prevHadTrailingSpace
                        && prevWidth >= 20
                        && nextLeadSpaces >= prevLeadSpaces + 2
                        && isPathOrUrlToken(cleanLastTok)
                        && isSingleCdPathLine(prevNoIndent)
                        && !looksLikeIndentedCommandStart(nextTrim);
        if (!prev.softWrapped
                && !hangingPathWrap
                && prevWidth < Math.max(20, effectiveWrapCols - 3)) {
            return false;
        }
        char lastCleanCh =
                cleanLastTok.isEmpty() ? 0 : cleanLastTok.charAt(cleanLastTok.length() - 1);
        boolean endsWithSentenceStop =
                lastCleanCh == '.'
                        || lastCleanCh == '!'
                        || lastCleanCh == '?'
                        || lastCleanCh == ':'
                        || lastCleanCh == ','
                        || lastCleanCh == ';';
        // Only treat a flush right TUI box border below minFullWidth as wrap evidence when the
        // trailing token is a path/URL or a shell-command filename/identifier split before a dot
        // extension, avoiding snug prose boxes ("...file. | .env", "...follow-up | config.yaml").
        boolean flushBoxBorderWrap =
                prev.hadTrailingGutter
                        && !prevHadTrailingSpace
                        && !endsWithSentenceStop
                        && (isPathOrUrlToken(cleanLastTok)
                                || (cleanFirstTok.startsWith(".")
                                        && isFlushBoxDotExtShellSource(prevNoIndent)
                                        && (cleanLastTok.indexOf('-') >= 0
                                                || cleanLastTok.indexOf('_') >= 0
                                                || containsAsciiDigit(cleanLastTok))));
        boolean strongWrapEvidence =
                prev.softWrapped || prevWidth >= minFullWidth || flushBoxBorderWrap;
        if (!isMidTokenContinuation(
                lastTok, firstTok, activeQuote, strongWrapEvidence, hangingPathWrap)) {
            return false;
        }
        // Without strong wrap evidence (soft-wrap, terminal wrap width, or flush right TUI
        // border on a filename/path token), only splice tokens with explicit continuation/wrap
        // structure rather than fusing standalone dotfiles, non-wrapped path/ref arguments, or
        // prose/colon words.
        if (!strongWrapEvidence) {
            boolean explicitPathOrRemoteDelim =
                    (!prevHadTrailingSpace
                                    || isTrailingVersionPathWrap(cleanLastTok, cleanFirstTok))
                            && isPathOrRemoteContinuationDelimiter(cleanLastTok, cleanFirstTok);
            if (!explicitPathOrRemoteDelim) {
                boolean versionSegCont =
                        !prevHadTrailingSpace
                                && isVersionSegmentContinuation(cleanLastTok, cleanFirstTok);
                boolean hyphenDigitPathCont =
                        !prevHadTrailingSpace
                                && isHyphenDigitPathContinuation(cleanLastTok, cleanFirstTok);
                boolean hexDigestSplit =
                        !prevHadTrailingSpace && isHexDigestSplit(cleanLastTok, cleanFirstTok);
                if (cleanFirstTok.startsWith(".") && !versionSegCont) {
                    return false;
                }
                if (isPathOrUrlToken(cleanLastTok)) {
                    boolean extlessPathCont =
                            !prevHadTrailingSpace
                                    && isExtensionlessPathTailContinuation(
                                            cleanLastTok, cleanFirstTok, hangingPathWrap);
                    if (!versionSegCont
                            && !hyphenDigitPathCont
                            && !extlessPathCont
                            && (cleanFirstTok.indexOf('/') >= 0
                                    || !KNOWN_FILE_EXT_TOKEN_RE.matcher(cleanFirstTok).matches())) {
                        return false;
                    }
                } else if (!versionSegCont
                        && !cleanFirstTok.startsWith("/")
                        && !hexDigestSplit) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isExtensionlessPathTailContinuation(
            String cleanLastTok, String cleanFirstTok, boolean hangingPathWrap) {
        if (!hangingPathWrap
                || !LOWERCASE_ALNUM_CONT_TAIL_RE.matcher(cleanFirstTok).matches()
                || startsWithKnownTopLevelCommand(cleanFirstTok)) {
            return false;
        }
        int lastSlash = cleanLastTok.lastIndexOf('/');
        String baseName = lastSlash >= 0 ? cleanLastTok.substring(lastSlash + 1) : cleanLastTok;
        if (baseName.isEmpty() || KNOWN_FILE_EXT_TOKEN_RE.matcher(baseName).matches()) {
            return false;
        }
        return Character.isLetterOrDigit(baseName.charAt(baseName.length() - 1));
    }

    private static boolean isSingleCdPathLine(String prevNoIndent) {
        if (hasUnquotedShellChainOperator(prevNoIndent)) {
            return false;
        }
        List<String> toks = tokenizeShellWords(prevNoIndent);
        if (toks.size() < 2 || !"cd".equals(toks.get(0))) {
            return false;
        }
        int idx = 1;
        while (idx < toks.size()) {
            String t = toks.get(idx);
            if ("--".equals(t)) {
                idx++;
                break;
            }
            if (isCdOption(t)) {
                idx++;
                continue;
            }
            break;
        }
        return idx + 1 == toks.size() && !toks.get(idx).startsWith("-");
    }

    private static boolean isCdOption(String tok) {
        if (tok.length() < 2 || tok.charAt(0) != '-' || tok.charAt(1) == '-') {
            return false;
        }
        for (int i = 1; i < tok.length(); i++) {
            char c = tok.charAt(i);
            if (c != 'L' && c != 'P' && c != 'e' && c != '@') {
                return false;
            }
        }
        return true;
    }

    private static boolean hasUnquotedShellChainOperator(String s) {
        char q = 0;
        for (int i = 0, n = s.length(); i < n; i++) {
            char c = s.charAt(i);
            if (q == 0) {
                if (c == '\\') {
                    i++;
                } else if (c == '#' && (i == 0 || Character.isWhitespace(s.charAt(i - 1)))) {
                    break;
                } else if (c == '\'' || c == '"') {
                    q = c;
                } else if (c == ';' || c == '&' || c == '|') {
                    return true;
                }
            } else if (q == '"') {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    q = 0;
                }
            } else if (c == '\'') {
                q = 0;
            }
        }
        return false;
    }

    private static boolean isTrailingVersionPathWrap(String cleanLastTok, String cleanFirstTok) {
        if (!cleanLastTok.endsWith(".") || !isPathOrUrlToken(cleanLastTok)) {
            return false;
        }
        String stem = cleanLastTok.substring(0, cleanLastTok.length() - 1);
        if (stem.isEmpty()) {
            return false;
        }
        char stemLast = stem.charAt(stem.length() - 1);
        return stemLast >= '0' && stemLast <= '9'
                && VERSION_AFTER_DOT_PATH_RE.matcher(cleanFirstTok).matches();
    }

    private static boolean isPathOrRemoteContinuationDelimiter(String tok, String nextTok) {
        if (!endsWithContinuationDelimiter(tok)) {
            return false;
        }
        char last = tok.charAt(tok.length() - 1);
        if (last == '.') {
            if (CAPITALIZED_SENTENCE_STARTER_RE.matcher(nextTok).matches()) {
                return false;
            }
            String stem = tok.substring(0, tok.length() - 1);
            return isPathOrUrlToken(stem)
                    || stem.indexOf('-') >= 0
                    || stem.indexOf('_') >= 0
                    || stem.indexOf('.') >= 0
                    || containsAsciiDigit(stem);
        }
        if (last != ':') {
            return true;
        }
        return isPathOrUrlToken(tok)
                || tok.indexOf('@') >= 0
                || tok.equalsIgnoreCase("http:")
                || tok.equalsIgnoreCase("https:")
                || tok.equalsIgnoreCase("ftp:")
                || tok.equalsIgnoreCase("ssh:");
    }

    private static boolean isEnvVarAssignment(String token) {
        int eq = token.indexOf('=');
        if (eq <= 0) {
            return false;
        }
        char first = token.charAt(0);
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) {
            return false;
        }
        for (int i = 1; i < eq; i++) {
            char c = token.charAt(i);
            if (!((c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '_')) {
                return false;
            }
        }
        return true;
    }

    private static boolean bundledShortOptTakesValue(String opt, String valueFlags) {
        if (opt.length() < 2 || opt.charAt(0) != '-' || opt.charAt(1) == '-') {
            return false;
        }
        for (int i = 1; i < opt.length(); i++) {
            if (valueFlags.indexOf(opt.charAt(i)) >= 0) {
                return i == opt.length() - 1;
            }
        }
        return false;
    }

    private static boolean sudoOptTakesValue(String opt) {
        if ("--user".equals(opt) || "--group".equals(opt) || "--other-user".equals(opt)
                || "--close-from".equals(opt) || "--chdir".equals(opt) || "--chroot".equals(opt)
                || "--command-timeout".equals(opt) || "--host".equals(opt)
                || "--prompt".equals(opt) || "--role".equals(opt) || "--type".equals(opt)) {
            return true;
        }
        return bundledShortOptTakesValue(opt, "ugUCDRThprt");
    }

    private static boolean envOptTakesValue(String opt) {
        if ("--unset".equals(opt) || "--chdir".equals(opt) || "--split-string".equals(opt)
                || "--argv0".equals(opt)) {
            return true;
        }
        return bundledShortOptTakesValue(opt, "uCSaP");
    }

    private static List<String> tokenizeShellWords(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        boolean inToken = false;
        for (int i = 0, n = s.length(); i < n; i++) {
            char c = s.charAt(i);
            if (quote == 0) {
                if (Character.isWhitespace(c)) {
                    if (inToken) {
                        out.add(cur.toString());
                        cur.setLength(0);
                        inToken = false;
                    }
                    continue;
                }
                inToken = true;
                if (c == '\\' && i + 1 < n) {
                    cur.append(c).append(s.charAt(++i));
                    continue;
                }
                if (c == '"' || c == '\'') {
                    quote = c;
                }
                cur.append(c);
            } else {
                inToken = true;
                if (quote == '"' && c == '\\' && i + 1 < n) {
                    cur.append(c).append(s.charAt(++i));
                    continue;
                }
                if (c == quote) {
                    quote = 0;
                }
                cur.append(c);
            }
        }
        if (inToken) {
            out.add(cur.toString());
        }
        return out;
    }

    private static boolean isCommitOrEchoMessageLine(String stripped) {
        List<String> tokList = tokenizeShellWords(stripped);
        String[] toks = tokList.toArray(new String[0]);
        int idx = 0;
        while (idx < toks.length) {
            String t = toks[idx];
            if ("sudo".equals(t) || "nohup".equals(t)) {
                boolean isSudo = "sudo".equals(t);
                idx++;
                while (idx < toks.length && toks[idx].startsWith("-")) {
                    String opt = toks[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (isSudo && sudoOptTakesValue(opt) && idx < toks.length) {
                        idx++;
                    }
                }
                continue;
            }
            if ("env".equals(t)) {
                idx++;
                while (idx < toks.length) {
                    String opt = toks[idx];
                    if ("--".equals(opt)) {
                        idx++;
                        break;
                    }
                    if (opt.startsWith("-")) {
                        idx++;
                        if (envOptTakesValue(opt) && idx < toks.length) {
                            idx++;
                        }
                        continue;
                    }
                    if (isEnvVarAssignment(opt)) {
                        idx++;
                        continue;
                    }
                    break;
                }
                continue;
            }
            if (isEnvVarAssignment(t)) {
                idx++;
                continue;
            }
            break;
        }
        if (idx >= toks.length) {
            return false;
        }
        String cmd = toks[idx++];
        if ("echo".equals(cmd) || "printf".equals(cmd)) {
            return true;
        }
        if (!"git".equals(cmd)) {
            return false;
        }
        while (idx < toks.length && toks[idx].startsWith("-")) {
            String opt = toks[idx++];
            if (("-C".equals(opt) || "-c".equals(opt) || "--git-dir".equals(opt)
                            || "--work-tree".equals(opt) || "--namespace".equals(opt))
                    && idx < toks.length) {
                idx++;
            }
        }
        if (idx >= toks.length) {
            return false;
        }
        String sub = toks[idx++];
        if (!("commit".equals(sub) || "tag".equals(sub) || "merge".equals(sub)
                || "notes".equals(sub) || "revert".equals(sub))) {
            return false;
        }
        while (idx < toks.length) {
            String arg = toks[idx++];
            if ("--".equals(arg)) {
                return false;
            }
            if ("--message".equals(arg) || arg.startsWith("--message=")) {
                return true;
            }
            if (arg.length() >= 2 && arg.charAt(0) == '-' && arg.charAt(1) != '-') {
                for (int k = 1; k < arg.length(); k++) {
                    if (arg.charAt(k) == 'm') {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean isFlushBoxDotExtShellSource(String prevNoIndent) {
        String stripped = BULLET_OR_NUMBERED_PREFIX_RE.matcher(prevNoIndent).replaceFirst("");
        if (isCommitOrEchoMessageLine(stripped)) {
            return false;
        }
        return ENV_PREFIX_ONLY_RE.matcher(stripped).matches()
                || UNAMBIGUOUS_WRAPPER_RE.matcher(stripped).find()
                || DISAMBIGUATED_WRAPPER_RE.matcher(stripped).find()
                || UNAMBIGUOUS_CMD_START_RE.matcher(stripped).find()
                || DISAMBIGUATED_WORD_CMD_RE.matcher(stripped).find();
    }

    private static boolean isShellContinuationSource(String prevNoIndent) {
        return (!prevNoIndent.endsWith(":")
                        && BULLET_OR_NUMBERED_PREFIX_RE.matcher(prevNoIndent).find())
                || ENV_PREFIX_ONLY_RE.matcher(prevNoIndent).matches()
                || UNAMBIGUOUS_WRAPPER_RE.matcher(prevNoIndent).find()
                || DISAMBIGUATED_WRAPPER_RE.matcher(prevNoIndent).find()
                || UNAMBIGUOUS_CMD_START_RE.matcher(prevNoIndent).find()
                || DISAMBIGUATED_WORD_CMD_RE.matcher(prevNoIndent).find();
    }

    private static boolean looksLikeIndentedCommandStart(String nextTrim) {
        boolean hasShellSyntax =
                nextTrim.indexOf('/') >= 0
                        || nextTrim.contains(" -")
                        || nextTrim.contains(" && ")
                        || nextTrim.contains(" || ")
                        || nextTrim.contains(" | ")
                        || nextTrim.indexOf('=') >= 0;
        if (endsWithTerminalSentenceStop(nextTrim) && !hasShellSyntax) {
            return false;
        }
        return startsWithPathPrefix(nextTrim)
                || ENV_PREFIX_CMD_RE.matcher(nextTrim).find()
                || UNAMBIGUOUS_WRAPPER_RE.matcher(nextTrim).find()
                || DISAMBIGUATED_WRAPPER_RE.matcher(nextTrim).find()
                || UNAMBIGUOUS_CMD_START_RE.matcher(nextTrim).find()
                || DISAMBIGUATED_WORD_CMD_RE.matcher(nextTrim).find()
                || GENERIC_CLI_FLAG_CMD_RE.matcher(nextTrim).find();
    }

    private static boolean endsWithContinuationDelimiter(String tok) {
        if (tok == null || tok.isEmpty()) {
            return false;
        }
        char c = tok.charAt(tok.length() - 1);
        return c == '/' || c == '\\' || c == '-' || c == '_' || c == '.' || c == '=' || c == ':';
    }

    private static String extractLastWhitespaceToken(String rightTrimmed) {
        int end = rightTrimmed.length();
        int idx = end;
        while (idx > 0) {
            int cp = Character.codePointBefore(rightTrimmed, idx);
            if (Character.isWhitespace(cp)) {
                break;
            }
            idx -= Character.charCount(cp);
        }
        return rightTrimmed.substring(idx, end);
    }

    private static String extractFirstWhitespaceToken(String trimmed) {
        int len = trimmed.length();
        int idx = 0;
        while (idx < len) {
            int cp = Character.codePointAt(trimmed, idx);
            if (Character.isWhitespace(cp)) {
                break;
            }
            idx += Character.charCount(cp);
        }
        return trimmed.substring(0, idx);
    }

    private static boolean isMidTokenContinuation(
            String rawLastTok,
            String rawFirstTok,
            char activeQuote,
            boolean strongWrapEvidence,
            boolean tightPathWrapEvidence) {
        if (rawLastTok == null || rawFirstTok == null) {
            return false;
        }
        String lastTok = stripLeadingWrapperPunct(rawLastTok);
        String firstTok = stripTrailingWrapperPunct(rawFirstTok);
        if (lastTok.isEmpty() || firstTok.isEmpty()) {
            return false;
        }
        if (isShellOperatorOrCommandKeyword(lastTok) || isShellOperatorToken(firstTok)) {
            return false;
        }
        char lastCh = rawLastTok.charAt(rawLastTok.length() - 1);
        if (lastCh == '"'
                || lastCh == '\''
                || lastCh == '`'
                || lastCh == ')'
                || lastCh == ']'
                || lastCh == '}'
                || lastCh == ';'
                || lastCh == ',') {
            return false;
        }
        char firstCh = rawFirstTok.charAt(0);
        if (firstCh == '"'
                || firstCh == '\''
                || firstCh == '`'
                || firstCh == '('
                || firstCh == '['
                || firstCh == '{'
                || firstCh == '$') {
            return false;
        }

        boolean lastIsPathOrUrl = isPathOrUrlToken(lastTok);
        boolean firstHasSlash = firstTok.indexOf('/') >= 0;
        boolean firstHasFileExt = KNOWN_FILE_EXT_TOKEN_RE.matcher(firstTok).matches();
        boolean versionSegCont = isVersionSegmentContinuation(lastTok, firstTok);
        boolean hyphenDigitPathCont = isHyphenDigitPathContinuation(lastTok, firstTok);
        boolean hexDigestSplit = isHexDigestSplit(lastTok, firstTok);

        if (firstTok.startsWith("-")) {
            if (!(lastIsPathOrUrl
                    && (firstHasSlash || firstHasFileExt || hyphenDigitPathCont)
                    && !firstTok.startsWith("--"))) {
                return false;
            }
        }
        if (lastTok.startsWith("-") && !lastTok.endsWith("=") && !lastIsPathOrUrl) {
            if (firstTok.startsWith("/") || firstTok.startsWith("~/") || !firstHasFileExt) {
                return false;
            }
        }
        if (!lastTok.endsWith("=") && startsWithTopLevelFilesystemRoot(firstTok)) {
            return false;
        }
        if (activeQuote != 0 && !lastIsPathOrUrl && !firstHasSlash && !hexDigestSplit) {
            return false;
        }

        if (versionSegCont) {
            return true;
        }
        if (lastIsPathOrUrl) {
            return IDENTIFIER_OR_PATH_TAIL_RE.matcher(firstTok).matches()
                    || ((strongWrapEvidence || tightPathWrapEvidence)
                            && SINGLE_ALNUM_CHAR_RE.matcher(firstTok).matches());
        }
        if (lastTok.endsWith("=") || lastTok.endsWith(".")) {
            return IDENTIFIER_OR_PATH_TAIL_RE.matcher(firstTok).matches()
                    || (strongWrapEvidence && SINGLE_ALNUM_CHAR_RE.matcher(firstTok).matches());
        }
        if (firstHasSlash && IDENTIFIER_OR_PATH_TAIL_RE.matcher(lastTok).matches()) {
            return true;
        }
        if ((firstHasFileExt
                        || (strongWrapEvidence
                                && firstTok.startsWith(".")
                                && firstTok.length() >= 2
                                && Character.isLetterOrDigit(firstTok.charAt(1))))
                && IDENTIFIER_OR_PATH_TAIL_RE.matcher(lastTok).matches()) {
            return true;
        }
        return hexDigestSplit;
    }

    private static boolean containsAsciiDigit(String s) {
        for (int i = 0, n = s.length(); i < n; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                return true;
            }
        }
        return false;
    }

    private static boolean isVersionSegmentContinuation(String cleanLastTok, String cleanFirstTok) {
        if (cleanLastTok.isEmpty() || !VERSION_SEGMENT_TAIL_RE.matcher(cleanFirstTok).matches()) {
            return false;
        }
        char lastCh = cleanLastTok.charAt(cleanLastTok.length() - 1);
        return lastCh >= '0' && lastCh <= '9';
    }

    private static boolean isHyphenDigitPathContinuation(String cleanLastTok, String cleanFirstTok) {
        if (!isPathOrUrlToken(cleanLastTok)
                || cleanLastTok.isEmpty()
                || !HYPHEN_DIGIT_PATH_TAIL_RE.matcher(cleanFirstTok).matches()) {
            return false;
        }
        int lastSlash = cleanLastTok.lastIndexOf('/');
        String baseName = lastSlash >= 0 ? cleanLastTok.substring(lastSlash + 1) : cleanLastTok;
        if (KNOWN_FILE_EXT_TOKEN_RE.matcher(baseName).matches()) {
            return false;
        }
        char lastCh = cleanLastTok.charAt(cleanLastTok.length() - 1);
        return Character.isLetterOrDigit(lastCh);
    }

    private static int hexCharStats(String s, int startIdx) {
        // bit 0: has digit, bit 1: has hex letter, upper bits: non-hyphen hex char count
        boolean hasLetter = false;
        boolean hasDigit = false;
        int count = 0;
        for (int i = startIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                hasDigit = true;
                count++;
            } else if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                hasLetter = true;
                count++;
            }
        }
        return (count << 2) | (hasLetter ? 2 : 0) | (hasDigit ? 1 : 0);
    }

    private static boolean isHexDigestSplit(String cleanLastTok, String cleanFirstTok) {
        if (HEX_OR_DIGEST_FRAGMENT_RE.matcher(cleanLastTok).matches()
                && HEX_OR_DIGEST_FRAGMENT_RE.matcher(cleanFirstTok).matches()) {
            Matcher sha = SHA_DIGEST_PREFIX_RE.matcher(cleanLastTok);
            if (sha.find()) {
                return (hexCharStats(cleanLastTok, sha.end()) >>> 2) >= 8;
            }
            int lastStats = hexCharStats(cleanLastTok, 0);
            int firstStats = hexCharStats(cleanFirstTok, 0);
            return (lastStats >>> 2) >= 8 && (((lastStats | firstStats) & 3) == 3);
        }
        if (!LONG_HEX_DIGEST_PREFIX_RE.matcher(cleanLastTok).matches()
                || !HEX_CONTINUATION_TAIL_RE.matcher(cleanFirstTok).matches()) {
            return false;
        }
        int bodyStart = 0;
        boolean hasShaPrefix = false;
        Matcher shaMatcher = SHA_DIGEST_PREFIX_RE.matcher(cleanLastTok);
        if (shaMatcher.find()) {
            bodyStart = shaMatcher.end();
            hasShaPrefix = true;
        } else {
            Matcher kvMatcher = KV_HEX_PREFIX_RE.matcher(cleanLastTok);
            if (kvMatcher.find()) {
                bodyStart = kvMatcher.end();
            }
        }
        int lastStats = hexCharStats(cleanLastTok, bodyStart);
        if ((lastStats >>> 2) < 8) {
            return false;
        }
        int firstStats = hexCharStats(cleanFirstTok, 0);
        return hasShaPrefix || (((lastStats | firstStats) & 3) == 3);
    }

    private static String stripLeadingWrapperPunct(String tok) {
        int start = 0;
        while (start < tok.length()) {
            char c = tok.charAt(start);
            if (c == '`' || c == '"' || c == '\'' || c == '(' || c == '[') {
                start++;
            } else {
                break;
            }
        }
        return start == 0 ? tok : tok.substring(start);
    }

    private static String stripTrailingWrapperPunct(String tok) {
        int end = tok.length();
        while (end > 0) {
            char c = tok.charAt(end - 1);
            if (c == '`' || c == '"' || c == '\'' || c == ')' || c == ']' || c == ',' || c == ';') {
                end--;
            } else {
                break;
            }
        }
        return end == tok.length() ? tok : tok.substring(0, end);
    }

    private static boolean isPathOrUrlToken(String tok) {
        return tok.indexOf('/') >= 0 || tok.contains("://") || tok.indexOf('\\') >= 0;
    }

    private static boolean startsWithTopLevelFilesystemRoot(String tok) {
        if (tok.startsWith("~/")) {
            return true;
        }
        if (!tok.startsWith("/")) {
            return false;
        }
        String[] roots = {
            "/home/", "/tmp/", "/media/", "/mnt/", "/usr/", "/var/", "/etc/", "/opt/",
            "/root/", "/proc/", "/sys/", "/dev/", "/run/", "/srv/", "/sdcard/", "/storage/",
            "/data/", "/Users/", "/Volumes/", "/Applications/", "/Library/", "/workspace/"
        };
        for (int i = 0; i < roots.length; i++) {
            if (tok.startsWith(roots[i])) {
                return true;
            }
        }
        return false;
    }

    private static boolean isShellOperatorToken(String tok) {
        return "|".equals(tok)
                || "||".equals(tok)
                || "&&".equals(tok)
                || "&".equals(tok)
                || ";".equals(tok)
                || ">".equals(tok)
                || ">>".equals(tok)
                || "<".equals(tok)
                || "2>&1".equals(tok);
    }

    private static boolean isShellOperatorOrCommandKeyword(String tok) {
        if (isShellOperatorToken(tok)) {
            return true;
        }
        String[] cmds = {
            "cd", "bash", "sh", "zsh", "python", "python3", "java", "javac", "mvn", "gradle",
            "git", "curl", "wget", "sudo", "echo", "cat", "ls", "rm", "cp", "mv", "mkdir",
            "chmod", "chown", "export", "env", "rclone", "adb", "tmux", "systemctl", "journalctl"
        };
        for (int i = 0; i < cmds.length; i++) {
            if (cmds[i].equals(tok)) {
                return true;
            }
        }
        return false;
    }

    private static CleanedRow cleanSingleRow(
            String line, boolean softWrapped, boolean commandBubble) {
        if (line == null || line.isEmpty()) {
            return new CleanedRow("", false, false, false, false, softWrapped, commandBubble);
        }
        if (isPureUnicodeBoxBorderLine(line)) {
            return new CleanedRow("", true, true, true, true, false, commandBubble);
        }
        boolean hadLeadingGutter = false;
        boolean hadTrailingGutter = false;
        String working = line;
        Matcher mLead = LEADING_GUTTER_RE.matcher(working);
        if (mLead.find()) {
            hadLeadingGutter = true;
            working = working.substring(mLead.end());
        }
        Matcher mTrail = TRAILING_GUTTER_RE.matcher(working);
        if (mTrail.find()) {
            hadTrailingGutter = true;
            working = working.substring(0, mTrail.start());
        }
        return new CleanedRow(
                working,
                hadLeadingGutter || hadTrailingGutter,
                hadLeadingGutter,
                hadTrailingGutter,
                false,
                softWrapped,
                commandBubble);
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
