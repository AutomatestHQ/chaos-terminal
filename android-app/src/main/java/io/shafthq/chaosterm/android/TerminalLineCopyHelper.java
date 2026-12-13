package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalCopyFormatter;
import java.util.List;

/**
 * Android UI adapter around {@link TerminalCopyFormatter} for shell-aware terminal copy actions.
 */
public final class TerminalLineCopyHelper {

    public enum CopyMode {
        STRIP_ALL_BREAKS(TerminalCopyFormatter.Mode.SINGLE_LINE),
        UNBROKEN_SMART(TerminalCopyFormatter.Mode.SMART_MULTILINE),
        PRESERVE_LINE_BREAKS(TerminalCopyFormatter.Mode.PRESERVE_LINE_BREAKS);

        private final TerminalCopyFormatter.Mode coreMode;

        CopyMode(TerminalCopyFormatter.Mode coreMode) {
            this.coreMode = coreMode;
        }

        public TerminalCopyFormatter.Mode toCoreMode() {
            return coreMode;
        }
    }

    private TerminalLineCopyHelper() {}

    public static int[] findWrappedBlockRange(
            List<StyledLine> lines, int anchorIndex, int terminalCols) {
        return TerminalCopyFormatter.findCommandBlockRange(lines, anchorIndex, terminalCols);
    }

    public static String joinLines(
            List<StyledLine> lines,
            int startIdx,
            int endIdx,
            int terminalCols,
            CopyMode mode) {
        TerminalCopyFormatter.Mode target =
                (mode != null) ? mode.toCoreMode() : TerminalCopyFormatter.Mode.SINGLE_LINE;
        return TerminalCopyFormatter.formatLines(lines, startIdx, endIdx, terminalCols, target);
    }

    public static boolean isContinuationPair(
            StyledLine prev, StyledLine next, int terminalCols) {
        return TerminalCopyFormatter.isLogicalContinuation(prev, next, terminalCols);
    }

    public static int displayColumnWidth(CharSequence text) {
        return TerminalCopyFormatter.displayColumnWidth(text);
    }

    public static int codePointColumnWidth(int cp) {
        return TerminalCopyFormatter.codePointColumnWidth(cp);
    }

    public static int countLineBreaks(String text) {
        return TerminalCopyFormatter.countLineBreaks(text);
    }

    static String stripTrailingWhitespace(String s) {
        return TerminalCopyFormatter.stripTrailingWhitespace(s);
    }
}
