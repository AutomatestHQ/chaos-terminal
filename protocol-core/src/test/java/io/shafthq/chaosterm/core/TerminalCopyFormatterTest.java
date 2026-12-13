package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalCopyFormatter.Mode;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class TerminalCopyFormatterTest {

    private static final String EXPECTED_REFLECTION_COMMAND =
            "cd /media/mohab/Data/SHAFT_ENGINE && python3 .chaos-engine/hooks/reflection.py"
                    + " receipt --session-id 5f0079fe-af69-4ade-9658-d44f41982a34"
                    + " --assumption \"Large multiline edit_file Targets missed alignment whitespace\""
                    + " --alternative \"Use smaller verified line-range Targets\""
                    + " --change \"Split BrowserActions edits into small disjoint chunks\""
                    + " --proof \"edit_file applies on BrowserActions.java\""
                    + " --outcome \"Pending resume\"";

    @Test
    public void testSingleLineUnwrapsTuiBoxGuttersAndQuotedPaddingSeams() {
        String tuiBoxWrapped =
                "\n"
                        + "╭──────────────────────────────────────────────────────────────────────────╮\n"
                        + "│   cd /media/mohab/Data/SHAFT_ENGINE && python3                           │\n"
                        + "┃     .chaos-engine/hooks/reflection.py receipt                            ┃\n"
                        + "▎     --session-id 5f0079fe-af69-4ade-9658-d44f41982a34                    ▎\n"
                        + "╎     --assumption \"Large                                                  ╎\n"
                        + "║     multiline edit_file Targets missed alignment whitespace\"             ║\n"
                        + "│     --alternative \"Use                                                   │\n"
                        + "│     smaller verified line-range Targets\"                                 │\n"
                        + "│     --change \"Split BrowserActions edits into                            │\n"
                        + "│     small disjoint chunks\" --proof \"edit_file applies on                 │\n"
                        + "│     BrowserActions.java\" --outcome \"Pending                              │\n"
                        + "│     resume\"                                                              │\n"
                        + "╰──────────────────────────────────────────────────────────────────────────╯\n";

        Assert.assertEquals(
                TerminalCopyFormatter.format(tuiBoxWrapped, Mode.SINGLE_LINE),
                EXPECTED_REFLECTION_COMMAND);
        Assert.assertEquals(
                TerminalCopyFormatter.format(tuiBoxWrapped, Mode.SMART_MULTILINE),
                EXPECTED_REFLECTION_COMMAND);
    }

    @Test
    public void testSingleLineAndSmartMultilineStripUnescapedTrailingPosixBackslashes() {
        String backslashContinued =
                "  cd /media/mohab/Data/SHAFT_ENGINE && python3 .chaos-engine/hooks/reflection.py \\\n"
                        + "    receipt --session-id 5f0079fe-af69-4ade-9658-d44f41982a34 \\\r\n"
                        + "    --assumption \"Large   \n"
                        + "    multiline edit_file Targets missed alignment whitespace\" \\\n"
                        + "    --alternative \"Use smaller verified line-range Targets\" \\\n"
                        + "    --change \"Split BrowserActions edits into small disjoint chunks\" \\\n"
                        + "    --proof \"edit_file applies on BrowserActions.java\" \\\n"
                        + "    --outcome \"Pending resume\"   \n";

        Assert.assertEquals(
                TerminalCopyFormatter.format(backslashContinued, Mode.SINGLE_LINE),
                EXPECTED_REFLECTION_COMMAND);
        Assert.assertEquals(
                TerminalCopyFormatter.format(backslashContinued, Mode.SMART_MULTILINE),
                EXPECTED_REFLECTION_COMMAND);
    }

    @Test
    public void testSoftWrappedMidTokenAndQuotedWrapJoinCleanly() {
        List<StyledLine> lines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "cd /media/mohab/Data/SHAFT_ENGINE && pytho", true),
                        TerminalCopyFormatter.plainStyledLine(
                                2L,
                                "n3 .chaos-engine/hooks/reflection.py receipt --session-id 5f0079fe-af69-",
                                true),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "4ade-9658-d44f41982a34 --assumption \"Large   ", true),
                        TerminalCopyFormatter.plainStyledLine(
                                4L,
                                "   multiline edit_file Targets missed alignment whitespace\" --alternative \"Use ",
                                true),
                        TerminalCopyFormatter.plainStyledLine(
                                5L,
                                "smaller verified line-range Targets\" --change \"Split BrowserActions edits into ",
                                true),
                        TerminalCopyFormatter.plainStyledLine(
                                6L,
                                "small disjoint chunks\" --proof \"edit_file applies on BrowserActions.java\" --outcome \"Pending resume\"   ",
                                false));

        int[] range = TerminalCopyFormatter.findCommandBlockRange(lines, 2, 72);
        Assert.assertEquals(range[0], 0);
        Assert.assertEquals(range[1], 5);
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(lines, range[0], range[1], 72, Mode.SINGLE_LINE),
                EXPECTED_REFLECTION_COMMAND);
    }

    @Test
    public void testAsciiPipesPreservedWhileUnicodeBoxGuttersStripped() {
        String raw =
                "┌──────────────────────────────────────────────┐\n"
                        + "│  cat server.log | grep -E \"WARN|ERR\" | wc -l │\n"
                        + "└──────────────────────────────────────────────┘";
        Assert.assertEquals(
                TerminalCopyFormatter.format(raw, Mode.SINGLE_LINE),
                "cat server.log | grep -E \"WARN|ERR\" | wc -l");
    }

    @Test
    public void testEscapedTrailingDoubleBackslashIsPreservedAndPreserveBreaksKeepsNewlines() {
        String raw = "│ echo literal\\\\ │\n│ echo second │";
        Assert.assertFalse(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo literal\\\\"));
        Assert.assertTrue(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo cont \\"));
        Assert.assertEquals(
                TerminalCopyFormatter.format(raw, Mode.PRESERVE_LINE_BREAKS),
                "echo literal\\\\\necho second");
    }
}
