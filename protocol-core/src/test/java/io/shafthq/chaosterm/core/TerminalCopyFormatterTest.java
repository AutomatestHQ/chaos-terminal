package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalCopyFormatter.Mode;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class TerminalCopyFormatterTest {

    private static final String EXPECTED_REFLECTION_COMMAND =
            "cd /workspace/repos/chaosterm-dev && python3 .chaos-engine/hooks/reflection.py"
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
                        + "│   cd /workspace/repos/chaosterm-dev && python3                           │\n"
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
                "  cd /workspace/repos/chaosterm-dev && python3 .chaos-engine/hooks/reflection.py \\\n"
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
                                1L, "cd /workspace/repos/chaosterm-dev && pytho", true),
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

    @Test
    public void testBackslashParityAndCurlContinuationJoinCleanly() {
        Assert.assertTrue(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\"));
        Assert.assertFalse(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\"));
        Assert.assertTrue(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\\\"));
        Assert.assertFalse(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\\\\\"));

        String raw = "curl -s \\\n  https://example.com/api/\\\n  v1/health";
        Assert.assertEquals(
                TerminalCopyFormatter.format(raw, Mode.SMART_MULTILINE),
                "curl -s https://example.com/api/ v1/health");
    }

    @Test
    public void testSoftWrappedUrlAndSha256SpliceWithoutExtraSpacesAndWidthMetrics() {
        List<StyledLine> wrapped =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "https://example.com/releases/v3.5.0/", true),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "sha256-0123456789abcdef0123456789abcdef", true),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "0123456789abcdef0123456789abcdef", false));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(wrapped, 1, 80), new int[] {0, 2});
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(wrapped, 0, 2, 80, Mode.SMART_MULTILINE),
                "https://example.com/releases/v3.5.0/sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        Assert.assertEquals(TerminalCopyFormatter.displayColumnWidth("A\u4E2D\u6587"), 5);
        Assert.assertEquals(TerminalCopyFormatter.displayColumnWidth("\uD83D\uDE80"), 2);
        Assert.assertEquals(TerminalCopyFormatter.displayColumnWidth("e\u0301"), 1);
        Assert.assertEquals(TerminalCopyFormatter.stripTrailingWhitespace("abc \t\u2003"), "abc");
        Assert.assertEquals(TerminalCopyFormatter.stripWhitespace(" \t abc \u2003 "), "abc");
        Assert.assertEquals(TerminalCopyFormatter.stripTrailingWhitespace(null), "");
        Assert.assertEquals(TerminalCopyFormatter.stripWhitespace(null), "");
    }

    @Test
    public void testIndentedTuiWrappedCommandPathSplicesWithoutInsertingMidTokenSpace() {
        List<StyledLine> agyLines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(305L, "  python3", false),
                        TerminalCopyFormatter.plainStyledLine(
                                306L,
                                "  /home/dev/.local/share/chaos-engine/current/too",
                                false),
                        TerminalCopyFormatter.plainStyledLine(
                                307L,
                                "  l.py delegation mode single --root",
                                false),
                        TerminalCopyFormatter.plainStyledLine(
                                308L,
                                "  /media/dev/Data",
                                false));

        String expected =
                "python3 /home/dev/.local/share/chaos-engine/current/tool.py"
                        + " delegation mode single --root /media/dev/Data";
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(agyLines, 0, 3, 80, Mode.SINGLE_LINE),
                expected);

        List<StyledLine> stageWrap =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                10L,
                                "  Command to authorize: bash /tmp/chaos-control-v3.   ",
                                false),
                        TerminalCopyFormatter.plainStyledLine(
                                11L,
                                "  2.0-stage/payload/upgrade-desktop.sh   ",
                                false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(stageWrap, 0, 1, 80, Mode.SINGLE_LINE),
                "Command to authorize: bash /tmp/chaos-control-v3.2.0-stage/payload/upgrade-desktop.sh");
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(stageWrap, 0, 1, 80, Mode.SMART_MULTILINE),
                "Command to authorize: bash /tmp/chaos-control-v3.2.0-stage/payload/upgrade-desktop.sh");

        List<StyledLine> flagBoundary =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                20L,
                                "  python3 script.py delegation mode single --target",
                                false),
                        TerminalCopyFormatter.plainStyledLine(
                                21L,
                                "  /media/dev/Data",
                                false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(flagBoundary, 0, 1, 80, Mode.SINGLE_LINE),
                "python3 script.py delegation mode single --target /media/dev/Data");
    }

    @Test
    public void pureHorizontalBoxBorderStopsCommandBlockRangeAndAlertTruncatesCodePointSafely() {
        List<StyledLine> boxed =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo first", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "────────────────────", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "echo second", false));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(boxed.get(0), boxed.get(1), 80));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(boxed.get(1), boxed.get(2), 80));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(boxed, 0, 80), new int[]{0, 0});
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(boxed, 2, 80), new int[]{2, 2});

        int maxChars = WsEnvelope.MAX_SESSION_ALERT_MESSAGE_CHARS;
        String emojiAtBoundary = "a".repeat(maxChars - 2) + "\uD83D\uDE00" + "tail";
        WsEnvelope alert = WsEnvelope.builder(WsEnvelope.TYPE_SESSION_ALERT)
                .sessionId("s1")
                .title("t1")
                .alertKind("FINISHED")
                .alertSeq(1L)
                .message(emojiAtBoundary)
                .activityState("IDLE")
                .build();
        Assert.assertTrue(alert.message().endsWith("…"));
        Assert.assertFalse(
                Character.isHighSurrogate(alert.message().charAt(alert.message().length() - 2)),
                "Alert truncation must not leave a lone high surrogate before ellipsis");
    }
}
