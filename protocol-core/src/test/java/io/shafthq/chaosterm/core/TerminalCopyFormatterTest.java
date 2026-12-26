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
    public void pureHorizontalBoxBorderStopsCommandBlockRange() {
        List<StyledLine> boxed =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo first", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "────────────────────", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "echo second", false));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(boxed.get(0), boxed.get(1), 80));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(boxed.get(1), boxed.get(2), 80));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(boxed, 0, 80), new int[]{0, 0});
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(boxed, 2, 80), new int[]{2, 2});

        List<StyledLine> gutteredBox =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(4L, "│ echo 1 │", false),
                        TerminalCopyFormatter.plainStyledLine(5L, "├────────┤", false),
                        TerminalCopyFormatter.plainStyledLine(6L, "│ echo 2 │", false));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(gutteredBox.get(0), gutteredBox.get(1), 80));
        Assert.assertFalse(TerminalCopyFormatter.isLogicalContinuation(gutteredBox.get(1), gutteredBox.get(2), 80));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(gutteredBox, 0, 80), new int[]{0, 0});
    }

    @Test
    public void findCommandBlockRangeExpandsEqualIndentWrappedGitWorktreeCommandBlock() {
        List<StyledLine> lines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "2. Clean blocked merger worktrees:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "   /home/dev/projects/docs-brain", false),
                        TerminalCopyFormatter.plainStyledLine(
                                4L, "   worktree remove --force", false),
                        TerminalCopyFormatter.plainStyledLine(
                                5L, "   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2", false),
                        TerminalCopyFormatter.plainStyledLine(
                                6L, "   caliber/brand-v1-1-20261226-g6 && git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                7L, "   /home/dev/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(8L, "   worktree prune", false),
                        TerminalCopyFormatter.plainStyledLine(
                                9L, "3. Verify clean status:", false));

        int[] rangeFromHead = TerminalCopyFormatter.findCommandBlockRange(lines, 1, 48);
        Assert.assertEquals(rangeFromHead, new int[] {1, 7});
        int[] rangeFromMiddle = TerminalCopyFormatter.findCommandBlockRange(lines, 5, 48);
        Assert.assertEquals(rangeFromMiddle, new int[] {1, 7});

        String singleLine =
                TerminalCopyFormatter.formatLines(
                        lines, rangeFromHead[0], rangeFromHead[1], 48, Mode.SINGLE_LINE);
        Assert.assertEquals(
                singleLine,
                "git -C /home/dev/projects/docs-brain worktree remove --force "
                        + "/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 "
                        + "caliber/brand-v1-1-20261226-g6 && git -C "
                        + "/home/dev/projects/chaos-engine worktree prune");
    }

    @Test
    public void findCommandBlockRangeExpandsEqualIndentWrappedProseAndStopsAtListBoundaries() {
        List<StyledLine> lines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "1. Governance controls:", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "   Rulesets + Merge Queues: Enforce", false),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "   SSO/SAML/OIDC, SSH/Sigstore commit signing,", false),
                        TerminalCopyFormatter.plainStyledLine(
                                4L, "   immutable release tag rulesets (like", false),
                        TerminalCopyFormatter.plainStyledLine(
                                5L, "   example-shop-demo-app 30525109), and", false),
                        TerminalCopyFormatter.plainStyledLine(
                                6L, "   branch protection checks.", false),
                        TerminalCopyFormatter.plainStyledLine(7L, "2. Next item:", false));

        int[] range = TerminalCopyFormatter.findCommandBlockRange(lines, 2, 48);
        Assert.assertEquals(range, new int[] {1, 5});
    }

    @Test
    public void explicitShellOperatorsAndFreshBlockGuardsWorkWithoutFalseMerging() {
        Assert.assertTrue(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("echo a &&"));
        Assert.assertTrue(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("echo a ||"));
        Assert.assertTrue(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("cat f |"));
        Assert.assertFalse(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("# comment &&"));
        Assert.assertFalse(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("| col1 | col2 |"));
        Assert.assertFalse(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("flags |="));
        Assert.assertFalse(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("|"));

        List<StyledLine> ops =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo first &&", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "echo second |", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "wc -l", false));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(ops, 0, 80), new int[] {0, 2});
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(ops, 0, 2, 80, Mode.SMART_MULTILINE),
                "echo first && echo second | wc -l");

        List<StyledLine> separateCmds =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git status", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git diff", false));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        separateCmds.get(0), separateCmds.get(1), 80));

        List<StyledLine> pyLines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "  def run():", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  return 1", false));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(pyLines.get(0), pyLines.get(1), 80));

        // R1 regression: SMART_MULTILINE respects fresh-block boundaries after trailing shell ops.
        List<StyledLine> opThenBoundary =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo a &&", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "# comment", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(opThenBoundary, 0, 1, 80, Mode.SMART_MULTILINE),
                "echo a &&\n# comment");
        List<StyledLine> pipeThenTable =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo a |", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "| col1 | col2 |", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(pipeThenTable, 0, 1, 80, Mode.SMART_MULTILINE),
                "echo a |\n| col1 | col2 |");

        // R1/R2 regressions: flag-ending cmd + unlisted cmd, flag/path lists, Python/YAML,
        // path/flag + listed/structured lines, and mid-token path+ref widest-row case.
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git diff --stat", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run check", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git diff --stat", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   return True", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --all", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   image: ghcr.io/org/app:v1", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/hosts", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   status: ok", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --force", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/hosts", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status --short", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /tmp/wt-brain", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   python3 scripts/check.py", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --verbose", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   echo ok && echo done", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /var/log/syslog", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   cat f | wc -l", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --all", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   --cached", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/passwd", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   /etc/shadow", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  if very_long_condition_expression_here:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  return True", false),
                        48));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  image: ghcr.io/org/service-name:v1.2.3", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "  command: [\"/bin/sh\", \"-c\", \"start\"]", false),
                        48));
        List<StyledLine> widestPathRefPair =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "   caliber/fix && git status", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(widestPathRefPair, 0, 1, 48, Mode.SINGLE_LINE),
                "/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 caliber/fix && git status");
        List<StyledLine> pathDotSlashPair =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /tmp/wt-2", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   ./script.sh", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(pathDotSlashPair, 0, 1, 48, Mode.SINGLE_LINE),
                "/tmp/wt-2 ./script.sh");
    }

    @Test
    public void proseFollowedByIndentedCommandDoesNotFuse() {
        List<StyledLine> proseThenGit =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "   /home/dev/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(4L, "   status", false));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        proseThenGit.get(0), proseThenGit.get(1), 48));
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(proseThenGit, 0, 48), new int[] {0, 0});
        Assert.assertEquals(TerminalCopyFormatter.findCommandBlockRange(proseThenGit, 1, 48), new int[] {1, 3});
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(proseThenGit, 0, 3, 48, Mode.SMART_MULTILINE),
                "fourth\ngit -C /home/dev/projects/chaos-engine status");

        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "     git -C /home/dev/repo", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ fourth │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│    git -C /home/dev/repo │", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ fourth │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ git -C /home/dev/repo │", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "make sure you clean up", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C /home/dev/repo status", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "find the stale worktrees", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git worktree prune", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "go ahead and run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run with --dry-run first", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C /home/dev/repo status", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Check A | B", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   FOO=1 ./run.sh", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   helm list", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   my-tool -f foo", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   FOO=1 ./run.sh", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "--verbose", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  echo ok && echo done", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   ./script.sh --check", false),
                        80));
        // Positive guards: genuine wrapper/env/command continuations, wrapped prose, bullets, and PTY soft-wrap stay intact.
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  git -C", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /home/dev/repo", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  xargs -I{}", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    git -C {} status", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  nohup", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    python3 server.py", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  time", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    cargo test", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  watch -n 1", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    git status", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  uv run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    pytest tests/", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  LANG=C", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    sort input.txt", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  podman run alpine", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    sh -c id", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "- Update the script to run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    pytest tests/", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Remember to always", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  find the right commit before pushing.", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "We should", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  go back and review the diff.", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", true),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        80));

        // R2 P1/P2 regressions: guttered padded path+arg, wrappers/disambiguated cmds, colon remote/volume vs labels.
        List<StyledLine> gutteredGit =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "│    git -C │", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│    /home/dev/projects/chaos-engine │", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "│    status │", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(gutteredGit, 0, 2, 48, Mode.SINGLE_LINE),
                "git -C /home/dev/projects/chaos-engine status");
        List<StyledLine> gutteredWidestPathRef =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2   │", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│   caliber/fix && git status                 │", false));
        Assert.assertEquals(
                TerminalCopyFormatter.formatLines(gutteredWidestPathRef, 0, 1, 48, Mode.SINGLE_LINE),
                "/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 caliber/fix && git status");

        for (String cmd :
                new String[] {
                    "   go test ./...",
                    "   find . -name '*.java'",
                    "   make CC=gcc",
                    "   poetry run pytest",
                    "   pipenv run pytest",
                    "   nohup python3 server.py",
                    "   exec ./server",
                    "   xargs rm",
                    "   env FOO=1 ./run.sh",
                    "   timeout 30 pytest tests/"
                }) {
            Assert.assertFalse(
                    TerminalCopyFormatter.isLogicalContinuation(
                            TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                            TerminalCopyFormatter.plainStyledLine(2L, cmd, false),
                            80),
                    "Should not fuse prose into: " + cmd);
        }

        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "time to run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "watch this output", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "nice work, now run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   cargo test", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "env setup done", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80));

        // Equal-indent guttered bullet/numbered colon labels stay separate from commands.
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ 1. Run this: │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ pytest tests/ │", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ - Check status: │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ git status │", false),
                        80));

        // Remote/volume shell commands ending in ':' still continue; prose/setup labels do not.
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  scp file.txt user@host:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /var/www/html/", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  rclone copy /tmp/backup remote:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /backups/daily", false),
                        80));
        Assert.assertTrue(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  docker run -v /host/dir:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /container/dir alpine", false),
                        80));
        Assert.assertFalse(
                TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  docker setup:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    install docker first", false),
                        80));
    }
}
