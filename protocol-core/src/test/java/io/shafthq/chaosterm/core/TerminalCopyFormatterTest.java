package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalCopyFormatter.Mode;
import java.util.List;
import org.assertj.core.api.Assertions;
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

        Assertions.assertThat(TerminalCopyFormatter.format(tuiBoxWrapped, Mode.SINGLE_LINE)).isEqualTo(EXPECTED_REFLECTION_COMMAND);
        Assertions.assertThat(TerminalCopyFormatter.format(tuiBoxWrapped, Mode.SMART_MULTILINE)).isEqualTo(EXPECTED_REFLECTION_COMMAND);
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

        Assertions.assertThat(TerminalCopyFormatter.format(backslashContinued, Mode.SINGLE_LINE)).isEqualTo(EXPECTED_REFLECTION_COMMAND);
        Assertions.assertThat(TerminalCopyFormatter.format(backslashContinued, Mode.SMART_MULTILINE)).isEqualTo(EXPECTED_REFLECTION_COMMAND);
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
        Assertions.assertThat(range[0]).isEqualTo(0);
        Assertions.assertThat(range[1]).isEqualTo(5);
        Assertions.assertThat(TerminalCopyFormatter.formatLines(lines, range[0], range[1], 72, Mode.SINGLE_LINE)).isEqualTo(EXPECTED_REFLECTION_COMMAND);
    }

    @Test
    public void testAsciiPipesPreservedWhileUnicodeBoxGuttersStripped() {
        String raw =
                "┌──────────────────────────────────────────────┐\n"
                        + "│  cat server.log | grep -E \"WARN|ERR\" | wc -l │\n"
                        + "└──────────────────────────────────────────────┘";
        Assertions.assertThat(TerminalCopyFormatter.format(raw, Mode.SINGLE_LINE)).isEqualTo("cat server.log | grep -E \"WARN|ERR\" | wc -l");
    }

    @Test
    public void testEscapedTrailingDoubleBackslashIsPreservedAndPreserveBreaksKeepsNewlines() {
        String raw = "│ echo literal\\\\ │\n│ echo second │";
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo literal\\\\")).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo cont \\")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.format(raw, Mode.PRESERVE_LINE_BREAKS)).isEqualTo("echo literal\\\\\necho second");
    }

    @Test
    public void testBackslashParityAndCurlContinuationJoinCleanly() {
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\")).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\\\")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.hasUnescapedTrailingBackslash("echo a\\\\\\\\")).isFalse();

        String raw = "curl -s \\\n  https://example.com/api/\\\n  v1/health";
        Assertions.assertThat(TerminalCopyFormatter.format(raw, Mode.SMART_MULTILINE)).isEqualTo("curl -s https://example.com/api/ v1/health");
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
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(wrapped, 1, 80)).isEqualTo(new int[] {0, 2});
        Assertions.assertThat(TerminalCopyFormatter.formatLines(wrapped, 0, 2, 80, Mode.SMART_MULTILINE)).isEqualTo("https://example.com/releases/v3.5.0/sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        Assertions.assertThat(TerminalCopyFormatter.displayColumnWidth("A\u4E2D\u6587")).isEqualTo(5);
        Assertions.assertThat(TerminalCopyFormatter.displayColumnWidth("\uD83D\uDE80")).isEqualTo(2);
        Assertions.assertThat(TerminalCopyFormatter.displayColumnWidth("e\u0301")).isEqualTo(1);
        Assertions.assertThat(TerminalCopyFormatter.stripTrailingWhitespace("abc \t\u2003")).isEqualTo("abc");
        Assertions.assertThat(TerminalCopyFormatter.stripWhitespace(" \t abc \u2003 ")).isEqualTo("abc");
        Assertions.assertThat(TerminalCopyFormatter.stripTrailingWhitespace(null)).isEqualTo("");
        Assertions.assertThat(TerminalCopyFormatter.stripWhitespace(null)).isEqualTo("");
    }

    @Test
    public void testIndentedTuiWrappedCommandPathSplicesWithoutInsertingMidTokenSpace() {
        List<StyledLine> agyLines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(305L, "  python3", false),
                        TerminalCopyFormatter.plainStyledLine(
                                306L,
                                "  /opt/work/.local/share/chaos-engine/current/too",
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
                "python3 /opt/work/.local/share/chaos-engine/current/tool.py"
                        + " delegation mode single --root /media/dev/Data";
        Assertions.assertThat(TerminalCopyFormatter.formatLines(agyLines, 0, 3, 80, Mode.SINGLE_LINE)).isEqualTo(expected);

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
        Assertions.assertThat(TerminalCopyFormatter.formatLines(stageWrap, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Command to authorize: bash /tmp/chaos-control-v3.2.0-stage/payload/upgrade-desktop.sh");
        Assertions.assertThat(TerminalCopyFormatter.formatLines(stageWrap, 0, 1, 80, Mode.SMART_MULTILINE)).isEqualTo("Command to authorize: bash /tmp/chaos-control-v3.2.0-stage/payload/upgrade-desktop.sh");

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
        Assertions.assertThat(TerminalCopyFormatter.formatLines(flagBoundary, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("python3 script.py delegation mode single --target /media/dev/Data");
    }

    @Test
    public void pureHorizontalBoxBorderStopsCommandBlockRange() {
        List<StyledLine> boxed =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo first", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "────────────────────", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "echo second", false));
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(boxed.get(0), boxed.get(1), 80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(boxed.get(1), boxed.get(2), 80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(boxed, 0, 80)).isEqualTo(new int[]{0, 0});
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(boxed, 2, 80)).isEqualTo(new int[]{2, 2});

        List<StyledLine> gutteredBox =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(4L, "│ echo 1 │", false),
                        TerminalCopyFormatter.plainStyledLine(5L, "├────────┤", false),
                        TerminalCopyFormatter.plainStyledLine(6L, "│ echo 2 │", false));
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(gutteredBox.get(0), gutteredBox.get(1), 80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(gutteredBox.get(1), gutteredBox.get(2), 80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(gutteredBox, 0, 80)).isEqualTo(new int[]{0, 0});
    }

    @Test
    public void findCommandBlockRangeExpandsEqualIndentWrappedGitWorktreeCommandBlock() {
        List<StyledLine> lines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "2. Clean blocked merger worktrees:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "   /opt/work/projects/docs-brain", false),
                        TerminalCopyFormatter.plainStyledLine(
                                4L, "   worktree remove --force", false),
                        TerminalCopyFormatter.plainStyledLine(
                                5L, "   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2", false),
                        TerminalCopyFormatter.plainStyledLine(
                                6L, "   caliber/brand-v1-1-20261226-g6 && git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                7L, "   /opt/work/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(8L, "   worktree prune", false),
                        TerminalCopyFormatter.plainStyledLine(
                                9L, "3. Verify clean status:", false));

        int[] rangeFromHead = TerminalCopyFormatter.findCommandBlockRange(lines, 1, 48);
        Assertions.assertThat(rangeFromHead).isEqualTo(new int[] {1, 7});
        int[] rangeFromMiddle = TerminalCopyFormatter.findCommandBlockRange(lines, 5, 48);
        Assertions.assertThat(rangeFromMiddle).isEqualTo(new int[] {1, 7});

        String singleLine =
                TerminalCopyFormatter.formatLines(
                        lines, rangeFromHead[0], rangeFromHead[1], 48, Mode.SINGLE_LINE);
        Assertions.assertThat(singleLine).isEqualTo("git -C /opt/work/projects/docs-brain worktree remove --force "
                        + "/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 "
                        + "caliber/brand-v1-1-20261226-g6 && git -C "
                        + "/opt/work/projects/chaos-engine worktree prune");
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
        Assertions.assertThat(range).isEqualTo(new int[] {1, 5});
    }

    @Test
    public void explicitShellOperatorsAndFreshBlockGuardsWorkWithoutFalseMerging() {
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("echo a &&")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("echo a ||")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("cat f |")).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("# comment &&")).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("| col1 | col2 |")).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("flags |=")).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.hasExplicitShellOperatorContinuation("|")).isFalse();

        List<StyledLine> ops =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo first &&", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "echo second |", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "wc -l", false));
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(ops, 0, 80)).isEqualTo(new int[] {0, 2});
        Assertions.assertThat(TerminalCopyFormatter.formatLines(ops, 0, 2, 80, Mode.SMART_MULTILINE)).isEqualTo("echo first && echo second | wc -l");

        List<StyledLine> separateCmds =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git status", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git diff", false));
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        separateCmds.get(0), separateCmds.get(1), 80)).isFalse();

        List<StyledLine> pyLines =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "  def run():", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  return 1", false));
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(pyLines.get(0), pyLines.get(1), 80)).isFalse();

        // R1 regression: SMART_MULTILINE respects fresh-block boundaries after trailing shell ops.
        List<StyledLine> opThenBoundary =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo a &&", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "# comment", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(opThenBoundary, 0, 1, 80, Mode.SMART_MULTILINE)).isEqualTo("echo a &&\n# comment");
        List<StyledLine> pipeThenTable =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo a |", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "| col1 | col2 |", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(pipeThenTable, 0, 1, 80, Mode.SMART_MULTILINE)).isEqualTo("echo a |\n| col1 | col2 |");

        // R1/R2 regressions: flag-ending cmd + unlisted cmd, flag/path lists, Python/YAML,
        // path/flag + listed/structured lines, and mid-token path+ref widest-row case.
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git diff --stat", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run check", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   git diff --stat", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   return True", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --all", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   image: ghcr.io/org/app:v1", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/hosts", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   status: ok", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --force", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/hosts", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status --short", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /tmp/wt-brain", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   python3 scripts/check.py", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --verbose", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   echo ok && echo done", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /var/log/syslog", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   cat f | wc -l", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   --all", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   --cached", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /etc/passwd", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   /etc/shadow", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  if very_long_condition_expression_here:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  return True", false),
                        48)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  image: ghcr.io/org/service-name:v1.2.3", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "  command: [\"/bin/sh\", \"-c\", \"start\"]", false),
                        48)).isFalse();
        List<StyledLine> widestPathRefPair =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "   caliber/fix && git status", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(widestPathRefPair, 0, 1, 48, Mode.SINGLE_LINE)).isEqualTo("/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 caliber/fix && git status");
        List<StyledLine> pathDotSlashPair =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "   /tmp/wt-2", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   ./script.sh", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(pathDotSlashPair, 0, 1, 48, Mode.SINGLE_LINE)).isEqualTo("/tmp/wt-2 ./script.sh");
    }

    @Test
    public void proseFollowedByIndentedCommandDoesNotFuse() {
        List<StyledLine> proseThenGit =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        TerminalCopyFormatter.plainStyledLine(
                                3L, "   /opt/work/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(4L, "   status", false));
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        proseThenGit.get(0), proseThenGit.get(1), 48)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(proseThenGit, 0, 48)).isEqualTo(new int[] {0, 0});
        Assertions.assertThat(TerminalCopyFormatter.findCommandBlockRange(proseThenGit, 1, 48)).isEqualTo(new int[] {1, 3});
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseThenGit, 0, 3, 48, Mode.SMART_MULTILINE)).isEqualTo("fourth\ngit -C /opt/work/projects/chaos-engine status");

        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "   fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "     git -C /opt/work/repo", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ fourth │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│    git -C /opt/work/repo │", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ fourth │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ git -C /opt/work/repo │", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "make sure you clean up", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C /opt/work/repo status", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "find the stale worktrees", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git worktree prune", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "go ahead and run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run with --dry-run first", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C /opt/work/repo status", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Check A | B", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   FOO=1 ./run.sh", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   helm list", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   my-tool -f foo", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   FOO=1 ./run.sh", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "--verbose", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  echo ok && echo done", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Run this:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   ./script.sh --check", false),
                        80)).isFalse();
        // Positive guards: genuine wrapper/env/command continuations, wrapped prose, bullets, and PTY soft-wrap stay intact.
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  git -C", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /opt/work/repo", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  xargs -I{}", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    git -C {} status", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  nohup", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    python3 server.py", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  time", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    cargo test", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  watch -n 1", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    git status", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  uv run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    pytest tests/", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  LANG=C", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    sort input.txt", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  podman run alpine", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    sh -c id", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "- Update the script to run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    pytest tests/", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "Remember to always", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  find the right commit before pushing.", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "We should", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "  go back and review the diff.", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "fourth", true),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git -C", false),
                        80)).isTrue();

        // R2 P1/P2 regressions: guttered padded path+arg, wrappers/disambiguated cmds, colon remote/volume vs labels.
        List<StyledLine> gutteredGit =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "│    git -C │", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│    /opt/work/projects/chaos-engine │", false),
                        TerminalCopyFormatter.plainStyledLine(3L, "│    status │", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(gutteredGit, 0, 2, 48, Mode.SINGLE_LINE)).isEqualTo("git -C /opt/work/projects/chaos-engine status");
        List<StyledLine> gutteredWidestPathRef =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│   /tmp/cal3-wt-brain /tmp/cal3-wt-brain-2   │", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│   caliber/fix && git status                 │", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(gutteredWidestPathRef, 0, 1, 48, Mode.SINGLE_LINE)).isEqualTo("/tmp/cal3-wt-brain /tmp/cal3-wt-brain-2 caliber/fix && git status");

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
            Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                            TerminalCopyFormatter.plainStyledLine(1L, "fourth", false),
                            TerminalCopyFormatter.plainStyledLine(2L, cmd, false),
                            80)).as("%s", "Should not fuse prose into: " + cmd).isFalse();
        }

        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "time to run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   git status", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "watch this output", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   pytest tests/", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "nice work, now run", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   cargo test", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "env setup done", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   uv run pytest", false),
                        80)).isFalse();

        // Equal-indent guttered bullet/numbered colon labels stay separate from commands.
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ 1. Run this: │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ pytest tests/ │", false),
                        80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "│ - Check status: │", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "│ git status │", false),
                        80)).isFalse();

        // Remote/volume shell commands ending in ':' still continue; prose/setup labels do not.
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  scp file.txt user@host:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /var/www/html/", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  rclone copy /tmp/backup remote:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /backups/daily", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  docker run -v /host/dir:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    /container/dir alpine", false),
                        80)).isTrue();
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        TerminalCopyFormatter.plainStyledLine(1L, "  docker setup:", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "    install docker first", false),
                        80)).isFalse();

        // Dotfile & prose-word mid-token splice guards (non-softWrapped, below terminalCols - 2)
        List<StyledLine> pathDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   git -C /opt/work/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .gitignore", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(pathDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("git -C /opt/work/projects/chaos-engine .gitignore");

        List<StyledLine> pathDotEnv =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   git -C /opt/work/projects/chaos-engine", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .env", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(pathDotEnv, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("git -C /opt/work/projects/chaos-engine .env");

        List<StyledLine> proseDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Check ignore configuration files", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .gitignore", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Check ignore configuration files .gitignore");

        List<StyledLine> proseFileDotEnv =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Update the production config file", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .env", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseFileDotEnv, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Update the production config file .env");

        List<StyledLine> proseWordPath =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Check the latest build output under", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   scripts/check.py", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseWordPath, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Check the latest build output under scripts/check.py");
        Assertions.assertThat(TerminalCopyFormatter.isLogicalContinuation(
                        proseWordPath.get(0), proseWordPath.get(1), 80)).isFalse();
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseWordPath, 0, 1, 80, Mode.SMART_MULTILINE)).isEqualTo("Check the latest build output under\nscripts/check.py");

        for (String prep : new String[] {"in", "on", "at", "to", "for", "of", "by", "as", "or"}) {
            List<StyledLine> prepPath =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(
                                    1L, "   Inspect the generated output stored " + prep, false),
                            TerminalCopyFormatter.plainStyledLine(2L, "   scripts/check.py", false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(prepPath, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Should not fuse preposition: " + prep).isEqualTo("Inspect the generated output stored " + prep + " scripts/check.py");
        }

        List<StyledLine> proseUpperWordPath =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   CHECK THE LATEST BUILD OUTPUT UNDER", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   scripts/check.py", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseUpperWordPath, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("CHECK THE LATEST BUILD OUTPUT UNDER scripts/check.py");

        List<StyledLine> proseWordExtFile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Inspect generated output from", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   report.json", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseWordExtFile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Inspect generated output from report.json");

        List<StyledLine> proseWordDotEnv =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Update secret keys inside your", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .env", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(proseWordDotEnv, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Update secret keys inside your .env");

        List<StyledLine> prosePunctDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   Update ignore rules inside (your", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .env), please", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(prosePunctDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Update ignore rules inside (your .env), please");

        // Positive guards: split dot-extension at wrap width, flush guttered TUI border wraps
        // (including unlisted extensions & compound suffixes), trailing slash, and soft-wrap.
        List<StyledLine> splitDotExtAtWrap =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   /opt/work/projects/my-service-app", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .py", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(splitDotExtAtWrap, 0, 1, 38, Mode.SINGLE_LINE)).isEqualTo("/opt/work/projects/my-service-app.py");

        List<StyledLine> gutteredHardWrapTf =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│   kubectl apply -f cluster-bootstrap│", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│   .tf                               │", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(gutteredHardWrapTf, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("kubectl apply -f cluster-bootstrap.tf");

        List<StyledLine> gutteredHardWrapEnvLocal =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│   cat /srv/app/config/production-api│", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│   .env.local                        │", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(
                        gutteredHardWrapEnvLocal, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("cat /srv/app/config/production-api.env.local");

        List<StyledLine> slashDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   cat /opt/work/projects/chaos-engine/", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .gitignore", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(slashDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("cat /opt/work/projects/chaos-engine/.gitignore");

        List<StyledLine> softWrapDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "/opt/work/projects/chaos-engine", true),
                        TerminalCopyFormatter.plainStyledLine(2L, ".gitignore", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(softWrapDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("/opt/work/projects/chaos-engine.gitignore");

        // Soft-wrap with indented continuation bypasses line 671 fast-path and exercises strongWrapEvidence.
        List<StyledLine> softWrapIndentedDotfile =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   /opt/work/projects/chaos-engine", true),
                        TerminalCopyFormatter.plainStyledLine(2L, "   .gitignore", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(
                        softWrapIndentedDotfile, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("/opt/work/projects/chaos-engine.gitignore");

        // Leading-only gutter (no right border) must NOT set strongWrapEvidence.
        String[][] leftOnlyCases = {
            {"│   git -C /opt/work/projects/chaos-engine", "│   .gitignore", "git -C /opt/work/projects/chaos-engine .gitignore"},
            {"│   Check the latest build output under", "│   scripts/check.py", "Check the latest build output under scripts/check.py"},
            {"│   Inspect generated output from", "│   report.json", "Inspect generated output from report.json"},
            {"│   Update lint config inside", "│   .eslintrc.json", "Update lint config inside .eslintrc.json"},
        };
        for (String[] pair : leftOnlyCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, pair[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, pair[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Left-only gutter must not falsely splice: " + pair[0]).isEqualTo(pair[2]);
        }

        // Unlisted prose words and prose colons below wrap width must keep space.
        String[][] proseAndColonCases = {
            {"   See the updated deployment config file", "   scripts/check.py", "See the updated deployment config file scripts/check.py"},
            {"   Please review the updated file", "   config.yaml", "Please review the updated file config.yaml"},
            {"   Compare the generated output vs", "   report.json", "Compare the generated output vs report.json"},
            {"   Run the full verification check via", "   scripts/check.py", "Run the full verification check via scripts/check.py"},
            {"   Inspect generated output from:", "   scripts/check.py", "Inspect generated output from: scripts/check.py"},
            {"   Please update the following file:", "   config.yaml", "Please update the following file: config.yaml"},
        };
        for (String[] pair : proseAndColonCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, pair[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, pair[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Prose/colon row must not falsely splice: " + pair[0]).isEqualTo(pair[2]);
        }

        List<StyledLine> dirTokenNotBlocked =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "   copy the build artifact from src", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "   /main.java", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(dirTokenNotBlocked, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("copy the build artifact from src/main.java");
    }

    @Test
    public void singleLineSplicesWrappedVersionSegmentsHyphenPathsAndQuotedHexTails() {
        // #248: mobile single-line copy corruptions (non-soft-wrapped at narrow width).
        List<StyledLine> buildToolsVersion =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "/opt/work/Android/Sdk/build-tools/37", false),
                        TerminalCopyFormatter.plainStyledLine(2L, ".0.0", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(buildToolsVersion, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("/opt/work/Android/Sdk/build-tools/37.0.0");

        List<StyledLine> buildToolsSubpath =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "/opt/work/Android/Sdk/build-tools/37", false),
                        TerminalCopyFormatter.plainStyledLine(2L, ".0.0/apksigner", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(buildToolsSubpath, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("/opt/work/Android/Sdk/build-tools/37.0.0/apksigner");

        List<StyledLine> platformHyphenPath =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "/opt/work/Android/Sdk/platforms/android", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "-37.2/android.jar", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(platformHyphenPath, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("/opt/work/Android/Sdk/platforms/android-37.2/android.jar");

        List<StyledLine> quotedHexNonSoftWrap =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L,
                                "grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f",
                                false),
                        TerminalCopyFormatter.plainStyledLine(2L, "96\"", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(quotedHexNonSoftWrap, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f96\"");

        List<StyledLine> quotedHexSoftWrap =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L,
                                "grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f",
                                true),
                        TerminalCopyFormatter.plainStyledLine(2L, "96\"", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(quotedHexSoftWrap, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f96\"");

        // Negative guards: standalone dotfiles, numeric flags, short non-digest tokens, and
        // snug right-bordered prose box (#211 residual) stay space-separated.
        List<StyledLine> lsDotEnv =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "ls", false),
                        TerminalCopyFormatter.plainStyledLine(2L, ".env", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(lsDotEnv, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("ls .env");

        List<StyledLine> pathNumericFlag =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "tail /opt/work/Android/Sdk/build.log", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "-10", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(pathNumericFlag, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("tail /opt/work/Android/Sdk/build.log -10");

        List<StyledLine> nonHexAfterLongHex =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "zz\"", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(nonHexAfterLongHex, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("grep -qi \"a1b2c3d4e5f60718293a4b5c6d7e8f90 zz\"");

        List<StyledLine> shortWordHexLookalike =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(1L, "echo some prefix word deadbeef", false),
                        TerminalCopyFormatter.plainStyledLine(2L, "12", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(shortWordHexLookalike, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("echo some prefix word deadbeef 12");

        List<StyledLine> snugProseBoxDotEnv =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│   Check the config file inside│", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "│   .env                        │", false));
        Assertions.assertThat(TerminalCopyFormatter.formatLines(snugProseBoxDotEnv, 0, 1, 80, Mode.SINGLE_LINE)).isEqualTo("Check the config file inside .env");

        // Adv R1 regressions: snug boxes (sentence stop, hyphen/underscore prose), negative float
        // args on file paths, pure 20+ digit decimals, sha256:/SHA256-/UUID digests, trailing '/',
        // prerelease version segments, and trailing-space separation.
        String[][] r1SeparateCases = {
            {"│   Please check the config file.│", "│   .env                         │", "Please check the config file. .env"},
            {"│   Please check the config file.│", "│   config.yaml                  │", "Please check the config file. config.yaml"},
            {"│   Please review the follow-up│", "│   config.yaml                │", "Please review the follow-up config.yaml"},
            {"│   Please check the follow-up│", "│   .env                      │", "Please check the follow-up .env"},
            {"│   Please inspect the foo_bar│", "│   .env                      │", "Please inspect the foo_bar .env"},
            {"python3 /opt/work/scripts/plot_wave.py", "-1.5", "python3 /opt/work/scripts/plot_wave.py -1.5"},
            {"sed -n /opt/work/scripts/run.sh", "-1.0", "sed -n /opt/work/scripts/run.sh -1.0"},
            {"diff /opt/work/a/b/c/d/file1.txt", "-1/other", "diff /opt/work/a/b/c/d/file1.txt -1/other"},
            {"echo \"compare 10000000000000000000", "20000000000000000000\"", "echo \"compare 10000000000000000000 20000000000000000000\""},
            {"/opt/work/Android/Sdk/platforms/android ", "-37.2/android.jar", "/opt/work/Android/Sdk/platforms/android -37.2/android.jar"},
        };
        for (String[] c : r1SeparateCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, c[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, c[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Must keep space for: " + c[0] + " + " + c[1]).isEqualTo(c[2]);
        }

        String[][] r1SpliceCases = {
            {"echo \"sha256:0123456789abcdef0123", "4567\"", "echo \"sha256:0123456789abcdef01234567\""},
            {"echo \"SHA256-0123456789abcdef", "96\"", "echo \"SHA256-0123456789abcdef96\""},
            {"echo \"uuid=550e8400-e29b-41d4-a716-4466", "5544\"", "echo \"uuid=550e8400-e29b-41d4-a716-44665544\""},
            {"/opt/work/Android/Sdk/build-tools/37", ".0.0/", "/opt/work/Android/Sdk/build-tools/37.0.0/"},
            {"/opt/work/Android/Sdk/build-tools/37", ".0.0-rc1/lib/", "/opt/work/Android/Sdk/build-tools/37.0.0-rc1/lib/"},
            {"/opt/work/Android/Sdk/build-tools/37", ".0.0-rc1+build.42/lib/", "/opt/work/Android/Sdk/build-tools/37.0.0-rc1+build.42/lib/"},
            {"/opt/work/Android/Sdk/build-tools/37", ".0.0+20261227", "/opt/work/Android/Sdk/build-tools/37.0.0+20261227"},
            {"echo \"uuid=550e8400-e29b-41d4-", "a716-44665544\"", "echo \"uuid=550e8400-e29b-41d4-a716-44665544\""},
            {"echo \"expected digest 01234567", "deadbeef\"", "echo \"expected digest 01234567deadbeef\""},
            {"echo \"expected 0123456789012345", "ab\"", "echo \"expected 0123456789012345ab\""},
        };
        for (String[] c : r1SpliceCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, c[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, c[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Must splice: " + c[0] + " + " + c[1]).isEqualTo(c[2]);
        }

        // #253 regressions: trailing-space explicit delims, capitalized sentence starters after '.',
        // numbered prose & git commit -m in snug boxes, bin/out/so/elf/o extensions, and hyphen-heavy
        // non-digest prefixes (< 8 hex chars).
        String[][] rsi253SeparateCases = {
            {"Please review the follow-up.", "Details follow below", "Please review the follow-up. Details follow below"},
            {"Please review the follow-up. ", "Details follow below", "Please review the follow-up. Details follow below"},
            {"Please complete setup step 1.", "Next verify the tests", "Please complete setup step 1. Next verify the tests"},
            {"Updated release baseline v2.", "Run checks again", "Updated release baseline v2. Run checks again"},
            {"Generated output in file.txt.", "Then inspect logs", "Generated output in file.txt. Then inspect logs"},
            {"/opt/work/projects/chaos-terminal/ ", "scripts/check.py", "/opt/work/projects/chaos-terminal/ scripts/check.py"},
            {"│   1. Check the config-files│", "│   .env                     │", "1. Check the config-files .env"},
            {"│   git commit -m fix config-bug│", "│   .env                        │", "git commit -m fix config-bug .env"},
            {"exec /opt/work/build/app.bin", "-1.5", "exec /opt/work/build/app.bin -1.5"},
            {"launch /opt/work/build/a.out", "-1.0", "launch /opt/work/build/a.out -1.0"},
            {"readelf /opt/work/lib/foo.so", "-1.2", "readelf /opt/work/lib/foo.so -1.2"},
            {"objdump /opt/work/build/core.elf", "-1.0", "objdump /opt/work/build/core.elf -1.0"},
            {"objdump /opt/work/build/main.o", "-1.0", "objdump /opt/work/build/main.o -1.0"},
            {"readelf /opt/work/lib/libfoo.so.6", "-1.2", "readelf /opt/work/lib/libfoo.so.6 -1.2"},
            {"echo \"test uuid=a-----------", "44665544\"", "echo \"test uuid=a----------- 44665544\""},
            {"See /opt/work/docs/release. ", "2.0-beta shipped today", "See /opt/work/docs/release. 2.0-beta shipped today"},
            {"Open /tmp/app. ", "1.2/notes.md", "Open /tmp/app. 1.2/notes.md"},
            {"Updated release baseline v2.", "I ran checks", "Updated release baseline v2. I ran checks"},
            {"Please complete setup step 1.", "CI passed cleanly", "Please complete setup step 1. CI passed cleanly"},
            {"Updated release baseline v2.", "Done.", "Updated release baseline v2. Done."},
            {"│   git -C /repo commit -m fix config-bug│", "│   .env                                 │", "git -C /repo commit -m fix config-bug .env"},
            {"│   git commit -m\"fix config-bug\"│", "│   .env                         │", "git commit -m\"fix config-bug\" .env"},
            {"│   sudo echo updating config-bug│", "│   .env                         │", "sudo echo updating config-bug .env"},
            {"│   sudo -u root echo updating config-bug│", "│   .env                                 │", "sudo -u root echo updating config-bug .env"},
            {"│   sudo --user root echo updating config-bug│", "│   .env                                     │", "sudo --user root echo updating config-bug .env"},
            {"│   sudo -nu root echo updating config-bug│", "│   .env                                  │", "sudo -nu root echo updating config-bug .env"},
            {"│   sudo -uroot echo updating config-bug│", "│   .env                                │", "sudo -uroot echo updating config-bug .env"},
            {"│   env -iu FOO echo updating config-bug│", "│   .env                                │", "env -iu FOO echo updating config-bug .env"},
            {"│   env -uFOO echo updating config-bug│", "│   .env                              │", "env -uFOO echo updating config-bug .env"},
            {"│   env -u FOO echo updating config-bug│", "│   .env                               │", "env -u FOO echo updating config-bug .env"},
            {"│   _FOO=bar echo updating config-bug│", "│   .env                             │", "_FOO=bar echo updating config-bug .env"},
            {"│   sudo -u root _FOO=bar git commit -m fix config-bug│", "│   .env                                              │", "sudo -u root _FOO=bar git commit -m fix config-bug .env"},
            {"│   env -u FOO -- _BAR=baz printf hello config-bug│", "│   .env                                          │", "env -u FOO -- _BAR=baz printf hello config-bug .env"},
            {"│   sudo -u│", "│   .env   │", "sudo -u .env"},
            {"│   sudo -p \"Enter password: \" git commit -m fix config-bug│", "│   .env                                                     │", "sudo -p \"Enter password: \" git commit -m fix config-bug .env"},
            {"│   env -P /usr/local/bin git commit -m fix config-bug│", "│   .env                                              │", "env -P /usr/local/bin git commit -m fix config-bug .env"},
            {"│   env -P \"/opt/my bin\" FOO=\"bar baz\" echo updating config-bug│", "│   .env                                                       │", "env -P \"/opt/my bin\" FOO=\"bar baz\" echo updating config-bug .env"},
            {"│   git -C \"/my repo dir\" commit -m fix config-bug│", "│   .env                                          │", "git -C \"/my repo dir\" commit -m fix config-bug .env"},
            {"echo \"sha256---------", "deadbeef\"", "echo \"sha256--------- deadbeef\""},
        };
        for (String[] c : rsi253SeparateCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, c[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, c[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE)).as("%s", "Must keep space for #253: " + c[0] + " + " + c[1]).isEqualTo(c[2]);
        }
        // Positive #253 Adv R1 regressions: trailing-space pure version path wrap & CamelCase class after package dot.
        Assertions.assertThat(TerminalCopyFormatter.formatLines(
                        List.of(
                                TerminalCopyFormatter.plainStyledLine(
                                        1L, "/opt/work/Android/Sdk/build-tools/37. ", false),
                                TerminalCopyFormatter.plainStyledLine(2L, "0.0", false)),
                        0,
                        1,
                        80,
                        Mode.SINGLE_LINE)).isEqualTo("/opt/work/Android/Sdk/build-tools/37.0.0");
        Assertions.assertThat(TerminalCopyFormatter.formatLines(
                        List.of(
                                TerminalCopyFormatter.plainStyledLine(
                                        1L, "Inspect io.shafthq.chaosterm.core.", false),
                                TerminalCopyFormatter.plainStyledLine(
                                        2L, "TerminalCopyFormatter", false)),
                        0,
                        1,
                        80,
                        Mode.SINGLE_LINE)).isEqualTo("Inspect io.shafthq.chaosterm.core.TerminalCopyFormatter");
    }

    @Test
    public void singleLineSplicesWrappedDirectoryPathAndPreservesHeredoc359() {
        // Exact #359 repro: hanging-indented wrapped extensionless directory path + <<'EOF' heredoc.
        String repro =
                "cd /opt/tester/projects/worktrees/pdca-docs-chaos-term\n"
                        + "  inal && git commit -S -m \"docs(ci,llms): split Apple CI workflow\" "
                        + "&& gh pr create -R AutomatestHQ/chaos-terminal --body-file - <<'EOF'\n"
                        + "## Summary\n"
                        + "\n"
                        + "  - It's preserved with leading indent\n"
                        + "EOF\n"
                        + "echo after\n"
                        + "  && echo done\n";
        String expectedRepro =
                "cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && git commit -S -m "
                        + "\"docs(ci,llms): split Apple CI workflow\" "
                        + "&& gh pr create -R AutomatestHQ/chaos-terminal --body-file - <<'EOF'\n"
                        + "## Summary\n"
                        + "\n"
                        + "  - It's preserved with leading indent\n"
                        + "EOF\n"
                        + "echo after && echo done";
        Assertions.assertThat(TerminalCopyFormatter.format(repro, Mode.SINGLE_LINE))
                .isEqualTo(expectedRepro);

        // Uniformly indented extensionless path wrap at margin (non-softWrapped).
        List<StyledLine> uniformWrap =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  cd /opt/tester/projects/worktrees/pdca-docs-chaos-term", false),
                        TerminalCopyFormatter.plainStyledLine(
                                2L, "  inal && git status --short --branch --untracked-files", false));
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(uniformWrap, 0, 1, 56, Mode.SINGLE_LINE))
                .isEqualTo(
                        "cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && git status --short --branch --untracked-files");

        // softWrapped = true inside indented/guttered block with a wider sibling row.
        List<StyledLine> softWrapIndentedWiderSibling =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  cd /opt/tester/projects/worktrees/pdca-docs-chaos-term", true),
                        TerminalCopyFormatter.plainStyledLine(
                                2L,
                                "  inal && git commit -S -m \"very wide sibling row exceeding wrap width easily\"",
                                false));
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                softWrapIndentedWiderSibling, 0, 1, 80, Mode.SINGLE_LINE))
                .isEqualTo(
                        "cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && git commit -S -m \"very wide sibling row exceeding wrap width easily\"");

        List<StyledLine> softWrapGutteredWiderSibling =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "│  cd /opt/tester/projects/worktrees/pdca-docs-chaos-term", true),
                        TerminalCopyFormatter.plainStyledLine(
                                2L,
                                "│  inal && git commit -S -m \"wide sibling row inside left-gutter block\"",
                                false));
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                softWrapGutteredWiderSibling, 0, 1, 80, Mode.SINGLE_LINE))
                .isEqualTo(
                        "cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && git commit -S -m \"wide sibling row inside left-gutter block\"");

        // softWrapped = true with an actual trailing space at the wrap boundary must keep the space.
        List<StyledLine> softWrapTrailingSpace =
                List.of(
                        TerminalCopyFormatter.plainStyledLine(
                                1L, "  cd /opt/tester/projects/worktrees/pdca-docs-chaos-term ", true),
                        TerminalCopyFormatter.plainStyledLine(2L, "  inal && echo ok", false));
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                softWrapTrailingSpace, 0, 1, 80, Mode.SINGLE_LINE))
                .isEqualTo("cd /opt/tester/projects/worktrees/pdca-docs-chaos-term inal && echo ok");

        // Tab-stripped <<-EOF heredoc (spaces before EOF must NOT close it).
        String tabHeredoc =
                "cat <<-EOF\n"
                        + "\tline 1\n"
                        + "  EOF\n"
                        + "\tEOF\n"
                        + "echo next\n"
                        + "  && echo end";
        Assertions.assertThat(TerminalCopyFormatter.format(tabHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("cat <<-EOF\n\tline 1\n  EOF\n\tEOF\necho next && echo end");

        // Unquoted <<EOF heredoc + trailing backslash line preservation inside body + multiple FIFO heredocs.
        String unquotedAndMultiHeredoc =
                "cat <<EOF\n"
                        + "line 1\\\n"
                        + "line 2\n"
                        + "EOF\n"
                        + "diff <(cat <<'FIRST') <(cat <<-'SECOND')\n"
                        + "alpha\n"
                        + "FIRST\n"
                        + "\tbeta\n"
                        + "\tSECOND\n"
                        + "echo done";
        Assertions.assertThat(TerminalCopyFormatter.format(unquotedAndMultiHeredoc, Mode.SINGLE_LINE))
                .isEqualTo(
                        "cat <<EOF\n"
                                + "line 1\\\n"
                                + "line 2\n"
                                + "EOF\n"
                                + "diff <(cat <<'FIRST') <(cat <<-'SECOND')\n"
                                + "alpha\n"
                                + "FIRST\n"
                                + "\tbeta\n"
                                + "\tSECOND\n"
                                + "echo done");

        // Heredoc opener on a backslash-continued line waits until logical command line ends.
        String backslashBeforeHeredoc =
                "gh pr create \\\n"
                        + "  --body-file - <<'EOF' \\\n"
                        + "  --title \"hi\"\n"
                        + "body line\n"
                        + "EOF\n"
                        + "echo done";
        Assertions.assertThat(TerminalCopyFormatter.format(backslashBeforeHeredoc, Mode.SINGLE_LINE))
                .isEqualTo(
                        "gh pr create --body-file - <<'EOF' --title \"hi\"\n"
                                + "body line\n"
                                + "EOF\n"
                                + "echo done");

        // Negative cases: non-wrapped commands/paths must NOT splice without space.
        String[][] separateCases = {
            {"cd /tmp", "echo hi", "cd /tmp echo hi"},
            {"ls /opt/tester/projects", "git status", "ls /opt/tester/projects git status"},
            {"ls /opt/tester/projects/worktrees", "foo", "ls /opt/tester/projects/worktrees foo"},
            {"  cd /opt/tester/projects/worktrees", "  --help", "cd /opt/tester/projects/worktrees --help"},
            {"   /opt/work/projects/chaos-engine", "   worktree prune", "/opt/work/projects/chaos-engine worktree prune"},
            // P1-1 concrete negative repros at terminalCols=80:
            {"mv /opt/work/projects/my-app", "backup", "mv /opt/work/projects/my-app backup"},
            {"ls /opt/tester/projects/my-worktrees", "foo", "ls /opt/tester/projects/my-worktrees foo"},
            {"git -C /opt/work/projects/chaos-engine", "ls-files", "git -C /opt/work/projects/chaos-engine ls-files"},
            {"git -C /opt/work/projects/chaos-engine", "rev-list HEAD", "git -C /opt/work/projects/chaos-engine rev-list HEAD"},
            {"git -C /opt/work/projects/chaos-engine", "show-ref", "git -C /opt/work/projects/chaos-engine show-ref"},
            {"cd /opt/work/projects/worktrees", "uv run pytest", "cd /opt/work/projects/worktrees uv run pytest"},
            {"cd /opt/work/projects/worktrees", "  uv run pytest", "cd /opt/work/projects/worktrees uv run pytest"},
            {"Directory: /opt/work/projects/chaos-terminal", "total 42", "Directory: /opt/work/projects/chaos-terminal total 42"},
            {"cp /opt/work/projects/my-app", "  backup", "cp /opt/work/projects/my-app backup"},
            {"mv /a/b", "c", "mv /a/b c"},
            // R2 P1: compound lines starting with "cd " must NOT splice via hangingPathWrap.
            {"cd /tmp && git -C /opt/work/projects/chaos-engine", "  status", "cd /tmp && git -C /opt/work/projects/chaos-engine status"},
            {"cd /tmp && mv /opt/work/projects/my-app", "  backup", "cd /tmp && mv /opt/work/projects/my-app backup"},
            {"cd /tmp; ls /opt/work/projects/worktrees", "  foo", "cd /tmp; ls /opt/work/projects/worktrees foo"},
        };
        for (String[] c : separateCases) {
            List<StyledLine> rows =
                    List.of(
                            TerminalCopyFormatter.plainStyledLine(1L, c[0], false),
                            TerminalCopyFormatter.plainStyledLine(2L, c[1], false));
            Assertions.assertThat(TerminalCopyFormatter.formatLines(rows, 0, 1, 80, Mode.SINGLE_LINE))
                    .as("%s", "Must keep space for: " + c[0] + " + " + c[1])
                    .isEqualTo(c[2]);
        }
        // Directory label must NOT splice via effectiveWrapCols below minFullWidth.
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "Directory: /opt/work/projects/chaos-terminal", false),
                                        TerminalCopyFormatter.plainStyledLine(2L, "total 42", false)),
                                0,
                                1,
                                48,
                                Mode.SINGLE_LINE))
                .isEqualTo("Directory: /opt/work/projects/chaos-terminal total 42");
        // SMART_MULTILINE non-fusion for non-wrapped extensionless paths.
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "mv /opt/work/projects/my-app", false),
                                        TerminalCopyFormatter.plainStyledLine(2L, "backup", false)),
                                0,
                                1,
                                80,
                                Mode.SMART_MULTILINE))
                .isEqualTo("mv /opt/work/projects/my-app\nbackup");
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "Directory: /opt/work/projects/chaos-terminal", false),
                                        TerminalCopyFormatter.plainStyledLine(2L, "total 42", false)),
                                0,
                                1,
                                80,
                                Mode.SMART_MULTILINE))
                .isEqualTo("Directory: /opt/work/projects/chaos-terminal\ntotal 42");

        // P2-6: 1-char wrapped path tail splices under softWrap / hangingPathWrap.
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "  cd /opt/tester/projects/worktrees/pdca-docs-chaos-termina", true),
                                        TerminalCopyFormatter.plainStyledLine(
                                                2L, "  l && echo ok", false)),
                                0,
                                1,
                                80,
                                Mode.SINGLE_LINE))
                .isEqualTo("cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && echo ok");
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "cd /opt/tester/projects/worktrees/pdca-docs-chaos-termina", false),
                                        TerminalCopyFormatter.plainStyledLine(
                                                2L, "  l && echo ok", false)),
                                0,
                                1,
                                80,
                                Mode.SINGLE_LINE))
                .isEqualTo("cd /opt/tester/projects/worktrees/pdca-docs-chaos-terminal && echo ok");

        // P1-2: backslash-escaped, double-quoted, spaced, and hyphenated/dot heredoc delimiters.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<\\EOF\nbody\nEOF\necho after\n  && echo ok", Mode.SINGLE_LINE))
                .isEqualTo("cat <<\\EOF\nbody\nEOF\necho after && echo ok");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<-\\EOF\n\tbody\n  EOF\n\tEOF\necho after", Mode.SINGLE_LINE))
                .isEqualTo("cat <<-\\EOF\n\tbody\n  EOF\n\tEOF\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<\"EOF\"\nbody\nEOF\necho after", Mode.SINGLE_LINE))
                .isEqualTo("cat <<\"EOF\"\nbody\nEOF\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat << 'EOF'\nbody\nEOF\necho after", Mode.SINGLE_LINE))
                .isEqualTo("cat << 'EOF'\nbody\nEOF\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<'END-OF-FILE'\nbody\nEND-OF-FILE\necho after",
                                Mode.SINGLE_LINE))
                .isEqualTo("cat <<'END-OF-FILE'\nbody\nEND-OF-FILE\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<END-OF-FILE\nbody\nEND-OF-FILE\necho after",
                                Mode.SINGLE_LINE))
                .isEqualTo("cat <<END-OF-FILE\nbody\nEND-OF-FILE\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<END.1\nbody\nEND.1\necho after", Mode.SINGLE_LINE))
                .isEqualTo("cat <<END.1\nbody\nEND.1\necho after");

        // P3-7: <<'EOF'#foo keeps delimiter EOF#foo; backtick ends delimiter.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<'EOF'#foo\nbody\nEOF\nstill body\nEOF#foo\necho after",
                                Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'#foo\nbody\nEOF\nstill body\nEOF#foo\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "echo `cat <<'EOF'`\nbody\nEOF\necho after", Mode.SINGLE_LINE))
                .isEqualTo("echo `cat <<'EOF'`\nbody\nEOF\necho after");

        // P1-3: arithmetic left-shift does NOT trigger heredoc mode.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "echo $((1 << n))\nnext line", Mode.SINGLE_LINE))
                .isEqualTo("echo $((1 << n)) next line");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "((1 << n))\nnext line", Mode.SINGLE_LINE))
                .isEqualTo("((1 << n)) next line");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "echo $(( (1 << n) + 1 )) && cat <<'EOF'\nbody\nEOF\necho after",
                                Mode.SINGLE_LINE))
                .isEqualTo("echo $(( (1 << n) + 1 )) && cat <<'EOF'\nbody\nEOF\necho after");
        // R2 P2: multi-line arithmetic left-shift across backslash continuation + space-free for((.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "echo $((1 \\\n  << n))\necho after", Mode.SINGLE_LINE))
                .isEqualTo("echo $((1 << n)) echo after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "for((i=0; i<(1<<n); i++)); do\n  echo $i\ndone", Mode.SINGLE_LINE))
                .isEqualTo("for((i=0; i<(1<<n); i++)); do echo $i done");

        // P1-4: apostrophe in # comment does NOT poison activeQuote before heredoc.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "echo hi # don't skip\ncat <<'EOF'\nbody\nEOF\necho after",
                                Mode.SINGLE_LINE))
                .isEqualTo("echo hi # don't skip cat <<'EOF'\nbody\nEOF\necho after");
        // P1-4: soft-wrapped or open-quote opener joins before entering heredoc body.
        Assertions.assertThat(
                        TerminalCopyFormatter.formatLines(
                                List.of(
                                        TerminalCopyFormatter.plainStyledLine(
                                                1L, "cat <<'EOF' && echo ", true),
                                        TerminalCopyFormatter.plainStyledLine(2L, "done", false),
                                        TerminalCopyFormatter.plainStyledLine(3L, "body line", false),
                                        TerminalCopyFormatter.plainStyledLine(4L, "EOF", false),
                                        TerminalCopyFormatter.plainStyledLine(5L, "echo after", false)),
                                0,
                                4,
                                80,
                                Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF' && echo done\nbody line\nEOF\necho after");
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "gh pr create --body-file - <<'EOF' --title \"hello\n"
                                        + "world\"\n"
                                        + "body line\n"
                                        + "EOF\n"
                                        + "echo after",
                                Mode.SINGLE_LINE))
                .isEqualTo(
                        "gh pr create --body-file - <<'EOF' --title \"hello world\"\n"
                                + "body line\n"
                                + "EOF\n"
                                + "echo after");

        // P2-5: TUI-boxed heredoc strips opener gutter margin spaces while preserving inner indent.
        String tuiBoxHeredoc =
                "│  cat <<'EOF'   │\n"
                        + "│  body line     │\n"
                        + "│    indented    │\n"
                        + "│  EOF           │\n"
                        + "│  echo after    │\n"
                        + "│    && echo ok  │";
        Assertions.assertThat(TerminalCopyFormatter.format(tuiBoxHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'\nbody line\n  indented\nEOF\necho after && echo ok");
        // R2 P2: indented TUI opener, indented literal EOF, partial-gutter drag, trailing-only gutter.
        String indentedTuiOpener =
                "│  gh pr create \\\n"
                        + "│    --body-file - <<'EOF' │\n"
                        + "│  body line               │\n"
                        + "│    EOF                   │\n"
                        + "│  EOF                     │\n"
                        + "│  echo after              │";
        Assertions.assertThat(TerminalCopyFormatter.format(indentedTuiOpener, Mode.SINGLE_LINE))
                .isEqualTo(
                        "gh pr create --body-file - <<'EOF'\n"
                                + "body line\n"
                                + "  EOF\n"
                                + "EOF\n"
                                + "echo after");
        String partialGutterDrag =
                "│  cat <<'EOF' │\n"
                        + "│  line 1      │\n"
                        + "  line 2\n"
                        + "  EOF";
        Assertions.assertThat(TerminalCopyFormatter.format(partialGutterDrag, Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'\n  line 1\n  line 2\n  EOF");
        String trailingOnlyGutterHeredoc =
                "│  cat <<'EOF' │\n"
                        + "  diagram │\n"
                        + "│  EOF         │";
        Assertions.assertThat(
                        TerminalCopyFormatter.format(trailingOnlyGutterHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'\n  diagram\n  EOF");

        // Unclosed heredoc preserves body newlines cleanly.
        Assertions.assertThat(
                        TerminalCopyFormatter.format(
                                "cat <<'EOF'\nline 1\n\nline 2", Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'\nline 1\n\nline 2");

        // Negative cases: << inside quotes, comments, mismatched quotes, and <<< here-strings must NOT trigger heredoc mode.
        String quotedHeredoc = "echo \"<<'EOF'\"\nnext line\nEOF";
        Assertions.assertThat(TerminalCopyFormatter.format(quotedHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("echo \"<<'EOF'\" next line EOF");
        String singleQuotedHeredoc = "echo '<<EOF'\nnext line\nEOF";
        Assertions.assertThat(TerminalCopyFormatter.format(singleQuotedHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("echo '<<EOF' next line EOF");
        String commentHeredoc = "echo hi # <<EOF\nnext line\nEOF";
        Assertions.assertThat(TerminalCopyFormatter.format(commentHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("echo hi # <<EOF next line EOF");
        String mismatchedHeredoc = "cat <<EOF'\nnext line\nEOF";
        Assertions.assertThat(TerminalCopyFormatter.format(mismatchedHeredoc, Mode.SINGLE_LINE))
                .isEqualTo("cat <<EOF' next line EOF");
        String hereString = "cat <<< \"hello\"\nnext line";
        Assertions.assertThat(TerminalCopyFormatter.format(hereString, Mode.SINGLE_LINE))
                .isEqualTo("cat <<< \"hello\" next line");

        // Leading blank line inside heredoc body is preserved, trailing blank line after EOF is trimmed.
        String leadingAndTrailingBlank = "cat <<'EOF'\n\nfirst\nEOF\n\n";
        Assertions.assertThat(TerminalCopyFormatter.format(leadingAndTrailingBlank, Mode.SINGLE_LINE))
                .isEqualTo("cat <<'EOF'\n\nfirst\nEOF");
    }
}
