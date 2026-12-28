package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TuiClickableItemResolver;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.PromptSafetyState;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ViewportTapAndCoordinateHitTest {

    @Test
    public void resolveTapCoordinatesClampsAcrossPaddingFontSizesAndDensities() {
        // 100 total lines, 24 PTY rows => live viewport starts at adapter index 76 (screenRow 1).
        ViewportMetricsCalculator.TapCoordinates scrollbackTap =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        50, 100, 24, 80, 40f, 0, 10f, 2.0f);
        Assertions.assertThat(scrollbackTap).isNotNull();
        Assertions.assertThat(scrollbackTap.inLiveViewport()).isFalse();

        // density=2.0 => ROW_HORIZ_PAD_DP(4)*2 = 8px; listPadLeft=12px; cellAdvance=10px
        // tapX=20 => 0px into grid => col 1; tapX=45 => 25px => floor(2.5)+1 = col 3
        ViewportMetricsCalculator.TapCoordinates leftEdge =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        76, 100, 24, 80, 0f, 12, 10f, 2.0f);
        Assertions.assertThat(leftEdge).isNotNull();
        Assertions.assertThat(leftEdge.inLiveViewport()).isTrue();
        Assertions.assertThat(leftEdge.screenRow1Based()).isEqualTo(1);
        Assertions.assertThat(leftEdge.col1Based()).isEqualTo(1);

        ViewportMetricsCalculator.TapCoordinates midCol =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        99, 100, 24, 80, 45f, 12, 10f, 2.0f);
        Assertions.assertThat(midCol.screenRow1Based()).isEqualTo(24);
        Assertions.assertThat(midCol.col1Based()).isEqualTo(3);

        // Clamp far right tap to ptyCols
        ViewportMetricsCalculator.TapCoordinates farRight =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        99, 100, 24, 80, 5000f, 12, 10f, 3.0f);
        Assertions.assertThat(farRight.col1Based()).isEqualTo(80);

        Assertions.assertThat(ViewportMetricsCalculator.resolveTapCoordinates(
                        -1, 100, 24, 80, 10f, 0, 10f, 2.0f)).isNull();

        // When displayLineCount < ptyRows, firstLiveAdapterPos must clamp to 0
        ViewportMetricsCalculator.TapCoordinates shortBuf =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        0, 5, 24, 80, 10f, 0, 10f, 2.0f);
        Assertions.assertThat(shortBuf).isNotNull();
        Assertions.assertThat(shortBuf.inLiveViewport()).isTrue();
        Assertions.assertThat(shortBuf.screenRow1Based()).isEqualTo(1);

        // Non-finite tapX safety (NaN / -Inf -> 1, +Inf -> ptyCols)
        Assertions.assertThat(ViewportMetricsCalculator.resolveTapCoordinates(
                                99, 100, 24, 80, Float.NaN, 0, 10f, 2.0f)
                        .col1Based()).isEqualTo(1);
        Assertions.assertThat(ViewportMetricsCalculator.resolveTapCoordinates(
                                99, 100, 24, 80, Float.NEGATIVE_INFINITY, 0, 10f, 2.0f)
                        .col1Based()).isEqualTo(1);
        Assertions.assertThat(ViewportMetricsCalculator.resolveTapCoordinates(
                                99, 100, 24, 80, Float.POSITIVE_INFINITY, 0, 10f, 2.0f)
                        .col1Based()).isEqualTo(80);
    }

    @Test
    public void singleTapOnlyFiresOnOverflowWhileDoubleTapHandlesAllClickableItems() {
        List<String> lines = List.of(
                "• Bash(git status) (ctrl+o to expand)",
                "  ↑ 10 more",
                "plain terminal output");
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 1, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                lines, 1, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty()).isFalse();
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 2, 5, AgentKind.AGY, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .isEmpty()).isFalse();
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 3, 5, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .isEmpty()).isFalse();
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 3, 5, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("\033[<0;5;3M");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                lines, 3, 5, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .isEmpty()).isFalse();

        // Snapshot mismatch guard
        io.shafthq.chaosterm.core.AnsiTerminalBuffer staleBuf =
                new io.shafthq.chaosterm.core.AnsiTerminalBuffer(80, 4, 16);
        staleBuf.appendAnsi("old line");
        io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine stale =
                staleBuf.snapshotLines().get(0);
        Assertions.assertThat(MainActivity.matchesSnapshotRow(lines, 1, stale)).isFalse();
        io.shafthq.chaosterm.core.AnsiTerminalBuffer freshBuf =
                new io.shafthq.chaosterm.core.AnsiTerminalBuffer(80, 4, 16);
        freshBuf.appendAnsi("  ↑ 10 more");
        io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine fresh =
                freshBuf.snapshotLines().get(0);
        Assertions.assertThat(MainActivity.matchesSnapshotRow(lines, 2, fresh)).isTrue();
        // BLOCKER 4: null tappedLine MUST fail closed
        Assertions.assertThat(MainActivity.matchesSnapshotRow(lines, 1, null)).isFalse();
    }

    @Test
    public void resolvedAgentKindFollowsStickyPrecedenceAndResetsOnRawShellAltScreenOrExit() {
        TerminalSessionModel model =
                new TerminalSessionModel("r1", "ssh-box", "tmux", "~", "/bin/bash", true, 0, false);
        model.setServerAgentKind("claude");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.CLAUDE);

        // Specific viewport match overrides server agentKind (e.g. ssh/tmux running agy)
        model.buffer().appendAnsi("auto · Orchestrator · Agent\r\n");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.AGY);

        // Clearing server kind while staying on non-shell output retains sticky AGY
        model.setServerAgentKind("");
        model.buffer().resetForReplay(80, 24);
        model.buffer().appendAnsi("streaming output...\r\n");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.AGY);

        // Unattributed alt-screen TUI (e.g., vim/htop) resets sticky state to NONE
        model.buffer().appendAnsi("\033[?1049hVIM - editing file.txt\r\n");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.NONE);

        // Exit alt-screen -> set sticky again -> raw shell prompt resets sticky state
        model.buffer().appendAnsi("\033[?1049l");
        model.setServerAgentKind("codex");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.CODEX);
        model.setServerAgentKind("");
        model.buffer().resetForReplay(80, 24);
        model.buffer().appendAnsi("user@host:~$ \r\n");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.NONE);

        // Raw-shell prompt tightening: "Progress: 100%" and "##" must NOT clear sticky kind
        model.setServerAgentKind("claude");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.CLAUDE);
        model.setServerAgentKind("");
        model.buffer().resetForReplay(80, 24);
        model.buffer().appendAnsi("Progress: 100%\r\n");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.CLAUDE);

        // serverAgentKind == OTHER_AGENT clears sticky state
        model.setServerAgentKind("other");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.OTHER_AGENT);

        // markExited resets both server and sticky kind (and running == false returns NONE)
        model.setServerAgentKind("grok");
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.GROK);
        model.markExited(0);
        Assertions.assertThat(model.running()).isFalse();
        Assertions.assertThat(model.resolvedAgentKind()).isEqualTo(AgentKind.NONE);
    }
}
