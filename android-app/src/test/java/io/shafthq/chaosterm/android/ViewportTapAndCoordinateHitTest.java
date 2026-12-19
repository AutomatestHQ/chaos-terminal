package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TuiClickableItemResolver;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.PromptSafetyState;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class ViewportTapAndCoordinateHitTest {

    @Test
    public void resolveTapCoordinatesClampsAcrossPaddingFontSizesAndDensities() {
        // 100 total lines, 24 PTY rows => live viewport starts at adapter index 76 (screenRow 1).
        ViewportMetricsCalculator.TapCoordinates scrollbackTap =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        50, 100, 24, 80, 40f, 0, 10f, 2.0f);
        Assert.assertNotNull(scrollbackTap);
        Assert.assertFalse(scrollbackTap.inLiveViewport());

        // density=2.0 => ROW_HORIZ_PAD_DP(4)*2 = 8px; listPadLeft=12px; cellAdvance=10px
        // tapX=20 => 0px into grid => col 1; tapX=45 => 25px => floor(2.5)+1 = col 3
        ViewportMetricsCalculator.TapCoordinates leftEdge =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        76, 100, 24, 80, 0f, 12, 10f, 2.0f);
        Assert.assertNotNull(leftEdge);
        Assert.assertTrue(leftEdge.inLiveViewport());
        Assert.assertEquals(leftEdge.screenRow1Based(), 1);
        Assert.assertEquals(leftEdge.col1Based(), 1);

        ViewportMetricsCalculator.TapCoordinates midCol =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        99, 100, 24, 80, 45f, 12, 10f, 2.0f);
        Assert.assertEquals(midCol.screenRow1Based(), 24);
        Assert.assertEquals(midCol.col1Based(), 3);

        // Clamp far right tap to ptyCols
        ViewportMetricsCalculator.TapCoordinates farRight =
                ViewportMetricsCalculator.resolveTapCoordinates(
                        99, 100, 24, 80, 5000f, 12, 10f, 3.0f);
        Assert.assertEquals(farRight.col1Based(), 80);

        Assert.assertNull(
                ViewportMetricsCalculator.resolveTapCoordinates(
                        -1, 100, 24, 80, 10f, 0, 10f, 2.0f));
    }

    @Test
    public void singleTapOnlyFiresOnOverflowWhileDoubleTapHandlesAllClickableItems() {
        List<String> lines = List.of(
                "• Bash(git status) (ctrl+o to expand)",
                "  ↑ 10 more",
                "plain terminal output");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 1, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty());
        Assert.assertFalse(
                TuiClickableItemResolver.resolveDoubleTap(
                                lines, 1, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty());
        Assert.assertFalse(
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 2, 5, AgentKind.AGY, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .isEmpty());
        Assert.assertTrue(
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines, 3, 5, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .isEmpty());
        Assert.assertFalse(
                TuiClickableItemResolver.resolveDoubleTap(
                                lines, 3, 5, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .isEmpty());
    }

    @Test
    public void resolvedAgentKindFollowsStickyPrecedenceAndResetsOnRawShellOrExit() {
        TerminalSessionModel model =
                new TerminalSessionModel("r1", "ssh-box", "tmux", "~", "/bin/bash", true, 0, false);
        model.setServerAgentKind("claude");
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.CLAUDE);

        // Specific viewport match overrides server agentKind (e.g. ssh/tmux running agy)
        model.buffer().appendAnsi("auto · Orchestrator · Gemini Neon\r\n");
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.AGY);

        // Clearing server kind while staying on non-shell output retains sticky AGY
        model.setServerAgentKind("");
        model.buffer().resetForReplay(80, 24);
        model.buffer().appendAnsi("streaming output...\r\n");
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.AGY);

        // Raw shell prompt outside alt-screen resets sticky state
        model.buffer().resetForReplay(80, 24);
        model.buffer().appendAnsi("user@host:~$ \r\n");
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.NONE);

        // markExited resets both server and sticky kind
        model.setServerAgentKind("grok");
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.GROK);
        model.markExited(0);
        Assert.assertEquals(model.resolvedAgentKind(), AgentKind.NONE);
    }
}
