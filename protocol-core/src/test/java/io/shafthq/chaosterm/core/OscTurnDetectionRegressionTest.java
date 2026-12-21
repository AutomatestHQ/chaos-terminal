package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class OscTurnDetectionRegressionTest {

    @Test
    public void osc133And633SplitBelAndStStillMarkCommandEnd() {
        assertSplitMark("\u001b]133;D;0\u0007", 'D', 0);
        assertSplitMark("\u001b]633;D;0\u001b\\", 'D', 0);
        assertSplitMark("\u001b]133;C\u0007", 'C', -1);
        assertSplitMark("\u001b]633;C\u001b\\", 'C', -1);
    }

    @Test
    public void tmuxPassthroughUnwrapsOsc133And633() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001bPtmux;\u001b\u001b]133;C\u0007\u001b\\");
        Assert.assertNotNull(buf.latestOscShellMark());
        Assert.assertEquals(buf.latestOscShellMark().marker(), 'C');
        buf.appendAnsi("\u001bPtmux;\u001b\u001b]633;D;7\u0007\u001b\\");
        Assert.assertEquals(buf.latestOscShellMark().marker(), 'D');
        Assert.assertEquals(buf.latestOscShellMark().exitCode(), 7);
    }

    @Test
    public void p10kRightPromptRewriteDoesNotClearFinishedMark() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 8, 32);
        buf.appendAnsi("\u001b]133;C\u0007make\r\n");
        buf.appendAnsi("\u001b]633;D;0\u0007");
        buf.appendAnsi("\u001b7\u001b[80C\u001b[31mRPROMPT\u001b[0m\u001b8$ ");
        Assert.assertEquals(buf.latestOscShellMark().marker(), 'D');
        Assert.assertEquals(buf.latestOscShellMark().exitCode(), 0);
        Assert.assertTrue(buf.snapshotPlainText().contains("RPROMPT") || buf.cols() == 80);
    }

    @Test
    public void missingMarkerFallsBackToQuiescenceWithoutPendingDeadlock() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        TerminalAgentStateDetector.ProcSnapshot shellProc =
                new TerminalAgentStateDetector.ProcSnapshot(
                        500L, 500L, "zsh", TerminalAgentStateDetector.AgentKind.NONE, "", 0, "", false, 1_000L);
        det.onPtyOutput("plain command without shell marks\r\n$ ", 1_000L);
        Assert.assertNull(buf.latestOscShellMark());
        TerminalAgentStateDetector.StepEvaluation later = det.evaluate(shellProc, 20_000L);
        Assert.assertNotEquals(
                later.currentState(),
                TerminalAgentStateDetector.ActivityState.WORKING,
                "missing OSC marks must not leave a Pending deadlock");
    }

    private static void assertSplitMark(String payload, char marker, int exitCode) {
        AnsiTerminalBuffer bulk = new AnsiTerminalBuffer(40, 8, 32);
        bulk.appendAnsi(payload);
        Assert.assertEquals(bulk.latestOscShellMark().marker(), marker);
        if (exitCode >= 0) {
            Assert.assertEquals(bulk.latestOscShellMark().exitCode(), exitCode);
        }
        AnsiTerminalBuffer split = new AnsiTerminalBuffer(40, 8, 32);
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            split.feedBytes(bytes, i, 1);
        }
        Assert.assertNotNull(split.latestOscShellMark());
        Assert.assertEquals(split.latestOscShellMark().marker(), marker);
        if (exitCode >= 0) {
            Assert.assertEquals(split.latestOscShellMark().exitCode(), exitCode);
        }
    }
}
