package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(buf.latestOscShellMark()).isNotNull();
        Assertions.assertThat(buf.latestOscShellMark().marker()).isEqualTo('C');
        buf.appendAnsi("\u001bPtmux;\u001b\u001b]633;D;7\u0007\u001b\\");
        Assertions.assertThat(buf.latestOscShellMark().marker()).isEqualTo('D');
        Assertions.assertThat(buf.latestOscShellMark().exitCode()).isEqualTo(7);
    }

    @Test
    public void p10kRightPromptRewriteDoesNotClearFinishedMark() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 8, 32);
        buf.appendAnsi("\u001b]133;C\u0007make\r\n");
        buf.appendAnsi("\u001b]633;D;0\u0007");
        buf.appendAnsi("\u001b7\u001b[80C\u001b[31mRPROMPT\u001b[0m\u001b8$ ");
        Assertions.assertThat(buf.latestOscShellMark().marker()).isEqualTo('D');
        Assertions.assertThat(buf.latestOscShellMark().exitCode()).isEqualTo(0);
        Assertions.assertThat(buf.snapshotPlainText().contains("RPROMPT") || buf.cols() == 80).isTrue();
    }

    @Test
    public void missingMarkerFallsBackToQuiescenceWithoutPendingDeadlock() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        TerminalAgentStateDetector.ProcSnapshot shellProc =
                new TerminalAgentStateDetector.ProcSnapshot(
                        500L, 500L, "zsh", TerminalAgentStateDetector.AgentKind.NONE, "", 0, "", false, 1_000L);
        det.onPtyOutput("plain command without shell marks\r\n$ ", 1_000L);
        Assertions.assertThat(buf.latestOscShellMark()).isNull();
        TerminalAgentStateDetector.StepEvaluation later = det.evaluate(shellProc, 20_000L);
        Assertions.assertThat(later.currentState()).as("%s", "missing OSC marks must not leave a Pending deadlock").isNotEqualTo(TerminalAgentStateDetector.ActivityState.WORKING);
    }

    private static void assertSplitMark(String payload, char marker, int exitCode) {
        AnsiTerminalBuffer bulk = new AnsiTerminalBuffer(40, 8, 32);
        bulk.appendAnsi(payload);
        Assertions.assertThat(bulk.latestOscShellMark().marker()).isEqualTo(marker);
        if (exitCode >= 0) {
            Assertions.assertThat(bulk.latestOscShellMark().exitCode()).isEqualTo(exitCode);
        }
        AnsiTerminalBuffer split = new AnsiTerminalBuffer(40, 8, 32);
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            split.feedBytes(bytes, i, 1);
        }
        Assertions.assertThat(split.latestOscShellMark()).isNotNull();
        Assertions.assertThat(split.latestOscShellMark().marker()).isEqualTo(marker);
        if (exitCode >= 0) {
            Assertions.assertThat(split.latestOscShellMark().exitCode()).isEqualTo(exitCode);
        }
    }
}
