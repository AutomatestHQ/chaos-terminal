package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import java.util.Collections;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Deterministic regression coverage for opening a brand-new `+ New Terminal` session before and
 * after shell prompt arrival (empty 0-line / 1-line buffer snapshots, hidden-cursor `?25l` 0-line
 * snapshots, freeze timer idle `-1L` return, and {@link TerminalScrollController} pin stability).
 */
public class NewTerminalEmptyBufferAndScrollTest {

    @Test
    public void verifyBrandNewEmptyAndHiddenCursorBuffersNeverThrowOrScheduleZeroDelayFreezeLoop() {
        AnsiTerminalBuffer buffer = new AnsiTerminalBuffer(46, 34, 2_000);
        Assertions.assertThat(buffer.nextPendingFreezeExpiryDelayMs(System.nanoTime())).isEqualTo(-1L);
        Assertions.assertThat(buffer.expirePendingFreezeIfDue(System.nanoTime())).isFalse();

        // Fresh buffer with visible cursor returns 1 cursor row; without cursor returns 0 rows.
        List<StyledLine> initialWithCursor = buffer.snapshotLines(true);
        List<StyledLine> initialNoCursor = buffer.snapshotLines(false);
        Assertions.assertThat(initialWithCursor.size()).isEqualTo(1);
        Assertions.assertThat(initialNoCursor.size()).isEqualTo(0);

        // Shell startup hiding cursor (`CSI ? 25 l`) before prompt text yields 0 display lines.
        buffer.appendAnsi("\u001B[?25l");
        List<StyledLine> hiddenCursorEmpty = buffer.snapshotLines(true);
        Assertions.assertThat(hiddenCursorEmpty.size()).isEqualTo(0);
        Assertions.assertThat(buffer.nextPendingFreezeExpiryDelayMs(System.nanoTime())).isEqualTo(-1L);

        // Anchor capture & resolution on 0-line snapshots must never index out of bounds.
        Assertions.assertThat(TerminalScrollController.captureAnchor(Collections.emptyList(), -1, 0)).isNull();
        Assertions.assertThat(TerminalScrollController.resolveAnchoredIndex(Collections.emptyList(), null)).isEqualTo(0);

        TerminalScrollController ctrl = new TerminalScrollController();
        Assertions.assertThat(ctrl.onTabSelected(false)).isEqualTo(TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.pendingPostReplayPin()).isFalse();
        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(0, true)).isEqualTo(TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);

        // Prompt arrives and re-shows cursor (`CSI ? 25 h`).
        buffer.appendAnsi("\u001B[?25huser@workstation:~$ ");
        List<StyledLine> promptLines = buffer.snapshotLines(true);
        Assertions.assertThat(promptLines.size()).isEqualTo(1);
        Assertions.assertThat(promptLines.get(0).plainText().contains("user@workstation:~$")).isTrue();
        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(1, false)).isEqualTo(TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.onViewportHeightOrFontChanged()).isEqualTo(TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
    }
}
