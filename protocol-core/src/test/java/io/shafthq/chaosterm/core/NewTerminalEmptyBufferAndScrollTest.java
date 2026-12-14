package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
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
        Assert.assertEquals(buffer.nextPendingFreezeExpiryDelayMs(System.nanoTime()), -1L);
        Assert.assertFalse(buffer.expirePendingFreezeIfDue(System.nanoTime()));

        // Fresh buffer with visible cursor returns 1 cursor row; without cursor returns 0 rows.
        List<StyledLine> initialWithCursor = buffer.snapshotLines(true);
        List<StyledLine> initialNoCursor = buffer.snapshotLines(false);
        Assert.assertEquals(initialWithCursor.size(), 1);
        Assert.assertEquals(initialNoCursor.size(), 0);

        // Shell startup hiding cursor (`CSI ? 25 l`) before prompt text yields 0 display lines.
        buffer.appendAnsi("\u001B[?25l");
        List<StyledLine> hiddenCursorEmpty = buffer.snapshotLines(true);
        Assert.assertEquals(hiddenCursorEmpty.size(), 0);
        Assert.assertEquals(buffer.nextPendingFreezeExpiryDelayMs(System.nanoTime()), -1L);

        // Anchor capture & resolution on 0-line snapshots must never index out of bounds.
        Assert.assertNull(TerminalScrollController.captureAnchor(Collections.emptyList(), -1, 0));
        Assert.assertEquals(
                TerminalScrollController.resolveAnchoredIndex(Collections.emptyList(), null), 0);

        TerminalScrollController ctrl = new TerminalScrollController();
        Assert.assertEquals(
                ctrl.onTabSelected(false), TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertFalse(ctrl.pendingPostReplayPin());
        Assert.assertEquals(
                ctrl.onOutputSnapshotCommitted(0, true),
                TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);

        // Prompt arrives and re-shows cursor (`CSI ? 25 h`).
        buffer.appendAnsi("\u001B[?25huser@workstation:~$ ");
        List<StyledLine> promptLines = buffer.snapshotLines(true);
        Assert.assertEquals(promptLines.size(), 1);
        Assert.assertTrue(promptLines.get(0).plainText().contains("user@workstation:~$"));
        Assert.assertEquals(
                ctrl.onOutputSnapshotCommitted(1, false),
                TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertEquals(
                ctrl.onViewportHeightOrFontChanged(),
                TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
    }
}
