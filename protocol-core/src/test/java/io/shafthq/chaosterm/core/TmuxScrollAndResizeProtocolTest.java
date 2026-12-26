package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class TmuxScrollAndResizeProtocolTest {

    @Test
    public void classifiesWheelAndScrollBurstsWithoutBlockingNormalTyping() {
        byte[] sgrBurst =
                "\u001B[<64;29;18M\u001B[<64;29;18M\u001B[<65;29;18M"
                        .getBytes(StandardCharsets.US_ASCII);
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        sgrBurst, 0, sgrBurst.length));

        byte[] x10WheelUp = new byte[] {0x1B, '[', 'M', 0x60, 0x3D, 0x32};
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        x10WheelUp, 0, x10WheelUp.length));

        byte[] arrowAndPageBurst =
                "\u001BOA\u001B[A\u001B[5~\u001B[6~\u0015".getBytes(StandardCharsets.US_ASCII);
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        arrowAndPageBurst, 0, arrowAndPageBurst.length));

        // Left-click SGR button 0, typing WZVVZY, Enter, or 'q' MUST exit tmux copy-mode normally
        byte[] sgrLeftClick = "\u001B[<0;20;10M".getBytes(StandardCharsets.US_ASCII);
        Assert.assertFalse(
                TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        sgrLeftClick, 0, sgrLeftClick.length));
        byte[] promptInput = "WZVVZY\r".getBytes(StandardCharsets.US_ASCII);
        Assert.assertFalse(
                TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        promptInput, 0, promptInput.length));
    }

    @Test
    public void explicitForceRedrawResizeOverridesDesktopViewerGuardWhilePassiveShrinkBlocks() {
        // Passive shrink (58x36 < 120x40) with desktop viewer present -> blocked
        Assert.assertFalse(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, false, 120, 40, 58, 36));
        // Explicit user Sync PTY / prompt input (forceRedraw == true) -> allowed!
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, true, 120, 40, 58, 36));
        // Passive expansion or no desktop viewer -> allowed
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, false, 47, 30, 58, 36));
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        false, false, 120, 40, 58, 36));
    }

    @Test
    public void synthesizesMissingDecAltScreenAndSgrMouseFlagsOnMidSessionTmuxAttach() {
        AnsiTerminalBuffer fresh = new AnsiTerminalBuffer(58, 36, 500);
        Assert.assertFalse(fresh.isInAltScreen());
        Assert.assertEquals(fresh.mouseTrackingMode(), 0);

        byte[] seed =
                TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("1\t1\t1\t1\n", fresh);
        Assert.assertTrue(seed.length > 0);
        fresh.feedBytes(seed);
        Assert.assertTrue(fresh.isInAltScreen());
        Assert.assertEquals(fresh.mouseTrackingMode(), 1002);
        Assert.assertTrue(fresh.sgrMouseEncoding());
        Assert.assertTrue(fresh.applicationCursorKeys());

        // Idempotent once seeded
        Assert.assertEquals(
                TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("1\t1\t1\t1", fresh)
                        .length,
                0);
    }
}
