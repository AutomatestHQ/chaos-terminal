package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class TmuxScrollAndResizeProtocolTest {

    @Test
    public void classifiesWheelAndScrollBurstsWithoutBlockingNormalTyping() {
        byte[] sgrBurst =
                "\u001B[<64;29;18M\u001B[<64;29;18M\u001B[<65;29;18M"
                        .getBytes(StandardCharsets.US_ASCII);
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        sgrBurst, 0, sgrBurst.length)).isTrue();

        byte[] x10WheelUp = new byte[] {0x1B, '[', 'M', 0x60, 0x3D, 0x32};
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        x10WheelUp, 0, x10WheelUp.length)).isTrue();

        byte[] arrowAndPageBurst =
                "\u001BOA\u001B[A\u001B[5~\u001B[6~\u0015".getBytes(StandardCharsets.US_ASCII);
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        arrowAndPageBurst, 0, arrowAndPageBurst.length)).isTrue();

        // Left-click SGR button 0, typing WZVVZY, Enter, or 'q' MUST exit tmux copy-mode normally
        byte[] sgrLeftClick = "\u001B[<0;20;10M".getBytes(StandardCharsets.US_ASCII);
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        sgrLeftClick, 0, sgrLeftClick.length)).isFalse();
        byte[] promptInput = "WZVVZY\r".getBytes(StandardCharsets.US_ASCII);
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(
                        promptInput, 0, promptInput.length)).isFalse();
    }

    @Test
    public void explicitForceRedrawResizeOverridesDesktopViewerGuardWhilePassiveShrinkBlocks() {
        // Passive shrink (58x36 < 120x40) with desktop viewer present -> blocked
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, false, 120, 40, 58, 36)).isFalse();
        // Explicit user Sync PTY / prompt input (forceRedraw == true) -> allowed!
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, true, 120, 40, 58, 36)).isTrue();
        // Passive expansion or no desktop viewer -> allowed
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        true, false, 47, 30, 58, 36)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                        false, false, 120, 40, 58, 36)).isTrue();
    }

    @Test
    public void synthesizesMissingDecAltScreenAndSgrMouseFlagsOnMidSessionTmuxAttach() {
        AnsiTerminalBuffer fresh = new AnsiTerminalBuffer(58, 36, 500);
        Assertions.assertThat(fresh.isInAltScreen()).isFalse();
        Assertions.assertThat(fresh.mouseTrackingMode()).isEqualTo(0);

        byte[] seed =
                TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("1\t1\t1\t1\n", fresh);
        Assertions.assertThat(seed.length > 0).isTrue();
        fresh.feedBytes(seed);
        Assertions.assertThat(fresh.isInAltScreen()).isTrue();
        Assertions.assertThat(fresh.mouseTrackingMode()).isEqualTo(1002);
        Assertions.assertThat(fresh.sgrMouseEncoding()).isTrue();
        Assertions.assertThat(fresh.applicationCursorKeys()).isTrue();

        // Idempotent once seeded
        Assertions.assertThat(TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("1\t1\t1\t1", fresh)
                        .length).isEqualTo(0);
    }
}
