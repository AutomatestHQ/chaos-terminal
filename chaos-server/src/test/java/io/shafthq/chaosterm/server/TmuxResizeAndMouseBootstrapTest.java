package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Server-side tmux multi-client resize, DEC mode bootstrap, copy-mode scroll preservation, and
 * Codex/Claude Code bracketed-paste regression tests (#274).
 */
public final class TmuxResizeAndMouseBootstrapTest {

    private static final Path TMUX_BRIDGE_PATH =
            Path.of("src/main/resources/bridges/tmux_raw_bridge.py");

    @Test
    public void bridgeSourceSupportsSixDecModesCopyModeScrollPreservationAndWindowSizeLatest()
            throws IOException {
        Path p = Files.exists(TMUX_BRIDGE_PATH)
                ? TMUX_BRIDGE_PATH
                : Path.of("chaos-server/src/main/resources/bridges/tmux_raw_bridge.py");
        String src = Files.readString(p, StandardCharsets.UTF_8);

        Assert.assertTrue(src.contains("#{mouse_any_flag}"), "tmux_raw_bridge.py must query mouse_any_flag");
        Assert.assertTrue(src.contains("#{mouse_sgr_flag}"), "tmux_raw_bridge.py must query mouse_sgr_flag");
        Assert.assertTrue(src.contains("seq_1002h"), "tmux_raw_bridge.py must emit ?1002h");
        Assert.assertTrue(src.contains("seq_1006h"), "tmux_raw_bridge.py must emit ?1006h");
        Assert.assertTrue(src.contains("seq_1049h"), "tmux_raw_bridge.py must emit ?1049h");
        Assert.assertTrue(src.contains("seq_1h"), "tmux_raw_bridge.py must emit ?1h");
        Assert.assertTrue(src.contains("seq_2004h"), "tmux_raw_bridge.py must emit ?2004h");
        Assert.assertTrue(src.contains("seq_25l"), "tmux_raw_bridge.py must emit ?25l");
        Assert.assertTrue(
                src.contains("_is_non_exiting_copy_mode_scroll_input"),
                "tmux_raw_bridge.py must preserve copy-mode on scroll/nav inputs");
        Assert.assertTrue(
                src.contains("preserve_copy_mode"),
                "prepare_active_pane_for_mobile_input must honor preserve_copy_mode");
        Assert.assertTrue(
                src.contains("\"window-size\", \"latest\""),
                "tmux_raw_bridge.py must set window-size latest to prevent multi-client shrink clamping");
        Assert.assertTrue(
                src.contains("_SEMVER_BIN_RE"),
                "tmux_raw_bridge.py must match semver binary names for bracketed paste");
        Assert.assertTrue(
                src.contains("_state=[0.0, \"\", False]")
                        && src.contains("(preserve_copy_mode or not prev_preserved)"),
                "prepare_active_pane_for_mobile_input must bypass 120ms cache when transitioning scroll -> typing");
        Assert.assertTrue(
                src.contains("if size_changed:\n                        tw_after, th_after = query_tmux_window_size()"),
                "op == 2 fallback resize-window must only fire when size_changed is True");
    }

    @Test
    public void multiClientResizePolicyAllowsForceRedrawAndBlocksPassiveShrink() {
        // Co-attached desktop viewer blocks passive shrink
        Assert.assertFalse(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, false, 140, 42, 60, 24));
        // Explicit user-initiated forceRedraw ALWAYS wins over co-attached desktop viewer
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, true, 140, 42, 60, 24));
        // Solo mobile viewer is always allowed to resize
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(false, false, 140, 42, 60, 24));
        // Growing dimensions allowed even passively
        Assert.assertTrue(
                TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, false, 80, 24, 120, 36));
    }

    @Test
    public void copyModeScrollInputClassifierPreservesWheelAndNavAndExitsOnTyping() {
        byte[] sgrWheelUp = "\u001B[<64;12;8M".getBytes(StandardCharsets.US_ASCII);
        byte[] sgrWheelDown = "\u001B[<65;12;8M".getBytes(StandardCharsets.US_ASCII);
        byte[] x10WheelUp = new byte[] {0x1B, '[', 'M', 0x60, 0x25, 0x25};
        byte[] pgUp = "\u001B[5~".getBytes(StandardCharsets.US_ASCII);
        byte[] ctrlU = new byte[] {0x15};
        byte[] typing = "ls\r".getBytes(StandardCharsets.US_ASCII);

        Assert.assertTrue(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(sgrWheelUp, 0, sgrWheelUp.length));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(sgrWheelDown, 0, sgrWheelDown.length));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(x10WheelUp, 0, x10WheelUp.length));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(pgUp, 0, pgUp.length));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(ctrlU, 0, ctrlU.length));
        Assert.assertFalse(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(typing, 0, typing.length));
    }

    @Test
    public void midSessionBootstrapCoversCodexAndClaudeCodeModes() {
        AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(500);
        // Primary-screen inline Codex/Claude TUI with SGR mouse tracking + hidden cursor
        byte[] seed = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("0\t1\t1\t0\t0\tcodex", shadow);
        String ansi = new String(seed, StandardCharsets.US_ASCII);
        Assert.assertFalse(ansi.contains("\u001B[?1049h"));
        Assert.assertTrue(ansi.contains("\u001B[?1002h"));
        Assert.assertTrue(ansi.contains("\u001B[?1006h"));
        Assert.assertTrue(ansi.contains("\u001B[?2004h"));
        Assert.assertTrue(ansi.contains("\u001B[?25l"));

        shadow.appendAnsi(ansi);
        Assert.assertEquals(shadow.mouseTrackingMode(), 1002);
        Assert.assertTrue(shadow.sgrMouseEncoding());
        Assert.assertTrue(shadow.bracketedPasteMode());
        Assert.assertFalse(shadow.cursorVisible());
    }
}
