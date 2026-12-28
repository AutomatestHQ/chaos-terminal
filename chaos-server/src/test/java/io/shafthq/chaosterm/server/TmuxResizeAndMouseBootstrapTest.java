package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.assertj.core.api.Assertions;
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

        Assertions.assertThat(src.contains("#{mouse_any_flag}")).as("%s", "tmux_raw_bridge.py must query mouse_any_flag").isTrue();
        Assertions.assertThat(src.contains("#{mouse_sgr_flag}")).as("%s", "tmux_raw_bridge.py must query mouse_sgr_flag").isTrue();
        Assertions.assertThat(src.contains("seq_1002h")).as("%s", "tmux_raw_bridge.py must emit ?1002h").isTrue();
        Assertions.assertThat(src.contains("seq_1006h")).as("%s", "tmux_raw_bridge.py must emit ?1006h").isTrue();
        Assertions.assertThat(src.contains("seq_1049h")).as("%s", "tmux_raw_bridge.py must emit ?1049h").isTrue();
        Assertions.assertThat(src.contains("seq_1h")).as("%s", "tmux_raw_bridge.py must emit ?1h").isTrue();
        Assertions.assertThat(src.contains("seq_2004h")).as("%s", "tmux_raw_bridge.py must emit ?2004h").isTrue();
        Assertions.assertThat(src.contains("seq_25l")).as("%s", "tmux_raw_bridge.py must emit ?25l").isTrue();
        Assertions.assertThat(src.contains("_is_non_exiting_copy_mode_scroll_input")).as("%s", "tmux_raw_bridge.py must preserve copy-mode on scroll/nav inputs").isTrue();
        Assertions.assertThat(src.contains("preserve_copy_mode")).as("%s", "prepare_active_pane_for_mobile_input must honor preserve_copy_mode").isTrue();
        Assertions.assertThat(src.contains("\"window-size\", \"latest\"")).as("%s", "tmux_raw_bridge.py must set window-size latest to prevent multi-client shrink clamping").isTrue();
        Assertions.assertThat(src.contains("_SEMVER_BIN_RE")).as("%s", "tmux_raw_bridge.py must match semver binary names for bracketed paste").isTrue();
        Assertions.assertThat(src.contains("_state=[0.0, \"\", False]")
                        && src.contains("(preserve_copy_mode or not prev_preserved)")).as("%s", "prepare_active_pane_for_mobile_input must bypass 120ms cache when transitioning scroll -> typing").isTrue();
        Assertions.assertThat(src.contains("if size_changed:\n                        tw_after, th_after = query_tmux_window_size()")).as("%s", "op == 2 fallback resize-window must only fire when size_changed is True").isTrue();
    }

    @Test
    public void multiClientResizePolicyAllowsForceRedrawAndBlocksPassiveShrink() {
        // Co-attached desktop viewer blocks passive shrink
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, false, 140, 42, 60, 24)).isFalse();
        // Explicit user-initiated forceRedraw ALWAYS wins over co-attached desktop viewer
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, true, 140, 42, 60, 24)).isTrue();
        // Solo mobile viewer is always allowed to resize
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(false, false, 140, 42, 60, 24)).isTrue();
        // Growing dimensions allowed even passively
        Assertions.assertThat(TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(true, false, 80, 24, 120, 36)).isTrue();
    }

    @Test
    public void copyModeScrollInputClassifierPreservesWheelAndNavAndExitsOnTyping() {
        byte[] sgrWheelUp = "\u001B[<64;12;8M".getBytes(StandardCharsets.US_ASCII);
        byte[] sgrWheelDown = "\u001B[<65;12;8M".getBytes(StandardCharsets.US_ASCII);
        byte[] x10WheelUp = new byte[] {0x1B, '[', 'M', 0x60, 0x25, 0x25};
        byte[] pgUp = "\u001B[5~".getBytes(StandardCharsets.US_ASCII);
        byte[] ctrlU = new byte[] {0x15};
        byte[] typing = "ls\r".getBytes(StandardCharsets.US_ASCII);

        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(sgrWheelUp, 0, sgrWheelUp.length)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(sgrWheelDown, 0, sgrWheelDown.length)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(x10WheelUp, 0, x10WheelUp.length)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(pgUp, 0, pgUp.length)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(ctrlU, 0, ctrlU.length)).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isNonExitingCopyModeScrollInput(typing, 0, typing.length)).isFalse();
    }

    @Test
    public void midSessionBootstrapCoversCodexAndClaudeCodeModes() {
        AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(500);
        // Primary-screen inline Codex/Claude TUI with SGR mouse tracking + hidden cursor
        byte[] seed = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi("0\t1\t1\t0\t0\tcodex", shadow);
        String ansi = new String(seed, StandardCharsets.US_ASCII);
        Assertions.assertThat(ansi.contains("\u001B[?1049h")).isFalse();
        Assertions.assertThat(ansi.contains("\u001B[?1002h")).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?1006h")).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?2004h")).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?25l")).isTrue();

        shadow.appendAnsi(ansi);
        Assertions.assertThat(shadow.mouseTrackingMode()).isEqualTo(1002);
        Assertions.assertThat(shadow.sgrMouseEncoding()).isTrue();
        Assertions.assertThat(shadow.bracketedPasteMode()).isTrue();
        Assertions.assertThat(shadow.cursorVisible()).isFalse();
    }
}
