// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.testng.annotations.Test;

public final class TerminalMicroInteractionHudAndPaletteControllerTest {

    @Test
    public void filtersPaletteSanitizesToastsAndManagesUndoableKill() {
        var ctl = new TerminalMicroInteractionHudAndPaletteController();

        List<String> ranked = ctl.filterCommandPalette("tk", List.of("session-new", "tail-keys", "tmux-kill"));
        assertThat(ranked).containsExactly("tail-keys", "tmux-kill");

        List<String> withNulls = Arrays.asList("session-new", null, "tail-keys");
        assertThat(ctl.filterCommandPalette("", withNulls)).containsExactly("session-new", "tail-keys");
        assertThat(ctl.filterCommandPalette("tk", null)).isEmpty();

        ctl.pushToast("Build passed");
        ctl.pushToast("New reply");
        ctl.pushToast("Export ready");
        ctl.pushToast(" \u001B[31m\u001B]52;c;AAA\u0007\u001BP+q544e\u001B\\\u202Eextra\nline\u2728 ");
        assertThat(ctl.visibleToasts()).hasSize(3);
        assertThat(ctl.visibleToasts().get(0)).isEqualTo("extra line");

        ctl.armUndoableSessionKill("pty-02", 3000);
        assertThat(ctl.advanceKillTimer(2500)).isFalse();
        assertThat(ctl.renderPocketHud(64, 90, false)).contains("|undo=1s|");
        assertThat(ctl.advanceKillTimer(500)).isTrue();
        assertThat(ctl.undoPendingSessionKill()).isFalse();
        assertThat(ctl.renderPocketHud(64, 90, false)).doesNotContain("|undo=");

        ctl.armUndoableSessionKill("pty-02", 3000);
        assertThat(ctl.advanceKillTimer(1500)).isFalse();
        assertThat(ctl.undoPendingSessionKill()).isTrue();
        assertThat(ctl.undoPendingSessionKill()).isFalse();
        assertThat(ctl.advanceKillTimer(2000)).isFalse();

        ctl.armUndoableSessionKill("pty-02", Integer.MAX_VALUE);
        assertThat(ctl.renderPocketHud(64, 90, false)).contains("|undo=2147484s|");
        assertThat(ctl.undoPendingSessionKill()).isTrue();

        ctl.pushToast("ok\u200B\u200C\uFEFF\u2705\u274C\u26A0done");
        assertThat(ctl.visibleToasts().get(0)).isEqualTo("okdone");

        assertThatThrownBy(() -> ctl.armUndoableSessionKill("   ", 3000))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ctl.armUndoableSessionKill("\u001B[31m", 3000))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ctl.armUndoableSessionKill("pty-03", -1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void enforcesDrawerArchiveLongPressAndPocketHudBounds() {
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldArchiveDrawerRow(0.46, false)).isTrue();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldArchiveDrawerRow(-0.45, false)).isTrue();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldArchiveDrawerRow(0.0, true)).isTrue();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldArchiveDrawerRow(0.30, false)).isFalse();
        assertThatThrownBy(() -> TerminalMicroInteractionHudAndPaletteController.shouldArchiveDrawerRow(Double.NaN, false))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(480, 8.0, false)).isTrue();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(479, 2.0, false)).isFalse();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(500, 8.1, false)).isFalse();
        assertThat(TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(0, 99.0, true)).isTrue();
        assertThatThrownBy(() -> TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(-1, 0.0, false))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalMicroInteractionHudAndPaletteController.shouldTriggerLongPress(100, Double.POSITIVE_INFINITY, false))
                .isInstanceOf(IllegalArgumentException.class);

        // "ATH[+100%|cmdK|" (15) + 7 'a' + surrogate pair (2) + ZWJ (1) = 25 = 28 - 3 (exact ZWJ cut boundary).
        var ctl = new TerminalMicroInteractionHudAndPaletteController();
        ctl.pushToast("aaaaaaa\uD83D\uDE00\u200Dtail");
        String hud = ctl.renderPocketHud(28, 100, true);
        assertThat(hud.length()).isLessThanOrEqualTo(28);
        assertThat(hud).isEqualTo("ATH[+100%|cmdK|aaaaaaa\uD83D\uDE00...").doesNotContain("\uFFFD");
        assertThat(hud.endsWith("\u200D...")).isFalse();

        String minHud = ctl.renderPocketHud(Integer.MIN_VALUE, -5, false);
        assertThat(minHud.length()).isLessThanOrEqualTo(TerminalMicroInteractionHudAndPaletteController.MIN_COLUMNS);
        assertThat(minHud).startsWith("ATH[0%|cmdK");

        ctl.pushToast("\u4E2D".repeat(7000));
        String capped = ctl.renderPocketHud(Integer.MAX_VALUE, 120, true);
        assertThat(capped.length()).isLessThanOrEqualTo(TerminalMicroInteractionHudAndPaletteController.MAX_COLUMNS);
        assertThat(capped.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(TerminalMicroInteractionHudAndPaletteController.MAX_HUD_BYTES);
    }
}
