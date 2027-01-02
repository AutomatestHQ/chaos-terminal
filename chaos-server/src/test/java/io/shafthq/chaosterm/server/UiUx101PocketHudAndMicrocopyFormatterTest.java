// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class UiUx101PocketHudAndMicrocopyFormatterTest {

    @Test
    public void frontLoadsMicrocopyAndSanitizesControlsAndBoundaries() {
        String front = UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(
                "Are you sure you want to reconnect mTLS session shared_gpu_workstation?", 36);
        assertThat(front).startsWith("Reconnect mTLS");
        assertThat(front.length()).isLessThanOrEqualTo(36);

        String dirty = "Please note: \u001B[31m\u001B]52;c;AAAA\u0007\u001BP+q544e\u001B\\"
                + "\u0090dcs\u009C\u2728\u2705\u274C\u26A0\u200B\u200C\uFEFFsync ok\u2B50\u202E\u2028\u2029\u061C";
        assertThat(UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(dirty, 32))
                .isEqualTo("Sync ok");

        String zwjCut = "abcd\uD83D\uDE00\u200Dtail";
        String clamped = UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(zwjCut, 8);
        assertThat(clamped).doesNotContain("\uFFFD").endsWith("...");
        assertThat(clamped.endsWith("\u200D...")).isFalse();
        assertThat(clamped.length()).isLessThanOrEqualTo(8);

        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(null, 16))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy("ok", 7))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void rendersHudStripAndEnforcesDomainBounds() {
        String pass = UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, 4.72, 18, 48);
        assertThat(pass).startsWith("[UX101:PASS 10/10");
        assertThat(pass.length()).isLessThanOrEqualTo(53);
        assertThat(pass.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(UiUx101PocketHudAndMicrocopyFormatter.MAX_HUD_BYTES);

        String warn = UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(60, 9, 1, 4.2, 120, 48);
        assertThat(warn).startsWith("[UX101:WARN 09/10");

        String hugeCols = UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(Integer.MAX_VALUE, 10, 0, 4.5, 5, 48);
        assertThat(hugeCols.length()).isLessThanOrEqualTo(UiUx101PocketHudAndMicrocopyFormatter.MAX_COLUMNS - 1);

        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, 4.72, 18, 36))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(23, 10, 0, 4.72, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(Integer.MIN_VALUE, 10, 0, 4.72, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 11, 0, 4.72, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, -1, 0, 4.72, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, -1, 4.72, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, Double.NaN, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, 0.9, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, 21.1, 18, 48))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UiUx101PocketHudAndMicrocopyFormatter.renderHudStrip(54, 10, 0, 4.72, -1, 48))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
