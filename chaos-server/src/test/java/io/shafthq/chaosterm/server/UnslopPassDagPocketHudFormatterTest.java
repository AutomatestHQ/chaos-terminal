// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.UnslopPassDagPocketHudFormatter.DiagnosticSummary;
import io.shafthq.chaosterm.server.UnslopPassDagPocketHudFormatter.HudFrameInput;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.testng.annotations.Test;

public final class UnslopPassDagPocketHudFormatterTest {

    @Test
    public void formatsDagFrameAndSanitizesDiagnostics() {
        String frame = UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                5,
                6.8,
                74.2,
                0.86,
                List.of(
                        new DiagnosticSummary("US02", "card nesting <= 2\nverified", "#10b981"),
                        new DiagnosticSummary(
                                "\u001B[31mUS06",
                                "4-stop \u001B[31m\u001B]52;c;AAA\u0007\u001BP+q544e\u001B\\\u202E\u2028OKLCH clean\u200D",
                                "#06b6d4"))));

        assertThat(frame)
                .contains("> P5_OKLCH_COLOR_GRADIENT [ACTIVE]")
                .contains("* P0_SUBTRACT [DONE]")
                .contains(". P9_MOTION_STAGGER [QUEUED]")
                .contains(UnslopPassDagPocketHudFormatter.ANSI_ACTIVE_BRIGHT)
                .contains(UnslopPassDagPocketHudFormatter.ANSI_DIM)
                .contains("WCAG 6.80 | APCA 74.2 | MID 0.86")
                .contains("US02: card nesting <= 2 verified")
                .contains(UnslopPassDagPocketHudFormatter.ANSI_WARN_AMBER + "US06: 4-stop OKLCH clean")
                .doesNotContain("\u001B[2J", "\u202E", "\u2028", "544e");
        assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(UnslopPassDagPocketHudFormatter.MAX_HUD_BYTES);
    }

    @Test
    public void rejectsLegacyColorEmojiMalformedHexInvalidBoundsAndOversizeFrames() {
        assertThat(UnslopPassDagPocketHudFormatter.PASS_DAG).hasSize(10);
        String legacyHex = String.format(Locale.ROOT, "#%06X", (0x005 << 12) | 0x596);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US06", "bad accent", legacyHex)))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US06", "bad " + legacyHex, "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        String bareLegacy = legacyHex.substring(1);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US06", "bare " + bareLegacy, "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        String splitLegacy = legacyHex.substring(0, 3) + "\u001B[31m" + legacyHex.substring(3);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US06", "bg=" + splitLegacy, "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US06", "bad", "10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US03", "\u2705 check badge", "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US03", "\u2728 shiny badge", "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("\u2728US03", "clean", "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, Arrays.asList((DiagnosticSummary) null))))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(-1, 7.0, 80.0, 0.9, null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(10, 7.0, 80.0, 0.9, null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(0, Double.NaN, 80.0, 0.9, null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(0, 0.9, 80.0, 0.9, null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(0, 7.0, 111.0, 0.9, null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(0, 7.0, 80.0, 1.1, null)))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> UnslopPassDagPocketHudFormatter.formatFrame(new HudFrameInput(
                0, 7.0, 80.0, 0.9, List.of(new DiagnosticSummary("US01", "x".repeat(17_000), "#10b981")))))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
