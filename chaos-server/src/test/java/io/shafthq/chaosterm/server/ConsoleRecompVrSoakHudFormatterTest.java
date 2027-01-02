// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.ConsoleRecompVrSoakHudFormatter.HudSnapshot;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class ConsoleRecompVrSoakHudFormatterTest {

    @Test
    public void formatsValidHudAndClampsNarrowColumns() {
        String hud = ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY",
                3,
                1,
                "OK",
                "sceSifCallRpc",
                0L,
                3200,
                "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_ACCENT,
                80));
        assertThat(hud)
                .startsWith(ConsoleRecompVrSoakHudFormatter.DEC2026_BEGIN)
                .endsWith(ConsoleRecompVrSoakHudFormatter.DEC2026_END)
                .contains("tabular-nums")
                .contains("3200/4740MiB")
                .contains(ConsoleRecompVrSoakHudFormatter.COLOR_OK);
        assertThat(hud.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(ConsoleRecompVrSoakHudFormatter.MAX_HUD_BYTES);

        String narrow = ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "ANDROID_VD",
                5,
                3,
                "DUAL_OK",
                "very_long_stub_name_for_clamping",
                12L,
                4800,
                "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK,
                10));
        String inner = narrow.substring(
                ConsoleRecompVrSoakHudFormatter.DEC2026_BEGIN.length(),
                narrow.length() - ConsoleRecompVrSoakHudFormatter.DEC2026_END.length());
        for (String line : inner.split("\n")) {
            assertThat(line.length()).isLessThanOrEqualTo(ConsoleRecompVrSoakHudFormatter.MIN_COLUMNS);
        }

        String wideAlert = ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "ANDROID_VD",
                5,
                3,
                "DUAL_OK",
                "stub",
                12L,
                4800,
                "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK,
                80));
        assertThat(wideAlert).contains(ConsoleRecompVrSoakHudFormatter.COLOR_ALERT);
    }

    @Test
    public void rejectsLegacyColorNullAndOutOfRangeValues() {
        String forbidden = String.format(Locale.ROOT, "#%06X", (0x005 << 12) | 0x596);
        assertThat(ConsoleRecompVrSoakHudFormatter.isForbiddenLegacyColor(forbidden)).isTrue();
        assertThat(ConsoleRecompVrSoakHudFormatter.isForbiddenLegacyColor(null)).isFalse();
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 0, 0, "OK", "none", 0L, 1000, "PASS", forbidden, 60)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "INVALID_MODE", 0, 0, "OK", "none", 0L, 1000, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 60)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 6, 0, "OK", "none", 0L, 1000, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 60)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 1, 4, "OK", "none", 0L, 1000, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 60)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 1, 0, "OK", "none", 0L, -1, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 60)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void sanitizesAnsiOscDcsBidiSeparatorsAndSparkleChars() {
        String dirty = "hi\u0007\u001B[31m\u001B]52;c;AAAA\u0007\u001BP+q544e\u001B\\"
                + "\u0090dcs\u009C\u2728world\u2B50\u202E\u2028\u2029\u061C";
        assertThat(ConsoleRecompVrSoakHudFormatter.sanitizeText(dirty)).isEqualTo("hiworld");

        // Surrogate pair and trailing ZWJ at ellipsis boundary are trimmed safely without split surrogates.
        String surrogateStub = "aaaaaaaaaaaaaaa\uD83D\uDE00\u200Dtail";
        String clamped = ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 2, 0, "OK", surrogateStub, 0L, 2000, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 24));
        String inner = clamped.substring(
                ConsoleRecompVrSoakHudFormatter.DEC2026_BEGIN.length(),
                clamped.length() - ConsoleRecompVrSoakHudFormatter.DEC2026_END.length());
        for (String line : inner.split("\n")) {
            assertThat(line.length()).isLessThanOrEqualTo(24);
            assertThat(line).doesNotContain("\uFFFD");
            assertThat(line.endsWith("\u200D...")).isFalse();
            for (int i = 0; i < line.length(); i++) {
                if (Character.isHighSurrogate(line.charAt(i))) {
                    assertThat(i + 1).isLessThan(line.length());
                    assertThat(Character.isLowSurrogate(line.charAt(i + 1))).isTrue();
                }
            }
        }
        assertThat(clamped.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(ConsoleRecompVrSoakHudFormatter.MAX_HUD_BYTES);

        String zwjAtCut = "aaaaaaaaaaaaaaa\u200Dtail";
        String zwjClamped = ConsoleRecompVrSoakHudFormatter.formatHud(new HudSnapshot(
                "HOST_RELAY", 2, 0, "OK", zwjAtCut, 0L, 2000, "PASS",
                ConsoleRecompVrSoakHudFormatter.COLOR_OK, 24));
        assertThat(zwjClamped).doesNotContain("\u200D...");
    }
}
