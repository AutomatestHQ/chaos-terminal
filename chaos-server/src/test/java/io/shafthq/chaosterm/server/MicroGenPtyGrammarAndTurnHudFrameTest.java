// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Locale;
import org.testng.annotations.Test;

public final class MicroGenPtyGrammarAndTurnHudFrameTest {

    @Test
    public void classifiesAllFourTurnStatesAndRejectsNegativeDurations() {
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(1_499L, 9_000L, true, 900L))
                .isEqualTo("GUARD_SIGWINCH");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(1_500L, 100L, true, 600L))
                .isEqualTo("TURN_DONE_BEL");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(1_500L, 6_000L, true, 599L))
                .isEqualTo("TURN_DONE_SETTLE");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(2_000L, 500L, false, 0L))
                .isEqualTo("ACTIVE");

        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(-1L, 0L, false, 0L))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(0L, -1L, false, 0L))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.classifyTurnState(0L, 0L, true, -1L))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void completesCliFlagsAndHandlesNulls() {
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag(null, "--s")).isEmpty();
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("git", null)).isEmpty();
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("git", "--s")).isEqualTo("--stat");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("git", "--st")).isEqualTo("--stat");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("git", "--x")).isEqualTo("--short");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("git", "-s")).isEmpty();
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("pytest", "-")).isEqualTo("-q");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("pytest", "k")).isEmpty();
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.completeCliFlag("ls", "--")).isEmpty();
    }

    @Test
    public void buildsValidEscapedHudJsonMapsColorsAndEnforcesByteCap() {
        String ok = MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("TURN_DONE_BEL", "main");
        assertThat(ok)
                .isEqualTo("{\"versionCode\":31,\"state\":\"TURN_DONE_BEL\",\"color\":\"#4ADE32\",\"session\":\"main\",\"sigwinchFree\":true}");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("TURN_DONE_SETTLE", "s"))
                .contains("\"color\":\"#4ADE32\"");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("GUARD_SIGWINCH", "s"))
                .contains("\"color\":\"#F59E0B\"");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("ERROR", "s"))
                .contains("\"color\":\"#C4162A\"");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("ACTIVE", "s"))
                .contains("\"color\":\"#94A3B8\"");

        String escaped = MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip(
                "ACTIVE", "a\"b\\c\u001B[31m\u001B]0;x\u001B[31m\u0007\u001BP+q\u0007544e\u001B\\\u202E\u2028\u2029\u200B\u200C\uDB40\uDC01\n");
        assertThat(escaped)
                .contains("\"session\":\"a\\\"b\\\\c\"")
                .doesNotContain("\u001B", "544e", "\u202E", "\u2028", "\u2029", "\u200B", "\n");

        String legacyHex = String.format(Locale.ROOT, "#%06x", (0x005 << 12) | 0x596);
        assertThat(ok.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);

        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip(null, "s"))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("ACTIVE", null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("\u001B[31m  ", "s"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip(
                "ACTIVE", "x".repeat(MicroGenPtyGrammarAndTurnHudFrame.MAX_HUD_SNAPSHOT_BYTES)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    public void validatesMtlsFrameBoundaries() {
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.fitsMtlsFrame(
                new byte[MicroGenPtyGrammarAndTurnHudFrame.MAX_MTLS_FRAME_BYTES])).isTrue();
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.fitsMtlsFrame(
                new byte[MicroGenPtyGrammarAndTurnHudFrame.MAX_MTLS_FRAME_BYTES + 1])).isFalse();
        assertThatThrownBy(() -> MicroGenPtyGrammarAndTurnHudFrame.fitsMtlsFrame(null))
                .isInstanceOf(NullPointerException.class);
    }
}
