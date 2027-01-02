// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class SkillEvaluatorPocketHudFrameTest {

    @Test
    public void rendersHealthyDegradedAndDroppedStripsWithoutLegacyBlue() {
        String healthy = SkillEvaluatorPocketHudFrame.renderStrip(
                94.5, "A", 15, 0, 0, 0.12, 0.80, 1.25, 120);
        assertThat(healthy)
                .contains("SKE 94.5(A)")
                .contains("15/15 LOAD")
                .contains("OVLP:OK")
                .contains("CI[0.80,1.25]")
                .contains(SkillEvaluatorPocketHudFrame.NEON_HEX);

        String degraded = SkillEvaluatorPocketHudFrame.renderStrip(
                81.0, "B", 14, 1, 0, 0.10, 0.40, 0.90, 120);
        assertThat(degraded)
                .contains("!DEGRADED:1")
                .contains(SkillEvaluatorPocketHudFrame.EMERALD_HEX);

        String dropped = SkillEvaluatorPocketHudFrame.renderStrip(
                55.2, "D", 13, 1, 1, 0.25, -0.10, 0.30, 120);
        assertThat(dropped)
                .contains("!DROPPED:1")
                .contains("!OVLP")
                .contains(SkillEvaluatorPocketHudFrame.ALERT_HEX);

        String zeroLoaded = SkillEvaluatorPocketHudFrame.renderStrip(
                -0.0, "F", 0, 0, 0, 0.0, -0.0, -0.0, 120);
        assertThat(zeroLoaded)
                .contains("SKE 0.0(F)")
                .contains("CI[0.00,0.00]")
                .contains(SkillEvaluatorPocketHudFrame.ALERT_HEX)
                .doesNotContain("-0.0");

        String legacyHex = String.format(Locale.ROOT, "#%06x", (0x005 << 12) | 0x596);
        assertThat(healthy.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
        assertThat(degraded.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
        assertThat(dropped.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
        assertThat(SkillEvaluatorPocketHudFrame.BG_HEX).isEqualTo("#0F172A");
    }

    @Test
    public void clampsColumnsAndAvoidsTrailingSurrogateOrZwj() {
        String clamped = SkillEvaluatorPocketHudFrame.renderStrip(
                88.0, "A+", 15, 0, 0, 0.05, 0.10, 0.50, 32);
        assertThat(clamped.length()).isLessThanOrEqualTo(32);

        String withEmojiAndZwj = SkillEvaluatorPocketHudFrame.renderStrip(
                88.0, "A\uD83D\uDE00\u200D", 15, 0, 0, 0.05, 0.10, 0.50, 16);
        assertThat(withEmojiAndZwj.length()).isLessThanOrEqualTo(16);
        assertThat(withEmojiAndZwj.endsWith("\u200D")).isFalse();
        assertThat(Character.isHighSurrogate(withEmojiAndZwj.charAt(withEmojiAndZwj.length() - 1))).isFalse();

        String minClamped = SkillEvaluatorPocketHudFrame.renderStrip(
                88.0, "A", 15, 0, 0, 0.05, 0.10, 0.50, 4);
        assertThat(minClamped).hasSize(SkillEvaluatorPocketHudFrame.MIN_COLUMNS);
    }

    @Test
    public void wrapAltScreenSanitizesEscapesAndEnforcesByteCap() {
        String dirty = "OK\u001B[?1049l\u001B[2J\u001B]52;c;AAAA\u001B[31m\u0007\u001BP+q\u0007544e\u001B\\"
                + "\u0090dcs\u0007x\u009C\u202E\u2066\u2028\u2029\u061C\u200B\u200C\u200E\u200F\uFEFF\uDB40\uDC01\n\rEND";
        String wrapped = SkillEvaluatorPocketHudFrame.wrapAltScreen(dirty);
        assertThat(wrapped)
                .startsWith(SkillEvaluatorPocketHudFrame.ALT_SCREEN_ON)
                .endsWith(SkillEvaluatorPocketHudFrame.ALT_SCREEN_OFF)
                .contains("OKEND")
                .doesNotContain("AAAA", "544e", "dcs", "\u202E", "\u2066", "\u2028", "\u2029", "\u061C", "\u200B", "\uFEFF", "\n", "\r");
        String inner = wrapped.substring(
                SkillEvaluatorPocketHudFrame.ALT_SCREEN_ON.length(),
                wrapped.length() - SkillEvaluatorPocketHudFrame.ALT_SCREEN_OFF.length());
        assertThat(inner).doesNotContain("\u001B", "\u0090", "\u009C");

        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.wrapAltScreen(null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.wrapAltScreen(
                "x".repeat(SkillEvaluatorPocketHudFrame.MAX_HUD_BYTES)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(SkillEvaluatorPocketHudFrame.wrapAltScreen(
                "x".repeat(SkillEvaluatorPocketHudFrame.MAX_HUD_BYTES
                        - SkillEvaluatorPocketHudFrame.ALT_SCREEN_ON.getBytes(StandardCharsets.UTF_8).length
                        - SkillEvaluatorPocketHudFrame.ALT_SCREEN_OFF.getBytes(StandardCharsets.UTF_8).length))
                .getBytes(StandardCharsets.UTF_8).length)
                .isEqualTo(SkillEvaluatorPocketHudFrame.MAX_HUD_BYTES);
    }

    @Test
    public void rejectsOutOfDomainArguments() {
        // assert-justified: uses AssertJ assertThatThrownBy to verify domain bound rejections
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.resolveStatusColorHex(-1, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.resolveStatusColorHex(0, -1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                Double.NaN, "A", 15, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                100.1, "A", 15, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                -0.1, "A", 15, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, null, 15, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "\u001B[31m\u202E  ", 15, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 16, 0, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, -1, 0, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, 0, 16, 0.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, 0, 0, 1.1, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, 0, 0, Double.POSITIVE_INFINITY, 0.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, 0, 0, 0.1, 2.0, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillEvaluatorPocketHudFrame.renderStrip(
                50.0, "A", 15, 0, 0, 0.1, Double.NaN, 1.0, 80))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
