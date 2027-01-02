// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

// assert-justified: replacing deprecated org.testng.Assert with AssertJ Assertions for TestNG 7.13.0 -Werror
public class TerminalTelemetrySparklineAndApprovalHudTest {

    @Test
    public void sparklineUsesEightLevelBlocksAndHandlesEdgeSeries() {
        String s = TerminalTelemetrySparklineAndApprovalHud.renderSparkline(new double[] {0, 5, 10});
        Assertions.assertThat(s).hasSize(3);
        Assertions.assertThat(s.charAt(0)).isEqualTo('\u2581');
        Assertions.assertThat(s.charAt(2)).isEqualTo('\u2588');

        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.renderSparkline(null)).isEmpty();
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.renderSparkline(new double[0])).isEmpty();
        Assertions.assertThat(
                        TerminalTelemetrySparklineAndApprovalHud.renderSparkline(
                                new double[] {Double.NaN, Double.NaN}))
                .isEqualTo("\u2581\u2581");
        Assertions.assertThat(
                        TerminalTelemetrySparklineAndApprovalHud.renderSparkline(new double[] {5.0, 5.0}))
                .isEqualTo("\u2581\u2581");
        Assertions.assertThat(
                        TerminalTelemetrySparklineAndApprovalHud.renderSparkline(
                                new double[] {-Double.MAX_VALUE, 0.0, Double.MAX_VALUE}))
                .isEqualTo("\u2581\u2585\u2588");
        Assertions.assertThat(
                        TerminalTelemetrySparklineAndApprovalHud.renderSparkline(
                                new double[] {0.0, Double.MIN_VALUE}))
                .isEqualTo("\u2581\u2588");
    }

    @Test
    public void gaugeBarBoundsPercentagesAndCapsWidth() {
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.renderGaugeBar(1.5, 4))
                .isEqualTo("[####] 100%");
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.renderGaugeBar(-0.2, 4))
                .isEqualTo("[----] 0%");
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.renderGaugeBar(Double.NaN, 4))
                .isEqualTo("[----] 0%");
        String capped = TerminalTelemetrySparklineAndApprovalHud.renderGaugeBar(0.5, Integer.MAX_VALUE);
        Assertions.assertThat(capped).hasSize(TerminalTelemetrySparklineAndApprovalHud.MAX_COLUMNS + 6);
    }

    @Test
    public void sanitizeStripsAnsiOscDcsBidiSeparatorsAndSparkles() {
        String dirty = "hi\u001B[31mRED\u001B[0m\u009B32m"
                + "\u001B]52;c;bad\u001B[31m\u0007\u001B]0;title\u001B\\\u009D0;x\u009C"
                + "\u001BP1\u0007$r\u001B\\\u001B_a\u001B\\\u001B^p\u001B\\\u001BXs\u001B\\"
                + "\u0090d\u0007x\u009C\u0098s\u009C\u009Ep\u009C\u009Fa\u009C\u001Bc"
                + "\u0000\u0005\u007F\u202E\u2066\u061C\u200E\u200F\u2028\u2029\u200B\u200C\uFEFF\uDB40\uDC01\u2728\u2726\u2727\u2B50\u2705\u274C\u26A0ok";
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.sanitizeUntrusted(dirty))
                .isEqualTo("hiREDok");
    }

    @Test
    public void clampsWidthSafelyAcrossMinMaxSurrogatesAndZwj() {
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.clampLine("abcdefghij", 6))
                .isEqualTo("abcde");
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.clampLine("xyz", 1)).isEqualTo("x");
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.clampLine("xyz", 0)).isEqualTo("x");
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.clampLine("xyz", Integer.MIN_VALUE))
                .isEqualTo("x");
        Assertions.assertThat(
                        TerminalTelemetrySparklineAndApprovalHud.clampLine("A".repeat(400), Integer.MAX_VALUE))
                .hasSize(TerminalTelemetrySparklineAndApprovalHud.MAX_COLUMNS);

        String emoji = "AB\uD83D\uDE00\u200D\uD83D\uDE01";
        String cut = TerminalTelemetrySparklineAndApprovalHud.clampLine(emoji, 6);
        Assertions.assertThat(cut).doesNotEndWith("\u200D").isEqualTo("AB\uD83D\uDE00");
        Assertions.assertThat(Character.isHighSurrogate(cut.charAt(cut.length() - 1))).isFalse();
        Assertions.assertThat(TerminalTelemetrySparklineAndApprovalHud.clampLine("ok\u200D", 20))
                .isEqualTo("ok");
    }

    @Test
    public void frameWrapsAltScreenAndDec2026AndNormalizesPinLocaleRoot() {
        String upperPin = "A".repeat(64);
        String frame = TerminalTelemetrySparklineAndApprovalHud.renderFrame(
                new double[] {1, 2, 3}, 0.5, upperPin, "HUD", 80, false);
        Assertions.assertThat(frame)
                .startsWith(
                        TerminalTelemetrySparklineAndApprovalHud.ALT_SCREEN_ENTER
                                + TerminalTelemetrySparklineAndApprovalHud.SYNC_START)
                .endsWith(
                        TerminalTelemetrySparklineAndApprovalHud.SYNC_END
                                + TerminalTelemetrySparklineAndApprovalHud.ALT_SCREEN_EXIT)
                .contains("LEASE:aaaaaaaa");
        Assertions.assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(TerminalTelemetrySparklineAndApprovalHud.MAX_HUD_BYTES);
    }

    @Test
    public void reducedMotionReturnsStaticSummaryWithoutAnsi() {
        String frame = TerminalTelemetrySparklineAndApprovalHud.renderFrame(
                new double[] {1, 2, 3}, 0.75, "bad", "HUD", 80, true);
        Assertions.assertThat(frame)
                .doesNotContain("\u001B[")
                .contains("75%")
                .contains("LEASE:UNPINNED");
    }
}
