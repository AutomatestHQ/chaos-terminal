// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.LongHorizonPipelineHudFormatter.HudSnapshot;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class LongHorizonPipelineHudFormatterTest {

    @Test
    public void formatsHealthyAndFailingDrawersWithoutLegacyHex() {
        String ok = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(30.0, 20.5, "g_cas", "s_cas", 3200, 4740, 72.5, 90.0, true, true));
        assertThat(ok)
                .contains("fps=30.00/20.50")
                .contains("sink=g_cas/s_cas")
                .contains("#0F172A")
                .contains("SPDX=PASS(#4ADE32)")
                .contains("SM=PASS(#4ADE32)");
        assertThat(ok.toLowerCase(Locale.ROOT)).doesNotContain("#" + "005" + "596");

        String fail = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(12.0, 8.0, "g", "s", 4800, 4740, 91.0, 90.0, false, false));
        assertThat(fail)
                .contains("SPDX=FAIL(#C4162A)")
                .contains("SM=FAIL(#C4162A)");

        String blankSinks = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(15.0, 10.0, null, "   ", 1000, 4740, 65.0, 90.0, true, true));
        assertThat(blankSinks).contains("sink=none/none");
    }

    @Test
    public void sanitizesAnsiOscDcsBidiClampsMultibyteUtf8AndRejectsInvalidSnapshots() {
        String clean = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(
                        15.0,
                        12.0,
                        "a\u001B[2J\u001B]52;c;AAA\u0007\u001BP+q544e\u001B\\\u202E\u2028\nb",
                        "c\u0090dcs\u009C\u2029\u061C\rd",
                        1200,
                        4740,
                        65.0,
                        90.0,
                        true,
                        true));
        assertThat(clean)
                .contains("sink=ab/cd")
                .doesNotContain("\u001B", "\n", "\r", "\u202E", "\u2028", "\u2029", "\u061C", "AAA", "544e");

        String huge = "\u4E2D".repeat(7000) + "\u200D";
        String bounded = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, huge, "s", 1000, 4740, 60.0, 90.0, true, true));
        assertThat(bounded.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(LongHorizonPipelineHudFormatter.MAX_HUD_BYTES);
        assertThat(bounded.endsWith("\u200D")).isFalse();
        assertThat(bounded).doesNotContain("\uFFFD");

        String base = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, "X", "s", 1000, 4740, 60.0, 90.0, true, true));
        int prefixBytes = base.substring(0, base.indexOf("sink=") + "sink=".length())
                .getBytes(StandardCharsets.UTF_8).length;
        int cjkCount = (LongHorizonPipelineHudFormatter.MAX_HUD_BYTES - prefixBytes - 3) / 3;
        String exactBoundary = "\u4E2D".repeat(cjkCount) + "\u200D" + "\u4E2D";
        String exactBounded = LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, exactBoundary, "s", 1000, 4740, 60.0, 90.0, true, true));
        assertThat(exactBounded.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(LongHorizonPipelineHudFormatter.MAX_HUD_BYTES);
        assertThat(exactBounded.endsWith("\u200D")).isFalse();
        assertThat(exactBounded.endsWith("\u4E2D")).isTrue();

        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(Double.NaN, 10.0, "g", "s", 1000, 4740, 60.0, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, "g", "s", 1000, 4740, Double.POSITIVE_INFINITY, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(-1.0, 10.0, "g", "s", 1000, 4740, 60.0, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, -0.5, "g", "s", 1000, 4740, 60.0, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, "g", "s", -1, 4740, 60.0, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LongHorizonPipelineHudFormatter.formatDrawer(
                new HudSnapshot(10.0, 10.0, "g", "s", 1000, 0, 60.0, 90.0, true, true)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
