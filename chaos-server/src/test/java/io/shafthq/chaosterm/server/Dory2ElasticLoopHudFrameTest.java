// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class Dory2ElasticLoopHudFrameTest {

    @Test
    public void validatesCaliberPaletteAndRejectsLegacyBlue() {
        assertThat(Dory2ElasticLoopHudFrame.isAllowedCaliberColor("#0F172A")).isTrue();
        assertThat(Dory2ElasticLoopHudFrame.isAllowedCaliberColor("#3C8527")).isTrue();
        assertThat(Dory2ElasticLoopHudFrame.isAllowedCaliberColor("#4ADE32")).isTrue();
        assertThat(Dory2ElasticLoopHudFrame.isAllowedCaliberColor("#C4162A")).isTrue();
        assertThat(Dory2ElasticLoopHudFrame.isAllowedCaliberColor("#" + "005" + "596")).isFalse();
    }

    @Test
    public void rendersHealthyEmeraldAndAlertStripsWithWidthClamping() {
        String ok = Dory2ElasticLoopHudFrame.renderHudStrip(96, 4, "last_loop", 77, 3418, true);
        assertThat(ok)
                .contains("K=4/4(D124)")
                .contains("#4ADE32")
                .contains("Q:OK")
                .doesNotContain("\u001B[");
        assertThat(ok.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(Dory2ElasticLoopHudFrame.MAX_HUD_BYTES);

        String emerald = Dory2ElasticLoopHudFrame.renderHudStrip(96, 2, "last_loop", 50, 3214, true);
        assertThat(emerald).contains("K=2/4(D76)").contains("#3C8527").contains("Q:OK");

        String warn = Dory2ElasticLoopHudFrame.renderHudStrip(36, 4, "per_loop", 50, 5100, false);
        assertThat(warn).hasSize(36).endsWith("...").contains("#C4162A");
    }

    @Test
    public void sanitizesKvModeClampsMultibyteUtf8AndRejectsInvalidArgs() {
        String dirtyMode = "last_loop\u001B[2J\u001B]52;c;AAA\u0007\u001BP+q544e\u001B\\\u202E\u2028\u2029\u061C";
        String clean = Dory2ElasticLoopHudFrame.renderHudStrip(96, 3, dirtyMode, 75, 3400, true);
        assertThat(clean)
                .contains("KV:last_loop")
                .contains("#4ADE32")
                .doesNotContain("\u001B", "\u202E", "\u2028", "\u2029", "\u061C", "AAA", "544e");

        String huge = Dory2ElasticLoopHudFrame.renderHudStrip(20_000, 4, "\u4E2D".repeat(7000) + "\u200D", 77, 3000, true);
        assertThat(huge.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(Dory2ElasticLoopHudFrame.MAX_HUD_BYTES);
        assertThat(huge.endsWith("\u200D")).isFalse();
        assertThat(huge).doesNotContain("\uFFFD");

        assertThatThrownBy(() -> Dory2ElasticLoopHudFrame.renderHudStrip(23, 2, "last_loop", 70, 3000, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Dory2ElasticLoopHudFrame.renderHudStrip(80, 5, "last_loop", 70, 3000, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Dory2ElasticLoopHudFrame.renderHudStrip(80, 2, "last_loop", 70, -1, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Dory2ElasticLoopHudFrame.renderHudStrip(80, 2, null, 70, 3000, true))
                .isInstanceOf(NullPointerException.class);
    }
}
