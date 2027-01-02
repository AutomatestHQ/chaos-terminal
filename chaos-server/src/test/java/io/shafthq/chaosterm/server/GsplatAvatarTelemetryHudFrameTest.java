// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class GsplatAvatarTelemetryHudFrameTest {

    @Test
    public void rendersExpectedTelemetryAndOverCapVram() {
        String frame = GsplatAvatarTelemetryHudFrame.render(
                112665, 0.0442, 51, 253, GsplatAvatarTelemetryHudFrame.WORKSTATION_VRAM_CAP_MIB);
        assertThat(frame).isEqualTo("3DGS:112665 VOR:0.044deg A2F:51/52 VRAM:253/491M");
        assertThat(frame).doesNotContain("\u001B", "\u009B", "?1049h");
        assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(Math.min(
                        GsplatAvatarTelemetryHudFrame.MAX_BYTES,
                        GsplatAvatarTelemetryHudFrame.MAX_MTLS_FRAME_BYTES));

        String zeroAndEmpty = GsplatAvatarTelemetryHudFrame.render(0, 0.0, 0, 0, 491);
        assertThat(zeroAndEmpty).isEqualTo("3DGS:0 VOR:0.000deg A2F:0/52 VRAM:0/491M");

        String overCap = GsplatAvatarTelemetryHudFrame.render(1000, 1.25, 52, 600, 491);
        assertThat(overCap).isEqualTo("3DGS:1000 VOR:1.250deg A2F:52/52 VRAM:600/491M");
    }

    @Test
    public void rejectsInvalidTelemetryBounds() {
        // assert-justified: verifies IllegalArgumentException via AssertJ assertThatThrownBy for every invalid bound
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(-1, 0.04, 10, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, -0.001, 10, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, Double.NaN, 10, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, Double.POSITIVE_INFINITY, 10, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, Double.NEGATIVE_INFINITY, 10, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, 0.04, -1, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, 0.04, 53, 100, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, 0.04, 10, -1, 491))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, 0.04, 10, 100, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> GsplatAvatarTelemetryHudFrame.render(100, 0.04, 10, 100, -491))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
