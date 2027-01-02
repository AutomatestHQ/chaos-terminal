// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class ArticulatoryTelemetryAndFormantHudFrameTest {

    @Test
    public void rendersDec2026SynchronizedTelemetryAndClampsWidth() {
        ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot snap =
                new ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot(
                        0.82, 0.14, 0.41, 80, 0.19, 0.03, 3840);
        String frame = ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(snap, 120);
        assertThat(frame)
                .startsWith(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_BEGIN)
                .endsWith(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_END)
                .contains("CVS60 LA=0.82 LP=0.14 JA=0.41")
                .contains("LEAD=80ms")
                .contains("VRAM=3840MiB");
        assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(ArticulatoryTelemetryAndFormantHudFrame.MAX_HUD_BYTES);

        String narrow = ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(snap, 50);
        String inner = narrow
                .replace(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_BEGIN, "")
                .replace(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_END, "");
        assertThat(inner.length()).isLessThanOrEqualTo(50);

        String clampedFloor = ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(snap, 10);
        String floorInner = clampedFloor
                .replace(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_BEGIN, "")
                .replace(ArticulatoryTelemetryAndFormantHudFrame.DEC2026_END, "");
        assertThat(floorInner.length()).isEqualTo(40);
        assertThat(ArticulatoryTelemetryAndFormantHudFrame.FROZEN_VERSION_CODE).isEqualTo(31);
    }

    @Test
    public void rejectsNullNonFiniteAndNegativeInputs() {
        // assert-justified: assertThatThrownBy verifies IllegalArgumentException for null, non-finite, and negative telemetry inputs
        assertThatThrownBy(() -> ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(null, 120))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(
                new ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot(
                        Double.NaN, 0.14, 0.41, 80, 0.19, 0.03, 3840),
                120))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(
                new ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot(
                        0.82, 0.14, Double.POSITIVE_INFINITY, 80, 0.19, 0.03, 3840),
                120))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(
                new ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot(
                        0.82, 0.14, 0.41, -1, 0.19, 0.03, 3840),
                120))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ArticulatoryTelemetryAndFormantHudFrame.renderHudFrame(
                new ArticulatoryTelemetryAndFormantHudFrame.TelemetrySnapshot(
                        0.82, 0.14, 0.41, 80, 0.19, 0.03, -10),
                120))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
