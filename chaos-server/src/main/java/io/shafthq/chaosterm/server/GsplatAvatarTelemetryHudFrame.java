// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Formats a compact single-line 3DGS avatar telemetry HUD frame for
 * shared_gpu_workstation monitoring over mTLS 1.3 with zero escape sequences.
 */
public final class GsplatAvatarTelemetryHudFrame {

    public static final int WORKSTATION_VRAM_CAP_MIB = 491;
    public static final int MAX_A2F_CHANNELS = 52;
    public static final int MAX_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;

    private GsplatAvatarTelemetryHudFrame() {
    }

    public static String render(
            int splatCount,
            double vorErrorDeg,
            int a2fChannels,
            int workstationVramMib,
            int workstationVramCapMib) {
        if (splatCount < 0) {
            throw new IllegalArgumentException("splatCount must be >= 0: " + splatCount);
        }
        if (!Double.isFinite(vorErrorDeg) || vorErrorDeg < 0.0) {
            throw new IllegalArgumentException(
                    "vorErrorDeg must be finite and >= 0: " + vorErrorDeg);
        }
        if (a2fChannels < 0 || a2fChannels > MAX_A2F_CHANNELS) {
            throw new IllegalArgumentException(
                    "a2fChannels must be in [0, " + MAX_A2F_CHANNELS + "]: " + a2fChannels);
        }
        if (workstationVramMib < 0) {
            throw new IllegalArgumentException(
                    "workstationVramMib must be >= 0: " + workstationVramMib);
        }
        if (workstationVramCapMib <= 0) {
            throw new IllegalArgumentException(
                    "workstationVramCapMib must be > 0: " + workstationVramCapMib);
        }

        double normalizedVor = vorErrorDeg == 0.0 ? 0.0 : vorErrorDeg;
        String frame = String.format(
                Locale.ROOT,
                "3DGS:%d VOR:%.3fdeg A2F:%d/52 VRAM:%d/%dM",
                splatCount,
                normalizedVor,
                a2fChannels,
                workstationVramMib,
                workstationVramCapMib);

        if (frame.indexOf('\u001B') >= 0
                || frame.indexOf('\u009B') >= 0
                || frame.contains("?1049h")) {
            throw new IllegalStateException("Rendered HUD frame contains forbidden escape sequence");
        }
        int byteCap = Math.min(MAX_BYTES, MAX_MTLS_FRAME_BYTES);
        if (frame.getBytes(StandardCharsets.UTF_8).length > byteCap) {
            throw new IllegalStateException("Rendered HUD frame exceeds byte cap: " + byteCap);
        }
        return frame;
    }
}
