// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class WebShotScreeningAndDeterminismHudFrameTest {

    @Test
    public void healthySharedGpuFrameFormatsPassLine() {
        WebShotScreeningAndDeterminismHudFrame frame =
                new WebShotScreeningAndDeterminismHudFrame("shared_gpu_workstation", 120, 0, 8192, 6, "#C4162A");
        assertThat(frame.isAccentCompliant()).isTrue();
        assertThat(frame.isHealthy()).isTrue();
        assertThat(frame.formatCompactLine())
                .startsWith("WEBSHOT PASS ")
                .contains("profile=shared_gpu_workstation")
                .contains("frames=120")
                .contains("drift=0")
                .contains("ram_mib=8192")
                .contains("webgl=6");
    }

    @Test
    public void rejectsLegacySapphireAndBlankAccent() {
        String legacy = "#" + "005" + "596";
        WebShotScreeningAndDeterminismHudFrame sapphire =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 60, 0, 2048, 0, legacy);
        assertThat(sapphire.isAccentCompliant()).isFalse();
        assertThat(sapphire.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame blank =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 60, 0, 2048, 0, "   ");
        assertThat(blank.isAccentCompliant()).isFalse();
        assertThat(blank.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame bareHex =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 60, 0, 2048, 0, "C4162A");
        assertThat(bareHex.isAccentCompliant()).isFalse();
        assertThat(bareHex.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame blankProfile =
                new WebShotScreeningAndDeterminismHudFrame("   ", 60, 0, 2048, 0, "#C4162A");
        assertThat(blankProfile.isHealthy()).isFalse();
        assertThat(blankProfile.formatCompactLine()).startsWith("WEBSHOT WARN ");
    }

    @Test
    public void flagsEarlyoomHeadroomWebglOverflowDriftAndNegativeCounts() {
        WebShotScreeningAndDeterminismHudFrame lowRam =
                new WebShotScreeningAndDeterminismHudFrame("shared_gpu_workstation", 60, 0, 2048, 4, "#C4162A");
        assertThat(lowRam.isHealthy()).isFalse();
        assertThat(lowRam.formatCompactLine()).startsWith("WEBSHOT WARN ");

        WebShotScreeningAndDeterminismHudFrame webglOverflow =
                new WebShotScreeningAndDeterminismHudFrame("shared_gpu_workstation", 60, 0, 9000, 12, "#C4162A");
        assertThat(webglOverflow.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame cloudWithWebgl =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 60, 0, 2048, 1, "#C4162A");
        assertThat(cloudWithWebgl.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame drift =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 60, 1, 2048, 0, "#14804A");
        assertThat(drift.isHealthy()).isFalse();

        WebShotScreeningAndDeterminismHudFrame negativeFrames =
                new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", -1, 0, 2048, 0, "#14804A");
        assertThat(negativeFrames.isHealthy()).isFalse();
    }

    @Test
    public void sanitizesAnsiOscDcsBidiSeparatorsAndClampsMultibyteUtf8() {
        String dirtyProfile = "\u001B[31mcloud_vm_cpu\u001B[0m\u001B]52;c;AAA\u0007"
                + "\u001BP+q544e\u001B\\\u001B_apc\u001B\\\u0090dcs\u009C\u202E\u2028\u2029\u061C\r\n";
        WebShotScreeningAndDeterminismHudFrame sanitized =
                new WebShotScreeningAndDeterminismHudFrame(dirtyProfile, 60, 0, 2048, 0, "#C4162A");
        assertThat(sanitized.isHealthy()).isTrue();
        assertThat(sanitized.formatCompactLine())
                .contains("profile=cloud_vm_cpu")
                .doesNotContain("\u001B", "\u0090", "\u202E", "\u2028", "\u2029", "\u061C", "AAA", "544e");

        String hugeProfile = "\u4E2D".repeat(7000) + "\u200D";
        WebShotScreeningAndDeterminismHudFrame huge =
                new WebShotScreeningAndDeterminismHudFrame(hugeProfile, 60, 0, 2048, 0, "#C4162A");
        String bounded = huge.formatCompactLine();
        assertThat(bounded.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(WebShotScreeningAndDeterminismHudFrame.MAX_HUD_BYTES);
        assertThat(bounded.endsWith("\u200D")).isFalse();
        assertThat(bounded).doesNotContain("\uFFFD");

        assertThatThrownBy(() -> new WebShotScreeningAndDeterminismHudFrame(null, 1, 0, 8192, 0, "#C4162A"))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new WebShotScreeningAndDeterminismHudFrame("cloud_vm_cpu", 1, 0, 8192, 0, null))
                .isInstanceOf(NullPointerException.class);
    }
}
