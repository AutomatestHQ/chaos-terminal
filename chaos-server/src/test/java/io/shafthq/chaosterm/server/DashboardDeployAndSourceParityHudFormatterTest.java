// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.DashboardDeployAndSourceParityHudFormatter.FormattedFrame;
import io.shafthq.chaosterm.server.DashboardDeployAndSourceParityHudFormatter.HudState;
import io.shafthq.chaosterm.server.DashboardDeployAndSourceParityHudFormatter.SourceStatus;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import org.testng.annotations.Test;

public final class DashboardDeployAndSourceParityHudFormatterTest {

    @Test
    public void formatsDec2026AltScreenParityOkFrameWithinBudget() {
        HudState state = new HudState(
                "EMEA-WEST",
                List.of(0.0, 0.25, 0.5, 0.75, 1.0),
                List.of(
                        new SourceStatus("Bookings", true, 42),
                        new SourceStatus("Calendar", true, 12),
                        new SourceStatus("Rates", false, 99),
                        new SourceStatus("Metrics", true, 7)),
                0.004,
                true,
                true,
                true,
                false,
                true);

        FormattedFrame frame = DashboardDeployAndSourceParityHudFormatter.format(state, 120);
        assertThat(frame.payload())
                .startsWith(DashboardDeployAndSourceParityHudFormatter.ALT_SCREEN_ENTER
                        + DashboardDeployAndSourceParityHudFormatter.DEC_2026_BEGIN)
                .endsWith(DashboardDeployAndSourceParityHudFormatter.DEC_2026_END
                        + DashboardDeployAndSourceParityHudFormatter.ALT_SCREEN_EXIT)
                .contains("CALIBER v2.1 UDB HUD | EMEA-WEST")
                .contains("SRC bookings:42 calendar:12 rates:0 metrics:7")
                .contains("PARITY OK dE=0.004")
                .contains("[IMG:OK] [CACHE:OK] [RLS:OK] [PUB:HOLD]");
        assertThat(frame.byteLength()).isEqualTo(frame.payload().getBytes(StandardCharsets.UTF_8).length);
        assertThat(frame.byteLength())
                .isLessThanOrEqualTo(DashboardDeployAndSourceParityHudFormatter.MAX_FRAME_BYTES);
        assertThat(frame.noDataHonestyMode()).isFalse();
        assertThat(frame.parityOk()).isTrue();
        assertThat(frame.clamped()).isFalse();
        assertThat(DashboardDeployAndSourceParityHudFormatter.maxVisibleLineWidth(frame.payload()))
                .isLessThanOrEqualTo(119);

        String legacyHex = String.format(Locale.ROOT, "#%06x", (0x005 << 12) | 0x596);
        assertThat(frame.payload().toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
    }

    @Test
    public void enforcesNoDataHonestyModeParityDriftAndGateFlags() {
        HudState zeroSources = new HudState(
                "APAC",
                List.of(0.5, 0.9),
                List.of(),
                0.045,
                true,
                false,
                true,
                false,
                false);
        FormattedFrame frame = DashboardDeployAndSourceParityHudFormatter.format(zeroSources, 120);
        assertThat(frame.noDataHonestyMode()).isTrue();
        assertThat(frame.parityOk()).isFalse();
        assertThat(frame.payload())
                .startsWith(DashboardDeployAndSourceParityHudFormatter.DEC_2026_BEGIN)
                .endsWith(DashboardDeployAndSourceParityHudFormatter.DEC_2026_END)
                .doesNotContain(DashboardDeployAndSourceParityHudFormatter.ALT_SCREEN_ENTER)
                .doesNotContain(DashboardDeployAndSourceParityHudFormatter.ALT_SCREEN_EXIT)
                .contains("GEO ________ 0.0% NO DATA")
                .contains("SRC bookings:0 calendar:0 rates:0 metrics:0 | 0.0% NO DATA")
                .contains("PARITY DRIFT dE=0.045")
                .contains("[IMG:OK] [CACHE:FAIL] [RLS:OK] [PUB:HOLD]");

        HudState negDelta = new HudState(
                "US",
                List.of(),
                List.of(new SourceStatus("metrics", false, 5)),
                -0.01,
                false,
                true,
                false,
                true,
                false);
        FormattedFrame negFrame = DashboardDeployAndSourceParityHudFormatter.format(negDelta, 80);
        assertThat(negFrame.noDataHonestyMode()).isTrue();
        assertThat(negFrame.parityOk()).isFalse();
        assertThat(negFrame.payload())
                .contains("PARITY DRIFT dE=-0.010")
                .contains("[IMG:FAIL] [CACHE:OK] [RLS:FAIL] [PUB:LIVE]");

        HudState nanDelta = new HudState(
                "US",
                List.of(),
                List.of(new SourceStatus("metrics", true, 1)),
                Double.NaN,
                true,
                true,
                true,
                true,
                false);
        FormattedFrame nanFrame = DashboardDeployAndSourceParityHudFormatter.format(nanDelta, 80);
        assertThat(nanFrame.parityOk()).isFalse();
        assertThat(nanFrame.payload()).contains("PARITY DRIFT dE=9.999");

        HudState infDelta = new HudState(
                "US",
                List.of(),
                List.of(new SourceStatus("metrics", true, 1)),
                Double.POSITIVE_INFINITY,
                true,
                true,
                true,
                true,
                false);
        assertThat(DashboardDeployAndSourceParityHudFormatter.format(infDelta, 80).parityOk()).isFalse();
    }

    @Test
    public void clampsMobileAndDesktopWidthsAndRejectsInvalidBounds() {
        String longRegion = "REGION-".repeat(20);
        HudState state = new HudState(
                longRegion,
                List.of(0.1, 0.2, 0.3, 0.4, 0.5),
                List.of(new SourceStatus("bookings", true, 100)),
                0.01,
                true,
                true,
                true,
                false,
                true);

        FormattedFrame mobile = DashboardDeployAndSourceParityHudFormatter.format(state, 69);
        assertThat(mobile.clamped()).isTrue();
        assertThat(mobile.maxColsAllowed()).isEqualTo(68);
        assertThat(DashboardDeployAndSourceParityHudFormatter.maxVisibleLineWidth(mobile.payload()))
                .isLessThanOrEqualTo(68);

        FormattedFrame desktop = DashboardDeployAndSourceParityHudFormatter.format(state, 120);
        assertThat(desktop.clamped()).isTrue();
        assertThat(desktop.maxColsAllowed()).isEqualTo(119);
        assertThat(DashboardDeployAndSourceParityHudFormatter.maxVisibleLineWidth(desktop.payload()))
                .isLessThanOrEqualTo(119);

        assertThat(DashboardDeployAndSourceParityHudFormatter.clampToCols("AB\u200DCD", 3))
                .isEqualTo("AB");
        assertThat(DashboardDeployAndSourceParityHudFormatter.clampToCols("AB\u200D", 10))
                .isEqualTo("AB");

        HudState negZero = new HudState(
                "US",
                List.of(0.5),
                List.of(new SourceStatus("metrics", true, 1)),
                -0.0,
                true, true, true, true, false);
        FormattedFrame negZeroFrame = DashboardDeployAndSourceParityHudFormatter.format(negZero, 80);
        assertThat(negZeroFrame.parityOk()).isTrue();
        assertThat(negZeroFrame.payload()).contains("PARITY OK dE=0.000").doesNotContain("-0.000");

        assertThatThrownBy(() -> DashboardDeployAndSourceParityHudFormatter.format(state, 1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DashboardDeployAndSourceParityHudFormatter.format(state, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DashboardDeployAndSourceParityHudFormatter.format(state, -4))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SourceStatus("bookings", true, -1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DashboardDeployAndSourceParityHudFormatter.format(null, 80))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    public void sanitizesControlBidiZeroWidthAndTagSequencesWhilePreservingZwj() {
        String dirty = "SAFE"
                + "\u001B[31mevil\u001B[0m"
                + "\u009B32m"
                + "\u001B]0;title\u001B[31m\u0007"
                + "\u009D52;c;AAAA\u009C"
                + "\u001BP+q\u0007544e\u001B\\"
                + "\u0090dcs\u0007tail\u009C"
                + "\u001B_apc\u001B\\"
                + "\u009Fapc2\u009C"
                + "\u001B^pm\u001B\\"
                + "\u009Epm2\u009C"
                + "\u001BXsos\u001B\\"
                + "\u0098sos2\u009C"
                + "\u202A\u202B\u202C\u202D\u202E"
                + "\u2066\u2067\u2068\u2069"
                + "\u061C\u200E\u200F\u2028\u2029"
                + "\u200B\u200C\uFEFF"
                + "\uDB40\uDC01\uDB40\uDC7F"
                + "RED\u200DJOINED";

        String clean = DashboardDeployAndSourceParityHudFormatter.sanitize(dirty);
        assertThat(clean).isEqualTo("SAFEevilRED\u200DJOINED");
    }
}
