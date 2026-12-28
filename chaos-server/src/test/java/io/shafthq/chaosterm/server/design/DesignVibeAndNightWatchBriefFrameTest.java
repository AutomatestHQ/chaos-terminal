package io.shafthq.chaosterm.server.design;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class DesignVibeAndNightWatchBriefFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "00" + "5596";

    @Test
    public void binaryRoundTripPreservesAllFieldsUnder4KibCap() {
        var frame = new DesignVibeAndNightWatchBriefFrame(
                "nw-vibe-20261226",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.VIBE_TEST_RUNNER,
                2,
                0,
                3,
                1,
                1680,
                965,
                0,
                0,
                0,
                1798300000000L,
                List.of("REM-INV2-01", "REM-KEBAB-02"));
        byte[] wire = frame.encode();
        Assertions.assertThat(wire.length <= DesignVibeAndNightWatchBriefFrame.MAX_WIRE_BYTES).isTrue();
        var decoded = DesignVibeAndNightWatchBriefFrame.decode(wire);
        Assertions.assertThat(decoded.runId()).isEqualTo("nw-vibe-20261226");
        Assertions.assertThat(decoded.openRemedyIds()).isEqualTo(List.of("REM-INV2-01", "REM-KEBAB-02"));
        Assertions.assertThat(decoded.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.ACTIVE_BRIGHT_GREEN);
    }

    @Test
    public void genThreeIntroducedBlockersOrBlankTemplatesEscalateToGarnetAlertRed() {
        var escalated = new DesignVibeAndNightWatchBriefFrame(
                "pr-review-gen3",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.REVIEWER,
                3,
                1,
                4,
                2,
                1700,
                960,
                0,
                0,
                0,
                1798300000000L,
                List.of("REM-DEC29-01"));
        Assertions.assertThat(escalated.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.ALERT_RED);
        Assertions.assertThat(escalated.resolveDrawerBadge().hexColor()).isEqualTo("#C4162A");

        var blank = new DesignVibeAndNightWatchBriefFrame(
                "vibe-blank",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.VIBE_TEST_DEBUGGER,
                1,
                0,
                0,
                0,
                1200,
                990,
                0,
                1,
                0,
                100L,
                List.of());
        Assertions.assertThat(blank.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.ALERT_RED);
    }

    @Test
    public void genOneBlockerAntiSlopOrEscapeHatchMapsToAttentionAmber() {
        var gen1 = new DesignVibeAndNightWatchBriefFrame(
                "pr-review-gen1",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.DESIGNER,
                1,
                1,
                0,
                0,
                1650,
                970,
                0,
                0,
                1,
                1798300000000L,
                List.of("REM-CHK17"));
        Assertions.assertThat(gen1.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.ATTENTION_AMBER);

        var escaped = new DesignVibeAndNightWatchBriefFrame(
                "pr-escape",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.DEAD_CODE,
                1,
                0,
                0,
                0,
                1500,
                980,
                1,
                0,
                0,
                100L,
                List.of());
        Assertions.assertThat(escaped.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.ATTENTION_AMBER);
    }

    @Test
    public void parkedWhenLowTokenRatioWithoutBlockers() {
        var parked = new DesignVibeAndNightWatchBriefFrame(
                "audit-idle",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.COMPONENT_AUDITOR,
                1,
                0,
                2,
                0,
                2100,
                900,
                0,
                0,
                0,
                1798300000000L,
                List.of());
        Assertions.assertThat(parked.resolveDrawerBadge()).isEqualTo(DesignVibeAndNightWatchBriefFrame.DrawerBadge.INACTIVE_DIM_PARKED);
    }

    @Test
    public void zeroPiiHudLineUsesLocaleRootFits160AsciiAndBlocksUnsafeIds() {
        var frame = new DesignVibeAndNightWatchBriefFrame(
                "nw-pm-01",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.PM,
                1,
                0,
                0,
                0,
                1600,
                980,
                0,
                0,
                0,
                100L,
                List.of());
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.GERMANY);
            String hud = frame.formatZeroPiiHudLine();
            Assertions.assertThat(hud.length() <= 160).isTrue();
            Assertions.assertThat(hud.contains("DEC:1.60")).isTrue();
            Assertions.assertThat(hud.contains("TOK:98.0%")).isTrue();
            Assertions.assertThat(hud.contains("BADGE:ACTIVE_BRIGHT_GREEN")).isTrue();
            for (int i = 0; i < hud.length(); i++) {
                Assertions.assertThat(hud.charAt(i) >= 0x20 && hud.charAt(i) <= 0x7E).isTrue();
            }
        } finally {
            Locale.setDefault(previous);
        }

        for (String unsafe : List.of("user@example.com", "run..bad", "", "a".repeat(65))) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new DesignVibeAndNightWatchBriefFrame(
                            unsafe,
                            DesignVibeAndNightWatchBriefFrame.NightWatchRole.PM,
                            1, 0, 0, 0, 1600, 980, 0, 0, 0, 100L, List.of()));
        }
    }

    @Test
    public void decodeRejectsCorruptMagicVersionReservedTrailingAndOversize() {
        var frame = new DesignVibeAndNightWatchBriefFrame(
                "nw-ok",
                DesignVibeAndNightWatchBriefFrame.NightWatchRole.PM,
                1, 0, 0, 0, 1500, 970, 0, 0, 0, 10L, List.of("REM-1"));
        byte[] valid = frame.encode();

        byte[] badMagic = Arrays.copyOf(valid, valid.length);
        badMagic[0] ^= 0x01;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(badMagic));

        byte[] badVersion = Arrays.copyOf(valid, valid.length);
        badVersion[4] = 2;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(badVersion));

        byte[] badReserved = Arrays.copyOf(valid, valid.length);
        badReserved[7] = 1;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(badReserved));

        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(trailing));

        byte[] invalidUtf8 = Arrays.copyOf(valid, valid.length);
        invalidUtf8[50] = (byte) 0xFF;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(invalidUtf8));

        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(new byte[52]));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesignVibeAndNightWatchBriefFrame.decode(new byte[4097]));
    }

    @Test
    public void frozenVersionAndZeroSapphireInvariantsHold() {
        Assertions.assertThat(DesignVibeAndNightWatchBriefFrame.FROZEN_VERSION_NAME).isEqualTo("4.3.5");
        Assertions.assertThat(DesignVibeAndNightWatchBriefFrame.FROZEN_VERSION_CODE).isEqualTo(31);
        for (var badge : DesignVibeAndNightWatchBriefFrame.DrawerBadge.values()) {
            Assertions.assertThat(badge.hexColor().toUpperCase(Locale.ROOT)).isNotEqualTo(FORBIDDEN_SAPPHIRE);
        }
    }
}
