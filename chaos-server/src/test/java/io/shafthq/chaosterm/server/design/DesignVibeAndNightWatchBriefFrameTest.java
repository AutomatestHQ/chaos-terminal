package io.shafthq.chaosterm.server.design;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.testng.Assert;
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
        Assert.assertTrue(wire.length <= DesignVibeAndNightWatchBriefFrame.MAX_WIRE_BYTES);
        var decoded = DesignVibeAndNightWatchBriefFrame.decode(wire);
        Assert.assertEquals(decoded.runId(), "nw-vibe-20261226");
        Assert.assertEquals(decoded.openRemedyIds(), List.of("REM-INV2-01", "REM-KEBAB-02"));
        Assert.assertEquals(
                decoded.resolveDrawerBadge(),
                DesignVibeAndNightWatchBriefFrame.DrawerBadge.ACTIVE_BRIGHT_GREEN);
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
        Assert.assertEquals(
                escalated.resolveDrawerBadge(),
                DesignVibeAndNightWatchBriefFrame.DrawerBadge.ALERT_RED);
        Assert.assertEquals(escalated.resolveDrawerBadge().hexColor(), "#C4162A");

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
        Assert.assertEquals(blank.resolveDrawerBadge(), DesignVibeAndNightWatchBriefFrame.DrawerBadge.ALERT_RED);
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
        Assert.assertEquals(
                gen1.resolveDrawerBadge(),
                DesignVibeAndNightWatchBriefFrame.DrawerBadge.ATTENTION_AMBER);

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
        Assert.assertEquals(escaped.resolveDrawerBadge(), DesignVibeAndNightWatchBriefFrame.DrawerBadge.ATTENTION_AMBER);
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
        Assert.assertEquals(
                parked.resolveDrawerBadge(),
                DesignVibeAndNightWatchBriefFrame.DrawerBadge.INACTIVE_DIM_PARKED);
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
            Assert.assertTrue(hud.length() <= 160);
            Assert.assertTrue(hud.contains("DEC:1.60"));
            Assert.assertTrue(hud.contains("TOK:98.0%"));
            Assert.assertTrue(hud.contains("BADGE:ACTIVE_BRIGHT_GREEN"));
            for (int i = 0; i < hud.length(); i++) {
                Assert.assertTrue(hud.charAt(i) >= 0x20 && hud.charAt(i) <= 0x7E);
            }
        } finally {
            Locale.setDefault(previous);
        }

        for (String unsafe : List.of("user@example.com", "run..bad", "", "a".repeat(65))) {
            Assert.assertThrows(
                    IllegalArgumentException.class,
                    () -> new DesignVibeAndNightWatchBriefFrame(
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
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(badMagic));

        byte[] badVersion = Arrays.copyOf(valid, valid.length);
        badVersion[4] = 2;
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(badVersion));

        byte[] badReserved = Arrays.copyOf(valid, valid.length);
        badReserved[7] = 1;
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(badReserved));

        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(trailing));

        byte[] invalidUtf8 = Arrays.copyOf(valid, valid.length);
        invalidUtf8[50] = (byte) 0xFF;
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(invalidUtf8));

        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(new byte[52]));
        Assert.assertThrows(IllegalArgumentException.class, () -> DesignVibeAndNightWatchBriefFrame.decode(new byte[4097]));
    }

    @Test
    public void frozenVersionAndZeroSapphireInvariantsHold() {
        Assert.assertEquals(DesignVibeAndNightWatchBriefFrame.FROZEN_VERSION_NAME, "4.3.5");
        Assert.assertEquals(DesignVibeAndNightWatchBriefFrame.FROZEN_VERSION_CODE, 31);
        for (var badge : DesignVibeAndNightWatchBriefFrame.DrawerBadge.values()) {
            Assert.assertNotEquals(badge.hexColor().toUpperCase(Locale.ROOT), FORBIDDEN_SAPPHIRE);
        }
    }
}
