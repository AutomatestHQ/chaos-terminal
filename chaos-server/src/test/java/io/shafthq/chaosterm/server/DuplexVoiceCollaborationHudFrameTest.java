// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class DuplexVoiceCollaborationHudFrameTest {

    @Test
    public void formatsWideAltScreenHudWithCaliberColors() {
        String line = DuplexVoiceCollaborationHudFrame.formatHudLine(
                true,
                120,
                "ACTIVE_DUPLEX",
                false,
                "spk1",
                "job42",
                "running");
        assertThat(line)
                .isEqualTo("[?1049h] ACTIVE_DUPLEX spk=spk1 bg=job42:RUNNING fg=#4ADE32")
                .doesNotContain("\u2014")
                .doesNotContain(DuplexVoiceCollaborationHudFrame.LEGACY_FORBIDDEN_HEX);
        assertThat(line.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(DuplexVoiceCollaborationHudFrame.MAX_HUD_BYTES);
    }

    @Test
    public void flagsStandbyMutedMicWakeTrapAndBargeInStates() {
        assertThat(DuplexVoiceCollaborationHudFrame.isStandbyWakeBlocked("STANDBY_PAUSED", true)).isTrue();
        assertThat(DuplexVoiceCollaborationHudFrame.isStandbyWakeBlocked("STANDBY_PAUSED", false)).isFalse();
        assertThat(DuplexVoiceCollaborationHudFrame.resolveStatusColor("STANDBY_PAUSED", true))
                .isEqualTo(DuplexVoiceCollaborationHudFrame.CALIBER_ALERT_CRIMSON);
        assertThat(DuplexVoiceCollaborationHudFrame.resolveStatusColor("STANDBY_PAUSED", false))
                .isEqualTo(DuplexVoiceCollaborationHudFrame.CALIBER_CYAN_STANDBY);
        assertThat(DuplexVoiceCollaborationHudFrame.resolveStatusColor("BARGE_IN", false))
                .isEqualTo(DuplexVoiceCollaborationHudFrame.CALIBER_ALERT_CRIMSON);
        assertThat(DuplexVoiceCollaborationHudFrame.resolveStatusColor("OTHER", false))
                .isEqualTo(DuplexVoiceCollaborationHudFrame.CALIBER_EMERALD_CORE);

        String trapped = DuplexVoiceCollaborationHudFrame.formatHudLine(
                false, 120, "STANDBY_PAUSED", true, "spk0", "idle", "none");
        assertThat(trapped)
                .contains("#C4162A")
                .contains("!UNMUTE_TO_WAKE");
    }

    @Test
    public void sanitizesAnsiAndBidiBeforeStateResolutionAndClampsNarrowColumns() {
        String dirtyState = "\u001B[31mSTANDBY_PAUSED\u001B]52;c;AAA\u001B[31m\u0007\u001BPfoo\u0007bar\u001B\\\u202E\uDB40\uDC01\u2728";
        assertThat(DuplexVoiceCollaborationHudFrame.isStandbyWakeBlocked(dirtyState, true)).isTrue();
        assertThat(DuplexVoiceCollaborationHudFrame.resolveStatusColor(dirtyState, true))
                .isEqualTo(DuplexVoiceCollaborationHudFrame.CALIBER_ALERT_CRIMSON);

        String sanitized = DuplexVoiceCollaborationHudFrame.formatHudLine(
                true, 120, dirtyState, true, "spk\u27051", "id\u200B1", "ok\u26A0");
        assertThat(sanitized)
                .contains("STANDBY_PAUSED")
                .contains("#C4162A")
                .contains("!UNMUTE_TO_WAKE")
                .doesNotContain("\u001B", "\u202E", "\u2728", "\u2705", "\u200B", "\u26A0", "AAA");

        String zwjBoundary = DuplexVoiceCollaborationHudFrame.formatHudLine(
                true, 26, "A".repeat(11) + "\uD83D\uDE00\u200D\uD83D\uDE80", false, "s", "d", "p");
        assertThat(zwjBoundary)
                .isEqualTo("[?1049h] " + "A".repeat(11) + "\uD83D\uDE00...")
                .doesNotContain("\u200D");
        assertThat(zwjBoundary.length()).isLessThanOrEqualTo(26);

        String surrogateBoundary = DuplexVoiceCollaborationHudFrame.formatHudLine(
                true, 26, "A".repeat(13) + "\uD83D\uDE00", false, "s", "d", "p");
        assertThat(surrogateBoundary)
                .isEqualTo("[?1049h] " + "A".repeat(13) + "...")
                .doesNotContain("\uD83D", "\uDE00");
        assertThat(surrogateBoundary.length()).isLessThanOrEqualTo(26);
    }

    @Test
    public void validatesSingleFrameBargeInLatency() {
        assertThat(DuplexVoiceCollaborationHudFrame.isSingleFrameBargeInValid(-1)).isFalse();
        assertThat(DuplexVoiceCollaborationHudFrame.isSingleFrameBargeInValid(0)).isTrue();
        assertThat(DuplexVoiceCollaborationHudFrame.isSingleFrameBargeInValid(16)).isTrue();
        assertThat(DuplexVoiceCollaborationHudFrame.isSingleFrameBargeInValid(20)).isTrue();
        assertThat(DuplexVoiceCollaborationHudFrame.isSingleFrameBargeInValid(25)).isFalse();
    }
}
