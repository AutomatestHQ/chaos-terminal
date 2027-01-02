// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class SkillHygieneAndHookPostureHudFrameTest {

    @Test
    public void rendersHealthyAndUnhealthyFramesWithoutLegacyHexOrEscapes() {
        String healthy = SkillHygieneAndHookPostureHudFrame.render(67, 100, 15, 15, true, true);
        assertThat(healthy).isEqualTo("[#4ADE32] SLOTS:67/100 LOAD:15/15 GROK:ISOLATED");
        assertThat(healthy).doesNotContain("\u001B", "\u009B", "?1049h");
        assertThat(healthy.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(Math.min(
                        SkillHygieneAndHookPostureHudFrame.MAX_HUD_BYTES,
                        SkillHygieneAndHookPostureHudFrame.MAX_MTLS_FRAME_BYTES));

        String unhealthy = SkillHygieneAndHookPostureHudFrame.render(100, 100, 14, 15, false, false);
        assertThat(unhealthy).isEqualTo("[#C4162A] SLOTS:100/100 LOAD:14/15 GROK:!COINSTALL_DUP");

        String legacyHex = String.format(Locale.ROOT, "#%06x", (0x005 << 12) | 0x596);
        assertThat(healthy.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
        assertThat(unhealthy.toLowerCase(Locale.ROOT)).doesNotContain(legacyHex);
    }

    @Test
    public void handlesPartialIsolationAndSlotThreshold() {
        String partialWorktree = SkillHygieneAndHookPostureHudFrame.render(67, 100, 15, 15, true, false);
        assertThat(partialWorktree).isEqualTo("[#C4162A] SLOTS:67/100 LOAD:15/15 GROK:!COINSTALL_DUP");

        String partialCompat = SkillHygieneAndHookPostureHudFrame.render(67, 100, 15, 15, false, true);
        assertThat(partialCompat).isEqualTo("[#C4162A] SLOTS:67/100 LOAD:15/15 GROK:!COINSTALL_DUP");

        String atThreshold = SkillHygieneAndHookPostureHudFrame.render(75, 100, 15, 15, true, true);
        assertThat(atThreshold).isEqualTo("[#4ADE32] SLOTS:75/100 LOAD:15/15 GROK:ISOLATED");

        String overThreshold = SkillHygieneAndHookPostureHudFrame.render(76, 100, 15, 15, true, true);
        assertThat(overThreshold).isEqualTo("[#C4162A] SLOTS:76/100 LOAD:15/15 GROK:ISOLATED");

        String missingHost = SkillHygieneAndHookPostureHudFrame.render(10, 100, 14, 15, true, true);
        assertThat(missingHost).isEqualTo("[#C4162A] SLOTS:10/100 LOAD:14/15 GROK:ISOLATED");
    }

    @Test
    public void rejectsInvalidCounterBounds() {
        // assert-justified: verifies IllegalArgumentException via AssertJ assertThatThrownBy for every invalid bound
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(-1, 100, 15, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(0, 0, 15, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(0, -5, 15, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(101, 100, 15, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(10, 100, 0, 0, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(10, 100, 0, -1, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(10, 100, -1, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SkillHygieneAndHookPostureHudFrame.render(10, 100, 16, 15, true, true))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
