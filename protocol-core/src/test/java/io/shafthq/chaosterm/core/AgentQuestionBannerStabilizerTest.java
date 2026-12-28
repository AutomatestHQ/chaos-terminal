package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class AgentQuestionBannerStabilizerTest {

    @Test
    public void appearDebounceVanishHysteresisAndDismissTombstone() {
        AgentQuestionBannerStabilizer stab = new AgentQuestionBannerStabilizer();
        Assertions.assertThat(stab.onPrompt("Allow once?", 1_000L)).isFalse();
        Assertions.assertThat(stab.visible()).isFalse();
        Assertions.assertThat(stab.onPrompt("Allow once?", 1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS)).isTrue();
        Assertions.assertThat(stab.visible()).isTrue();
        Assertions.assertThat(stab.onAbsent(1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS + 100L)).isTrue();
        Assertions.assertThat(stab.visible()).isTrue();
        Assertions.assertThat(stab.onAbsent(
                        1_000L
                                + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS
                                + AgentQuestionBannerStabilizer.VANISH_HYSTERESIS_MS)).isFalse();
        Assertions.assertThat(stab.visible()).isFalse();

        Assertions.assertThat(stab.onPrompt("Allow once?", 4_000L)).isFalse();
        Assertions.assertThat(stab.onPrompt("Allow once?", 4_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS)).isTrue();
        stab.dismiss("Allow once?", 5_000L);
        Assertions.assertThat(stab.visible()).isFalse();
        Assertions.assertThat(stab.onPrompt("Allow once?", 5_100L)).isFalse();
        Assertions.assertThat(stab.onPrompt(
                        "Allow once?",
                        5_000L + AgentQuestionBannerStabilizer.POST_APPROVAL_REDRAW_GRACE_MS - 1L)).isFalse();
        Assertions.assertThat(AgentQuestionBannerStabilizer.fingerprint("Allow once?").length()).isEqualTo(64);
        Assertions.assertThat(AgentQuestionBannerStabilizer.fingerprint("  ")).isEqualTo("");
    }
}
