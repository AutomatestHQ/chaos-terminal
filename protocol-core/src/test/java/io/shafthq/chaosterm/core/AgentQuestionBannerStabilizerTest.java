package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

public final class AgentQuestionBannerStabilizerTest {

    @Test
    public void appearDebounceVanishHysteresisAndDismissTombstone() {
        AgentQuestionBannerStabilizer stab = new AgentQuestionBannerStabilizer();
        Assert.assertFalse(stab.onPrompt("Allow once?", 1_000L));
        Assert.assertFalse(stab.visible());
        Assert.assertTrue(
                stab.onPrompt("Allow once?", 1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS));
        Assert.assertTrue(stab.visible());
        Assert.assertTrue(stab.onAbsent(1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS + 100L));
        Assert.assertTrue(stab.visible());
        Assert.assertFalse(
                stab.onAbsent(
                        1_000L
                                + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS
                                + AgentQuestionBannerStabilizer.VANISH_HYSTERESIS_MS));
        Assert.assertFalse(stab.visible());

        Assert.assertFalse(stab.onPrompt("Allow once?", 4_000L));
        Assert.assertTrue(
                stab.onPrompt("Allow once?", 4_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS));
        stab.dismiss("Allow once?", 5_000L);
        Assert.assertFalse(stab.visible());
        Assert.assertFalse(stab.onPrompt("Allow once?", 5_100L));
        Assert.assertFalse(
                stab.onPrompt(
                        "Allow once?",
                        5_000L + AgentQuestionBannerStabilizer.POST_APPROVAL_REDRAW_GRACE_MS - 1L));
        Assert.assertEquals(AgentQuestionBannerStabilizer.fingerprint("Allow once?").length(), 64);
        Assert.assertEquals(AgentQuestionBannerStabilizer.fingerprint("  "), "");
    }
}
