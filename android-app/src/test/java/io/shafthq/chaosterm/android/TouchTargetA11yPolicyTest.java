package io.shafthq.chaosterm.android;

import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering accessibility touch-target constants and non-overlapping
 * vertical-pair hit-rect expansion helpers in {@link TerminalUiKit}.
 */
public final class TouchTargetA11yPolicyTest {

    @Test
    public void testMinimumTouchTargetAndInsetMath() {
        Assert.assertEquals(TerminalUiKit.MIN_TOUCH_TARGET_DP, 48);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(24, 48), 12);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(34, 48), 7);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(35, 48), 7);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(48, 48), 0);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(60, 48), 0);
        Assert.assertEquals(TerminalUiKit.expandTouchTargetInsetPx(-10, 48), 24);
    }

    @Test
    public void testVerticalPairExpansionPreservesHorizontalBoundsAndNoOverlap() {
        int[] expanded =
                TerminalUiKit.computeVerticalPairHitBounds(
                        72, 100, 12, 140, 36, 100, 36, 140, 60, 12);
        // Top expands upward 12 -> 0 (36px tall); bottom expands downward 60 -> 72 (36px tall)
        Assert.assertEquals(expanded, new int[] {100, 0, 140, 36, 100, 36, 140, 72});
        Assert.assertTrue(expanded[3] <= expanded[5], "Top and bottom hit rects must not overlap");
    }

    @Test
    public void testVerticalPairClampsAndHandlesOverlapGapAndDegenerateInputs() {
        int[] clamped =
                TerminalUiKit.computeVerticalPairHitBounds(
                        48, 10, 0, 50, 24, 10, 24, 50, 48, 12);
        Assert.assertEquals(clamped, new int[] {10, 0, 50, 24, 10, 24, 50, 48});

        int[] split =
                TerminalUiKit.computeVerticalPairHitBounds(
                        80, 10, 10, 50, 42, 10, 38, 50, 70, 8);
        Assert.assertEquals(split, new int[] {10, 2, 50, 40, 10, 40, 50, 78});

        int[] gapped =
                TerminalUiKit.computeVerticalPairHitBounds(
                        80, 10, 10, 50, 30, 10, 50, 50, 70, 6);
        Assert.assertEquals(gapped, new int[] {10, 4, 50, 30, 10, 50, 50, 76});

        int[] asymmetric =
                TerminalUiKit.computeVerticalPairHitBounds(
                        59, 100, 7, 140, 31, 100, 31, 140, 55, 7);
        Assert.assertEquals(asymmetric, new int[] {100, 0, 140, 31, 100, 31, 140, 59});

        int[] zeroed =
                TerminalUiKit.computeVerticalPairHitBounds(
                        -5, 10, 10, 50, 30, 10, 30, 50, 50, -4);
        Assert.assertEquals(zeroed, new int[] {10, 0, 50, 0, 10, 0, 50, 0});
    }
}
