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

    @Test
    public void testCompactComposerMeets48dpTouchTargetsWithoutCrampingNarrowViewports() {
        Assert.assertTrue(
                TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP >= TerminalUiKit.MIN_TOUCH_TARGET_DP);
        Assert.assertTrue(
                TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP
                        >= TerminalUiKit.MIN_TOUCH_TARGET_DP);
        Assert.assertTrue(
                TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP
                        >= TerminalUiKit.MIN_TOUCH_TARGET_DP);

        Assert.assertTrue(TerminalUiKit.COMPOSER_ACTION_FIXED_ROW_DP <= 320);
        Assert.assertEquals(TerminalUiKit.effectiveComposerWidthDp(360), 360);
        Assert.assertEquals(TerminalUiKit.effectiveComposerWidthDp(639), 639);
        Assert.assertEquals(
                TerminalUiKit.effectiveComposerWidthDp(640),
                640 - VerticalTabDrawerView.RAIL_WIDTH_DP);
        Assert.assertEquals(
                TerminalUiKit.effectiveComposerWidthDp(745),
                745 - VerticalTabDrawerView.RAIL_WIDTH_DP);
        Assert.assertEquals(
                TerminalUiKit.effectiveComposerWidthDp(746),
                746 - VerticalTabDrawerView.RAIL_WIDTH_DP);

        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(0));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(320));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(360));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(389));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(390));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(449));
        Assert.assertFalse(TerminalUiKit.useTwoRowLineComposer(450));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(640));
        Assert.assertTrue(TerminalUiKit.useTwoRowLineComposer(745));
        Assert.assertFalse(TerminalUiKit.useTwoRowLineComposer(746));

        for (int widthDp :
                new int[] {320, 360, 389, 390, 412, 449, 450, 639, 640, 745, 746, 800, 1024}) {
            Assert.assertTrue(
                    TerminalUiKit.estimateComposerInputWidthDp(widthDp) >= 160,
                    "Composer typing width regressed below 160dp at width=" + widthDp + "dp");
        }
        Assert.assertEquals(TerminalUiKit.estimateComposerInputWidthDp(640), 266);
        Assert.assertEquals(TerminalUiKit.estimateComposerInputWidthDp(746), 160);
    }

    @Test
    public void testComposerControllerUses48dpConstantsForPasteAndHistoryControls()
            throws Exception {
        java.nio.file.Path ctrl =
                java.nio.file.Path.of(
                        "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
        if (!java.nio.file.Files.isRegularFile(ctrl)) {
            ctrl =
                    java.nio.file.Path.of(
                            "src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
        }
        String src = java.nio.file.Files.readString(ctrl);
        Assert.assertTrue(src.contains("TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP"));
        Assert.assertTrue(src.contains("TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP"));
        Assert.assertTrue(src.contains("TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP"));
        Assert.assertTrue(src.contains("TerminalUiKit.useTwoRowLineComposer("));
        Assert.assertFalse(src.contains("linePasteBtn.setMinWidth(dp(40))"));
        Assert.assertFalse(src.contains("linePasteBtn.setMinimumWidth(dp(40))"));
        Assert.assertFalse(src.contains("new LinearLayout.LayoutParams(dp(40), dp(24))"));
        Assert.assertFalse(src.contains("new LinearLayout.LayoutParams(dp(40), dp(48))"));
    }
}
