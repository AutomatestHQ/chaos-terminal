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

    private static String readSource(String relPath) throws Exception {
        java.nio.file.Path p = java.nio.file.Path.of("android-app/" + relPath);
        if (!java.nio.file.Files.isRegularFile(p)) {
            p = java.nio.file.Path.of(relPath);
        }
        return java.nio.file.Files.readString(p);
    }

    @Test
    public void testTopBarStatePillAndSubtitleRowMeet48dpTouchTargets() throws Exception {
        Assert.assertEquals(TerminalUiKit.TOP_STATE_PILL_VISUAL_HEIGHT_DP, 22);
        Assert.assertEquals(TerminalUiKit.TOP_STATE_PILL_VERTICAL_INSET_DP, 13);
        Assert.assertEquals(
                TerminalUiKit.MIN_TOUCH_TARGET_DP
                        - (2 * TerminalUiKit.TOP_STATE_PILL_VERTICAL_INSET_DP),
                TerminalUiKit.TOP_STATE_PILL_VISUAL_HEIGHT_DP);

        String uiKit =
                readSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assert.assertTrue(
                uiKit.contains("topSubtitleRow.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));"));
        Assert.assertTrue(
                uiKit.contains("topSessionStatePillView.setMinHeight(d(MIN_TOUCH_TARGET_DP));"));
        Assert.assertTrue(
                uiKit.contains(
                        "topSessionStatePillView.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));"));
        Assert.assertTrue(
                uiKit.contains("partialReplayDismissBtn.setMinHeight(d(MIN_TOUCH_TARGET_DP));"));
        Assert.assertTrue(
                uiKit.contains(
                        "partialReplayDismissBtn.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));"));
        Assert.assertFalse(uiKit.contains("topSubtitleRow.setMinimumHeight(d(24));"));
        Assert.assertFalse(uiKit.contains("topSessionStatePillView.setMinHeight(d(22));"));
        Assert.assertFalse(uiKit.contains("topSessionStatePillView.setMinimumHeight(d(22));"));

        String viewportCtrl =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assert.assertTrue(
                viewportCtrl.contains(
                        "ultrawideFitToggleBtn.setMinHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));"));
        Assert.assertTrue(
                viewportCtrl.contains(
                        "ultrawideFitToggleBtn.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));"));
    }

    @Test
    public void testOAuthRedirectValidatorRejectsSpoofedComponentsAndAcceptsExactRedirect()
            throws Exception {
        Assert.assertEquals(
                OAuthRedirectActivity.EXPECTED_REDIRECT_SCHEME,
                AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);
        Assert.assertEquals(OAuthRedirectActivity.EXPECTED_REDIRECT_PATH, "/oauth2redirect");

        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, null, null, "/oauth2redirect"));
        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, "", "", "/oauth2redirect"));

        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(null, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        "https", null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        "IO.SHAFTHQ.CHAOSTERM.ANDROID", null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME,
                        "example.com",
                        "example.com",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME,
                        ":8080",
                        "",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME,
                        "user@example.com",
                        "example.com",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME,
                        null,
                        "example.com",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, null, null, null));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, null, null, ""));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, null, null, "/oauth2redirect/"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME,
                        null,
                        null,
                        "/oauth2redirect/extra"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME, null, null, "/other"));

        String oauthSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/OAuthRedirectActivity.java");
        int guardIdx = oauthSrc.indexOf("if (!isValidRedirectUri(redirectUri))");
        int latchIdx = oauthSrc.indexOf("handlingCallback = true;");
        Assert.assertTrue(guardIdx > 0, "OAuthRedirectActivity must validate redirectUri");
        Assert.assertTrue(latchIdx > guardIdx, "redirectUri validation must precede handlingCallback latch");
        Assert.assertTrue(oauthSrc.contains("View.ACCESSIBILITY_LIVE_REGION_POLITE"));
        Assert.assertTrue(oauthSrc.contains("spinner.setContentDescription("));
        Assert.assertTrue(oauthSrc.contains("TerminalUiKit.applyWindowPrivacy(getWindow(), this);"));
    }

    @Test
    public void testClipboardAutoClearPredicateAndWindowPrivacyDefaults() throws Exception {
        Assert.assertFalse(
                TerminalUiKit.DEFAULT_SCREEN_PRIVACY_FLAG_SECURE,
                "FLAG_SECURE must be opt-in (default false)");
        Assert.assertFalse(
                TerminalUiKit.DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE,
                "Sensitive clipboard auto-clear must be opt-in (default false)");
        Assert.assertEquals(TerminalUiKit.CLIPBOARD_AUTO_CLEAR_DELAY_MS, 60_000L);

        // Toggle semantics preserve unrelated WindowManager flags
        int baseFlags = 0x00000080; // e.g., FLAG_KEEP_SCREEN_ON
        int secured = TerminalUiKit.updateWindowSecureFlag(baseFlags, true);
        Assert.assertEquals(secured, baseFlags | 0x00002000);
        Assert.assertEquals(TerminalUiKit.updateWindowSecureFlag(secured, false), baseFlags);
        Assert.assertEquals(TerminalUiKit.updateWindowSecureFlag(baseFlags, false), baseFlags);

        // Match-only clipboard auto-clear predicate
        Assert.assertTrue(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "ABC123", "ChaosTerminal Token", "ABC123"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "ABC123", "ChaosTerminal Token", "OTHER"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "ABC123", "OtherApp", "ABC123"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "ABC123", null, "ABC123"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "ABC123", "ChaosTerminal Token", null));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        null, "ABC123", null, "ABC123"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "", "ABC123", "", "ABC123"));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "", "ChaosTerminal Token", ""));

        String uiKit =
                readSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assert.assertTrue(uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU"));
        Assert.assertTrue(uiKit.contains("ClipDescription.EXTRA_IS_SENSITIVE"));
        Assert.assertTrue(uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.P"));
        Assert.assertTrue(uiKit.contains("cm.clearPrimaryClip();"));

        String settingsSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java");
        Assert.assertTrue(settingsSrc.contains("Screen privacy (FLAG_SECURE)"));
        Assert.assertTrue(settingsSrc.contains("Auto-clear sensitive clipboard"));
        Assert.assertTrue(settingsSrc.contains("TerminalUiKit.copySensitiveToClipboard("));
    }
}
