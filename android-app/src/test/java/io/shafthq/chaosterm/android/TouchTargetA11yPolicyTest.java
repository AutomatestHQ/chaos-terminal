package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import java.util.Arrays;
import java.util.Collections;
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
        int bgIdx =
                uiKit.indexOf(
                        "topSessionStatePillView.setBackground(\n                    new InsetDrawable(topSessionStatePillBg, 0, pillVInset, 0, pillVInset));");
        int padIdx =
                uiKit.indexOf(
                        "topSessionStatePillView.setPadding(d(8), pillVInset, d(8), pillVInset);");
        Assert.assertTrue(bgIdx > 0, "topSessionStatePillView must wrap pill bg in InsetDrawable");
        Assert.assertTrue(padIdx > bgIdx, "setBackground must precede setPadding on pill view");
        Assert.assertTrue(
                uiKit.contains("topSessionStatePillView.setEllipsize(TextUtils.TruncateAt.END);"));
        Assert.assertTrue(uiKit.contains("topSessionStatePillView.setClickable(false);"));
        Assert.assertTrue(uiKit.contains("topSessionStatePillView.setFocusable(false);"));
        Assert.assertTrue(
                uiKit.contains(
                        "topSessionStatePillView.setImportantForAccessibility(\n                    View.IMPORTANT_FOR_ACCESSIBILITY_NO);"));
        Assert.assertTrue(
                uiKit.contains("topSubtitleRow.setContentDescription("));
        Assert.assertTrue(
                uiKit.contains("topSubtitleRow.setOnClickListener(null);"));
        Assert.assertTrue(
                uiKit.contains("boolean interactive = isTopStatePillInteractive(active);"));
        Assert.assertTrue(
                uiKit.contains("topSubtitleRow.setClickable(interactive);"));
        Assert.assertTrue(
                uiKit.contains("topSubtitleRow.setFocusable(interactive);"));
        Assert.assertTrue(
                uiKit.contains(
                        "lastRenderedTitle = null;\n            topSessionTitleView.setText(\"ChaosTerminal\");"));
        Assert.assertTrue(
                uiKit.contains(
                        "lastRenderedCwdMeta = null;\n            topSessionCwdView.setImportantForAccessibility("));
        Assert.assertTrue(
                uiKit.contains(
                        "topSessionCwdView.setTextColor((pal != null ? pal : ThemePalette.DARK).textMuted);"));
        Assert.assertTrue(
                uiKit.contains("topSessionCwdView.setVisibility(\n                    (fallbackHostPort == null || fallbackHostPort.isEmpty())"));
        Assert.assertTrue(
                uiKit.contains("if (key" + " == " + "lastTopStatePillMaxWidthKey) {"));
        Assert.assertTrue(
                uiKit.contains("updateTopStatePillMaxWidth(lastTopBarCompact, cwdVisible);"));

        Assert.assertFalse(TerminalUiKit.isTopStatePillInteractive(null));
        TerminalSessionModel idleModel =
                new TerminalSessionModel(
                        "s-a11y", "Shell", "tmux", "~", "/bin/bash", true, 0, false);
        Assert.assertFalse(TerminalUiKit.isTopStatePillInteractive(idleModel));
        idleModel.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assert.assertTrue(TerminalUiKit.isTopStatePillInteractive(idleModel));
        idleModel.setActivityState(TerminalSessionModel.STATE_IDLE);
        Assert.assertFalse(TerminalUiKit.isTopStatePillInteractive(idleModel));
        idleModel.setLatestQuestionPrompt(
                new TerminalAgentStateDetector.AgentQuestionPrompt(
                        "Proceed?",
                        TerminalAgentStateDetector.PROMPT_KIND_YES_NO,
                        Collections.emptyList()));
        Assert.assertTrue(TerminalUiKit.isTopStatePillInteractive(idleModel));

        Assert.assertEquals(
                TerminalUiKit.formatTopSubtitleContentDescription("Running", "", false),
                "Session state: Running");
        Assert.assertEquals(
                TerminalUiKit.formatTopSubtitleContentDescription("Running", "Offline", false),
                "Session state: Running, Offline");
        Assert.assertEquals(
                TerminalUiKit.formatTopSubtitleContentDescription("Needs Input ▾", "", true),
                "Session state: Needs Input ▾, tap to answer");
        Assert.assertEquals(
                TerminalUiKit.formatTopSubtitleContentDescription(
                        "Needs Input ▾", "Offline", true),
                "Session state: Needs Input ▾, Offline, tap to answer");
        Assert.assertEquals(TerminalUiKit.resolveTopStatePillMaxWidthDp(true, true), 72);
        Assert.assertEquals(TerminalUiKit.resolveTopStatePillMaxWidthDp(true, false), 112);
        Assert.assertEquals(TerminalUiKit.resolveTopStatePillMaxWidthDp(false, true), 150);
        Assert.assertEquals(TerminalUiKit.resolveTopStatePillMaxWidthDp(false, false), 200);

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
        String defaultScheme = AndroidLockConfig.OIDC_REDIRECT_SCHEME;
        String sealedOidcScheme = "com.example.oidc.apps.sealed";
        String customScheme = "com.example.chaosterm.custom";
        Assert.assertEquals(OAuthRedirectActivity.EXPECTED_REDIRECT_PATH, "/oauth2redirect");

        // Default unsealed scheme
        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect"));
        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, "", "", "/oauth2redirect"));

        // Sealed OIDC OAuth scheme must accept exact sealed scheme and reject hardcoded default
        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        sealedOidcScheme, sealedOidcScheme, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        sealedOidcScheme, defaultScheme, null, null, "/oauth2redirect"));

        // Custom OIDC_REDIRECT_SCHEME
        Assert.assertTrue(
                OAuthRedirectActivity.isValidRedirectComponents(
                        customScheme, customScheme, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        customScheme, sealedOidcScheme, null, null, "/oauth2redirect"));

        // Null / empty expectedScheme must fail closed
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        null, defaultScheme, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        null, null, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        "", "", null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        "", defaultScheme, null, null, "/oauth2redirect"));

        // Spoofed / malformed URI components
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, null, null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, "https", null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, "IO.SHAFTHQ.CHAOSTERM.ANDROID", null, null, "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme,
                        defaultScheme,
                        "example.com",
                        "example.com",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, ":8080", "", "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme,
                        defaultScheme,
                        "user@example.com",
                        "example.com",
                        "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, "example.com", "/oauth2redirect"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, null));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, ""));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect/"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect/extra"));
        Assert.assertFalse(
                OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/other"));

        String oauthSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/OAuthRedirectActivity.java");
        Assert.assertTrue(
                oauthSrc.contains(
                        "AndroidLockConfig.load(getApplicationContext()).oidcRedirectScheme()"));
        Assert.assertFalse(oauthSrc.contains("AndroidLockConfig.OIDC_REDIRECT_SCHEME"));
        int guardIdx = oauthSrc.indexOf("if (!isValidRedirectUri(redirectUri, expectedScheme))");
        int setIntentIdx = oauthSrc.indexOf("setIntent(intent);");
        int latchIdx = oauthSrc.indexOf("handlingCallback = true;");
        Assert.assertTrue(guardIdx > 0, "OAuthRedirectActivity must validate redirectUri");
        Assert.assertTrue(
                setIntentIdx > guardIdx, "setIntent(intent) must run after redirect validation");
        Assert.assertTrue(
                latchIdx > guardIdx, "redirectUri validation must precede handlingCallback latch");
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

        // SHA-256 hex digest helper (NIST FIPS 180-4 vector for "abc")
        Assert.assertEquals(TerminalUiKit.sha256HexUtf8(null), "");
        Assert.assertEquals(TerminalUiKit.sha256HexUtf8(""), "");
        String abcDigest = TerminalUiKit.sha256HexUtf8("abc");
        Assert.assertEquals(abcDigest.length(), 64);
        Assert.assertTrue(abcDigest.startsWith("ba7816bf"));
        Assert.assertTrue(abcDigest.endsWith("f20015ad"));
        byte[] jdkSha =
                java.security.MessageDigest.getInstance("SHA-256")
                        .digest("abc".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        StringBuilder expectedHex = new StringBuilder(64);
        for (byte b : jdkSha) {
            expectedHex.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
        }
        Assert.assertEquals(abcDigest, expectedHex.toString());
        String sampleDigest = TerminalUiKit.sha256HexUtf8("ABC123");

        // Match-only clipboard auto-clear predicate (SHA-256 + itemCount == 1)
        Assert.assertTrue(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 0));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 2));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", -1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "OTHER", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "OtherApp", "ABC123", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, null, "ABC123", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", null, 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        null, sampleDigest, null, "ABC123", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "", sampleDigest, "", "ABC123", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "", "ChaosTerminal Token", "", 1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", null, "ChaosTerminal Token", "ABC123", 1));

        String uiKit =
                readSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assert.assertTrue(uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU"));
        Assert.assertTrue(uiKit.contains("ClipDescription.EXTRA_IS_SENSITIVE"));
        Assert.assertTrue(uiKit.contains("cm.clearPrimaryClip();"));
        Assert.assertFalse(
                uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.P"),
                "Dead < API 28 branch must be removed for minSdkVersion 29");
        Assert.assertTrue(uiKit.contains("private record PendingClipboardClear("));
        Assert.assertTrue(uiKit.contains("byte[] expectedSalt"));
        Assert.assertTrue(uiKit.contains("String expectedSha256Hex"));
        Assert.assertFalse(
                uiKit.contains("long generation,"),
                "Unread PendingClipboardClear.generation() component must be dropped");
        Assert.assertFalse(
                uiKit.contains("String expectedText"),
                "Pending auto-clear closure must not retain plaintext secret");
        Assert.assertTrue(uiKit.contains("generateClipboardSalt()"));

        byte[] saltA = TerminalUiKit.generateClipboardSalt();
        byte[] saltB = TerminalUiKit.generateClipboardSalt();
        Assert.assertEquals(saltA.length, 16);
        Assert.assertEquals(saltB.length, 16);
        Assert.assertFalse(Arrays.equals(saltA, saltB), "Per-entry clipboard salts must vary");

        String unsaltedOtp = TerminalUiKit.sha256HexUtf8("123456");
        String saltedOtpA = TerminalUiKit.saltedSha256HexUtf8(saltA, "123456");
        String saltedOtpB = TerminalUiKit.saltedSha256HexUtf8(saltB, "123456");
        Assert.assertEquals(saltedOtpA, TerminalUiKit.saltedSha256HexUtf8(saltA, "123456"));
        Assert.assertNotEquals(saltedOtpA, unsaltedOtp);
        Assert.assertNotEquals(saltedOtpA, saltedOtpB);
        Assert.assertTrue(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltA,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltB,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        null,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1));
        Assert.assertFalse(
                TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltA,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "654321",
                        1));
        Assert.assertTrue(uiKit.contains("updateWindowSecureFlag(currentFlags, enabled)"));
        Assert.assertTrue(uiKit.contains("if (itemCount != 1)"));
        Assert.assertTrue(uiKit.contains("cm.setPrimaryClip(clip);"));
        Assert.assertTrue(uiKit.contains("Failed to copy text to clipboard"));

        String mainSrc =
                readSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assert.assertTrue(
                mainSrc.contains("TerminalUiKit.flushOverdueClipboardAutoClear(this);"));
        Assert.assertTrue(
                mainSrc.contains(
                        "dialog.setOnShowListener(\n                d -> TerminalUiKit.flushOverdueClipboardAutoClear(MainActivity.this));"));
        Assert.assertTrue(
                mainSrc.contains("if (activeModalDialog == dialog && dialog.isShowing())"));
        Assert.assertTrue(
                mainSrc.contains(
                        "decor.getViewTreeObserver().addOnWindowFocusChangeListener(focusListener);"));
        Assert.assertTrue(
                mainSrc.contains(
                        "decor.getViewTreeObserver().removeOnWindowFocusChangeListener(listener);"));

        String settingsSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java");
        Assert.assertTrue(settingsSrc.contains("Screen privacy (FLAG_SECURE)"));
        Assert.assertTrue(settingsSrc.contains("Auto-clear sensitive clipboard"));
        Assert.assertTrue(settingsSrc.contains("TerminalUiKit.copySensitiveToClipboard("));
        Assert.assertFalse(settingsSrc.contains("diagDialog.setOnDismissListener("));

        // #77 normal terminal copy paths remain non-sensitive
        String copySheetSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java");
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(\n                            activity, \"ChaosTerminal Unbroken Copy\", formatted);"));
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Line\", trimmedLine);"));
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Copy\", out);"));
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Lines\", out);"));
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copySensitiveToClipboard(\n                                    activity, \"ChaosTerminal Token\", tok);"));
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.copySensitiveToClipboard(\n                            activity, \"ChaosTerminal Sensitive Line\", trimmedLine);"));
    }

    @Test
    public void testSessionsDrawerActiveBrightInactiveDimmedAndSingleStatusChannel()
            throws Exception {
        Assert.assertEquals(VerticalTabDrawerView.ACTIVE_CONTENT_ALPHA, 1.0f);
        Assert.assertTrue(
                VerticalTabDrawerView.INACTIVE_TITLE_ALPHA >= 0.58f
                        && VerticalTabDrawerView.INACTIVE_TITLE_ALPHA <= 0.66f);
        Assert.assertTrue(
                VerticalTabDrawerView.INACTIVE_META_ALPHA >= 0.78f
                        && VerticalTabDrawerView.INACTIVE_META_ALPHA <= 0.90f);
        Assert.assertTrue(
                VerticalTabDrawerView.INACTIVE_BADGE_ALPHA >= 0.80f
                        && VerticalTabDrawerView.INACTIVE_BADGE_ALPHA <= 0.95f);

        String drawerSrc =
                readSource("src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java");
        Assert.assertTrue(
                drawerSrc.contains("int cardFill = selected ? theme.bgElevated : theme.bgVoid;"));
        Assert.assertTrue(
                drawerSrc.contains(
                        "selected ? theme.jumpPillFill : theme.divider"));
        Assert.assertTrue(
                drawerSrc.contains(
                        "holder.activeTagView.setVisibility(selected ? View.VISIBLE : View.GONE);"));
        Assert.assertFalse(drawerSrc.contains("newTermBtnBg.setColor(theme.jumpPillFill)"));
        Assert.assertFalse(drawerSrc.contains("newTermBtnBg.setColor(next.jumpPillFill)"));
        Assert.assertFalse(drawerSrc.contains("stackedHeader()"));
        Assert.assertTrue(drawerSrc.contains("statusDot.setVisibility(View.GONE);"));
        Assert.assertTrue(drawerSrc.contains("holder.previewView.setTextColor(theme.textMuted);"));
        Assert.assertTrue(
                drawerSrc.contains("Status color key: Running, Input needed, Done, Idle"));
    }
}
