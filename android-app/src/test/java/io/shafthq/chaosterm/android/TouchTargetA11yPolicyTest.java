package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import java.util.Arrays;
import java.util.Collections;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering accessibility touch-target constants and non-overlapping
 * vertical-pair hit-rect expansion helpers in {@link TerminalUiKit}.
 */
public final class TouchTargetA11yPolicyTest {

    @Test
    public void testMinimumTouchTargetAndInsetMath() {
        Assertions.assertThat(TerminalUiKit.MIN_TOUCH_TARGET_DP).isEqualTo(48);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(24, 48)).isEqualTo(12);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(34, 48)).isEqualTo(7);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(35, 48)).isEqualTo(7);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(48, 48)).isEqualTo(0);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(60, 48)).isEqualTo(0);
        Assertions.assertThat(TerminalUiKit.expandTouchTargetInsetPx(-10, 48)).isEqualTo(24);
    }

    @Test
    public void testVerticalPairExpansionPreservesHorizontalBoundsAndNoOverlap() {
        int[] expanded =
                TerminalUiKit.computeVerticalPairHitBounds(
                        72, 100, 12, 140, 36, 100, 36, 140, 60, 12);
        // Top expands upward 12 -> 0 (36px tall); bottom expands downward 60 -> 72 (36px tall)
        Assertions.assertThat(expanded).isEqualTo(new int[] {100, 0, 140, 36, 100, 36, 140, 72});
        Assertions.assertThat(expanded[3] <= expanded[5]).as("%s", "Top and bottom hit rects must not overlap").isTrue();
    }

    @Test
    public void testVerticalPairClampsAndHandlesOverlapGapAndDegenerateInputs() {
        int[] clamped =
                TerminalUiKit.computeVerticalPairHitBounds(
                        48, 10, 0, 50, 24, 10, 24, 50, 48, 12);
        Assertions.assertThat(clamped).isEqualTo(new int[] {10, 0, 50, 24, 10, 24, 50, 48});

        int[] split =
                TerminalUiKit.computeVerticalPairHitBounds(
                        80, 10, 10, 50, 42, 10, 38, 50, 70, 8);
        Assertions.assertThat(split).isEqualTo(new int[] {10, 2, 50, 40, 10, 40, 50, 78});

        int[] gapped =
                TerminalUiKit.computeVerticalPairHitBounds(
                        80, 10, 10, 50, 30, 10, 50, 50, 70, 6);
        Assertions.assertThat(gapped).isEqualTo(new int[] {10, 4, 50, 30, 10, 50, 50, 76});

        int[] asymmetric =
                TerminalUiKit.computeVerticalPairHitBounds(
                        59, 100, 7, 140, 31, 100, 31, 140, 55, 7);
        Assertions.assertThat(asymmetric).isEqualTo(new int[] {100, 0, 140, 31, 100, 31, 140, 59});

        int[] zeroed =
                TerminalUiKit.computeVerticalPairHitBounds(
                        -5, 10, 10, 50, 30, 10, 30, 50, 50, -4);
        Assertions.assertThat(zeroed).isEqualTo(new int[] {10, 0, 50, 0, 10, 0, 50, 0});
    }

    @Test
    public void testCompactComposerMeets48dpTouchTargetsWithoutCrampingNarrowViewports() {
        Assertions.assertThat(TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP >= TerminalUiKit.MIN_TOUCH_TARGET_DP).isTrue();
        Assertions.assertThat(TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP
                        >= TerminalUiKit.MIN_TOUCH_TARGET_DP).isTrue();
        Assertions.assertThat(TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP
                        >= TerminalUiKit.MIN_TOUCH_TARGET_DP).isTrue();

        Assertions.assertThat(TerminalUiKit.COMPOSER_ACTION_FIXED_ROW_DP <= 320).isTrue();
        Assertions.assertThat(TerminalUiKit.effectiveComposerWidthDp(360)).isEqualTo(360);
        Assertions.assertThat(TerminalUiKit.effectiveComposerWidthDp(639)).isEqualTo(639);
        Assertions.assertThat(TerminalUiKit.effectiveComposerWidthDp(640)).isEqualTo(640 - VerticalTabDrawerView.RAIL_WIDTH_DP);
        Assertions.assertThat(TerminalUiKit.effectiveComposerWidthDp(745)).isEqualTo(745 - VerticalTabDrawerView.RAIL_WIDTH_DP);
        Assertions.assertThat(TerminalUiKit.effectiveComposerWidthDp(746)).isEqualTo(746 - VerticalTabDrawerView.RAIL_WIDTH_DP);

        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(0)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(320)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(360)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(389)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(390)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(449)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(450)).isFalse();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(640)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(745)).isTrue();
        Assertions.assertThat(TerminalUiKit.useTwoRowLineComposer(746)).isFalse();

        for (int widthDp :
                new int[] {320, 360, 389, 390, 412, 449, 450, 639, 640, 745, 746, 800, 1024}) {
            Assertions.assertThat(TerminalUiKit.estimateComposerInputWidthDp(widthDp) >= 160).as("%s", "Composer typing width regressed below 160dp at width=" + widthDp + "dp").isTrue();
        }
        Assertions.assertThat(TerminalUiKit.estimateComposerInputWidthDp(640)).isEqualTo(266);
        Assertions.assertThat(TerminalUiKit.estimateComposerInputWidthDp(746)).isEqualTo(160);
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
        Assertions.assertThat(src.contains("TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP")).isTrue();
        Assertions.assertThat(src.contains("TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP")).isTrue();
        Assertions.assertThat(src.contains("TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP")).isTrue();
        Assertions.assertThat(src.contains("TerminalUiKit.useTwoRowLineComposer(")).isTrue();
        Assertions.assertThat(src.contains("linePasteBtn.setMinWidth(dp(40))")).isFalse();
        Assertions.assertThat(src.contains("linePasteBtn.setMinimumWidth(dp(40))")).isFalse();
        Assertions.assertThat(src.contains("new LinearLayout.LayoutParams(dp(40), dp(24))")).isFalse();
        Assertions.assertThat(src.contains("new LinearLayout.LayoutParams(dp(40), dp(48))")).isFalse();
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
        Assertions.assertThat(TerminalUiKit.TOP_STATE_PILL_VISUAL_HEIGHT_DP).isEqualTo(22);
        Assertions.assertThat(TerminalUiKit.TOP_STATE_PILL_VERTICAL_INSET_DP).isEqualTo(13);
        Assertions.assertThat(TerminalUiKit.MIN_TOUCH_TARGET_DP
                        - (2 * TerminalUiKit.TOP_STATE_PILL_VERTICAL_INSET_DP)).isEqualTo(TerminalUiKit.TOP_STATE_PILL_VISUAL_HEIGHT_DP);

        String uiKit =
                readSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setMinHeight(d(MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "topSessionStatePillView.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(uiKit.contains("partialReplayDismissBtn.setMinHeight(d(MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "partialReplayDismissBtn.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setMinimumHeight(d(24));")).isFalse();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setMinHeight(d(22));")).isFalse();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setMinimumHeight(d(22));")).isFalse();
        int bgIdx =
                uiKit.indexOf(
                        "topSessionStatePillView.setBackground(\n                    new InsetDrawable(topSessionStatePillBg, 0, pillVInset, 0, pillVInset));");
        int padIdx =
                uiKit.indexOf(
                        "topSessionStatePillView.setPadding(d(8), pillVInset, d(8), pillVInset);");
        Assertions.assertThat(bgIdx > 0).as("%s", "topSessionStatePillView must wrap pill bg in InsetDrawable").isTrue();
        Assertions.assertThat(padIdx > bgIdx).as("%s", "setBackground must precede setPadding on pill view").isTrue();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setEllipsize(TextUtils.TruncateAt.END);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setClickable(false);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSessionStatePillView.setFocusable(false);")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "topSessionStatePillView.setImportantForAccessibility(\n                    View.IMPORTANT_FOR_ACCESSIBILITY_NO);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setContentDescription(")).isTrue();
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setOnClickListener(null);")).isTrue();
        Assertions.assertThat(uiKit.contains("boolean interactive = isTopStatePillInteractive(active);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setClickable(interactive);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSubtitleRow.setFocusable(interactive);")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "lastRenderedTitle = null;\n            topSessionTitleView.setText(\"ChaosTerminal\");")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "lastRenderedCwdMeta = null;\n            topSessionCwdView.setImportantForAccessibility(")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "topSessionCwdView.setTextColor((pal != null ? pal : ThemePalette.DARK).textMuted);")).isTrue();
        Assertions.assertThat(uiKit.contains("topSessionCwdView.setVisibility(\n                    (fallbackHostPort == null || fallbackHostPort.isEmpty())")).isTrue();
        Assertions.assertThat(uiKit.contains("if (key" + " == " + "lastTopStatePillMaxWidthKey) {")).isTrue();
        Assertions.assertThat(uiKit.contains("updateTopStatePillMaxWidth(lastTopBarCompact, cwdVisible);")).isTrue();

        Assertions.assertThat(TerminalUiKit.isTopStatePillInteractive(null)).isFalse();
        TerminalSessionModel idleModel =
                new TerminalSessionModel(
                        "s-a11y", "Shell", "tmux", "~", "/bin/bash", true, 0, false);
        Assertions.assertThat(TerminalUiKit.isTopStatePillInteractive(idleModel)).isFalse();
        idleModel.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assertions.assertThat(TerminalUiKit.isTopStatePillInteractive(idleModel)).isTrue();
        idleModel.setActivityState(TerminalSessionModel.STATE_IDLE);
        Assertions.assertThat(TerminalUiKit.isTopStatePillInteractive(idleModel)).isFalse();
        idleModel.setLatestQuestionPrompt(
                new TerminalAgentStateDetector.AgentQuestionPrompt(
                        "Proceed?",
                        TerminalAgentStateDetector.PROMPT_KIND_YES_NO,
                        Collections.emptyList()));
        Assertions.assertThat(TerminalUiKit.isTopStatePillInteractive(idleModel)).isTrue();

        Assertions.assertThat(TerminalUiKit.formatTopSubtitleContentDescription("Running", "", false)).isEqualTo("Session state: Running");
        Assertions.assertThat(TerminalUiKit.formatTopSubtitleContentDescription("Running", "Offline", false)).isEqualTo("Session state: Running, Offline");
        Assertions.assertThat(TerminalUiKit.formatTopSubtitleContentDescription("Needs Input ▾", "", true)).isEqualTo("Session state: Needs Input ▾, tap to answer");
        Assertions.assertThat(TerminalUiKit.formatTopSubtitleContentDescription(
                        "Needs Input ▾", "Offline", true)).isEqualTo("Session state: Needs Input ▾, Offline, tap to answer");
        Assertions.assertThat(TerminalUiKit.resolveTopStatePillMaxWidthDp(true, true)).isEqualTo(72);
        Assertions.assertThat(TerminalUiKit.resolveTopStatePillMaxWidthDp(true, false)).isEqualTo(112);
        Assertions.assertThat(TerminalUiKit.resolveTopStatePillMaxWidthDp(false, true)).isEqualTo(150);
        Assertions.assertThat(TerminalUiKit.resolveTopStatePillMaxWidthDp(false, false)).isEqualTo(200);

        String viewportCtrl =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assertions.assertThat(viewportCtrl.contains(
                        "ultrawideFitToggleBtn.setMinHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));")).isTrue();
        Assertions.assertThat(viewportCtrl.contains(
                        "ultrawideFitToggleBtn.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));")).isTrue();
    }

    @Test
    public void testOAuthRedirectValidatorRejectsSpoofedComponentsAndAcceptsExactRedirect()
            throws Exception {
        String defaultScheme = AndroidLockConfig.OIDC_REDIRECT_SCHEME;
        String sealedOidcScheme = "com.example.oidc.apps.sealed";
        String customScheme = "com.example.chaosterm.custom";
        Assertions.assertThat(OAuthRedirectActivity.EXPECTED_REDIRECT_PATH).isEqualTo("/oauth2redirect");

        // Default unsealed scheme
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect")).isTrue();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, "", "", "/oauth2redirect")).isTrue();

        // Sealed OIDC OAuth scheme must accept exact sealed scheme and reject hardcoded default
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        sealedOidcScheme, sealedOidcScheme, null, null, "/oauth2redirect")).isTrue();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        sealedOidcScheme, defaultScheme, null, null, "/oauth2redirect")).isFalse();

        // Custom OIDC_REDIRECT_SCHEME
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        customScheme, customScheme, null, null, "/oauth2redirect")).isTrue();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        customScheme, sealedOidcScheme, null, null, "/oauth2redirect")).isFalse();

        // Null / empty expectedScheme must fail closed
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        null, defaultScheme, null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        null, null, null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        "", "", null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        "", defaultScheme, null, null, "/oauth2redirect")).isFalse();

        // Spoofed / malformed URI components
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, null, null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, "https", null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, "IO.SHAFTHQ.CHAOSTERM.ANDROID", null, null, "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme,
                        defaultScheme,
                        "example.com",
                        "example.com",
                        "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, ":8080", "", "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme,
                        defaultScheme,
                        "user@example.com",
                        "example.com",
                        "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, "example.com", "/oauth2redirect")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, null)).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect/")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/oauth2redirect/extra")).isFalse();
        Assertions.assertThat(OAuthRedirectActivity.isValidRedirectComponents(
                        defaultScheme, defaultScheme, null, null, "/other")).isFalse();

        String oauthSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/OAuthRedirectActivity.java");
        Assertions.assertThat(oauthSrc.contains(
                        "AndroidLockConfig.load(getApplicationContext()).oidcRedirectScheme()")).isTrue();
        Assertions.assertThat(oauthSrc.contains("AndroidLockConfig.OIDC_REDIRECT_SCHEME")).isFalse();
        int guardIdx = oauthSrc.indexOf("if (!isValidRedirectUri(redirectUri, expectedScheme))");
        int setIntentIdx = oauthSrc.indexOf("setIntent(intent);");
        int latchIdx = oauthSrc.indexOf("handlingCallback = true;");
        Assertions.assertThat(guardIdx > 0).as("%s", "OAuthRedirectActivity must validate redirectUri").isTrue();
        Assertions.assertThat(setIntentIdx > guardIdx).as("%s", "setIntent(intent) must run after redirect validation").isTrue();
        Assertions.assertThat(latchIdx > guardIdx).as("%s", "redirectUri validation must precede handlingCallback latch").isTrue();
        Assertions.assertThat(oauthSrc.contains("View.ACCESSIBILITY_LIVE_REGION_POLITE")).isTrue();
        Assertions.assertThat(oauthSrc.contains("spinner.setContentDescription(")).isTrue();
        Assertions.assertThat(oauthSrc.contains("TerminalUiKit.applyWindowPrivacy(getWindow(), this);")).isTrue();
    }

    @Test
    public void testClipboardAutoClearPredicateAndWindowPrivacyDefaults() throws Exception {
        Assertions.assertThat(TerminalUiKit.DEFAULT_SCREEN_PRIVACY_FLAG_SECURE).as("%s", "FLAG_SECURE must be opt-in (default false)").isFalse();
        Assertions.assertThat(TerminalUiKit.DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE).as("%s", "Sensitive clipboard auto-clear must be opt-in (default false)").isFalse();
        Assertions.assertThat(TerminalUiKit.CLIPBOARD_AUTO_CLEAR_DELAY_MS).isEqualTo(60_000L);

        // Toggle semantics preserve unrelated WindowManager flags
        int baseFlags = 0x00000080; // e.g., FLAG_KEEP_SCREEN_ON
        int secured = TerminalUiKit.updateWindowSecureFlag(baseFlags, true);
        Assertions.assertThat(secured).isEqualTo(baseFlags | 0x00002000);
        Assertions.assertThat(TerminalUiKit.updateWindowSecureFlag(secured, false)).isEqualTo(baseFlags);
        Assertions.assertThat(TerminalUiKit.updateWindowSecureFlag(baseFlags, false)).isEqualTo(baseFlags);

        // SHA-256 hex digest helper (NIST FIPS 180-4 vector for "abc")
        Assertions.assertThat(TerminalUiKit.sha256HexUtf8(null)).isEqualTo("");
        Assertions.assertThat(TerminalUiKit.sha256HexUtf8("")).isEqualTo("");
        String abcDigest = TerminalUiKit.sha256HexUtf8("abc");
        Assertions.assertThat(abcDigest.length()).isEqualTo(64);
        Assertions.assertThat(abcDigest.startsWith("ba7816bf")).isTrue();
        Assertions.assertThat(abcDigest.endsWith("f20015ad")).isTrue();
        byte[] jdkSha =
                java.security.MessageDigest.getInstance("SHA-256")
                        .digest("abc".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        StringBuilder expectedHex = new StringBuilder(64);
        for (byte b : jdkSha) {
            expectedHex.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
        }
        Assertions.assertThat(abcDigest).isEqualTo(expectedHex.toString());
        String sampleDigest = TerminalUiKit.sha256HexUtf8("ABC123");

        // Match-only clipboard auto-clear predicate (SHA-256 + itemCount == 1)
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 1)).isTrue();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 0)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", 2)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "ABC123", -1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", "OTHER", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "OtherApp", "ABC123", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, null, "ABC123", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", sampleDigest, "ChaosTerminal Token", null, 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        null, sampleDigest, null, "ABC123", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "", sampleDigest, "", "ABC123", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", "", "ChaosTerminal Token", "", 1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token", null, "ChaosTerminal Token", "ABC123", 1)).isFalse();

        String uiKit =
                readSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assertions.assertThat(uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU")).isTrue();
        Assertions.assertThat(uiKit.contains("ClipDescription.EXTRA_IS_SENSITIVE")).isTrue();
        Assertions.assertThat(uiKit.contains("cm.clearPrimaryClip();")).isTrue();
        Assertions.assertThat(uiKit.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.P")).as("%s", "Dead < API 28 branch must be removed for minSdkVersion 29").isFalse();
        Assertions.assertThat(uiKit.contains("private record PendingClipboardClear(")).isTrue();
        Assertions.assertThat(uiKit.contains("byte[] expectedSalt")).isTrue();
        Assertions.assertThat(uiKit.contains("String expectedSha256Hex")).isTrue();
        Assertions.assertThat(uiKit.contains("long generation,")).as("%s", "Unread PendingClipboardClear.generation() component must be dropped").isFalse();
        Assertions.assertThat(uiKit.contains("String expectedText")).as("%s", "Pending auto-clear closure must not retain plaintext secret").isFalse();
        Assertions.assertThat(uiKit.contains("generateClipboardSalt()")).isTrue();

        byte[] saltA = TerminalUiKit.generateClipboardSalt();
        byte[] saltB = TerminalUiKit.generateClipboardSalt();
        Assertions.assertThat(saltA.length).isEqualTo(16);
        Assertions.assertThat(saltB.length).isEqualTo(16);
        Assertions.assertThat(Arrays.equals(saltA, saltB)).as("%s", "Per-entry clipboard salts must vary").isFalse();

        String unsaltedOtp = TerminalUiKit.sha256HexUtf8("123456");
        String saltedOtpA = TerminalUiKit.saltedSha256HexUtf8(saltA, "123456");
        String saltedOtpB = TerminalUiKit.saltedSha256HexUtf8(saltB, "123456");
        Assertions.assertThat(saltedOtpA).isEqualTo(TerminalUiKit.saltedSha256HexUtf8(saltA, "123456"));
        Assertions.assertThat(saltedOtpA).isNotEqualTo(unsaltedOtp);
        Assertions.assertThat(saltedOtpA).isNotEqualTo(saltedOtpB);
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltA,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1)).isTrue();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltB,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        null,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "123456",
                        1)).isFalse();
        Assertions.assertThat(TerminalUiKit.shouldClearClipboardClip(
                        "ChaosTerminal Token",
                        saltA,
                        saltedOtpA,
                        "ChaosTerminal Token",
                        "654321",
                        1)).isFalse();
        Assertions.assertThat(uiKit.contains("updateWindowSecureFlag(currentFlags, enabled)")).isTrue();
        Assertions.assertThat(uiKit.contains("if (itemCount != 1)")).isTrue();
        Assertions.assertThat(uiKit.contains("cm.setPrimaryClip(clip);")).isTrue();
        Assertions.assertThat(uiKit.contains("Failed to copy text to clipboard")).isTrue();

        String mainSrc =
                readSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(mainSrc.contains("TerminalUiKit.flushOverdueClipboardAutoClear(this);")).isTrue();
        Assertions.assertThat(mainSrc.contains(
                        "dialog.setOnShowListener(\n                d -> TerminalUiKit.flushOverdueClipboardAutoClear(MainActivity.this));")).isTrue();
        Assertions.assertThat(mainSrc.contains("if (activeModalDialog == dialog && dialog.isShowing())")).isTrue();
        Assertions.assertThat(mainSrc.contains(
                        "decor.getViewTreeObserver().addOnWindowFocusChangeListener(focusListener);")).isTrue();
        Assertions.assertThat(mainSrc.contains(
                        "decor.getViewTreeObserver().removeOnWindowFocusChangeListener(listener);")).isTrue();

        String settingsSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java");
        Assertions.assertThat(settingsSrc.contains("Screen privacy (FLAG_SECURE)")).isTrue();
        Assertions.assertThat(settingsSrc.contains("Auto-clear sensitive clipboard")).isTrue();
        Assertions.assertThat(settingsSrc.contains("TerminalUiKit.copySensitiveToClipboard(")).isTrue();
        Assertions.assertThat(settingsSrc.contains("diagDialog.setOnDismissListener(")).isFalse();

        // #77 normal terminal copy paths remain non-sensitive
        String copySheetSrc =
                readSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java");
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(\n                            activity, \"ChaosTerminal Unbroken Copy\", formatted);")).isTrue();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Line\", trimmedLine);")).isTrue();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Copy\", out);")).isTrue();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copyToClipboard(activity, \"ChaosTerminal Lines\", out);")).isTrue();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copySensitiveToClipboard(\n                                    activity, \"ChaosTerminal Token\", tok);")).isTrue();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.copySensitiveToClipboard(\n                            activity, \"ChaosTerminal Sensitive Line\", trimmedLine);")).isTrue();
    }

    @Test
    public void testSessionsDrawerActiveBrightInactiveDimmedAndSingleStatusChannel()
            throws Exception {
        Assertions.assertThat(VerticalTabDrawerView.ACTIVE_CONTENT_ALPHA).isEqualTo(1.0f);
        Assertions.assertThat(VerticalTabDrawerView.INACTIVE_TITLE_ALPHA >= 0.58f
                        && VerticalTabDrawerView.INACTIVE_TITLE_ALPHA <= 0.66f).isTrue();
        Assertions.assertThat(VerticalTabDrawerView.INACTIVE_META_ALPHA >= 0.78f
                        && VerticalTabDrawerView.INACTIVE_META_ALPHA <= 0.90f).isTrue();
        Assertions.assertThat(VerticalTabDrawerView.INACTIVE_BADGE_ALPHA >= 0.80f
                        && VerticalTabDrawerView.INACTIVE_BADGE_ALPHA <= 0.95f).isTrue();

        String drawerSrc =
                readSource("src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java");
        Assertions.assertThat(drawerSrc.contains("int cardFill = selected ? theme.bgElevated : theme.bgVoid;")).isTrue();
        Assertions.assertThat(drawerSrc.contains(
                        "selected ? theme.border : theme.divider")).isTrue();
        Assertions.assertThat(drawerSrc.contains(
                        "int accentColor = selected ? theme.jumpPillFill : 0x00000000;")).isTrue();
        String drawerNoComments =
                drawerSrc.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\\n]*", "");
        Assertions.assertThat(drawerNoComments.contains("activeTagView")).isFalse();
        Assertions.assertThat(drawerNoComments.contains("activeTagBg")).isFalse();
        Assertions.assertThat(drawerNoComments.contains("void applyHeaderChromeForFontScale(Configuration cfg)")).isTrue();
        Assertions.assertThat(drawerNoComments.contains("needsInputJumpChip.setMaxWidth(dp(104));")).isTrue();
        Assertions.assertThat(drawerNoComments.contains("TerminalUiKit.cappedTopBarBadgeTextDp(11f, fontScale, 11.5f)")).isTrue();
        Assertions.assertThat(drawerNoComments.contains("new ForegroundColorSpan(theme.statusRunningDot())")).isTrue();
        Assertions.assertThat(java.util.regex.Pattern.compile("working\\s*\\?\\s*theme\\.statusRunningDot\\(\\)")
                        .matcher(drawerNoComments)
                        .find()).isTrue();
        Assertions.assertThat(drawerNoComments.contains("float cappedHeaderDp = TerminalUiKit.cappedTopBarBadgeTextDp(11f, fontScale, 11.5f);")).isTrue();
        Assertions.assertThat(drawerSrc.contains("int strokeWidthPx = dp(1);")).isTrue();
        Assertions.assertThat(drawerSrc.contains("Math.max(2,")).isFalse();
        Assertions.assertThat(drawerSrc.contains("new LinearLayout.LayoutParams(dp(2), ViewGroup.LayoutParams.MATCH_PARENT)")).isTrue();
        Assertions.assertThat(drawerSrc.contains("newTermBtnBg.setColor(theme.jumpPillFill)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("newTermBtnBg.setColor(next.jumpPillFill)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("stackedHeader()")).isFalse();
        Assertions.assertThat(drawerSrc.contains("statusDot.setVisibility(View.GONE);")).isTrue();
        Assertions.assertThat(drawerSrc.contains("holder.previewView.setTextColor(theme.textMuted);")).isTrue();

        // #291 drawer declutter & deduplication regressions
        Assertions.assertThat(drawerSrc.contains("statusLegendRow")).isFalse();
        Assertions.assertThat(drawerSrc.contains("createLegendToken")).isFalse();
        Assertions.assertThat(drawerSrc.contains("Status color key: Running, Input needed, Done, Idle")).isFalse();
        Assertions.assertThat(drawerSrc.contains("countPillView")).isFalse();
        Assertions.assertThat(drawerSrc.contains("LOCAL DEVICE")).isFalse();
        Assertions.assertThat(drawerSrc.contains("+ Open Local Shell")).isFalse();
        Assertions.assertThat(drawerSrc.contains("needsInputJumpBg.setStroke(dp(1), theme.red)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("needsInputJumpBg.setStroke(dp(1), next.red)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("needsInputJumpBg.setStroke(dp(1), theme.border)")).isTrue();
        Assertions.assertThat(drawerSrc.contains("needsInputJumpBg.setStroke(dp(1), next.border)")).isTrue();
        Assertions.assertThat(drawerSrc.contains("newLocalBtnBg.setStroke(dp(1), theme.accentCyan)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("newLocalBtnBg.setStroke(dp(1), next.accentCyan)")).isFalse();
        Assertions.assertThat(drawerSrc.contains("newLocalBtnBg.setStroke(dp(1), theme.border)")).isTrue();
        Assertions.assertThat(drawerSrc.contains("newLocalBtnBg.setStroke(dp(1), next.border)")).isTrue();
        Assertions.assertThat(drawerSrc.contains("hostsExpandedScroll")).isTrue();
        Assertions.assertThat(drawerSrc.contains("MeasureSpec.AT_MOST")).isTrue();
        Assertions.assertThat(drawerSrc.contains("closeDrawerBtn.setVisibility(pinnedMode ? View.GONE : View.VISIBLE);")).isTrue();
        Assertions.assertThat(drawerSrc.contains("closeDrawerBtn.setText(\"✕\");")).isTrue();
        Assertions.assertThat(drawerSrc.contains("closeDrawerBtn.setContentDescription(\"Close session drawer\");")).isTrue();
        Assertions.assertThat(drawerSrc.contains("QUICK_FILTER_MIN_SESSIONS = 4")).isTrue();
        Assertions.assertThat(drawerSrc.contains("callback.onNewLocalTerminal();")).isTrue();
        Assertions.assertThat(countOccurrences(drawerSrc, "callback.onNewLocalTerminal();")).isEqualTo(1);
        Assertions.assertThat(countOccurrences(drawerSrc, "callback.onQuickNewTerminal();")).isEqualTo(1);
        Assertions.assertThat(drawerSrc.contains("newTermBtnView.setText(\"+ New Terminal\");")).isTrue();
        Assertions.assertThat(drawerSrc.contains("newLocalBtnView.setText(\"+ Local\");")).isTrue();

        String mainSrc =
                readSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        int onSelectIdx = mainSrc.indexOf("public void onSelectHostProfile(");
        Assertions.assertThat(onSelectIdx).isGreaterThan(0);
        int onSelectEnd = mainSrc.indexOf("refreshActiveSessionViewport(true, true);", onSelectIdx);
        Assertions.assertThat(onSelectEnd).isGreaterThan(onSelectIdx);
        Assertions.assertThat(
                        mainSrc.substring(onSelectIdx, onSelectEnd)
                                .contains("verticalTabDrawer.renderHostProfiles("))
                .isTrue();

        Assertions.assertThat(VerticalTabDrawerView.formatHeaderTitle(null)).isEqualTo("SESSIONS · 0");
        Assertions.assertThat(VerticalTabDrawerView.formatHeaderTitle("0")).isEqualTo("SESSIONS · 0");
        Assertions.assertThat(VerticalTabDrawerView.formatHeaderTitle("3/5")).isEqualTo("SESSIONS · 3/5");
        Assertions.assertThat(VerticalTabDrawerView.formatHeaderTitle("  ")).isEqualTo("SESSIONS · 0");
        Assertions.assertThat(VerticalTabDrawerView.formatNeedsInputChipLabel(1)).isEqualTo("⚡ 1 Input");
        Assertions.assertThat(VerticalTabDrawerView.formatNeedsInputChipLabel(3)).isEqualTo("⚡ 3 Input");
        Assertions.assertThat(VerticalTabDrawerView.formatNeedsInputChipLabel(0)).isEqualTo("⚡ 1 Input");
        Assertions.assertThat(VerticalTabDrawerView.formatHostsToggleLabel(false)).isEqualTo("Hosts ▸");
        Assertions.assertThat(VerticalTabDrawerView.formatHostsToggleLabel(true)).isEqualTo("Hosts ▾");
        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(null)).isEqualTo("LOCAL · This device");
        ServerProfileStore.HostProfile linuxHost =
                new ServerProfileStore.HostProfile(
                        "linux-1",
                        "Primary Workstation",
                        ServerProfileStore.OS_LINUX,
                        "192.168.100.25",
                        9443,
                        "",
                        "aa".repeat(32),
                        "",
                        1L);
        ServerProfileStore.HostProfile macHost =
                new ServerProfileStore.HostProfile(
                        "mac-1",
                        "Mac Studio",
                        ServerProfileStore.OS_MACOS,
                        "192.168.100.40",
                        9443,
                        "",
                        "bb".repeat(32),
                        "",
                        2L);
        ServerProfileStore.HostProfile noLanHost =
                new ServerProfileStore.HostProfile(
                        "local-meta",
                        "Relay Box",
                        ServerProfileStore.OS_LINUX,
                        "",
                        9443,
                        "",
                        "cc".repeat(32),
                        "",
                        3L);
        java.util.Map<String, java.util.List<ServerProfileStore.HostProfile>> grouped =
                new java.util.LinkedHashMap<>();
        grouped.put("Linux", java.util.List.of(linuxHost));
        grouped.put("macOS", java.util.List.of(macHost));
        java.util.Map<String, java.util.List<ServerProfileStore.HostProfile>> groupedWithNulls =
                new java.util.LinkedHashMap<>();
        groupedWithNulls.put("Empty", null);
        java.util.List<ServerProfileStore.HostProfile> listWithNull = new java.util.ArrayList<>();
        listWithNull.add(null);
        listWithNull.add(macHost);
        groupedWithNulls.put("macOS", listWithNull);
        Assertions.assertThat(VerticalTabDrawerView.resolveActiveHostProfile(grouped, "mac-1"))
                .isEqualTo(macHost);
        Assertions.assertThat(VerticalTabDrawerView.resolveActiveHostProfile(grouped, "missing"))
                .isEqualTo(linuxHost);
        Assertions.assertThat(VerticalTabDrawerView.resolveActiveHostProfile(groupedWithNulls, "mac-1"))
                .isEqualTo(macHost);
        Assertions.assertThat(VerticalTabDrawerView.resolveActiveHostProfile(null, "linux-1"))
                .isNull();
        Assertions.assertThat(VerticalTabDrawerView.resolveActiveHostProfile(java.util.Collections.emptyMap(), "linux-1"))
                .isNull();
        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(linuxHost))
                .isEqualTo("LOCAL · Primary Workstation");
        Assertions.assertThat(VerticalTabDrawerView.formatHostDetail(linuxHost))
                .isEqualTo("Primary Workstation, 192.168.100.25");
        Assertions.assertThat(VerticalTabDrawerView.formatHostDetail(noLanHost))
                .isEqualTo("Relay Box");
        Assertions.assertThat(VerticalTabDrawerView.formatExpandedHostRowLabel(linuxHost, true))
                .isEqualTo("● Primary Workstation · 192.168.100.25");
        Assertions.assertThat(VerticalTabDrawerView.formatExpandedHostRowLabel(noLanHost, false))
                .isEqualTo("○ Relay Box");
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }
}
