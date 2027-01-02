package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.ChaosTerminalVersion;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite guarding Caliber v2.0 DayNight HUD/banner polarity sync,
 * semantic 4-color running status tokens, focal Cyber Garnet CTA stroke hygiene, overlay
 * scrollbar theming (zero legacy FastScroller slab), top-padding row clipping prevention,
 * and homogeneous box-drawing cell-advance measurement.
 */
public final class CaliberChromeAndViewportVisualRegressionTest {

    @Test
    public void testSemanticRunningAndScrollbarTokensMeetWcagContrast() {
        Assertions.assertThat(ThemePalette.DARK.statusRunningFg()).isEqualTo(0xFFCBD5E1);
        Assertions.assertThat(ThemePalette.LIGHT.statusRunningFg()).isEqualTo(0xFF0F172A);
        Assertions.assertThat(ThemePalette.DARK.statusRunningStroke()).isEqualTo(0xFF64748B);
        Assertions.assertThat(ThemePalette.LIGHT.statusRunningStroke()).isEqualTo(0xFF526378);
        Assertions.assertThat(ThemePalette.DARK.statusRunningDot()).isEqualTo(0xFF38BDF8);
        Assertions.assertThat(ThemePalette.LIGHT.statusRunningDot()).isEqualTo(0xFF0369A1);

        Assertions.assertThat(contrastRatio(ThemePalette.DARK.statusRunningFg(), ThemePalette.DARK.bgVoid) >= 7.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.statusRunningFg(), ThemePalette.DARK.rawCyanTint)
                        >= 6.5).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.statusRunningStroke(), ThemePalette.DARK.bgVoid)
                        >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.statusRunningDot(), ThemePalette.DARK.rawCyanTint)
                        >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.statusRunningFg(), ThemePalette.LIGHT.bgVoid)
                        >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(
                                ThemePalette.LIGHT.statusRunningFg(),
                                ThemePalette.LIGHT.rawCyanTint)
                        >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.statusRunningStroke(), ThemePalette.LIGHT.bgVoid)
                        >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.statusRunningDot(), ThemePalette.LIGHT.rawCyanTint)
                        >= 4.5).isTrue();

        int darkThumbAlpha = ThemePalette.DARK.scrollbarThumbArgb() >>> 24;
        int lightThumbAlpha = ThemePalette.LIGHT.scrollbarThumbArgb() >>> 24;
        Assertions.assertThat(darkThumbAlpha > 0 && darkThumbAlpha < 0xFF).isTrue();
        Assertions.assertThat(lightThumbAlpha > 0 && lightThumbAlpha < 0xFF).isTrue();
    }

    @Test
    public void testUsableWidthReserveAndFallbackBoxGlyphAdvanceMath() {
        // 4dp ROW_HORIZ_PAD_DP * 2 + 4dp SCROLLBAR_RESERVE_DP = 12dp reserved at density 2.0f -> 24px
        Assertions.assertThat(ViewportMetricsCalculator.computeUsableRowWidthPx(1000, 0, 2.0f)).isEqualTo(976);
        Assertions.assertThat(ViewportMetricsCalculator.computeUsableRowWidthPx(1000, 10, 2.0f)).isEqualTo(966);

        Assertions.assertThat(ViewportMetricsCalculator.SAMPLE_64_BOX_LIGHT.length()).isEqualTo(64);
        Assertions.assertThat(ViewportMetricsCalculator.SAMPLE_64_BOX_HEAVY.length()).isEqualTo(64);
        // 1.136x fallback U+2500 advance (One UI / Noto Symbols) is preserved verbatim (<= 1.25x cap)
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.02f, 20.48f)).isCloseTo(20.48f, Assertions.within(0.001f));
        // Pathological 2-cell CJK substitution is capped at 1.25x ASCII pitch
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, 36.0f)).isCloseTo(22.5f, Assertions.within(0.001f));
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, 16.0f)).isCloseTo(18.0f, Assertions.within(0.001f));
        // Non-finite or non-positive base/candidate handling never leaks NaN or Infinity
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(0f, Float.NaN)).isCloseTo(0f, Assertions.within(0.001f));
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(0f, Float.POSITIVE_INFINITY)).isCloseTo(0f, Assertions.within(0.001f));
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(-1f, -5f)).isCloseTo(0f, Assertions.within(0.001f));
        Assertions.assertThat(ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, Float.NaN)).isCloseTo(18.0f, Assertions.within(0.001f));
    }

    @Test
    public void testTopHudBannerReThemingAndFocalGarnetZeroWhiteStrokeHygiene() throws Exception {
        String tpalSrc = readMainSource("ThemePalette.java");
        Assertions.assertThat(tpalSrc.contains("window.setBackgroundDrawable(new ColorDrawable(bgCarbon));")).as("%s", "applySystemBars must override XML windowBackground across DayNight overrides").isTrue();

        String uiKitSrc = readMainSource("TerminalUiKit.java");
        String applyBlock =
                extractBracedBlockRegex(
                        uiKitSrc,
                        "void\\s+applyTheme\\s*\\(\\s*ThemePalette\\s+pal\\s*,\\s*TerminalSessionModel\\s+active\\s*,\\s*boolean\\s+wsAuthenticated\\s*\\)");
        Assertions.assertThat(applyBlock.contains("topHudHeaderSlot.setBackgroundColor(pal.bgCarbon);")).as("%s", "ChromeViews.applyTheme must re-theme topHudHeaderSlot to eliminate #FFFFFF banner frame bleed").isTrue();
        Assertions.assertThat(applyBlock.contains("foregroundAlertOpenQuestionSheet")
                        && applyBlock.contains("pal.amberTint")
                        && applyBlock.contains("pal.emeraldTint")
                        && applyBlock.contains("pal.red")
                        && applyBlock.contains("foregroundAlertHudChip.setBackground(foregroundAlertHudBg);")).as("%s", "ChromeViews.applyTheme must preserve Turn Done (emerald) vs NEEDS_INPUT (amber/red) alert semantics").isTrue();
        Assertions.assertThat(applyBlock.contains("lastAnyUnreadNeedsInput ? pal.amber : pal.statusRunningDot()")).as("%s", "ChromeViews.applyTheme must preserve lastAnyUnreadNeedsInput polarity on unread dot").isTrue();
        Assertions.assertThat(applyBlock.contains("roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border)")).as("%s", "applyTheme must keep partialReplayBannerView unified at d(12)").isTrue();
        Assertions.assertThat(Pattern.compile("roundedSurface\\s*\\(\\s*pal\\.rawCyanTint\\s*,\\s*d\\(8\\)")
                        .matcher(uiKitSrc)
                        .find()).as("%s", "partialReplayBannerView corner radius must stay unified at d(12)").isFalse();

        String headerBlock =
                extractBracedBlockRegex(
                        uiKitSrc,
                        "void\\s+bindActiveSessionHeader\\s*\\([^)]*\\)");
        Assertions.assertThat(headerBlock.contains("pillTextColor = pal.statusRunningFg();")
                        && headerBlock.contains("pillStrokeColor = pal.statusRunningStroke();")).as("%s", "bindActiveSessionHeader must use semantic running tokens instead of silver-white accentCyan").isTrue();
        Assertions.assertThat(Pattern.compile(
                                "String\\s+pillKey\\s*=[^;]*\\bpillTextColor\\b[^;]*\\bpillStrokeColor\\b[^;]*\\bpillFillColor\\b[^;]*;")
                        .matcher(headerBlock)
                        .find()).as("%s", "pillKey must include pill colors so state-pill styling cannot go stale").isTrue();

        String settingsSrc = readMainSource("WorkspaceSettingsController.java");
        Assertions.assertThat(settingsSrc.contains("DiagnosticRetrospectiveStore.resolveAppVersionFooter(activity)")).as("%s", "Settings dialog footer must render versionName (versionCode)").isTrue();

        // All Cyber Garnet CTAs must have zero border stroke
        Assertions.assertThat(Pattern.compile("roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*d\\(\\d+\\)\\s*,\\s*d\\(1\\)")
                        .matcher(uiKitSrc)
                        .find()).as("%s", "Cyber Garnet CTAs must not carry a 1dp accentCyan/border stroke").isFalse();
        Assertions.assertThat(countMatches(uiKitSrc, "roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*d\\(12\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)")).as("%s", "offlineRetryBtn (build + applyTheme) and agentQuestionAnswerBtn (build + applyTheme) must use 0,0 stroke").isEqualTo(4);

        String dockSrc = readMainSource("TerminalKeyDockController.java");
        Assertions.assertThat(Pattern.compile("sendCircle\\.setStroke\\s*\\(\\s*dp\\(1\\)").matcher(dockSrc).find()).as("%s", "Cyber Garnet composer send FAB must not draw a white accentCyan ring").isFalse();
        Assertions.assertThat(countMatches(dockSrc, "sendCircle\\.setStroke\\s*\\(\\s*0\\s*,\\s*0\\s*\\)\\s*;")).as("%s", "Both sendCircle build and applyTheme sites must strip stroke to 0,0").isEqualTo(2);
        Assertions.assertThat(dockSrc.contains("primaryKeyStripScroll.setHorizontalFadingEdgeEnabled(true);")
                        && dockSrc.contains("primaryKeyStripScroll.setFadingEdgeLength(dp(PRIMARY_STRIP_FADING_EDGE_DP));")
                        && dockSrc.contains("primaryKeyStripScroll.setOverScrollMode(View.OVER_SCROLL_NEVER);")
                        && dockSrc.contains("primaryKeyStripScroll.setBackgroundColor(0x00000000);")
                        && dockSrc.contains("primaryKeyStripScroll.setClipToPadding(false);")
                        && dockSrc.contains("dp(PRIMARY_STRIP_END_PADDING_DP), 0, dp(PRIMARY_STRIP_END_PADDING_DP), 0")
                        && dockSrc.contains("computeFadingEdgeStrength(canScrollHorizontally(-1))")
                        && dockSrc.contains("computeFadingEdgeStrength(canScrollHorizontally(1))")
                        && dockSrc.contains("primaryStripDivider")
                        && dockSrc.contains("fnLp.setMarginStart(dp(6));")).isTrue();

        String drawerSrc = readMainSource("VerticalTabDrawerView.java");
        Assertions.assertThat(drawerSrc.contains("theme.statusRunningFg()")).isTrue();
        Assertions.assertThat(drawerSrc.contains("theme.statusRunningStroke()")).isTrue();
        Assertions.assertThat(Pattern.compile("working\\s*\\?\\s*theme\\.accentCyan").matcher(drawerSrc).find()).as("%s", "Drawer running dotColor must use semantic statusRunningDot instead of silver-white accentCyan").isFalse();

        String copySheetSrc = readMainSource("TerminalCopySheetController.java");
        Assertions.assertThat(Pattern.compile(
                                "roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(\\d+\\)\\s*,\\s*dp\\(1\\)")
                        .matcher(copySheetSrc)
                        .find()).as("%s", "copyUnbrokenBtn Cyber Garnet CTA must not carry a 1dp stroke").isFalse();
        Assertions.assertThat(copySheetSrc.contains(
                        "TerminalUiKit.roundedSurface(pal.jumpPillFill, dp(14), 0, 0)")).as("%s", "copyUnbrokenBtn must use 0,0 stroke on Cyber Garnet fill").isTrue();
        Assertions.assertThat(uiKitSrc.contains(
                        "int strokeWidthPx = (strokeArgb >>> 24) == 0 ? 0 : dp(context, 1);")).as("%s", "createActionPillButton must strip border stroke width to 0 for transparent strokeArgb").isTrue();
        Assertions.assertThat(uiKitSrc.contains(
                        "int strokeWidthPx = (borderArgb >>> 24) == 0 ? 0 : dp(context, 1);")).as("%s", "createCompactBannerButton must strip border stroke width to 0 for transparent borderArgb").isTrue();
        Assertions.assertThat(uiKitSrc.contains(
                        "if (strokeWidthPx > 0 && (strokeArgb >>> 24) != 0)")).as("%s", "roundedSurface must ignore strokeWidthPx when strokeArgb alpha is 0").isTrue();
        assertZeroGarnetCtaStroke(
                "selfTest-action-bad",
                "createActionPillButton(a, \"x\", pal.jumpPillFill, 0xFFFFFFFF, pal.accentCyan);",
                true);
        assertZeroGarnetCtaStroke(
                "selfTest-action-comment-ok",
                "createActionPillButton(a, \"x\", theme.jumpPillFill, theme.jumpPillText, 0 /* flat */);",
                false);
        assertZeroGarnetCtaStroke(
                "selfTest-rounded-nested-bad",
                "roundedSurface(ThemePalette.DARK.jumpPillFill, helper(a, 0, b), dp(1), pal.accentCyan);",
                true);
        assertZeroGarnetCtaStroke(
                "selfTest-rounded-nested-ok",
                "roundedSurface(pal.jumpPillFill, Math.max(0, dp(12)), 0, 0);",
                false);
        assertZeroGarnetCtaStroke(
                "selfTest-rounded-hexzero-ok",
                "roundedSurface(pal.jumpPillFill, dp(24), 0x0, 0);",
                false);
        String authSrc = readMainSource("AuthAndLockScreensController.java");
        Path mainDir = resolveAndroidMainDir();
        try (var stream = Files.walk(mainDir)) {
            List<Path> javaFiles =
                    stream.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".java"))
                            .sorted()
                            .toList();
            for (Path javaFile : javaFiles) {
                assertZeroGarnetCtaStroke(
                        mainDir.relativize(javaFile).toString(), Files.readString(javaFile), false);
            }
        }
        Assertions.assertThat(countMatches(
                        copySheetSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)")).as("%s", "pasteIntoBoxBtn, pasteAndSubmitBtn, and customReplyBtn must pass 0 stroke").isEqualTo(3);
        Assertions.assertThat(countMatches(
                        authSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)")).as("%s", "permissionSerialBtn and unauthSignInBtn must pass 0 stroke on build").isEqualTo(2);
        Assertions.assertThat(countMatches(
                        authSrc,
                        "TerminalUiKit\\.roundedSurface\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(24\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)")).as("%s", "permissionSerialBtn and unauthSignInBtn must use 0,0 stroke on restyle").isEqualTo(2);
        Assertions.assertThat(countMatches(
                        settingsSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)")).as("%s", "Diagnostics copyBtn must pass 0 stroke").isEqualTo(1);
        Assertions.assertThat(countMatches(
                        settingsSrc,
                        "TerminalUiKit\\.roundedSurface\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(10\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)")).as("%s", "saveReconnectBtn must use 0,0 stroke on restyle").isEqualTo(1);
        Assertions.assertThat(copySheetSrc.contains("copyWithBreaksBtnRef[0] = copyWithBreaksBtn;")).as("%s", "copyWithBreaksBtnRef must bind copyWithBreaksBtn so refreshCopyUi toggles visibility").isTrue();
        Assertions.assertThat(Pattern.compile(
                                "copyWithBreaksBtnRef\\[0\\]\\.setVisibility\\(\\s*"
                                        + "preserveBreaks\\s*\\?\\s*View\\.GONE\\s*:\\s*View\\.VISIBLE\\s*\\)\\s*;")
                        .matcher(copySheetSrc)
                        .find()).as("%s", "copyWithBreaksBtn must hide on PRESERVE_LINE_BREAKS and restore View.VISIBLE otherwise").isTrue();
    }

    @Test
    public void testOverlayScrollbarTopPaddingClipAndHeightPinGuards() throws Exception {
        String vszSrc = readMainSource("ViewportScrollAndZoomController.java");
        Assertions.assertThat(vszSrc.contains("terminalListView.setClipToPadding(true);")).isTrue();
        Assertions.assertThat(vszSrc.contains("terminalListView.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);")).isTrue();
        Assertions.assertThat(vszSrc.contains("terminalListView.setScrollbarFadingEnabled(true);")).isTrue();
        Assertions.assertThat(vszSrc.contains("terminalListView.setScrollBarDefaultDelayBeforeFade(900);")).isTrue();
        Assertions.assertThat(vszSrc.contains("terminalListView.setScrollBarFadeDuration(250);")).isTrue();
        Assertions.assertThat(vszSrc.contains("terminalListView.setFastScrollEnabled(wantFastScroll);")).as("%s", "Legacy un-themed Material FastScroller slab must stay disabled").isFalse();
        Assertions.assertThat(vszSrc.contains("Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q")).isTrue();
        Assertions.assertThat(vszSrc.contains("applyThemedScrollbarDrawables(pal);")).isTrue();
        Assertions.assertThat(Pattern.compile(
                                "if\\s*\\(\\s*listHeightChangedNow\\s*\\)\\s*\\{\\s*if\\s*\\(\\s*!activeListTouchDown\\s*&&\\s*!userTouchGestureArmedFling\\s*&&\\s*ctrl\\.isFollowingTail\\(\\)\\s*\\)\\s*\\{\\s*applyScrollAction\\(ctrl\\.onViewportHeightOrFontChanged\\(\\)\\);")
                        .matcher(vszSrc)
                        .find()).as("%s", "listHeightChangedNow must re-pin only when following tail without active touch/fling").isTrue();
        int inLayoutIdx = vszSrc.indexOf("boolean inLayout = terminalListView.isInLayout();");
        int smoothStopIdx = vszSrc.indexOf("terminalListView.smoothScrollBy(0, 0);", inLayoutIdx);
        Assertions.assertThat(inLayoutIdx > 0 && smoothStopIdx > inLayoutIdx).as("%s", "smoothScrollBy(0, 0) must run after the inLayout guard in pinActiveListToExactBottom").isTrue();
    }

    @Test
    public void testSettingsCalmPillsExplicitNotificationCloseAndZeroChromeEmDash()
            throws Exception {
        String settingsSrc = readMainSource("WorkspaceSettingsController.java");
        String notifDialog =
                extractBracedBlockRegex(
                        settingsSrc, "void\\s+showNotificationPermissionSettingsDialog\\s*\\(\\s*\\)");
        Assertions.assertThat(notifDialog.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(notifDialog.contains("\"Close notification permission dialog\"")).isTrue();
        Assertions.assertThat(notifDialog.contains("dialogRef[0].dismiss();")).isTrue();
        Assertions.assertThat(notifDialog.contains("dialogRef[0] = dialog;")).isTrue();
        Assertions.assertThat(notifDialog.contains(".setCustomTitle(header)")).isTrue();
        Assertions.assertThat(notifDialog.contains(".setTitle(")).isFalse();

        String togglePill =
                extractBracedBlockRegex(
                        settingsSrc,
                        "private\\s+void\\s+styleSettingsTogglePill\\s*\\([^)]*\\)");
        Assertions.assertThat(togglePill.contains("pal.emeraldTint")).isFalse();
        Assertions.assertThat(togglePill.contains("roundedSurface(\n                        pal.bgElevated,\n                        dp(16),\n                        dp(1),\n                        pal.border)")).isTrue();
        Assertions.assertThat(togglePill.contains("appendColoredSpan(ssb, \"\\u25CF \", pal.emerald);")).isTrue();
        Assertions.assertThat(togglePill.contains("appendColoredSpan(ssb, \"ON\", pal.textPrimary);")).isTrue();

        Assertions.assertThat(settingsSrc.contains("online ? pal.emeraldTint : pal.amberTint")).isFalse();
        Assertions.assertThat(settingsSrc.contains("online ? pal.emerald : pal.amber);\n                    appendColoredSpan(transportSsb, labelText, pal.textPrimary);")).isTrue();
        Assertions.assertThat(settingsSrc.contains("transportBadgeTv.setBackground(\n                            TerminalUiKit.roundedSurface(\n                                    pal.bgElevated, dp(10), dp(1), pal.border));")).isTrue();

        for (String file :
                List.of(
                        "AguiInterruptApprovalSheet.java",
                        "MainActivity.java",
                        "MtlsWsClient.java",
                        "WorkspaceSettingsController.java",
                        "TerminalCopySheetController.java")) {
            String src = readMainSource(file);
            Assertions.assertThat(src.indexOf('\u2014'))
                    .as("%s must not contain U+2014 em-dash", file)
                    .isEqualTo(-1);
        }
    }

    private static final Pattern JUMP_PILL_FILL_REF_RE =
            Pattern.compile("(?:^|[^A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_.]*\\.)?jumpPillFill$");
    private static final Pattern ZERO_INT_LITERAL_RE =
            Pattern.compile("^(?:0|0[xX]0+)[lL]?$");

    private static void assertZeroGarnetCtaStroke(
            String fileName, String rawSrc, boolean expectViolation) {
        String src = stripJavaCommentsAndStrings(rawSrc);
        String found = null;
        for (List<String> args : extractCallArgumentLists(src, "createActionPillButton")) {
            if (args.size() == 5
                    && JUMP_PILL_FILL_REF_RE.matcher(args.get(2).trim()).find()
                    && !ZERO_INT_LITERAL_RE.matcher(args.get(4).trim()).matches()) {
                found = "createActionPillButton stroke=" + args.get(4).trim();
            }
        }
        for (List<String> args : extractCallArgumentLists(src, "createCompactBannerButton")) {
            if (args.size() == 5
                    && JUMP_PILL_FILL_REF_RE.matcher(args.get(2).trim()).find()
                    && !ZERO_INT_LITERAL_RE.matcher(args.get(4).trim()).matches()) {
                found = "createCompactBannerButton stroke=" + args.get(4).trim();
            }
        }
        for (List<String> args : extractCallArgumentLists(src, "roundedSurface")) {
            if (args.size() == 4
                    && JUMP_PILL_FILL_REF_RE.matcher(args.get(0).trim()).find()
                    && !ZERO_INT_LITERAL_RE.matcher(args.get(2).trim()).matches()) {
                found = "roundedSurface strokeWidth=" + args.get(2).trim();
            }
        }
        if (expectViolation) {
            Assertions.assertThat(found).as("%s", fileName + " expected violation but none found").isNotNull();
        } else {
            Assertions.assertThat(found).as("%s", fileName + " must pass 0 stroke on Cyber Garnet CTAs, got: " + found).isNull();
        }
    }

    private static List<List<String>> extractCallArgumentLists(String src, String methodName) {
        List<List<String>> calls = new ArrayList<>();
        Pattern callPat = Pattern.compile("\\b" + Pattern.quote(methodName) + "\\s*\\(");
        Matcher m = callPat.matcher(src);
        while (m.find()) {
            int openIdx = m.end() - 1;
            int depth = 0;
            int argStart = openIdx + 1;
            List<String> args = new ArrayList<>();
            for (int i = openIdx; i < src.length(); i++) {
                char c = src.charAt(i);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                    if (depth == 0) {
                        args.add(src.substring(argStart, i));
                        calls.add(args);
                        break;
                    }
                } else if (c == ',' && depth == 1) {
                    args.add(src.substring(argStart, i));
                    argStart = i + 1;
                }
            }
        }
        return calls;
    }

    private static String stripJavaCommentsAndStrings(String src) {
        StringBuilder out = new StringBuilder(src.length());
        int i = 0;
        int n = src.length();
        while (i < n) {
            char c = src.charAt(i);
            char next = (i + 1 < n) ? src.charAt(i + 1) : 0;
            if (c == '/' && next == '/') {
                while (i < n && src.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && next == '*') {
                i += 2;
                while (i + 1 < n && !(src.charAt(i) == '*' && src.charAt(i + 1) == '/')) {
                    i++;
                }
                i += 2;
            } else if (c == '"') {
                out.append("\"\"");
                i++;
                while (i < n) {
                    if (src.charAt(i) == '\\') {
                        i += 2;
                    } else if (src.charAt(i) == '"') {
                        i++;
                        break;
                    } else {
                        i++;
                    }
                }
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    @Test
    public void testSettingsFooterMatchesManifestAndCalVerStamping() throws Exception {
        Path manifestPath = Path.of("android-app/src/main/AndroidManifest.xml");
        if (!Files.isRegularFile(manifestPath)) {
            manifestPath = Path.of("src/main/AndroidManifest.xml");
        }
        String manifest = Files.readString(manifestPath);
        Matcher verNameMatcher = Pattern.compile("android:versionName=\"([^\"]+)\"").matcher(manifest);
        Matcher verCodeMatcher = Pattern.compile("android:versionCode=\"(\\d+)\"").matcher(manifest);
        Assertions.assertThat(verNameMatcher.find()).as("AndroidManifest.xml must declare android:versionName").isTrue();
        Assertions.assertThat(verCodeMatcher.find()).as("AndroidManifest.xml must declare android:versionCode").isTrue();

        String manifestVersionName = verNameMatcher.group(1);
        long manifestVersionCode = Long.parseLong(verCodeMatcher.group(1));
        Assertions.assertThat(manifestVersionCode).isGreaterThan(0L);
        Assertions.assertThat(DiagnosticRetrospectiveStore.FALLBACK_APP_VERSION_NAME)
                .as("DiagnosticRetrospectiveStore fallback versionName must stay aligned with AndroidManifest.xml")
                .isEqualTo(manifestVersionName);

        String expectedManifestLabel = manifestVersionName + " (" + manifestVersionCode + ")";
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatAppVersionLabel(
                                manifestVersionName, manifestVersionCode))
                .isEqualTo(expectedManifestLabel);
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatMatchedVersionFooter(
                                manifestVersionName, manifestVersionCode, "4.20261231.11", true))
                .isEqualTo("Client " + expectedManifestLabel + " \u00B7 Daemon v4.20261231.11");
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatMatchedVersionFooter(
                                manifestVersionName, manifestVersionCode, "v4.20261231.11", true))
                .isEqualTo("Client " + expectedManifestLabel + " \u00B7 Daemon v4.20261231.11");
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatMatchedVersionFooter(
                                manifestVersionName, manifestVersionCode, "", true))
                .isEqualTo("Client " + expectedManifestLabel + " \u00B7 Daemon connected");
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatMatchedVersionFooter(
                                manifestVersionName, manifestVersionCode, "", false))
                .isEqualTo("Client " + expectedManifestLabel + " \u00B7 Daemon offline");

        // CalVer APK + daemon matched footer parity (#211, #395)
        int calverCode = ChaosTerminalVersion.versionToAndroidCode("4.20261231.11");
        Assertions.assertThat(calverCode).isEqualTo(400_364_011);
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatAppVersionLabel(
                                "4.20261231.11", calverCode))
                .isEqualTo("4.20261231.11 (400364011)");
        Assertions.assertThat(
                        DiagnosticRetrospectiveStore.formatMatchedVersionFooter(
                                "4.20261231.11", calverCode, "4.20261231.11", true))
                .isEqualTo("Client 4.20261231.11 (400364011) \u00B7 Daemon v4.20261231.11");

        String settingsSrc = readMainSource("WorkspaceSettingsController.java");
        Assertions.assertThat(settingsSrc)
                .contains("DiagnosticRetrospectiveStore.resolveAppVersionFooter(activity)")
                .contains("versionFooterTv.setGravity(Gravity.CENTER)")
                .contains("versionFooterTv.setTypeface(Typeface.MONOSPACE)")
                .contains("TerminalUiKit.applyCaliberTabularZero(versionFooterTv)")
                .contains("versionFooterTv.setTextColor(pal.textMuted)");
        Assertions.assertThat(
                        Pattern.compile(
                                        "versionFooterTv\\.setText\\(\\s*DiagnosticRetrospectiveStore\\.resolveMatchedVersionFooter\\(\\s*activity\\s*,\\s*DiagnosticRetrospectiveStore\\.latestServerHealth\\(\\)\\s*,\\s*online\\s*\\)\\s*\\)\\s*;")
                                .matcher(settingsSrc)
                                .find())
                .as("refreshSettingsUi must update versionFooterTv with resolveMatchedVersionFooter(activity, latestServerHealth(), online)")
                .isTrue();
    }

    private static Path resolveAndroidMainDir() {
        Path p = Path.of("android-app/src/main/java/io/shafthq/chaosterm/android");
        if (!Files.isDirectory(p)) {
            p = Path.of("src/main/java/io/shafthq/chaosterm/android");
        }
        return p;
    }

    private static String readMainSource(String fileName) throws Exception {
        return Files.readString(resolveAndroidMainDir().resolve(fileName));
    }

    private static int countMatches(String src, String regex) {
        Matcher m = Pattern.compile(regex).matcher(src);
        int count = 0;
        while (m.find()) {
            count++;
        }
        return count;
    }

    private static String extractBracedBlockRegex(String src, String headerRegex) {
        Matcher m = Pattern.compile(headerRegex).matcher(src);
        Assertions.assertThat(m.find()).as("%s", "Missing block matching: " + headerRegex).isTrue();
        int open = src.indexOf('{', m.end());
        Assertions.assertThat(open >= 0).as("%s", "Missing opening brace for: " + headerRegex).isTrue();
        int depth = 0;
        for (int i = open; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return src.substring(open, i + 1);
                }
            }
        }
        Assertions.fail("Unclosed brace for: " + headerRegex);
        return "";
    }

    private static double contrastRatio(int argb1, int argb2) {
        double l1 = relativeLuminance(argb1);
        double l2 = relativeLuminance(argb2);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    private static double relativeLuminance(int argb) {
        double r = linearize(((argb >>> 16) & 0xFF) / 255.0);
        double g = linearize(((argb >>> 8) & 0xFF) / 255.0);
        double b = linearize((argb & 0xFF) / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double linearize(double srgb) {
        return (srgb <= 0.04045) ? (srgb / 12.92) : Math.pow((srgb + 0.055) / 1.055, 2.4);
    }
}
