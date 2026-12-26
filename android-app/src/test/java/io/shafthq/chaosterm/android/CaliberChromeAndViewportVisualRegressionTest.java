package io.shafthq.chaosterm.android;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testng.Assert;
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
        Assert.assertEquals(ThemePalette.DARK.statusRunningFg(), 0xFF38BDF8);
        Assert.assertEquals(ThemePalette.LIGHT.statusRunningFg(), 0xFF0369A1);
        Assert.assertEquals(ThemePalette.DARK.statusRunningStroke(), 0xFF0284C7);
        Assert.assertEquals(ThemePalette.LIGHT.statusRunningStroke(), 0xFF0369A1);

        Assert.assertTrue(
                contrastRatio(ThemePalette.DARK.statusRunningFg(), ThemePalette.DARK.bgVoid) >= 7.0);
        Assert.assertTrue(
                contrastRatio(ThemePalette.DARK.statusRunningFg(), ThemePalette.DARK.rawCyanTint)
                        >= 6.5);
        Assert.assertTrue(
                contrastRatio(ThemePalette.DARK.statusRunningStroke(), ThemePalette.DARK.bgVoid)
                        >= 3.0);
        Assert.assertTrue(
                contrastRatio(ThemePalette.LIGHT.statusRunningFg(), ThemePalette.LIGHT.bgVoid)
                        >= 4.5);
        Assert.assertTrue(
                contrastRatio(
                                ThemePalette.LIGHT.statusRunningFg(),
                                ThemePalette.LIGHT.rawCyanTint)
                        >= 4.5);

        int darkThumbAlpha = ThemePalette.DARK.scrollbarThumbArgb() >>> 24;
        int lightThumbAlpha = ThemePalette.LIGHT.scrollbarThumbArgb() >>> 24;
        Assert.assertTrue(darkThumbAlpha > 0 && darkThumbAlpha < 0xFF);
        Assert.assertTrue(lightThumbAlpha > 0 && lightThumbAlpha < 0xFF);
    }

    @Test
    public void testUsableWidthReserveAndFallbackBoxGlyphAdvanceMath() {
        // 4dp ROW_HORIZ_PAD_DP * 2 + 4dp SCROLLBAR_RESERVE_DP = 12dp reserved at density 2.0f -> 24px
        Assert.assertEquals(ViewportMetricsCalculator.computeUsableRowWidthPx(1000, 0, 2.0f), 976);
        Assert.assertEquals(ViewportMetricsCalculator.computeUsableRowWidthPx(1000, 10, 2.0f), 966);

        Assert.assertEquals(ViewportMetricsCalculator.SAMPLE_64_BOX_LIGHT.length(), 64);
        Assert.assertEquals(ViewportMetricsCalculator.SAMPLE_64_BOX_HEAVY.length(), 64);
        // 1.136x fallback U+2500 advance (One UI / Noto Symbols) is preserved verbatim (<= 1.25x cap)
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.02f, 20.48f),
                20.48f,
                0.001f);
        // Pathological 2-cell CJK substitution is capped at 1.25x ASCII pitch
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, 36.0f),
                22.5f,
                0.001f);
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, 16.0f),
                18.0f,
                0.001f);
        // Non-finite or non-positive base/candidate handling never leaks NaN or Infinity
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(0f, Float.NaN), 0f, 0.001f);
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(0f, Float.POSITIVE_INFINITY),
                0f,
                0.001f);
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(-1f, -5f), 0f, 0.001f);
        Assert.assertEquals(
                ViewportMetricsCalculator.clampFallbackBoxGlyphAdvance(18.0f, Float.NaN),
                18.0f,
                0.001f);
    }

    @Test
    public void testTopHudBannerReThemingAndFocalGarnetZeroWhiteStrokeHygiene() throws Exception {
        String tpalSrc = readMainSource("ThemePalette.java");
        Assert.assertTrue(
                tpalSrc.contains("window.setBackgroundDrawable(new ColorDrawable(bgCarbon));"),
                "applySystemBars must override XML windowBackground across DayNight overrides");

        String uiKitSrc = readMainSource("TerminalUiKit.java");
        String applyBlock =
                extractBracedBlockRegex(
                        uiKitSrc,
                        "void\\s+applyTheme\\s*\\(\\s*ThemePalette\\s+pal\\s*,\\s*TerminalSessionModel\\s+active\\s*,\\s*boolean\\s+wsAuthenticated\\s*\\)");
        Assert.assertTrue(
                applyBlock.contains("topHudHeaderSlot.setBackgroundColor(pal.bgCarbon);"),
                "ChromeViews.applyTheme must re-theme topHudHeaderSlot to eliminate #FFFFFF banner frame bleed");
        Assert.assertTrue(
                applyBlock.contains("foregroundAlertOpenQuestionSheet")
                        && applyBlock.contains("pal.amberTint")
                        && applyBlock.contains("pal.emeraldTint")
                        && applyBlock.contains("pal.red")
                        && applyBlock.contains("foregroundAlertHudChip.setBackground(foregroundAlertHudBg);"),
                "ChromeViews.applyTheme must preserve Turn Done (emerald) vs NEEDS_INPUT (amber/red) alert semantics");
        Assert.assertTrue(
                applyBlock.contains("lastAnyUnreadNeedsInput ? pal.amber : pal.statusRunningFg()"),
                "ChromeViews.applyTheme must preserve lastAnyUnreadNeedsInput polarity on unread dot");
        Assert.assertTrue(
                applyBlock.contains("roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border)"),
                "applyTheme must keep partialReplayBannerView unified at d(12)");
        Assert.assertFalse(
                Pattern.compile("roundedSurface\\s*\\(\\s*pal\\.rawCyanTint\\s*,\\s*d\\(8\\)")
                        .matcher(uiKitSrc)
                        .find(),
                "partialReplayBannerView corner radius must stay unified at d(12)");

        String headerBlock =
                extractBracedBlockRegex(
                        uiKitSrc,
                        "void\\s+bindActiveSessionHeader\\s*\\([^)]*\\)");
        Assert.assertTrue(
                headerBlock.contains("pillTextColor = pal.statusRunningFg();")
                        && headerBlock.contains("pillStrokeColor = pal.statusRunningStroke();"),
                "bindActiveSessionHeader must use semantic running tokens instead of silver-white accentCyan");
        Assert.assertTrue(
                Pattern.compile(
                                "String\\s+pillKey\\s*=[^;]*\\bpillTextColor\\b[^;]*\\bpillStrokeColor\\b[^;]*\\bpillFillColor\\b[^;]*;")
                        .matcher(headerBlock)
                        .find(),
                "pillKey must include pill colors so state-pill styling cannot go stale");

        String settingsSrc = readMainSource("WorkspaceSettingsController.java");
        Assert.assertTrue(
                settingsSrc.contains("DiagnosticRetrospectiveStore.resolveAppVersionFooter(activity)"),
                "Settings dialog footer must render versionName (versionCode)");

        // All Cyber Garnet CTAs must have zero border stroke
        Assert.assertFalse(
                Pattern.compile("roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*d\\(\\d+\\)\\s*,\\s*d\\(1\\)")
                        .matcher(uiKitSrc)
                        .find(),
                "Cyber Garnet CTAs must not carry a 1dp accentCyan/border stroke");
        Assert.assertEquals(
                countMatches(uiKitSrc, "roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*d\\(12\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)"),
                4,
                "offlineRetryBtn (build + applyTheme) and agentQuestionAnswerBtn (build + applyTheme) must use 0,0 stroke");

        String dockSrc = readMainSource("TerminalKeyDockController.java");
        Assert.assertFalse(
                Pattern.compile("sendCircle\\.setStroke\\s*\\(\\s*dp\\(1\\)").matcher(dockSrc).find(),
                "Cyber Garnet composer send FAB must not draw a white accentCyan ring");
        Assert.assertEquals(
                countMatches(dockSrc, "sendCircle\\.setStroke\\s*\\(\\s*0\\s*,\\s*0\\s*\\)\\s*;"),
                2,
                "Both sendCircle build and applyTheme sites must strip stroke to 0,0");
        Assert.assertTrue(
                dockSrc.contains("primaryKeyStripScroll.setHorizontalFadingEdgeEnabled(false);")
                        && dockSrc.contains("primaryKeyStripScroll.setOverScrollMode(View.OVER_SCROLL_NEVER);")
                        && dockSrc.contains("primaryKeyStripScroll.setBackgroundColor(0x00000000);")
                        && dockSrc.contains("primaryKeyStripScroll.setPadding(0, 0, 0, 0);")
                        && dockSrc.contains("fnLp.setMarginStart(dp(6));"));

        String drawerSrc = readMainSource("VerticalTabDrawerView.java");
        Assert.assertTrue(drawerSrc.contains("theme.statusRunningFg()"));
        Assert.assertTrue(drawerSrc.contains("theme.statusRunningStroke()"));
        Assert.assertFalse(
                Pattern.compile("working\\s*\\?\\s*theme\\.accentCyan").matcher(drawerSrc).find(),
                "Drawer running dotColor must use semantic statusRunningFg instead of silver-white accentCyan");

        String copySheetSrc = readMainSource("TerminalCopySheetController.java");
        Assert.assertFalse(
                Pattern.compile(
                                "roundedSurface\\s*\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(\\d+\\)\\s*,\\s*dp\\(1\\)")
                        .matcher(copySheetSrc)
                        .find(),
                "copyUnbrokenBtn Cyber Garnet CTA must not carry a 1dp stroke");
        Assert.assertTrue(
                copySheetSrc.contains(
                        "TerminalUiKit.roundedSurface(pal.jumpPillFill, dp(14), 0, 0)"),
                "copyUnbrokenBtn must use 0,0 stroke on Cyber Garnet fill");
        Assert.assertTrue(
                uiKitSrc.contains(
                        "int strokeWidthPx = (strokeArgb >>> 24) == 0 ? 0 : dp(context, 1);"),
                "createActionPillButton must strip border stroke width to 0 for transparent strokeArgb");
        Assert.assertTrue(
                uiKitSrc.contains(
                        "int strokeWidthPx = (borderArgb >>> 24) == 0 ? 0 : dp(context, 1);"),
                "createCompactBannerButton must strip border stroke width to 0 for transparent borderArgb");
        Assert.assertTrue(
                uiKitSrc.contains(
                        "if (strokeWidthPx > 0 && (strokeArgb >>> 24) != 0)"),
                "roundedSurface must ignore strokeWidthPx when strokeArgb alpha is 0");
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
        Assert.assertEquals(
                countMatches(
                        copySheetSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)"),
                3,
                "pasteIntoBoxBtn, pasteAndSubmitBtn, and customReplyBtn must pass 0 stroke");
        Assert.assertEquals(
                countMatches(
                        authSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)"),
                2,
                "permissionSerialBtn and unauthSignInBtn must pass 0 stroke on build");
        Assert.assertEquals(
                countMatches(
                        authSrc,
                        "TerminalUiKit\\.roundedSurface\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(24\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)"),
                2,
                "permissionSerialBtn and unauthSignInBtn must use 0,0 stroke on restyle");
        Assert.assertEquals(
                countMatches(
                        settingsSrc,
                        "pal\\.jumpPillFill\\s*,\\s*pal\\.jumpPillText\\s*,\\s*0\\s*\\)"),
                1,
                "Diagnostics copyBtn must pass 0 stroke");
        Assert.assertEquals(
                countMatches(
                        settingsSrc,
                        "TerminalUiKit\\.roundedSurface\\(\\s*pal\\.jumpPillFill\\s*,\\s*dp\\(10\\)\\s*,\\s*0\\s*,\\s*0\\s*\\)"),
                1,
                "saveReconnectBtn must use 0,0 stroke on restyle");
        Assert.assertTrue(
                copySheetSrc.contains("copyWithBreaksBtnRef[0] = copyWithBreaksBtn;"),
                "copyWithBreaksBtnRef must bind copyWithBreaksBtn so refreshCopyUi toggles visibility");
        Assert.assertTrue(
                Pattern.compile(
                                "copyWithBreaksBtnRef\\[0\\]\\.setVisibility\\(\\s*"
                                        + "preserveBreaks\\s*\\?\\s*View\\.GONE\\s*:\\s*View\\.VISIBLE\\s*\\)\\s*;")
                        .matcher(copySheetSrc)
                        .find(),
                "copyWithBreaksBtn must hide on PRESERVE_LINE_BREAKS and restore View.VISIBLE otherwise");
    }

    @Test
    public void testOverlayScrollbarTopPaddingClipAndHeightPinGuards() throws Exception {
        String vszSrc = readMainSource("ViewportScrollAndZoomController.java");
        Assert.assertTrue(vszSrc.contains("terminalListView.setClipToPadding(true);"));
        Assert.assertTrue(
                vszSrc.contains("terminalListView.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);"));
        Assert.assertTrue(vszSrc.contains("terminalListView.setScrollbarFadingEnabled(true);"));
        Assert.assertTrue(vszSrc.contains("terminalListView.setScrollBarDefaultDelayBeforeFade(900);"));
        Assert.assertTrue(vszSrc.contains("terminalListView.setScrollBarFadeDuration(250);"));
        Assert.assertFalse(
                vszSrc.contains("terminalListView.setFastScrollEnabled(wantFastScroll);"),
                "Legacy un-themed Material FastScroller slab must stay disabled");
        Assert.assertTrue(vszSrc.contains("Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q"));
        Assert.assertTrue(vszSrc.contains("applyThemedScrollbarDrawables(pal);"));
        Assert.assertTrue(
                Pattern.compile(
                                "if\\s*\\(\\s*listHeightChangedNow\\s*\\)\\s*\\{\\s*if\\s*\\(\\s*!activeListTouchDown\\s*&&\\s*!userTouchGestureArmedFling\\s*&&\\s*ctrl\\.isFollowingTail\\(\\)\\s*\\)\\s*\\{\\s*applyScrollAction\\(ctrl\\.onViewportHeightOrFontChanged\\(\\)\\);")
                        .matcher(vszSrc)
                        .find(),
                "listHeightChangedNow must re-pin only when following tail without active touch/fling");
        int inLayoutIdx = vszSrc.indexOf("boolean inLayout = terminalListView.isInLayout();");
        int smoothStopIdx = vszSrc.indexOf("terminalListView.smoothScrollBy(0, 0);", inLayoutIdx);
        Assert.assertTrue(
                inLayoutIdx > 0 && smoothStopIdx > inLayoutIdx,
                "smoothScrollBy(0, 0) must run after the inLayout guard in pinActiveListToExactBottom");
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
            Assert.assertNotNull(found, fileName + " expected violation but none found");
        } else {
            Assert.assertNull(
                    found, fileName + " must pass 0 stroke on Cyber Garnet CTAs, got: " + found);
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
        Assert.assertTrue(m.find(), "Missing block matching: " + headerRegex);
        int open = src.indexOf('{', m.end());
        Assert.assertTrue(open >= 0, "Missing opening brace for: " + headerRegex);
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
        Assert.fail("Unclosed brace for: " + headerRegex);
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
