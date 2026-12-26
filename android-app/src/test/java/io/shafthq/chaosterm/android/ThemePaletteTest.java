package io.shafthq.chaosterm.android;

import android.content.Context;
import android.content.res.Configuration;
import io.shafthq.chaosterm.android.ThemePalette.ThemeMode;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering {@link ThemePalette} modes, null-safe resolution/persistence
 * guards, opacity/contrast invariants, and ANSI foreground/background/dim color mapping.
 */
public final class ThemePaletteTest {

    @Test
    public void testThemeModeLabelsAndParsing() {
        Assert.assertEquals(ThemeMode.SYSTEM.displayLabel(), "System Default");
        Assert.assertEquals(ThemeMode.DARK.displayLabel(), "Dark Mode");
        Assert.assertEquals(ThemeMode.LIGHT.displayLabel(), "Light Mode");

        Assert.assertEquals(ThemeMode.fromString(null), ThemeMode.SYSTEM);
        Assert.assertEquals(ThemeMode.fromString(""), ThemeMode.SYSTEM);
        Assert.assertEquals(ThemeMode.fromString("   "), ThemeMode.SYSTEM);
        Assert.assertEquals(ThemeMode.fromString("dark"), ThemeMode.DARK);
        Assert.assertEquals(ThemeMode.fromString("  LiGhT  "), ThemeMode.LIGHT);
        Assert.assertEquals(ThemeMode.fromString("system"), ThemeMode.SYSTEM);
        Assert.assertEquals(ThemeMode.fromString("invalid-mode"), ThemeMode.SYSTEM);
    }

    @Test
    public void testResolveAndNullSafeContextGuards() {
        Assert.assertSame(ThemePalette.resolve((Configuration) null, ThemeMode.LIGHT), ThemePalette.LIGHT);
        Assert.assertSame(ThemePalette.resolve((Configuration) null, ThemeMode.DARK), ThemePalette.DARK);
        Assert.assertSame(ThemePalette.resolve((Configuration) null, ThemeMode.SYSTEM), ThemePalette.DARK);
        Assert.assertSame(ThemePalette.resolve((Context) null, ThemeMode.LIGHT), ThemePalette.LIGHT);
        Assert.assertSame(ThemePalette.resolve((Context) null, ThemeMode.DARK), ThemePalette.DARK);
        Assert.assertSame(ThemePalette.resolve((Context) null, ThemeMode.SYSTEM), ThemePalette.DARK);

        Assert.assertEquals(ThemePalette.loadThemeMode(null), ThemeMode.SYSTEM);
        ThemePalette.saveThemeMode(null, ThemeMode.DARK);
        Assert.assertTrue(ThemePalette.loadNotificationsEnabled(null));
        ThemePalette.saveNotificationsEnabled(null, false);
        ThemePalette.DARK.applySystemBars(null);
        ThemePalette.LIGHT.applySystemBars(null);
    }

    @Test
    public void testPaletteOpacityAndWcagContrastInvariants() {
        Assert.assertFalse(ThemePalette.DARK.isLight);
        Assert.assertTrue(ThemePalette.LIGHT.isLight);

        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            Assert.assertEquals(pal.bgVoid >>> 24, 0xFF);
            Assert.assertEquals(pal.bgCarbon >>> 24, 0xFF);
            Assert.assertEquals(pal.bgElevated >>> 24, 0xFF);
            Assert.assertEquals(pal.textPrimary >>> 24, 0xFF);
            Assert.assertEquals(pal.textMuted >>> 24, 0xFF);
            Assert.assertEquals(pal.terminalBg >>> 24, 0xFF);
            Assert.assertEquals(pal.terminalFg >>> 24, 0xFF);
            Assert.assertEquals(pal.cursorBg >>> 24, 0xFF);
            Assert.assertEquals(pal.cursorFg >>> 24, 0xFF);
            Assert.assertEquals(pal.jumpPillFill >>> 24, 0xFF);
            Assert.assertEquals(pal.jumpPillText >>> 24, 0xFF);
            int scrimAlpha = pal.scrim >>> 24;
            Assert.assertTrue(scrimAlpha > 0 && scrimAlpha < 0xFF);

            Assert.assertTrue(contrastRatio(pal.textPrimary, pal.bgVoid) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.textPrimary, pal.bgCarbon) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.textMuted, pal.bgCarbon) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.terminalFg, pal.terminalBg) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.jumpPillText, pal.jumpPillFill) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.cmdBubbleFg, pal.cmdBubbleBg) >= 4.5);
        }
    }

    @Test
    public void testMapTerminalBg() {
        Assert.assertEquals(ThemePalette.DARK.mapTerminalBg(0x00112233), 0x00000000);
        Assert.assertEquals(
                ThemePalette.DARK.mapTerminalBg(AnsiTerminalBuffer.DEFAULT_BG_ARGB), 0x00000000);
        Assert.assertEquals(ThemePalette.DARK.mapTerminalBg(0xFF123456), 0xFF123456);
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalBg(AnsiTerminalBuffer.DEFAULT_BG_ARGB), 0x00000000);
        Assert.assertEquals(ThemePalette.LIGHT.mapTerminalBg(0xFFABCDEF), 0xFFABCDEF);
    }

    @Test
    public void testMapTerminalFgWithoutAndroidColorStubs() {
        int rawWhite = 0xFFFFFFFF;
        int rawDark = 0xFF1E293B;

        // Dark palette preserves explicit foreground verbatim.
        Assert.assertEquals(
                ThemePalette.DARK.mapTerminalFg(rawWhite, AnsiTerminalBuffer.DEFAULT_BG_ARGB),
                rawWhite);
        Assert.assertEquals(ThemePalette.DARK.mapTerminalFg(rawDark, 0xFF000000), rawDark);

        // Light palette with default background maps default FG, preserves dark FG, and darkens
        // near-neutral bright whites/grays and chromatic bright FG via pure-Java HSV helpers.
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalFg(
                        AnsiTerminalBuffer.DEFAULT_FG_ARGB, AnsiTerminalBuffer.DEFAULT_BG_ARGB),
                ThemePalette.LIGHT.terminalFg);
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalFg(rawDark, AnsiTerminalBuffer.DEFAULT_BG_ARGB),
                rawDark);
        int mappedNeutral =
                ThemePalette.LIGHT.mapTerminalFg(0xFFF0F0F0, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assert.assertEquals(mappedNeutral >>> 24, 0xFF);
        Assert.assertTrue(contrastRatio(mappedNeutral, ThemePalette.LIGHT.terminalBg) >= 4.5);
        int mappedBrightYellow =
                ThemePalette.LIGHT.mapTerminalFg(0xFFFFFF00, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assert.assertEquals(mappedBrightYellow >>> 24, 0xFF);
        Assert.assertTrue(contrastRatio(mappedBrightYellow, ThemePalette.LIGHT.terminalBg) >= 4.5);
        int mappedBrightCyan =
                ThemePalette.LIGHT.mapTerminalFg(0xFF00FFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assert.assertEquals(mappedBrightCyan >>> 24, 0xFF);
        Assert.assertTrue(contrastRatio(mappedBrightCyan, ThemePalette.LIGHT.terminalBg) >= 4.5);
        Assert.assertEquals(
                ThemePalette.DARK.mapTerminalFg(0x00000000, AnsiTerminalBuffer.DEFAULT_BG_ARGB),
                0x00000000);
        Assert.assertEquals(
                ThemePalette.DARK.mapTerminalFg(0x80CD0000, AnsiTerminalBuffer.DEFAULT_BG_ARGB) >>> 24,
                0x80);
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalFg(0x00FFFFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB),
                0x00FFFFFF);

        // Light palette with explicit non-default background flips default FG for readability.
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalFg(AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0xFFFFFFFF),
                ThemePalette.LIGHT.terminalFg);
        Assert.assertEquals(
                ThemePalette.LIGHT.mapTerminalFg(AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0xFF111827),
                0xFFF8FAFC);
        Assert.assertEquals(ThemePalette.LIGHT.mapTerminalFg(0xFF22C55E, 0xFF111827), 0xFF22C55E);
    }

    @Test
    public void testApplyDimColor() {
        int defaultBlend =
                ThemePalette.DARK.applyDimColor(0xFFFFFFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        int expectedR = Math.round(0xFF * 0.45f + ((ThemePalette.DARK.terminalBg >>> 16) & 0xFF) * 0.55f);
        int expectedG = Math.round(0xFF * 0.45f + ((ThemePalette.DARK.terminalBg >>> 8) & 0xFF) * 0.55f);
        int expectedB = Math.round(0xFF * 0.45f + (ThemePalette.DARK.terminalBg & 0xFF) * 0.55f);
        Assert.assertEquals(
                defaultBlend, 0xFF000000 | (expectedR << 16) | (expectedG << 8) | expectedB);

        int explicitBlend = ThemePalette.LIGHT.applyDimColor(0xFF000000, 0xFFFFFFFF);
        Assert.assertEquals(explicitBlend, 0xFF8C8C8C);

        int sameBlend = ThemePalette.LIGHT.applyDimColor(0xFF123456, 0xFF123456);
        Assert.assertEquals(sameBlend, 0xFF123456);
    }

    @Test
    public void testDarkModeAnsiContrastWcagAa() {
        int[] palette = {
            0xFF000000, 0xFFCD0000, 0xFF00CD00, 0xFFCDCD00,
            0xFF0000EE, 0xFFCD00CD, 0xFF00CDCD, 0xFFE5E5E5,
            0xFF7F7F7F, 0xFFFF0000, 0xFF00FF00, 0xFFFFFF00,
            0xFF5C5CFF, 0xFFFF00FF, 0xFF00FFFF, 0xFFFFFFFF
        };
        int bg = ThemePalette.DARK.terminalBg;
        Assert.assertEquals(bg, 0xFF0F172A);

        int mappedBlue =
                ThemePalette.DARK.mapTerminalFg(0xFF0000EE, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assert.assertEquals(mappedBlue, 0xFF93C5FD);
        Assert.assertTrue(contrastRatio(mappedBlue, bg) >= 7.5);

        for (int i = 0; i < palette.length; i++) {
            int mapped =
                    ThemePalette.DARK.mapTerminalFg(palette[i], AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assert.assertTrue(
                    ratio >= 4.5,
                    "Dark mode ANSI palette[" + i + "] contrast " + ratio + " < 4.5");
        }

        int[] edges = {0xFF5C5CFF, 0xFF000080, 0xFF5500AA, 0xFF0000FF, 0xFF200040, 0xFFCD0000, 0xFF00001C};
        for (int edge : edges) {
            int mapped = ThemePalette.DARK.mapTerminalFg(edge, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assert.assertTrue(
                    ratio >= 4.5,
                    String.format("Dark mode edge 0x%08X -> 0x%08X contrast %.2f < 4.5", edge, mapped, ratio));
            // Explicit non-default background must stay untouched.
            Assert.assertEquals(ThemePalette.DARK.mapTerminalFg(edge, 0xFF1E293B), edge);
        }
    }

    @Test
    public void testResolveUiModeForSystemAndOverrides() {
        Assert.assertSame(
                ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_NO, ThemeMode.SYSTEM),
                ThemePalette.LIGHT);
        Assert.assertSame(
                ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_YES, ThemeMode.SYSTEM),
                ThemePalette.DARK);
        Assert.assertSame(
                ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_UNDEFINED, ThemeMode.SYSTEM),
                ThemePalette.DARK);
        Assert.assertSame(ThemePalette.resolveUiMode(0, ThemeMode.SYSTEM), ThemePalette.DARK);

        Assert.assertSame(
                ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_YES, ThemeMode.LIGHT),
                ThemePalette.LIGHT);
        Assert.assertSame(
                ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_NO, ThemeMode.DARK),
                ThemePalette.DARK);
        Assert.assertEquals(ThemePalette.loadThemeMode(null), ThemeMode.SYSTEM);
    }

    @Test
    public void testCaliberTokensZeroForbiddenHexesAndExtendedContrast() throws Exception {
        Assert.assertEquals(ThemePalette.DARK.bgVoid, 0xFF0F172A);
        Assert.assertEquals(ThemePalette.DARK.terminalBg, 0xFF0F172A);
        Assert.assertEquals(ThemePalette.DARK.border, 0xFF64748B);
        Assert.assertEquals(ThemePalette.DARK.modOffBorder, 0xFF64748B);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgVoid) >= 3.0);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgElevated) >= 3.0);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.rawCyanTint) >= 3.0);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.bgVoid) >= 3.0);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.bgElevated) >= 3.0);
        Assert.assertTrue(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.rawCyanTint) >= 3.0);
        Assert.assertEquals(ThemePalette.DARK.jumpPillFill, 0xFFC4162A);
        Assert.assertEquals(ThemePalette.DARK.accentBlue, 0xFFC4162A);
        Assert.assertEquals(ThemePalette.DARK.textPrimary, 0xFFFFFFFF);

        Assert.assertEquals(ThemePalette.LIGHT.bgVoid, 0xFFFFFFFF);
        Assert.assertEquals(ThemePalette.LIGHT.terminalBg, 0xFFFFFFFF);
        Assert.assertEquals(ThemePalette.LIGHT.textPrimary, 0xFF181D27);
        Assert.assertEquals(ThemePalette.LIGHT.accentCyan, 0xFF00335C);
        Assert.assertEquals(ThemePalette.LIGHT.cmdBubbleFg, 0xFF00335C);
        Assert.assertEquals(ThemePalette.LIGHT.modOffBorder, 0xFF526378);
        Assert.assertEquals(ThemePalette.LIGHT.jumpPillFill, 0xFFC4162A);
        Assert.assertEquals(ThemePalette.LIGHT.red, 0xFFC4162A);

        Set<Integer> forbiddenRgb =
                Set.of(0x005596, 0x06080D, 0x10141C, 0xFF3B4D, 0x2F7DFF, 0x61D4FF, 0xF2F7FF);
        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            for (Field field : ThemePalette.class.getFields()) {
                if (field.getType() == int.class && !java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    int rgb = field.getInt(pal) & 0x00FFFFFF;
                    Assert.assertFalse(
                            forbiddenRgb.contains(rgb),
                            String.format("Forbidden hex #%06X in ThemePalette.%s", rgb, field.getName()));
                }
            }
            Assert.assertTrue(contrastRatio(pal.textMuted, pal.bgElevated) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.accentCyan, pal.bgVoid) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.accentCyan, pal.deepIonTint) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.emerald, pal.emeraldTint) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.amber, pal.amberTint) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.red, pal.redTint) >= 4.5);
            Assert.assertTrue(contrastRatio(pal.red, pal.bgVoid) >= 4.5);
        }
        Assert.assertTrue(contrastRatio(ThemePalette.LIGHT.accentBlue, ThemePalette.LIGHT.bgVoid) >= 4.5);
        Assert.assertTrue(contrastRatio(ThemePalette.LIGHT.modOffBorder, ThemePalette.LIGHT.bgVoid) >= 4.5);
    }

    @Test
    public void testDayNightStylesAndColorsAndLiveUiModeContract() throws Exception {
        Path mainRoot = resolveAndroidMainRoot();
        String colorsXml = Files.readString(mainRoot.resolve("res/values/colors.xml"));
        String lightStylesXml = Files.readString(mainRoot.resolve("res/values/styles.xml"));
        String darkStylesXml = Files.readString(mainRoot.resolve("res/values-night/styles.xml"));
        String manifestXml = Files.readString(mainRoot.resolve("AndroidManifest.xml"));
        String mainActivitySrc =
                Files.readString(mainRoot.resolve("java/io/shafthq/chaosterm/android/MainActivity.java"));
        String settingsSrc =
                Files.readString(
                        mainRoot.resolve(
                                "java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java"));

        Pattern colorDef = Pattern.compile("<color\\s+name=\"([^\"]+)\">([^<]+)</color>");
        Map<String, Integer> colors = new HashMap<>();
        Matcher cm = colorDef.matcher(colorsXml);
        while (cm.find()) {
            String hex = cm.group(2).trim().toUpperCase(Locale.ROOT);
            Assert.assertTrue(hex.matches("#[0-9A-F]{6}"), "Expected #RRGGBB for " + cm.group(1));
            colors.put(cm.group(1), 0xFF000000 | Integer.parseInt(hex.substring(1), 16));
        }

        Set<String> forbiddenHexes =
                Set.of("005596", "06080D", "10141C", "FF3B4D", "2F7DFF", "61D4FF", "F2F7FF");
        Pattern anyHex = Pattern.compile("#(?:[0-9A-Fa-f]{2})?([0-9A-Fa-f]{6})(?![0-9A-Fa-f])");
        for (String xml : new String[] {colorsXml, lightStylesXml, darkStylesXml}) {
            Matcher hm = anyHex.matcher(xml);
            while (hm.find()) {
                String rgb = hm.group(1).toUpperCase(Locale.ROOT);
                Assert.assertFalse(forbiddenHexes.contains(rgb), "Forbidden hex #" + rgb);
            }
        }

        Assert.assertTrue(lightStylesXml.contains("parent=\"@android:style/Theme.Material.Light.NoActionBar\""));
        assertStyleItem(lightStylesXml, "android:windowBackground", "@color/caliber_white");
        assertStyleItem(lightStylesXml, "android:colorBackground", "@color/caliber_white");
        assertStyleItem(lightStylesXml, "android:colorPrimary", "@color/caliber_garnet");
        assertStyleItem(lightStylesXml, "android:colorAccent", "@color/caliber_navy");
        assertStyleItem(lightStylesXml, "android:textColorPrimary", "@color/caliber_ink");
        assertStyleItem(lightStylesXml, "android:textColorSecondary", "@color/caliber_muted_light");
        assertStyleItem(lightStylesXml, "android:statusBarColor", "@color/caliber_white");
        assertStyleItem(lightStylesXml, "android:navigationBarColor", "@color/caliber_white");
        assertStyleItem(lightStylesXml, "android:windowLightStatusBar", "true");
        assertStyleItem(lightStylesXml, "android:windowLightNavigationBar", "true");
        assertStyleItem(lightStylesXml, "android:enforceNavigationBarContrast", "false");

        Assert.assertTrue(darkStylesXml.contains("parent=\"@android:style/Theme.Material.NoActionBar\""));
        assertStyleItem(darkStylesXml, "android:windowBackground", "@color/caliber_obsidian");
        assertStyleItem(darkStylesXml, "android:colorBackground", "@color/caliber_obsidian");
        assertStyleItem(darkStylesXml, "android:colorPrimary", "@color/caliber_garnet");
        assertStyleItem(darkStylesXml, "android:colorAccent", "@color/caliber_muted");
        assertStyleItem(darkStylesXml, "android:textColorPrimary", "@color/caliber_white");
        assertStyleItem(darkStylesXml, "android:textColorSecondary", "@color/caliber_muted");
        assertStyleItem(darkStylesXml, "android:statusBarColor", "@color/caliber_obsidian");
        assertStyleItem(darkStylesXml, "android:navigationBarColor", "@color/caliber_obsidian");
        assertStyleItem(darkStylesXml, "android:windowLightStatusBar", "false");
        assertStyleItem(darkStylesXml, "android:windowLightNavigationBar", "false");
        assertStyleItem(darkStylesXml, "android:enforceNavigationBarContrast", "false");

        Pattern colorRef = Pattern.compile("@color/([A-Za-z0-9_]+)");
        for (String styleXml : new String[] {lightStylesXml, darkStylesXml}) {
            Matcher rm = colorRef.matcher(styleXml);
            while (rm.find()) {
                Assert.assertTrue(
                        colors.containsKey(rm.group(1)),
                        "Missing color resource @" + rm.group(1) + " in colors.xml");
            }
        }

        int white = colors.get("caliber_white");
        int obsidian = colors.get("caliber_obsidian");
        int ink = colors.get("caliber_ink");
        Assert.assertTrue(contrastRatio(ink, white) >= 4.5);
        Assert.assertTrue(contrastRatio(obsidian, white) >= 4.5);
        Assert.assertTrue(contrastRatio(colors.get("caliber_muted_light"), white) >= 4.5);
        Assert.assertTrue(contrastRatio(colors.get("caliber_navy"), white) >= 4.5);
        Assert.assertTrue(contrastRatio(colors.get("caliber_garnet"), white) >= 4.5);
        Assert.assertTrue(contrastRatio(white, obsidian) >= 4.5);
        Assert.assertTrue(contrastRatio(colors.get("caliber_muted"), obsidian) >= 4.5);
        Assert.assertTrue(contrastRatio(white, colors.get("caliber_garnet")) >= 4.5);

        Assert.assertTrue(manifestXml.contains("android:theme=\"@style/Theme.ChaosTerm.Caliber\""));
        Matcher mainActMatcher =
                Pattern.compile(
                                "<activity\\b[^>]*android:name=\"\\.MainActivity\"[^>]*>",
                                Pattern.DOTALL)
                        .matcher(manifestXml);
        Assert.assertTrue(mainActMatcher.find(), "MainActivity entry missing from manifest");
        Assert.assertTrue(
                Pattern.compile("android:configChanges=\"[^\"]*\\buiMode\\b[^\"]*\"")
                        .matcher(mainActMatcher.group())
                        .find(),
                "MainActivity must handle uiMode configChanges");

        String cfgBody = extractBracedBlock(mainActivitySrc, "public void onConfigurationChanged(Configuration newConfig)");
        Assert.assertTrue(
                cfgBody.contains("ThemePalette resolved = ThemePalette.resolve(newConfig, themeMode);"));
        Assert.assertTrue(cfgBody.contains("if (resolved != activePalette)"));
        Assert.assertTrue(cfgBody.contains("applyThemeToAllViews();"));

        String applyBody = extractBracedBlock(mainActivitySrc, "private void applyThemeToAllViews()");
        Assert.assertTrue(applyBody.contains("settingsController.notifyWatchRefresh();"));

        String pillBody =
                extractBracedBlock(
                        mainActivitySrc,
                        "else if (BrowserGuardPillMapper.TONE_BLUE.equals(lastCompanionTone))");
        Assert.assertTrue(pillBody.contains("fg = pal.accentCyan;"));
        Assert.assertTrue(pillBody.contains("bg = pal.deepIonTint;"));

        Assert.assertTrue(settingsSrc.contains("restyleEditText(pairingUriField, pal);"));
        Assert.assertTrue(settingsSrc.contains("applyPairingBtn.setTextColor(pal.textPrimary);"));
    }

    private static String extractBracedBlock(String src, String header) {
        int start = src.indexOf(header);
        Assert.assertTrue(start >= 0, "Missing block header: " + header);
        int open = src.indexOf('{', start + header.length());
        Assert.assertTrue(open >= 0, "Missing opening brace for: " + header);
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
        Assert.fail("Unclosed brace for: " + header);
        return "";
    }

    private static Path resolveAndroidMainRoot() {
        Path fromRepoRoot = Path.of("android-app/src/main");
        return Files.isDirectory(fromRepoRoot) ? fromRepoRoot : Path.of("src/main");
    }

    private static void assertStyleItem(String xml, String name, String expectedValue) {
        String needle = "<item name=\"" + name + "\">" + expectedValue + "</item>";
        Assert.assertTrue(xml.contains(needle), "Missing style item: " + needle);
    }

    private static double contrastRatio(int argb1, int argb2) {
        double l1 = relativeLuminance(argb1);
        double l2 = relativeLuminance(argb2);
        double lighter = Math.max(l1, l2);
        double darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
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
