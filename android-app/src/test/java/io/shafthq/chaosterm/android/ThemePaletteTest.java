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
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering {@link ThemePalette} modes, null-safe resolution/persistence
 * guards, opacity/contrast invariants, and ANSI foreground/background/dim color mapping.
 */
public final class ThemePaletteTest {

    @Test
    public void testThemeModeLabelsAndParsing() {
        Assertions.assertThat(ThemeMode.SYSTEM.displayLabel()).isEqualTo("System Default");
        Assertions.assertThat(ThemeMode.DARK.displayLabel()).isEqualTo("Dark Mode");
        Assertions.assertThat(ThemeMode.LIGHT.displayLabel()).isEqualTo("Light Mode");

        Assertions.assertThat(ThemeMode.fromString(null)).isEqualTo(ThemeMode.SYSTEM);
        Assertions.assertThat(ThemeMode.fromString("")).isEqualTo(ThemeMode.SYSTEM);
        Assertions.assertThat(ThemeMode.fromString("   ")).isEqualTo(ThemeMode.SYSTEM);
        Assertions.assertThat(ThemeMode.fromString("dark")).isEqualTo(ThemeMode.DARK);
        Assertions.assertThat(ThemeMode.fromString("  LiGhT  ")).isEqualTo(ThemeMode.LIGHT);
        Assertions.assertThat(ThemeMode.fromString("system")).isEqualTo(ThemeMode.SYSTEM);
        Assertions.assertThat(ThemeMode.fromString("invalid-mode")).isEqualTo(ThemeMode.SYSTEM);
    }

    @Test
    public void testResolveAndNullSafeContextGuards() {
        Assertions.assertThat(ThemePalette.resolve((Configuration) null, ThemeMode.LIGHT)).isSameAs(ThemePalette.LIGHT);
        Assertions.assertThat(ThemePalette.resolve((Configuration) null, ThemeMode.DARK)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.resolve((Configuration) null, ThemeMode.SYSTEM)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.resolve((Context) null, ThemeMode.LIGHT)).isSameAs(ThemePalette.LIGHT);
        Assertions.assertThat(ThemePalette.resolve((Context) null, ThemeMode.DARK)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.resolve((Context) null, ThemeMode.SYSTEM)).isSameAs(ThemePalette.DARK);

        Assertions.assertThat(ThemePalette.loadThemeMode(null)).isEqualTo(ThemeMode.SYSTEM);
        ThemePalette.saveThemeMode(null, ThemeMode.DARK);
        Assertions.assertThat(ThemePalette.loadNotificationsEnabled(null)).isTrue();
        ThemePalette.saveNotificationsEnabled(null, false);
        ThemePalette.DARK.applySystemBars(null);
        ThemePalette.LIGHT.applySystemBars(null);
    }

    @Test
    public void testPaletteOpacityAndWcagContrastInvariants() {
        Assertions.assertThat(ThemePalette.DARK.isLight).isFalse();
        Assertions.assertThat(ThemePalette.LIGHT.isLight).isTrue();

        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            Assertions.assertThat(pal.bgVoid >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.bgCarbon >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.bgElevated >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.textPrimary >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.textMuted >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.terminalBg >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.terminalFg >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.cursorBg >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.cursorFg >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.jumpPillFill >>> 24).isEqualTo(0xFF);
            Assertions.assertThat(pal.jumpPillText >>> 24).isEqualTo(0xFF);
            int scrimAlpha = pal.scrim >>> 24;
            Assertions.assertThat(scrimAlpha > 0 && scrimAlpha < 0xFF).isTrue();

            Assertions.assertThat(contrastRatio(pal.textPrimary, pal.bgVoid) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.textPrimary, pal.bgCarbon) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.textMuted, pal.bgCarbon) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.terminalFg, pal.terminalBg) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.jumpPillText, pal.jumpPillFill) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.cmdBubbleFg, pal.cmdBubbleBg) >= 4.5).isTrue();
        }
    }

    @Test
    public void testMapTerminalBg() {
        Assertions.assertThat(ThemePalette.DARK.mapTerminalBg(0x00112233)).isEqualTo(0x00000000);
        Assertions.assertThat(ThemePalette.DARK.mapTerminalBg(AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(0x00000000);
        Assertions.assertThat(ThemePalette.DARK.mapTerminalBg(0xFF123456)).isEqualTo(0xFF123456);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalBg(AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(0x00000000);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalBg(0xFFABCDEF)).isEqualTo(0xFFABCDEF);
    }

    @Test
    public void testMapTerminalFgWithoutAndroidColorStubs() {
        int rawWhite = 0xFFFFFFFF;
        int rawDark = 0xFF1E293B;

        // Dark palette preserves explicit foreground verbatim.
        Assertions.assertThat(ThemePalette.DARK.mapTerminalFg(rawWhite, AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(rawWhite);
        Assertions.assertThat(ThemePalette.DARK.mapTerminalFg(rawDark, 0xFF000000)).isEqualTo(rawDark);

        // Light palette with default background maps default FG, preserves dark FG, and darkens
        // near-neutral bright whites/grays and chromatic bright FG via pure-Java HSV helpers.
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(
                        AnsiTerminalBuffer.DEFAULT_FG_ARGB, AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(ThemePalette.LIGHT.terminalFg);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(rawDark, AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(rawDark);
        int mappedNeutral =
                ThemePalette.LIGHT.mapTerminalFg(0xFFF0F0F0, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assertions.assertThat(mappedNeutral >>> 24).isEqualTo(0xFF);
        Assertions.assertThat(contrastRatio(mappedNeutral, ThemePalette.LIGHT.terminalBg) >= 4.5).isTrue();
        int mappedBrightYellow =
                ThemePalette.LIGHT.mapTerminalFg(0xFFFFFF00, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assertions.assertThat(mappedBrightYellow >>> 24).isEqualTo(0xFF);
        Assertions.assertThat(contrastRatio(mappedBrightYellow, ThemePalette.LIGHT.terminalBg) >= 4.5).isTrue();
        int mappedBrightCyan =
                ThemePalette.LIGHT.mapTerminalFg(0xFF00FFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assertions.assertThat(mappedBrightCyan >>> 24).isEqualTo(0xFF);
        Assertions.assertThat(contrastRatio(mappedBrightCyan, ThemePalette.LIGHT.terminalBg) >= 4.5).isTrue();
        Assertions.assertThat(ThemePalette.DARK.mapTerminalFg(0x00000000, AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(0x00000000);
        Assertions.assertThat(ThemePalette.DARK.mapTerminalFg(0x80CD0000, AnsiTerminalBuffer.DEFAULT_BG_ARGB) >>> 24).isEqualTo(0x80);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(0x00FFFFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB)).isEqualTo(0x00FFFFFF);

        // Light palette with explicit non-default background flips default FG for readability.
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0xFFFFFFFF)).isEqualTo(ThemePalette.LIGHT.terminalFg);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0xFF111827)).isEqualTo(0xFFF8FAFC);
        Assertions.assertThat(ThemePalette.LIGHT.mapTerminalFg(0xFF22C55E, 0xFF111827)).isEqualTo(0xFF22C55E);
    }

    @Test
    public void testApplyDimColor() {
        int defaultBlend =
                ThemePalette.DARK.applyDimColor(0xFFFFFFFF, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        int expectedR = Math.round(0xFF * 0.45f + ((ThemePalette.DARK.terminalBg >>> 16) & 0xFF) * 0.55f);
        int expectedG = Math.round(0xFF * 0.45f + ((ThemePalette.DARK.terminalBg >>> 8) & 0xFF) * 0.55f);
        int expectedB = Math.round(0xFF * 0.45f + (ThemePalette.DARK.terminalBg & 0xFF) * 0.55f);
        Assertions.assertThat(defaultBlend).isEqualTo(0xFF000000 | (expectedR << 16) | (expectedG << 8) | expectedB);

        int explicitBlend = ThemePalette.LIGHT.applyDimColor(0xFF000000, 0xFFFFFFFF);
        Assertions.assertThat(explicitBlend).isEqualTo(0xFF8C8C8C);

        int sameBlend = ThemePalette.LIGHT.applyDimColor(0xFF123456, 0xFF123456);
        Assertions.assertThat(sameBlend).isEqualTo(0xFF123456);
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
        Assertions.assertThat(bg).isEqualTo(0xFF0F172A);

        int mappedBlue =
                ThemePalette.DARK.mapTerminalFg(0xFF0000EE, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        Assertions.assertThat(mappedBlue).isEqualTo(0xFF93C5FD);
        Assertions.assertThat(contrastRatio(mappedBlue, bg) >= 7.5).isTrue();

        for (int i = 0; i < palette.length; i++) {
            int mapped =
                    ThemePalette.DARK.mapTerminalFg(palette[i], AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assertions.assertThat(ratio >= 4.5).as("%s", "Dark mode ANSI palette[" + i + "] contrast " + ratio + " < 4.5").isTrue();
        }

        // Verify all 256 xterm palette colors (16 system + 216 cube + 24 grayscale) maintain >= 4.5:1 on #0F172A Obsidian
        int[] steps = {0, 95, 135, 175, 215, 255};
        for (int i = 0; i < 216; i++) {
            int rgb = 0xFF000000 | (steps[i / 36] << 16) | (steps[(i / 6) % 6] << 8) | steps[i % 6];
            int mapped = ThemePalette.DARK.mapTerminalFg(rgb, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assertions.assertThat(ratio >= 4.5)
                    .as("Dark mode xterm-256 cube[%d] 0x%08X -> 0x%08X contrast %.2f < 4.5", i + 16, rgb, mapped, ratio)
                    .isTrue();
        }
        for (int i = 0; i < 24; i++) {
            int gray = 8 + i * 10;
            int rgb = 0xFF000000 | (gray << 16) | (gray << 8) | gray;
            int mapped = ThemePalette.DARK.mapTerminalFg(rgb, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assertions.assertThat(ratio >= 4.5)
                    .as("Dark mode xterm-256 gray[%d] 0x%08X -> 0x%08X contrast %.2f < 4.5", i + 232, rgb, mapped, ratio)
                    .isTrue();
        }

        int[] edges = {0xFF5C5CFF, 0xFF000080, 0xFF5500AA, 0xFF0000FF, 0xFF200040, 0xFFCD0000, 0xFF00001C};
        for (int edge : edges) {
            int mapped = ThemePalette.DARK.mapTerminalFg(edge, AnsiTerminalBuffer.DEFAULT_BG_ARGB);
            double ratio = contrastRatio(mapped, bg);
            Assertions.assertThat(ratio >= 4.5).as("%s", String.format("Dark mode edge 0x%08X -> 0x%08X contrast %.2f < 4.5", edge, mapped, ratio)).isTrue();
            // Explicit non-default background must stay untouched.
            Assertions.assertThat(ThemePalette.DARK.mapTerminalFg(edge, 0xFF1E293B)).isEqualTo(edge);
        }
    }

    @Test
    public void testResolveUiModeForSystemAndOverrides() {
        Assertions.assertThat(ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_NO, ThemeMode.SYSTEM)).isSameAs(ThemePalette.LIGHT);
        Assertions.assertThat(ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_YES, ThemeMode.SYSTEM)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_UNDEFINED, ThemeMode.SYSTEM)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.resolveUiMode(0, ThemeMode.SYSTEM)).isSameAs(ThemePalette.DARK);

        Assertions.assertThat(ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_YES, ThemeMode.LIGHT)).isSameAs(ThemePalette.LIGHT);
        Assertions.assertThat(ThemePalette.resolveUiMode(Configuration.UI_MODE_NIGHT_NO, ThemeMode.DARK)).isSameAs(ThemePalette.DARK);
        Assertions.assertThat(ThemePalette.loadThemeMode(null)).isEqualTo(ThemeMode.SYSTEM);
    }

    @Test
    public void testCaliberTokensZeroForbiddenHexesAndExtendedContrast() throws Exception {
        Assertions.assertThat(ThemePalette.DARK.bgVoid).isEqualTo(0xFF0F172A);
        Assertions.assertThat(ThemePalette.DARK.terminalBg).isEqualTo(0xFF0F172A);
        Assertions.assertThat(ThemePalette.DARK.border).isEqualTo(0xFF64748B);
        Assertions.assertThat(ThemePalette.DARK.modOffBorder).isEqualTo(0xFF64748B);
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgVoid) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgElevated) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.rawCyanTint) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.bgVoid) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.bgElevated) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.modOffBorder, ThemePalette.DARK.rawCyanTint) >= 3.0).isTrue();
        Assertions.assertThat(ThemePalette.DARK.jumpPillFill).isEqualTo(0xFFE11D48);
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.jumpPillFill, ThemePalette.DARK.bgVoid) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.jumpPillFill, ThemePalette.DARK.bgElevated) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.jumpPillFill, ThemePalette.DARK.rawCyanTint) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(0xFFFFFFFF, ThemePalette.DARK.jumpPillFill) >= 4.5).isTrue();
        Assertions.assertThat(ThemePalette.DARK.accentBlue).isEqualTo(0xFFC4162A);
        Assertions.assertThat(ThemePalette.DARK.textPrimary).isEqualTo(0xFFFFFFFF);

        Assertions.assertThat(ThemePalette.LIGHT.bgVoid).isEqualTo(0xFFFFFFFF);
        Assertions.assertThat(ThemePalette.LIGHT.terminalBg).isEqualTo(0xFFFFFFFF);
        Assertions.assertThat(ThemePalette.LIGHT.textPrimary).isEqualTo(0xFF181D27);
        Assertions.assertThat(ThemePalette.LIGHT.accentCyan).isEqualTo(0xFF00335C);
        Assertions.assertThat(ThemePalette.LIGHT.cmdBubbleFg).isEqualTo(0xFF00335C);
        Assertions.assertThat(ThemePalette.LIGHT.modOffBorder).isEqualTo(0xFF526378);
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.modOffBorder, ThemePalette.LIGHT.bgElevated) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.modOffBorder, ThemePalette.LIGHT.bgCarbon) >= 3.0).isTrue();
        Assertions.assertThat(ThemePalette.LIGHT.jumpPillFill).isEqualTo(0xFFC4162A);
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.jumpPillFill, ThemePalette.LIGHT.bgVoid) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.jumpPillFill, ThemePalette.LIGHT.bgElevated) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.jumpPillFill, ThemePalette.LIGHT.rawCyanTint) >= 3.0).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.jumpPillFill, ThemePalette.LIGHT.deepIonTint) >= 3.0).isTrue();
        Assertions.assertThat(ThemePalette.LIGHT.red).isEqualTo(0xFFC4162A);

        Set<Integer> forbiddenRgb =
                Set.of(0x005596, 0x06080D, 0x10141C, 0xFF3B4D, 0x2F7DFF, 0x61D4FF, 0xF2F7FF);
        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            for (Field field : ThemePalette.class.getFields()) {
                if (field.getType() == int.class && !java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    int rgb = field.getInt(pal) & 0x00FFFFFF;
                    Assertions.assertThat(forbiddenRgb.contains(rgb)).as("%s", String.format("Forbidden hex #%06X in ThemePalette.%s", rgb, field.getName())).isFalse();
                }
            }
            Assertions.assertThat(contrastRatio(pal.textMuted, pal.bgElevated) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.accentCyan, pal.bgVoid) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.accentCyan, pal.deepIonTint) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.emerald, pal.emeraldTint) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.amber, pal.amberTint) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.red, pal.redTint) >= 4.5).isTrue();
            Assertions.assertThat(contrastRatio(pal.red, pal.bgVoid) >= 4.5).isTrue();
        }
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.accentBlue, ThemePalette.LIGHT.bgVoid) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.modOffBorder, ThemePalette.LIGHT.bgVoid) >= 4.5).isTrue();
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
            Assertions.assertThat(hex.matches("#[0-9A-F]{6}")).as("%s", "Expected #RRGGBB for " + cm.group(1)).isTrue();
            colors.put(cm.group(1), 0xFF000000 | Integer.parseInt(hex.substring(1), 16));
        }

        Set<String> forbiddenHexes =
                Set.of("005596", "06080D", "10141C", "FF3B4D", "2F7DFF", "61D4FF", "F2F7FF");
        Pattern anyHex = Pattern.compile("#(?:[0-9A-Fa-f]{2})?([0-9A-Fa-f]{6})(?![0-9A-Fa-f])");
        for (String xml : new String[] {colorsXml, lightStylesXml, darkStylesXml}) {
            Matcher hm = anyHex.matcher(xml);
            while (hm.find()) {
                String rgb = hm.group(1).toUpperCase(Locale.ROOT);
                Assertions.assertThat(forbiddenHexes.contains(rgb)).as("%s", "Forbidden hex #" + rgb).isFalse();
            }
        }

        Assertions.assertThat(lightStylesXml.contains("parent=\"@android:style/Theme.Material.Light.NoActionBar\"")).isTrue();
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

        Assertions.assertThat(darkStylesXml.contains("parent=\"@android:style/Theme.Material.NoActionBar\"")).isTrue();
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
                Assertions.assertThat(colors.containsKey(rm.group(1))).as("%s", "Missing color resource @" + rm.group(1) + " in colors.xml").isTrue();
            }
        }

        int white = colors.get("caliber_white");
        int obsidian = colors.get("caliber_obsidian");
        int ink = colors.get("caliber_ink");
        Assertions.assertThat(contrastRatio(ink, white) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(obsidian, white) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(colors.get("caliber_muted_light"), white) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(colors.get("caliber_navy"), white) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(colors.get("caliber_garnet"), white) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(white, obsidian) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(colors.get("caliber_muted"), obsidian) >= 4.5).isTrue();
        Assertions.assertThat(contrastRatio(white, colors.get("caliber_garnet")) >= 4.5).isTrue();

        Assertions.assertThat(manifestXml.contains("android:theme=\"@style/Theme.ChaosTerm.Caliber\"")).isTrue();
        Matcher mainActMatcher =
                Pattern.compile(
                                "<activity\\b[^>]*android:name=\"\\.MainActivity\"[^>]*>",
                                Pattern.DOTALL)
                        .matcher(manifestXml);
        Assertions.assertThat(mainActMatcher.find()).as("%s", "MainActivity entry missing from manifest").isTrue();
        Assertions.assertThat(Pattern.compile("android:configChanges=\"[^\"]*\\buiMode\\b[^\"]*\"")
                        .matcher(mainActMatcher.group())
                        .find()).as("%s", "MainActivity must handle uiMode configChanges").isTrue();

        String cfgBody = extractBracedBlock(mainActivitySrc, "public void onConfigurationChanged(Configuration newConfig)");
        Assertions.assertThat(cfgBody.contains("ThemePalette resolved = ThemePalette.resolve(newConfig, themeMode);")).isTrue();
        Assertions.assertThat(cfgBody.contains("if (resolved != activePalette)")).isTrue();
        Assertions.assertThat(cfgBody.contains("applyThemeToAllViews();")).isTrue();

        String applyBody = extractBracedBlock(mainActivitySrc, "private void applyThemeToAllViews()");
        Assertions.assertThat(applyBody.contains("settingsController.notifyWatchRefresh();")).isTrue();

        String pillBody =
                extractBracedBlock(
                        mainActivitySrc,
                        "else if (BrowserGuardPillMapper.TONE_BLUE.equals(lastCompanionTone))");
        Assertions.assertThat(pillBody.contains("fg = pal.accentCyan;")).isTrue();
        Assertions.assertThat(pillBody.contains("bg = pal.deepIonTint;")).isTrue();

        Assertions.assertThat(settingsSrc.contains("restyleEditText(pairingUriField, pal);")).isTrue();
        Assertions.assertThat(settingsSrc.contains("applyPairingBtn.setTextColor(pal.textPrimary);")).isTrue();
    }

    @Test
    public void testTerminalKeyDockCaliberV2QuietFramingAndTypographyScale() throws Exception {
        String rawDockSrc =
                Files.readString(
                        resolveAndroidMainRoot()
                                .resolve("java/io/shafthq/chaosterm/android/TerminalKeyDockController.java"));
        String dockSrc = stripJavaCommentsAndStrings(rawDockSrc);
        String armedBuild =
                extractBracedBlock(dockSrc, "LinearLayout buildArmedChordHudOverlay()");
        String echoBuild =
                extractBracedBlock(dockSrc, "TextView buildLastCommandEchoChipOverlay()");
        String activeFillFn =
                extractBracedBlock(dockSrc, "private static int activeControlFill(ThemePalette pal)");
        String rawModeBlock =
                extractBracedBlock(dockSrc, "void setRawInputMode(boolean nextRaw)");
        String attachChip =
                extractBracedBlock(
                        dockSrc,
                        "private View buildAttachmentChipView(\n"
                                + "            PendingAttachmentTrayState.PendingAttachment att, ThemePalette pal)");
        String selectBlock = extractBracedBlock(dockSrc, "void refreshSelectTextChip()");
        String fnBlock = extractBracedBlock(dockSrc, "void setFnTrayExpanded(boolean expanded)");
        String bubbleBlock = extractBracedBlock(dockSrc, "void syncComposerBubbleStroke()");
        String modBlock =
                extractBracedBlock(
                        dockSrc,
                        "private void styleModifierChip(\n"
                                + "            TextView btn,\n"
                                + "            GradientDrawable bg,\n"
                                + "            String baseLabel,\n"
                                + "            ModifierStateMachine.State state)");
        String applyBlock = extractBracedBlock(dockSrc, "void applyTheme(ThemePalette pal)");

        Assertions.assertThat(activeFillFn.contains("pal.isLight ? pal.deepIonTint : pal.rawCyanTint;")).isTrue();

        Pattern accentCyanStroke =
                Pattern.compile("roundedSurface\\s*\\([^;]*,\\s*pal\\.accentCyan\\s*\\)");
        String hudSurface = "roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder)";
        String imeBtnSurface = "roundedSurface(pal.bgCarbon, dp(10), dp(1), pal.modOffBorder)";
        Assertions.assertThat(armedBuild.contains(hudSurface)).isTrue();
        Assertions.assertThat(applyBlock.contains(hudSurface)).isTrue();
        Assertions.assertThat(armedBuild.contains(imeBtnSurface)).isTrue();
        Assertions.assertThat(applyBlock.contains(imeBtnSurface)).isTrue();
        Assertions.assertThat(accentCyanStroke.matcher(armedBuild).find()).isFalse();
        Assertions.assertThat(accentCyanStroke.matcher(applyBlock).find()).isFalse();

        Assertions.assertThat(echoBuild.contains("lastCommandEchoChip.setTextColor(pal.textPrimary);")).isTrue();
        Assertions.assertThat(applyBlock.contains("lastCommandEchoChip.setTextColor(pal.textPrimary);")).isTrue();
        Assertions.assertThat(echoBuild.contains(hudSurface)).isTrue();
        Assertions.assertThat(applyBlock.contains(hudSurface)).isTrue();

        Assertions.assertThat(attachChip.contains("chip.setBackground(buildAttachmentChipBackground(pal));")).isTrue();
        Assertions.assertThat(dockSrc.contains("TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(2), pal.border)")).isTrue();
        Assertions.assertThat(dockSrc.contains("TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder)")).isTrue();
        Assertions.assertThat(attachChip.contains("badge.setSingleLine(true);")).isTrue();
        Assertions.assertThat(attachChip.contains("badge.setEllipsize(TextUtils.TruncateAt.END);")).isTrue();
        Assertions.assertThat(attachChip.contains("badge.setIncludeFontPadding(false);")).isTrue();
        Assertions.assertThat(attachChip.contains("badge.setMinWidth(thumbSize);")).isTrue();
        Assertions.assertThat(attachChip.contains("ViewGroup.LayoutParams.WRAP_CONTENT, thumbSize")).isTrue();

        Assertions.assertThat(bubbleBlock.contains("curPal.accentBlue")).isFalse();
        Assertions.assertThat(bubbleBlock.contains("rawInputMode ? curPal.accentCyan : curPal.modOffBorder")).isTrue();
        Assertions.assertThat(bubbleBlock.contains(": curPal.modOffBorder);")).isTrue();
        Assertions.assertThat(bubbleBlock.contains(": curPal.border);")).isFalse();

        Assertions.assertThat(selectBlock.contains("selectTextChipBg.setColor(bypass ? activeControlFill(pal) : pal.bgElevated);")).isTrue();
        Assertions.assertThat(selectBlock.contains("selectTextChipBg.setStroke(bypass ? Math.max(2, dp(2)) : dp(1), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(fnBlock.contains("fnTrayToggleBtn.setTextColor(expanded ? pal.accentCyan : pal.textPrimary);")).isTrue();
        Assertions.assertThat(fnBlock.contains("fnTrayToggleBg.setColor(expanded ? activeControlFill(pal) : pal.bgElevated);")).isTrue();
        Assertions.assertThat(Pattern.compile("fnTrayToggleBg\\.setStroke\\(\\s*expanded\\s*\\?\\s*Math\\.max\\(2,\\s*dp\\(2\\)\\)\\s*:\\s*dp\\(1\\)\\s*,\\s*pal\\.modOffBorder\\s*\\)\\s*;")
                        .matcher(fnBlock).find()).isTrue();
        Assertions.assertThat(applyBlock.contains("fnTrayToggleBtn.setTextColor(fnTrayExpanded ? pal.accentCyan : pal.textPrimary);")).isTrue();
        Assertions.assertThat(applyBlock.contains("fnTrayToggleBg.setColor(fnTrayExpanded ? activeControlFill(pal) : pal.bgElevated);")).isTrue();
        Assertions.assertThat(Pattern.compile("fnTrayToggleBg\\.setStroke\\(\\s*fnTrayExpanded\\s*\\?\\s*Math\\.max\\(2,\\s*dp\\(2\\)\\)\\s*:\\s*dp\\(1\\)\\s*,\\s*pal\\.modOffBorder\\s*\\)\\s*;")
                        .matcher(applyBlock).find()).isTrue();
        Assertions.assertThat(rawModeBlock.contains("inputModeToggleBg.setColor(activeControlFill(pal));")).isTrue();
        Assertions.assertThat(rawModeBlock.contains("inputModeToggleBg.setStroke(Math.max(2, dp(2)), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(rawModeBlock.contains("inputModeToggleBg.setStroke(dp(1), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(applyBlock.contains("inputModeToggleBg.setColor(rawInputMode ? activeControlFill(pal) : pal.bgCarbon);")).isTrue();
        Assertions.assertThat(Pattern.compile("inputModeToggleBg\\.setStroke\\(\\s*rawInputMode\\s*\\?\\s*Math\\.max\\(2,\\s*dp\\(2\\)\\)\\s*:\\s*dp\\(1\\)\\s*,\\s*pal\\.modOffBorder\\s*\\)\\s*;")
                        .matcher(applyBlock).find()).isTrue();
        Assertions.assertThat(dockSrc.contains("chatBubbleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(dockSrc.contains("inputModeToggleBg = TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(dockSrc.contains("fnTrayToggleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(fnBlock.contains("pal.accentCyan : pal.border")).isFalse();
        Assertions.assertThat(rawModeBlock.contains("pal.accentCyan);")).isFalse();
        Assertions.assertThat(applyBlock.contains("pal.accentCyan : pal.border")).isFalse();

        String latchedCase = extractBracedBlock(modBlock, "case LATCHED ->");
        String lockedCase = extractBracedBlock(modBlock, "case LOCKED ->");
        Assertions.assertThat(latchedCase.contains("bg.setColor(activeControlFill(pal));")).isTrue();
        Assertions.assertThat(latchedCase.contains("bg.setStroke(Math.max(2, dp(2)), pal.modOffBorder);")).isTrue();
        Assertions.assertThat(latchedCase.contains("bg.setStroke(Math.max(2, dp(2)), pal.accentCyan);")).isFalse();
        Assertions.assertThat(lockedCase.contains("bg.setColor(pal.accentCyan);")).isTrue();
        Assertions.assertThat(lockedCase.contains("bg.setStroke(0, 0);")).isTrue();
        Assertions.assertThat(lockedCase.contains("pal.textPrimary);")).isFalse();

        Set<String> allowedChromeSizes = Set.of("11f", "12.5f", "14f");
        Set<String> iconGlyphViews = Set.of("lineAttachBtn", "removeBtn");
        Matcher textSizeMatcher =
                Pattern.compile("([A-Za-z0-9_.\\[\\]]+)\\.setTextSize\\(([^)]+)\\)").matcher(dockSrc);
        int count = 0;
        while (textSizeMatcher.find()) {
            count++;
            String view = textSizeMatcher.group(1);
            String[] args = textSizeMatcher.group(2).split(",", 2);
            Assertions.assertThat(args.length)
                    .as("%s", "Expected TypedValue.COMPLEX_UNIT_SP two-arg setTextSize on " + view)
                    .isEqualTo(2);
            Assertions.assertThat(args[0].trim()).isEqualTo("TypedValue.COMPLEX_UNIT_SP");
            String sz = args[1].trim();
            if (iconGlyphViews.contains(view)) {
                Assertions.assertThat(sz).as("%s", "Icon glyph " + view + " textSize").isEqualTo("16f");
            } else {
                Assertions.assertThat(allowedChromeSizes.contains(sz))
                        .as("%s", "Unexpected chrome text size " + sz + " on " + view)
                        .isTrue();
            }
        }
        Assertions.assertThat(count).isEqualTo(17);
    }

    private static String stripJavaCommentsAndStrings(String src) {
        StringBuilder out = new StringBuilder(src.length());
        int n = src.length();
        int i = 0;
        while (i < n) {
            char c = src.charAt(i);
            char next = (i + 1 < n) ? src.charAt(i + 1) : '\0';
            if (c == '/' && next == '/') {
                i += 2;
                while (i < n && src.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && next == '*') {
                i += 2;
                while (i + 1 < n && !(src.charAt(i) == '*' && src.charAt(i + 1) == '/')) {
                    i++;
                }
                i += 2;
            } else if (c == '"' || c == '\'') {
                char quote = c;
                out.append(quote).append(quote);
                i++;
                while (i < n) {
                    char ch = src.charAt(i++);
                    if (ch == '\\' && i < n) {
                        i++;
                    } else if (ch == quote) {
                        break;
                    }
                }
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static String extractBracedBlock(String src, String header) {
        int start = src.indexOf(header);
        Assertions.assertThat(start >= 0).as("%s", "Missing block header: " + header).isTrue();
        int open = src.indexOf('{', start + header.length());
        Assertions.assertThat(open >= 0).as("%s", "Missing opening brace for: " + header).isTrue();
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
        Assertions.fail("Unclosed brace for: " + header);
        return "";
    }

    private static Path resolveAndroidMainRoot() {
        Path fromRepoRoot = Path.of("android-app/src/main");
        return Files.isDirectory(fromRepoRoot) ? fromRepoRoot : Path.of("src/main");
    }

    private static void assertStyleItem(String xml, String name, String expectedValue) {
        String needle = "<item name=\"" + name + "\">" + expectedValue + "</item>";
        Assertions.assertThat(xml.contains(needle)).as("%s", "Missing style item: " + needle).isTrue();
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
