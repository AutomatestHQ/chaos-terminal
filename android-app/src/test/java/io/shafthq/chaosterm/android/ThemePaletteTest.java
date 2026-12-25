package io.shafthq.chaosterm.android;

import android.content.Context;
import android.content.res.Configuration;
import io.shafthq.chaosterm.android.ThemePalette.ThemeMode;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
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
