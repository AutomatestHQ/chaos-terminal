package io.shafthq.chaosterm.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.drawable.ColorDrawable;
import android.os.Build;
import android.view.View;
import android.view.Window;
import android.view.WindowInsetsController;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import java.util.Locale;

/**
 * High-contrast Dark and Light theme palettes, persisted user preferences (theme mode &
 * notifications toggle), system bar icon polarity helpers, and Light-Mode ANSI terminal
 * color contrast adaptation for ChaosTerminal (API 29-35).
 */
public final class ThemePalette {

    public enum ThemeMode {
        SYSTEM,
        DARK,
        LIGHT;

        public String displayLabel() {
            return switch (this) {
                case SYSTEM -> "System Default";
                case DARK -> "Dark Mode";
                case LIGHT -> "Light Mode";
            };
        }

        public static ThemeMode fromString(String raw) {
            if (raw == null || raw.trim().isEmpty()) {
                return SYSTEM;
            }
            try {
                return ThemeMode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                return SYSTEM;
            }
        }
    }

    private static final String APP_PREFS_NAME = "chaosterm_app_prefs";
    private static final String KEY_THEME_MODE = "theme_mode";
    private static final String KEY_NOTIFICATIONS_ENABLED = "notifications_enabled";

    /** Zero-allocation per-thread HSV scratch buffer for 60 Hz Light-Mode ANSI color adaptation. */
    private static final ThreadLocal<float[]> HSV_SCRATCH =
            ThreadLocal.withInitial(() -> new float[3]);

    public static final ThemePalette DARK =
            new ThemePalette(
                    false,
                    0xFF0F172A, // bgVoid (Caliber Stealth Obsidian canvas)
                    0xFF0F172A, // bgCarbon (status/nav/flat inactive surface)
                    0xFF162033, // bgElevated (elevated card / active session surface)
                    0xFF64748B, // border (SC 1.4.11 >= 3.0:1 across dark #0F172A/#162033/#1E293B)
                    0xFF64748B, // modOffBorder (SC 1.4.11 >= 3.0:1 across dark #0F172A/#162033/#1E293B)
                    0xFF334155, // divider (1dp inactive card hairline)
                    0xFF0A2239, // deepIonTint (Deep Navy structural header tint)
                    0xFF1E293B, // rawCyanTint (elevated slate surface)
                    0xFF241A08, // amberTint
                    0xFF092216, // emeraldTint
                    0xFF2D0F18, // redTint
                    0xFFE11D48, // jumpPillFill (Caliber focal CTA; SC 1.4.11 >= 3.0:1 on dark, #FFFFFF text >= 4.5:1)
                    0xFFFFFFFF, // jumpPillText
                    0xFFFFFFFF, // textPrimary
                    0xFF94A3B8, // textMuted
                    0xFFC4162A, // accentBlue (Caliber Cyber Garnet focal accent; 0% blue brand chrome)
                    0xFFCBD5E1, // accentCyan (High-contrast neutral/silver structural chrome on dark >= 12:1)
                    0xFF22C55E, // emerald
                    0xFFF59E0B, // amber
                    0xFFF87171, // red (WCAG AA >= 4.5:1 on dark redTint #2D0F18; focal chrome uses jumpPillFill #E11D48)
                    0xFF0F172A, // terminalBg (Stealth Obsidian)
                    0xFFFFFFFF, // terminalFg
                    0xFFC4162A, // cursorBg (Cyber Garnet)
                    0xFFFFFFFF, // cursorFg
                    0xFF162033, // cmdBubbleBg
                    0xFF93C5FD, // cmdBubbleFg (WCAG AA >= 7.5:1 on #0F172A & #162033)
                    0xB80F172A  // scrim
                    );

    public static final ThemePalette LIGHT =
            new ThemePalette(
                    true,
                    0xFFFFFFFF, // bgVoid (Calm Canvas)
                    0xFFFFFFFF, // bgCarbon (Pure white chrome/bars)
                    0xFFF8FAFC, // bgElevated (Receded secondary surface)
                    0xFFCBD5E1, // border (Keyline)
                    0xFF526378, // modOffBorder (Anodized Titanium)
                    0xFFCBD5E1, // divider
                    0xFFF1F5F9, // deepIonTint (Neutral subtle tint)
                    0xFFF8FAFC, // rawCyanTint
                    0xFFFEF3C7, // amberTint
                    0xFFDCFCE7, // emeraldTint
                    0xFFFEE2E2, // redTint
                    0xFFC4162A, // jumpPillFill (Cyber Garnet focal CTA)
                    0xFFFFFFFF, // jumpPillText
                    0xFF181D27, // textPrimary (aligned with XML @color/caliber_ink)
                    0xFF475569, // textMuted
                    0xFFC4162A, // accentBlue (Cyber Garnet focal accent)
                    0xFF00335C, // accentCyan (Deep Navy structural chrome on light)
                    0xFF15803D, // emerald
                    0xFFB45309, // amber
                    0xFFC4162A, // red (Cyber Garnet)
                    0xFFFFFFFF, // terminalBg (Calm Canvas)
                    0xFF0F172A, // terminalFg (Stealth Obsidian)
                    0xFFC4162A, // cursorBg (Cyber Garnet)
                    0xFFFFFFFF, // cursorFg
                    0xFFF8FAFC, // cmdBubbleBg
                    0xFF00335C, // cmdBubbleFg (Deep Navy)
                    0x660F172A  // scrim
                    );

    public final boolean isLight;
    public final int bgVoid;
    public final int bgCarbon;
    public final int bgElevated;
    public final int border;
    public final int modOffBorder;
    public final int divider;
    public final int deepIonTint;
    public final int rawCyanTint;
    public final int amberTint;
    public final int emeraldTint;
    public final int redTint;
    public final int jumpPillFill;
    public final int jumpPillText;
    public final int textPrimary;
    public final int textMuted;
    public final int accentBlue;
    public final int accentCyan;
    public final int emerald;
    public final int amber;
    public final int red;
    public final int terminalBg;
    public final int terminalFg;
    public final int cursorBg;
    public final int cursorFg;
    public final int cmdBubbleBg;
    public final int cmdBubbleFg;
    public final int scrim;

    private ThemePalette(
            boolean isLight,
            int bgVoid,
            int bgCarbon,
            int bgElevated,
            int border,
            int modOffBorder,
            int divider,
            int deepIonTint,
            int rawCyanTint,
            int amberTint,
            int emeraldTint,
            int redTint,
            int jumpPillFill,
            int jumpPillText,
            int textPrimary,
            int textMuted,
            int accentBlue,
            int accentCyan,
            int emerald,
            int amber,
            int red,
            int terminalBg,
            int terminalFg,
            int cursorBg,
            int cursorFg,
            int cmdBubbleBg,
            int cmdBubbleFg,
            int scrim) {
        this.isLight = isLight;
        this.bgVoid = bgVoid;
        this.bgCarbon = bgCarbon;
        this.bgElevated = bgElevated;
        this.border = border;
        this.modOffBorder = modOffBorder;
        this.divider = divider;
        this.deepIonTint = deepIonTint;
        this.rawCyanTint = rawCyanTint;
        this.amberTint = amberTint;
        this.emeraldTint = emeraldTint;
        this.redTint = redTint;
        this.jumpPillFill = jumpPillFill;
        this.jumpPillText = jumpPillText;
        this.textPrimary = textPrimary;
        this.textMuted = textMuted;
        this.accentBlue = accentBlue;
        this.accentCyan = accentCyan;
        this.emerald = emerald;
        this.amber = amber;
        this.red = red;
        this.terminalBg = terminalBg;
        this.terminalFg = terminalFg;
        this.cursorBg = cursorBg;
        this.cursorFg = cursorFg;
        this.cmdBubbleBg = cmdBubbleBg;
        this.cmdBubbleFg = cmdBubbleFg;
        this.scrim = scrim;
    }

    public static SharedPreferences appPrefs(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(APP_PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static ThemeMode loadThemeMode(Context context) {
        if (context == null) {
            return ThemeMode.SYSTEM;
        }
        try {
            return ThemeMode.fromString(appPrefs(context).getString(KEY_THEME_MODE, null));
        } catch (RuntimeException ignored) {
            return ThemeMode.SYSTEM;
        }
    }

    public static void saveThemeMode(Context context, ThemeMode mode) {
        if (context == null || mode == null) {
            return;
        }
        try {
            appPrefs(context).edit().putString(KEY_THEME_MODE, mode.name()).apply();
        } catch (RuntimeException ignored) {
        }
    }

    public static boolean loadNotificationsEnabled(Context context) {
        if (context == null) {
            return true;
        }
        try {
            return appPrefs(context).getBoolean(KEY_NOTIFICATIONS_ENABLED, true);
        } catch (RuntimeException ignored) {
            return true;
        }
    }

    public static void saveNotificationsEnabled(Context context, boolean enabled) {
        if (context == null) {
            return;
        }
        try {
            appPrefs(context).edit().putBoolean(KEY_NOTIFICATIONS_ENABLED, enabled).apply();
        } catch (RuntimeException ignored) {
        }
    }

    public static ThemePalette resolve(Context context, ThemeMode mode) {
        Configuration cfg =
                (context != null && context.getResources() != null)
                        ? context.getResources().getConfiguration()
                        : null;
        return resolve(cfg, mode);
    }

    public static ThemePalette resolve(Configuration config, ThemeMode mode) {
        return resolveUiMode(config != null ? config.uiMode : 0, mode);
    }

    static ThemePalette resolveUiMode(int uiMode, ThemeMode mode) {
        if (mode == ThemeMode.LIGHT) {
            return LIGHT;
        }
        if (mode == ThemeMode.DARK) {
            return DARK;
        }
        int nightMask = uiMode & Configuration.UI_MODE_NIGHT_MASK;
        if (nightMask == Configuration.UI_MODE_NIGHT_NO) {
            return LIGHT;
        }
        return DARK;
    }

    @SuppressWarnings("deprecation")
    public void applySystemBars(Window window) {
        if (window == null) {
            return;
        }
        try {
            window.setBackgroundDrawable(new ColorDrawable(bgCarbon));
            View decor = window.getDecorView();
            if (decor != null) {
                // Ensure API 35+ edge-to-edge system bar inset surfaces match bgCarbon cleanly
                decor.setBackgroundColor(bgCarbon);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                window.setNavigationBarContrastEnforced(false);
            }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                window.setStatusBarColor(bgCarbon);
                window.setNavigationBarColor(bgCarbon);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                WindowInsetsController controller = window.getInsetsController();
                if (controller != null) {
                    int mask =
                            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                    controller.setSystemBarsAppearance(isLight ? mask : 0, mask);
                }
            } else if (decor != null) {
                int flags = decor.getSystemUiVisibility();
                int lightFlags =
                        View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                                | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                flags = isLight ? (flags | lightFlags) : (flags & ~lightFlags);
                decor.setSystemUiVisibility(flags);
            }
        } catch (RuntimeException ignored) {
        }
    }

    /** Calm neutral foreground for live running status pills; semantic color stays on the dot. */
    public int statusRunningFg() {
        return isLight ? 0xFF0F172A : 0xFFCBD5E1;
    }

    /** Calm neutral border stroke for live running pills (>= 3.0:1 UI non-text contrast). */
    public int statusRunningStroke() {
        return isLight ? 0xFF526378 : 0xFF64748B;
    }

    /** Semantic sky-blue accent reserved for the running status dot indicator. */
    public int statusRunningDot() {
        return isLight ? 0xFF0369A1 : 0xFF38BDF8;
    }

    /** Semi-transparent Caliber overlay scrollbar thumb ARGB for active scroll gestures. */
    public int scrollbarThumbArgb() {
        return isLight ? 0x7A475569 : 0x88526378;
    }

    public int mapTerminalBg(int rawBgArgb) {
        if ((rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB) {
            return 0x00000000;
        }
        return rawBgArgb;
    }

    public int mapTerminalFg(int rawFgArgb, int rawBgArgb) {
        boolean defaultBg =
                (rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB;
        if (!isLight) {
            if (!defaultBg || rawFgArgb == AnsiTerminalBuffer.DEFAULT_FG_ARGB) {
                return rawFgArgb;
            }
            int alpha = (rawFgArgb >>> 24) & 0xFF;
            if (alpha == 0) {
                return rawFgArgb;
            }
            int r = (rawFgArgb >>> 16) & 0xFF;
            int g = (rawFgArgb >>> 8) & 0xFF;
            int b = rawFgArgb & 0xFF;
            if (r < 32 && g < 32 && b >= 180) {
                return (alpha << 24) | (cmdBubbleFg & 0x00FFFFFF);
            }
            double bgLuma =
                    wcagLuminance(
                            (terminalBg >>> 16) & 0xFF, (terminalBg >>> 8) & 0xFF, terminalBg & 0xFF);
            if (wcagContrast(wcagLuminance(r, g, b), bgLuma) >= 4.5) {
                return rawFgArgb;
            }
            int maxC = Math.max(r, Math.max(g, b));
            int minC = Math.min(r, Math.min(g, b));
            if ((maxC - minC) < 28) {
                return (alpha << 24) | (textMuted & 0x00FFFFFF);
            }
            float[] hsv = HSV_SCRATCH.get();
            rgbToHsv(r, g, b, hsv);
            float h = hsv[0];
            float s = hsv[1];
            float v = Math.max(hsv[2], 0.90f);
            int candidate = hsvToArgb(alpha, h, s, v);
            for (int iter = 0; iter < 16; iter++) {
                int cr = (candidate >>> 16) & 0xFF;
                int cg = (candidate >>> 8) & 0xFF;
                int cb = candidate & 0xFF;
                if (wcagContrast(wcagLuminance(cr, cg, cb), bgLuma) >= 4.5) {
                    return candidate;
                }
                if (v < 1.0f) {
                    v = Math.min(1.0f, v + 0.05f);
                } else if (s > 0.0f) {
                    s = Math.max(0.0f, s - 0.06f);
                } else {
                    break;
                }
                candidate = hsvToArgb(alpha, h, s, v);
            }
            int cr = (candidate >>> 16) & 0xFF;
            int cg = (candidate >>> 8) & 0xFF;
            int cb = candidate & 0xFF;
            return wcagContrast(wcagLuminance(cr, cg, cb), bgLuma) >= 4.5
                    ? candidate
                    : ((alpha << 24) | 0x00FFFFFF);
        }
        if (defaultBg) {
            if (rawFgArgb == AnsiTerminalBuffer.DEFAULT_FG_ARGB) {
                return terminalFg;
            }
            int alpha = (rawFgArgb >>> 24) & 0xFF;
            if (alpha == 0) {
                return rawFgArgb;
            }
            // Adapt light/bright ANSI foreground colors so text is always crisp on light canvas
            int r = (rawFgArgb >>> 16) & 0xFF;
            int g = (rawFgArgb >>> 8) & 0xFF;
            int b = rawFgArgb & 0xFF;
            double bgLuma =
                    wcagLuminance(
                            (terminalBg >>> 16) & 0xFF, (terminalBg >>> 8) & 0xFF, terminalBg & 0xFF);
            if (wcagContrast(wcagLuminance(r, g, b), bgLuma) >= 4.5) {
                return rawFgArgb;
            }
            int maxC = Math.max(r, Math.max(g, b));
            int minC = Math.min(r, Math.min(g, b));
            if ((maxC - minC) < 28) {
                float luma = relativeLuma(r, g, b);
                int inv = Math.max(15, Math.min(100, Math.round((1.0f - luma) * 180f + 15f)));
                int neutral = (alpha << 24) | (inv << 16) | (inv << 8) | Math.min(255, inv + 12);
                int nr = (neutral >>> 16) & 0xFF;
                int ng = (neutral >>> 8) & 0xFF;
                int nb = neutral & 0xFF;
                return wcagContrast(wcagLuminance(nr, ng, nb), bgLuma) >= 4.5
                        ? neutral
                        : ((alpha << 24) | (terminalFg & 0x00FFFFFF));
            }
            // Chromatic bright ANSI colors (yellow, cyan, green, etc.) -> darken preserving hue to WCAG AA
            float[] hsv = HSV_SCRATCH.get();
            rgbToHsv(r, g, b, hsv);
            float h = hsv[0];
            float s = Math.min(1.0f, Math.max(hsv[1], 0.65f));
            float v = Math.min(hsv[2], 0.52f);
            int candidate = hsvToArgb(alpha, h, s, v);
            for (int iter = 0; iter < 16; iter++) {
                int cr = (candidate >>> 16) & 0xFF;
                int cg = (candidate >>> 8) & 0xFF;
                int cb = candidate & 0xFF;
                if (wcagContrast(wcagLuminance(cr, cg, cb), bgLuma) >= 4.5) {
                    return candidate;
                }
                if (v <= 0.0f) {
                    break;
                }
                v = Math.max(0.0f, v - 0.05f);
                candidate = hsvToArgb(alpha, h, s, v);
            }
            return (alpha << 24) | (terminalFg & 0x00FFFFFF);
        }
        // Explicit non-default cell background (e.g. TUI status bar): keep fg readable against rawBg
        if (rawFgArgb == AnsiTerminalBuffer.DEFAULT_FG_ARGB) {
            int bgR = (rawBgArgb >>> 16) & 0xFF;
            int bgG = (rawBgArgb >>> 8) & 0xFF;
            int bgB = rawBgArgb & 0xFF;
            return relativeLuma(bgR, bgG, bgB) > 0.55f ? terminalFg : 0xFFF8FAFC;
        }
        return rawFgArgb;
    }

    public int applyDimColor(int fgArgb, int rawBgArgb) {
        int effBg =
                ((rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB)
                        ? terminalBg
                        : rawBgArgb;
        int fgR = (fgArgb >>> 16) & 0xFF;
        int fgG = (fgArgb >>> 8) & 0xFF;
        int fgB = fgArgb & 0xFF;
        int bgR = (effBg >>> 16) & 0xFF;
        int bgG = (effBg >>> 8) & 0xFF;
        int bgB = effBg & 0xFF;
        int r = Math.round(fgR * 0.45f + bgR * 0.55f);
        int g = Math.round(fgG * 0.45f + bgG * 0.55f);
        int b = Math.round(fgB * 0.45f + bgB * 0.55f);
        return 0xFF000000 | (Math.min(255, r) << 16) | (Math.min(255, g) << 8) | Math.min(255, b);
    }

    private static float relativeLuma(int r, int g, int b) {
        return (0.299f * r + 0.587f * g + 0.114f * b) / 255.0f;
    }

    private static double wcagLuminance(int r, int g, int b) {
        return 0.2126 * wcagLinearize(r / 255.0)
                + 0.7152 * wcagLinearize(g / 255.0)
                + 0.0722 * wcagLinearize(b / 255.0);
    }

    private static double wcagLinearize(double srgb) {
        return (srgb <= 0.04045) ? (srgb / 12.92) : Math.pow((srgb + 0.055) / 1.055, 2.4);
    }

    private static double wcagContrast(double l1, double l2) {
        double lighter = Math.max(l1, l2);
        double darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    private static void rgbToHsv(int r, int g, int b, float[] out) {
        float rf = r / 255.0f;
        float gf = g / 255.0f;
        float bf = b / 255.0f;
        float max = Math.max(rf, Math.max(gf, bf));
        float min = Math.min(rf, Math.min(gf, bf));
        float delta = max - min;
        float h;
        if (delta == 0.0f) {
            h = 0.0f;
        } else if (max == rf) {
            h = 60.0f * (((gf - bf) / delta) % 6.0f);
        } else if (max == gf) {
            h = 60.0f * (((bf - rf) / delta) + 2.0f);
        } else {
            h = 60.0f * (((rf - gf) / delta) + 4.0f);
        }
        if (h < 0.0f) {
            h += 360.0f;
        }
        out[0] = h;
        out[1] = max == 0.0f ? 0.0f : (delta / max);
        out[2] = max;
    }

    private static int hsvToArgb(int alpha, float h, float s, float v) {
        float hh = ((h % 360.0f) + 360.0f) % 360.0f;
        float c = v * s;
        float x = c * (1.0f - Math.abs(((hh / 60.0f) % 2.0f) - 1.0f));
        float m = v - c;
        float rf;
        float gf;
        float bf;
        if (hh < 60.0f) {
            rf = c;
            gf = x;
            bf = 0.0f;
        } else if (hh < 120.0f) {
            rf = x;
            gf = c;
            bf = 0.0f;
        } else if (hh < 180.0f) {
            rf = 0.0f;
            gf = c;
            bf = x;
        } else if (hh < 240.0f) {
            rf = 0.0f;
            gf = x;
            bf = c;
        } else if (hh < 300.0f) {
            rf = x;
            gf = 0.0f;
            bf = c;
        } else {
            rf = c;
            gf = 0.0f;
            bf = x;
        }
        int r = Math.max(0, Math.min(255, Math.round((rf + m) * 255.0f)));
        int g = Math.max(0, Math.min(255, Math.round((gf + m) * 255.0f)));
        int b = Math.max(0, Math.min(255, Math.round((bf + m) * 255.0f)));
        return ((alpha & 0xFF) << 24) | (r << 16) | (g << 8) | b;
    }
}
