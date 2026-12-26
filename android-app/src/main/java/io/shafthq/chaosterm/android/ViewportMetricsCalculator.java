package io.shafthq.chaosterm.android;

import android.graphics.Paint;
import android.graphics.Typeface;
import android.text.TextPaint;
import android.util.DisplayMetrics;
import android.util.TypedValue;

/**
 * Exact monospace cell-advance, {@code COMPLEX_UNIT_PX} glyph sizing, & {@code solveExactFitSp}
 * calculator locked strictly to fixed-pitch {@link Typeface#MONOSPACE}.
 */
public final class ViewportMetricsCalculator {
    public enum ScalePolicy { AUTO_FIT_UNTIL_INPUT, ALWAYS_SYNC_ON_FOCUS, LOCK_AUTO_FIT }

    public static final int MIN_COLS = 20;
    public static final int MAX_COLS = 240;
    public static final int MIN_ROWS = 5;
    public static final int MAX_ROWS = 200;

    public static final float MIN_AUTO_FIT_SP = 9.5f;
    public static final float MIN_BASE_FONT_SP = 7.5f;
    public static final float DEFAULT_BASE_FONT_SP = 13.0f;
    public static final float MAX_FONT_SP = 22.0f;
    public static final int ROW_HORIZ_PAD_DP = 4;

    public record TapCoordinates(
            int adapterPos, int screenRow1Based, int col1Based, boolean inLiveViewport) {}

    public static TapCoordinates resolveTapCoordinates(
            int adapterPos,
            int displayLineCount,
            int ptyRows,
            int ptyCols,
            float tapX,
            int listPaddingLeftPx,
            float cellAdvancePx,
            float density) {
        if (adapterPos < 0 || displayLineCount <= 0) {
            return null;
        }
        int safeRows = Math.max(1, ptyRows);
        int safeCols = Math.max(1, ptyCols);
        int firstLiveAdapterPos = Math.max(0, displayLineCount - safeRows);
        int screenRow1Based = (adapterPos - firstLiveAdapterPos) + 1;
        boolean inLiveViewport = screenRow1Based >= 1 && screenRow1Based <= safeRows;
        float safeDensity = sanitizeDensity(density, 1.0f);
        int rowHorizPadPx = Math.round(ROW_HORIZ_PAD_DP * safeDensity);
        float safeAdvance = Math.max(1f, cellAdvancePx);
        int col1Based;
        if (Float.isNaN(tapX) || tapX == Float.NEGATIVE_INFINITY) {
            col1Based = 1;
        } else if (tapX == Float.POSITIVE_INFINITY) {
            col1Based = safeCols;
        } else {
            double rawCol =
                    Math.floor(
                                    Math.max(0.0, (double) tapX - listPaddingLeftPx - rowHorizPadPx)
                                            / safeAdvance)
                            + 1.0;
            col1Based = (rawCol >= safeCols) ? safeCols : Math.max(1, (int) rawCol);
        }
        return new TapCoordinates(adapterPos, screenRow1Based, col1Based, inLiveViewport);
    }

    private static final int SCROLLBAR_RESERVE_DP = 4;
    static final String SAMPLE_64_BOX_LIGHT =
            "────────────────────────────────────────────────────────────────";
    static final String SAMPLE_64_BOX_HEAVY =
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
    private static final String SAMPLE_64M =
            "MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM";
    private static final String SAMPLE_64I =
            "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii";
    private static final String SAMPLE_TUI_GLYPHS = "─━│╭╰⠋⣿•▾▸◈↓MW";
    private static final Object PAINT_LOCK = new Object();
    private static TextPaint cachedNormalPaint;
    private static TextPaint cachedFakeBoldPaint;
    private static boolean paintUnavailable = false;

    private ViewportMetricsCalculator() {}

    public static int clampCols(int cols) {
        return Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
    }

    public static int clampRows(int rows) {
        return Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
    }

    public static float sanitizeBaseFontSp(float candidateSp) {
        return sanitizeSp(candidateSp, MIN_BASE_FONT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
    }

    /**
     * Converts {@code fontSp} to exact device pixels via {@link TypedValue#applyDimension}
     * ({@link TypedValue#COMPLEX_UNIT_SP}) so cell-advance math and {@code TextView.setTextSize(COMPLEX_UNIT_PX)}
     * share identical pixel sizing even under Android 14+ non-linear {@code FontScaleConverter}.
     */
    public static float resolveExactFontPx(float fontSp, DisplayMetrics dm) {
        float clampedSp = sanitizeSp(fontSp, MIN_BASE_FONT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        if (dm != null) {
            try {
                float exactPx = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, clampedSp, dm);
                if (exactPx > 0f && !Float.isNaN(exactPx) && !Float.isInfinite(exactPx)) {
                    return exactPx;
                }
            } catch (Throwable ignored) {
                // Pure-JVM unit test fallback against stubbed android.jar
            }
            float fallbackScale = sanitizeDensity(dm.density, 1.0f);
            return clampedSp * fallbackScale;
        }
        return clampedSp * 2.75f;
    }

    public static float maxMonospaceCellAdvanceForPx(float exactFontPx) {
        float safePx = sanitizeDensity(exactFontPx, DEFAULT_BASE_FONT_SP * 2.75f);
        float measured = measureWithTextPaint(safePx);
        if (measured > 0f && !Float.isNaN(measured) && !Float.isInfinite(measured)) {
            return measured;
        }
        return 0.60f * safePx;
    }

    public static float maxMonospaceCellAdvancePx(
            float fontSp, float scaledDensity, float density) {
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safeScaled = sanitizeDensity(scaledDensity, safeDensity);
        float clampedSp = sanitizeSp(fontSp, MIN_BASE_FONT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        return maxMonospaceCellAdvanceForPx(clampedSp * safeScaled);
    }

    public static float maxMonospaceCellAdvancePx(float fontSp, DisplayMetrics dm) {
        return maxMonospaceCellAdvanceForPx(resolveExactFontPx(fontSp, dm));
    }

    public static int computeUsableRowWidthPx(
            int listViewWidthPx, int listHorizPaddingPx, float density) {
        if (listViewWidthPx <= 0) {
            return 0;
        }
        float safeDensity = sanitizeDensity(density, 1.0f);
        int rowHorizPadPx = Math.round(ROW_HORIZ_PAD_DP * safeDensity);
        int scrollbarReservePx = Math.round(SCROLLBAR_RESERVE_DP * safeDensity);
        int usable =
                listViewWidthPx
                        - Math.max(0, listHorizPaddingPx)
                        - (2 * rowHorizPadPx)
                        - scrollbarReservePx;
        return Math.max(0, usable);
    }

    public static int computeColsForExactFontPx(int usableWidthPx, float exactFontPx) {
        if (usableWidthPx <= 0) {
            return 0;
        }
        float advance = maxMonospaceCellAdvanceForPx(exactFontPx);
        if (advance <= 0f) {
            return 80;
        }
        int cols = (int) Math.floor((double) usableWidthPx / (double) advance);
        return clampCols(cols);
    }

    public static int computeColsForFontSp(int usableWidthPx, float fontSp, DisplayMetrics dm) {
        return computeColsForExactFontPx(usableWidthPx, resolveExactFontPx(fontSp, dm));
    }

    public static int computeColsForFontSp(
            int usableWidthPx, float fontSp, float scaledDensity, float density) {
        if (usableWidthPx <= 0) {
            return 0;
        }
        float advance = maxMonospaceCellAdvancePx(fontSp, scaledDensity, density);
        if (advance <= 0f) {
            return 80;
        }
        int cols = (int) Math.floor((double) usableWidthPx / (double) advance);
        return clampCols(cols);
    }

    public static int computeRowsForExactFontPx(int usableHeightPx, float exactFontPx, float density) {
        if (usableHeightPx <= 0) {
            return 0;
        }
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safePx = sanitizeDensity(exactFontPx, DEFAULT_BASE_FONT_SP * safeDensity);
        float glyphHeightPx = measureFontHeightWithTextPaint(safePx);
        if (glyphHeightPx <= 0f || Float.isNaN(glyphHeightPx) || Float.isInfinite(glyphHeightPx)) {
            glyphHeightPx = 1.18f * safePx;
        }
        int vPadPx = Math.round(1.5f * safeDensity);
        float rowHeightPx = (float) Math.ceil(glyphHeightPx) + (2 * vPadPx);
        return rowsFromHeight(usableHeightPx, rowHeightPx);
    }

    public static float computeFixedRowHeightPx(float exactFontPx, float density, boolean altScreen) {
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safePx = sanitizeDensity(exactFontPx, DEFAULT_BASE_FONT_SP * safeDensity);
        float glyphHeightPx = measureFontHeightWithTextPaint(safePx);
        if (glyphHeightPx <= 0f || Float.isNaN(glyphHeightPx) || Float.isInfinite(glyphHeightPx)) {
            glyphHeightPx = 1.18f * safePx;
        }
        int vPadPx = altScreen ? 0 : Math.round(1.5f * safeDensity);
        return (float) Math.ceil(glyphHeightPx) + (2 * vPadPx);
    }

    public static int computeRowsForFixedHeight(int usableHeightPx, float rowHeightPx) {
        return rowsFromHeight(usableHeightPx, rowHeightPx);
    }

    private static int rowsFromHeight(int usableHeightPx, float rowHeightPx) {
        if (rowHeightPx <= 0f) {
            return 24;
        }
        int rows = (int) Math.floor((double) usableHeightPx / (double) rowHeightPx);
        return clampRows(rows);
    }

    public static int computeRowsForFontSp(int usableHeightPx, float fontSp, DisplayMetrics dm) {
        float density = (dm != null) ? sanitizeDensity(dm.density, 1.0f) : 1.0f;
        return computeRowsForExactFontPx(usableHeightPx, resolveExactFontPx(fontSp, dm), density);
    }

    public static int computeRowsForFontSp(
            int usableHeightPx, float fontSp, float scaledDensity, float density) {
        if (usableHeightPx <= 0) {
            return 0;
        }
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safeScaled = sanitizeDensity(scaledDensity, safeDensity);
        float clampedSp = sanitizeSp(fontSp, MIN_BASE_FONT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        return computeRowsForExactFontPx(usableHeightPx, clampedSp * safeScaled, safeDensity);
    }

    public static float solveExactFitSp(
            int usableWidthPx,
            int targetCols,
            float baseFontSp,
            DisplayMetrics dm) {
        float maxSp = sanitizeSp(baseFontSp, MIN_AUTO_FIT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        if (usableWidthPx <= 0 || targetCols <= 0) {
            return maxSp;
        }
        float baseAdvance = maxMonospaceCellAdvancePx(maxSp, dm);
        if (Math.ceil((double) baseAdvance * targetCols) <= usableWidthPx) {
            return maxSp;
        }
        int lo = Math.round(MIN_AUTO_FIT_SP * 50.0f);
        int hi = Math.round(maxSp * 50.0f);
        int best = lo;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            float candidateSp = mid * 0.02f;
            float adv = maxMonospaceCellAdvancePx(candidateSp, dm);
            if (Math.ceil((double) adv * targetCols) <= usableWidthPx) {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        return best > Math.round(MIN_AUTO_FIT_SP * 50.0f)
                ? Math.min(maxSp, best * 0.02f)
                : MIN_AUTO_FIT_SP;
    }

    public static float solveExactFitSp(
            int usableWidthPx,
            int targetCols,
            float baseFontSp,
            float scaledDensity,
            float density) {
        float maxSp = sanitizeSp(baseFontSp, MIN_AUTO_FIT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        if (usableWidthPx <= 0 || targetCols <= 0) {
            return maxSp;
        }
        float baseAdvance = maxMonospaceCellAdvancePx(maxSp, scaledDensity, density);
        if (Math.ceil((double) baseAdvance * targetCols) <= usableWidthPx) {
            return maxSp;
        }

        int lo = Math.round(MIN_AUTO_FIT_SP * 50.0f);
        int hi = Math.round(maxSp * 50.0f);
        int best = lo;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            float candidateSp = mid * 0.02f;
            float adv = maxMonospaceCellAdvancePx(candidateSp, scaledDensity, density);
            if (Math.ceil((double) adv * targetCols) <= usableWidthPx) {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        return best > Math.round(MIN_AUTO_FIT_SP * 50.0f)
                ? Math.min(maxSp, best * 0.02f)
                : MIN_AUTO_FIT_SP;
    }

    private static float measureWithTextPaint(float pxSize) {
        synchronized (PAINT_LOCK) {
            if (paintUnavailable) {
                return 0f;
            }
            try {
                ensurePaintsLocked();
                cachedNormalPaint.setTextSize(pxSize);
                float normalM = cachedNormalPaint.measureText(SAMPLE_64M) / 64.0f;
                float normalI = cachedNormalPaint.measureText(SAMPLE_64I) / 64.0f;
                float tuiAdv =
                        measureMaxBoxAndTuiGlyphAdvance(cachedNormalPaint, normalM);
                float baseAdv =
                        (Math.abs(normalM - normalI) <= 0.35f)
                                ? normalM
                                : ((normalM + normalI) * 0.5f);
                baseAdv = Math.max(baseAdv, tuiAdv);

                cachedFakeBoldPaint.setTextSize(pxSize);
                float fbM = cachedFakeBoldPaint.measureText(SAMPLE_64M) / 64.0f;
                float fbI = cachedFakeBoldPaint.measureText(SAMPLE_64I) / 64.0f;
                if (Math.abs(fbM - fbI) <= 0.35f && fbM <= baseAdv * 1.04f) {
                    return Math.max(baseAdv, fbM);
                }
                return baseAdv;
            } catch (Throwable t) {
                paintUnavailable = true;
                return 0f;
            }
        }
    }

    static float clampFallbackBoxGlyphAdvance(float asciiBaseAdvance, float candidateBoxAdvance) {
        if (asciiBaseAdvance <= 0f || Float.isNaN(asciiBaseAdvance) || Float.isInfinite(asciiBaseAdvance)) {
            return (Float.isNaN(candidateBoxAdvance)
                            || Float.isInfinite(candidateBoxAdvance)
                            || candidateBoxAdvance <= 0f)
                    ? 0f
                    : candidateBoxAdvance;
        }
        if (candidateBoxAdvance <= asciiBaseAdvance
                || Float.isNaN(candidateBoxAdvance)
                || Float.isInfinite(candidateBoxAdvance)) {
            return asciiBaseAdvance;
        }
        // Cap fallback box-drawing expansion at 1.25x ASCII cell pitch so 1.10-1.15x One UI / Noto
        // box-drawing horizontal rules never soft-wrap, while pathological 2-cell CJK glyphs cannot
        // collapse terminal column count in half.
        return Math.min(candidateBoxAdvance, asciiBaseAdvance * 1.25f);
    }

    static float measureRawFallbackBoxAndTuiAdvance(TextPaint paint, float asciiBaseAdv) {
        float avgMix = paint.measureText(SAMPLE_TUI_GLYPHS) / SAMPLE_TUI_GLYPHS.length();
        float boxLight = paint.measureText(SAMPLE_64_BOX_LIGHT) / SAMPLE_64_BOX_LIGHT.length();
        float boxHeavy = paint.measureText(SAMPLE_64_BOX_HEAVY) / SAMPLE_64_BOX_HEAVY.length();
        float rawMax = Math.max(avgMix, Math.max(boxLight, boxHeavy));
        return clampFallbackBoxGlyphAdvance(asciiBaseAdv, rawMax);
    }

    private static float measureMaxBoxAndTuiGlyphAdvance(TextPaint paint, float asciiBaseAdv) {
        // FixedCellPitchSpan normalizes U+2500..U+259F and U+2800..U+28FF runs onto exact
        // asciiBaseAdv cell pitch at render time, eliminating both box-rule soft-wrapping AND
        // the ~21.5% right-edge cliff on pure-ASCII / BackgroundColorSpan TUI rows.
        return asciiBaseAdv > 0f ? asciiBaseAdv : measureRawFallbackBoxAndTuiAdvance(paint, asciiBaseAdv);
    }

    private static float measureFontHeightWithTextPaint(float pxSize) {
        synchronized (PAINT_LOCK) {
            if (paintUnavailable) {
                return 0f;
            }
            try {
                ensurePaintsLocked();
                cachedNormalPaint.setTextSize(pxSize);
                Paint.FontMetrics fm = cachedNormalPaint.getFontMetrics();
                if (fm == null) {
                    return 0f;
                }
                return fm.descent - fm.ascent;
            } catch (Throwable t) {
                paintUnavailable = true;
                return 0f;
            }
        }
    }

    private static void ensurePaintsLocked() {
        if (cachedNormalPaint == null) {
            TextPaint np = new TextPaint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
            np.setTypeface(Typeface.MONOSPACE);
            np.setFakeBoldText(false);
            cachedNormalPaint = np;
        }
        if (cachedFakeBoldPaint == null) {
            TextPaint bp = new TextPaint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
            bp.setTypeface(Typeface.MONOSPACE);
            bp.setFakeBoldText(true);
            cachedFakeBoldPaint = bp;
        }
    }

    private static float sanitizeDensity(float value, float fallback) {
        if (Float.isNaN(value) || Float.isInfinite(value) || value <= 0f) {
            return fallback;
        }
        return value;
    }

    private static float sanitizeSp(float value, float minSp, float maxSp, float fallback) {
        if (Float.isNaN(value) || Float.isInfinite(value) || value <= 0f) {
            return fallback;
        }
        return Math.max(minSp, Math.min(maxSp, value));
    }
}
