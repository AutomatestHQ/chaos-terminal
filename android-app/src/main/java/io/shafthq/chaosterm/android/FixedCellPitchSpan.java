package io.shafthq.chaosterm.android;

import android.content.Context;
import android.database.DataSetObserver;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.ReplacementSpan;
import android.util.DisplayMetrics;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ListAdapter;
import android.widget.TextView;
import android.widget.WrapperListAdapter;
import io.shafthq.chaosterm.core.AltScreenTouchScrollEngine;

/**
 * Normalizes contiguous 1-cell box-drawing, block-element, and Braille runs ({@code U+2500..U+259F},
 * {@code U+2800..U+28FF}) onto the exact ASCII monospace cell pitch ({@code n * asciiCellAdvancePx})
 * at {@link TextView} render time without modifying {@link TerminalSessionAdapter}.
 *
 * <p>Eliminates both TUI horizontal border soft-wrapping AND the ~21.5% right-edge cliff between
 * pure-ASCII rows / {@link BackgroundColorSpan} blocks and fallback One UI / Noto box-drawing rules.
 */
final class FixedCellPitchSpan extends ReplacementSpan {

    interface FontSpSupplier {
        float currentFontSp();
    }

    private final int cellCount;
    private final float targetAdvancePx;
    private final Integer explicitFgArgb;
    private final Integer explicitBgArgb;

    FixedCellPitchSpan(
            int cellCount, float targetAdvancePx, Integer explicitFgArgb, Integer explicitBgArgb) {
        this.cellCount = Math.max(1, cellCount);
        this.targetAdvancePx = Math.max(1f, targetAdvancePx);
        this.explicitFgArgb = explicitFgArgb;
        this.explicitBgArgb = explicitBgArgb;
    }

    static boolean isSingleCellBoxBlockOrBraille(char c) {
        return (c >= '\u2500' && c <= '\u259F') || (c >= '\u2800' && c <= '\u28FF');
    }

    int targetWidthPx() {
        return Math.max(1, Math.round(cellCount * targetAdvancePx));
    }

    @Override
    public int getSize(
            Paint paint, CharSequence text, int start, int end, Paint.FontMetricsInt fm) {
        if (fm != null && paint != null) {
            Paint.FontMetricsInt pfm = paint.getFontMetricsInt();
            fm.ascent = pfm.ascent;
            fm.descent = pfm.descent;
            fm.top = pfm.top;
            fm.bottom = pfm.bottom;
            fm.leading = pfm.leading;
        }
        return targetWidthPx();
    }

    @Override
    public void draw(
            Canvas canvas,
            CharSequence text,
            int start,
            int end,
            float x,
            int top,
            int y,
            int bottom,
            Paint paint) {
        if (canvas == null || text == null || paint == null || end <= start) {
            return;
        }
        float targetW = cellCount * targetAdvancePx;
        int prevColor = paint.getColor();
        Paint.Style prevStyle = paint.getStyle();
        if (explicitBgArgb != null && (explicitBgArgb.intValue() >>> 24) != 0) {
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(explicitBgArgb.intValue());
            canvas.drawRect(x, top, x + targetW, bottom, paint);
            paint.setStyle(prevStyle);
            paint.setColor(prevColor);
        }
        if (explicitFgArgb != null) {
            paint.setColor(explicitFgArgb.intValue());
        }
        float rawW = paint.measureText(text, start, end);
        if (rawW > 0.5f && Math.abs(rawW - targetW) > 0.25f) {
            int save = canvas.save();
            canvas.translate(x, 0f);
            canvas.scale(targetW / rawW, 1.0f);
            canvas.drawText(text, start, end, 0f, y, paint);
            canvas.restoreToCount(save);
        } else {
            canvas.drawText(text, start, end, x, y, paint);
        }
        paint.setColor(prevColor);
    }

    static CharSequence normalizeIfNeeded(CharSequence source, float cellAdvancePx) {
        if (source == null
                || source.length() == 0
                || cellAdvancePx <= 0f
                || !AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(source)) {
            return source;
        }
        if (source instanceof Spanned existing) {
            FixedCellPitchSpan[] already =
                    existing.getSpans(0, existing.length(), FixedCellPitchSpan.class);
            if (already != null
                    && already.length > 0
                    && Math.abs(already[0].targetAdvancePx - cellAdvancePx) < 0.05f) {
                return source;
            }
        }
        SpannableStringBuilder ssb = new SpannableStringBuilder(source);
        FixedCellPitchSpan[] stale = ssb.getSpans(0, ssb.length(), FixedCellPitchSpan.class);
        if (stale != null) {
            for (FixedCellPitchSpan s : stale) {
                ssb.removeSpan(s);
            }
        }
        int len = ssb.length();
        int i = 0;
        while (i < len) {
            if (!isSingleCellBoxBlockOrBraille(ssb.charAt(i))) {
                i++;
                continue;
            }
            Integer runFg = resolveInnermostFgAt(ssb, i);
            Integer runBg = resolveInnermostBgAt(ssb, i);
            int runEnd = i + 1;
            while (runEnd < len
                    && isSingleCellBoxBlockOrBraille(ssb.charAt(runEnd))
                    && java.util.Objects.equals(runFg, resolveInnermostFgAt(ssb, runEnd))
                    && java.util.Objects.equals(runBg, resolveInnermostBgAt(ssb, runEnd))) {
                runEnd++;
            }
            ssb.setSpan(
                    new FixedCellPitchSpan(runEnd - i, cellAdvancePx, runFg, runBg),
                    i,
                    runEnd,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            i = runEnd;
        }
        return ssb;
    }

    private static Integer resolveInnermostFgAt(Spanned sp, int index) {
        ForegroundColorSpan[] spans = sp.getSpans(index, index + 1, ForegroundColorSpan.class);
        if (spans == null || spans.length == 0) {
            return null;
        }
        return spans[spans.length - 1].getForegroundColor();
    }

    private static Integer resolveInnermostBgAt(Spanned sp, int index) {
        BackgroundColorSpan[] spans = sp.getSpans(index, index + 1, BackgroundColorSpan.class);
        if (spans == null || spans.length == 0) {
            return null;
        }
        return spans[spans.length - 1].getBackgroundColor();
    }

    static ListAdapter wrapListAdapter(
            Context context, TerminalSessionAdapter delegate, FontSpSupplier fontSpSupplier) {
        return new WrapperListAdapter() {
            @Override
            public ListAdapter getWrappedAdapter() {
                return delegate;
            }

            @Override
            public boolean areAllItemsEnabled() {
                return delegate.areAllItemsEnabled();
            }

            @Override
            public boolean isEnabled(int position) {
                return delegate.isEnabled(position);
            }

            @Override
            public void registerDataSetObserver(DataSetObserver observer) {
                delegate.registerDataSetObserver(observer);
            }

            @Override
            public void unregisterDataSetObserver(DataSetObserver observer) {
                delegate.unregisterDataSetObserver(observer);
            }

            @Override
            public int getCount() {
                return delegate.getCount();
            }

            @Override
            public Object getItem(int position) {
                return delegate.getItem(position);
            }

            @Override
            public long getItemId(int position) {
                return delegate.getItemId(position);
            }

            @Override
            public boolean hasStableIds() {
                return delegate.hasStableIds();
            }

            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                View row = delegate.getView(position, convertView, parent);
                if (row instanceof TextView tv && context != null) {
                    CharSequence cur = tv.getText();
                    if (AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(cur)) {
                        DisplayMetrics dm = context.getResources().getDisplayMetrics();
                        float cellAdv =
                                ViewportMetricsCalculator.maxMonospaceCellAdvancePx(
                                        fontSpSupplier.currentFontSp(), dm);
                        CharSequence normalized = normalizeIfNeeded(cur, cellAdv);
                        if (normalized != cur) {
                            tv.setText(normalized, TextView.BufferType.SPANNABLE);
                        }
                    }
                }
                return row;
            }

            @Override
            public int getItemViewType(int position) {
                return delegate.getItemViewType(position);
            }

            @Override
            public int getViewTypeCount() {
                return delegate.getViewTypeCount();
            }

            @Override
            public boolean isEmpty() {
                return delegate.isEmpty();
            }
        };
    }
}
