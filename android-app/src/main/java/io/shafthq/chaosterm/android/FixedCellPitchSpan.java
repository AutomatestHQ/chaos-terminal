package io.shafthq.chaosterm.android;

import android.content.Context;
import android.database.DataSetObserver;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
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
import java.lang.ref.WeakReference;
import java.util.LinkedHashMap;
import java.util.Map;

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

    private static final int MAX_ROW_CACHE_ENTRIES = 128;

    private static final class CachedNormalizedRow {
        final WeakReference<CharSequence> rawRef;
        final float advPx;
        final SpannedString normalized;

        CachedNormalizedRow(CharSequence raw, float advPx, SpannedString normalized) {
            this.rawRef = new WeakReference<>(raw);
            this.advPx = advPx;
            this.normalized = normalized;
        }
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
        try {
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
                try {
                    canvas.translate(x, 0f);
                    canvas.scale(targetW / rawW, 1.0f);
                    canvas.drawText(text, start, end, 0f, y, paint);
                } finally {
                    canvas.restoreToCount(save);
                }
            } else {
                canvas.drawText(text, start, end, x, y, paint);
            }
        } finally {
            paint.setStyle(prevStyle);
            paint.setColor(prevColor);
        }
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
        int len = ssb.length();
        FixedCellPitchSpan[] stale = ssb.getSpans(0, len, FixedCellPitchSpan.class);
        if (stale != null) {
            for (FixedCellPitchSpan s : stale) {
                ssb.removeSpan(s);
            }
        }
        ForegroundColorSpan[] fgSpans = ssb.getSpans(0, len, ForegroundColorSpan.class);
        int[] fgStarts = new int[fgSpans.length];
        int[] fgEnds = new int[fgSpans.length];
        for (int k = 0; k < fgSpans.length; k++) {
            fgStarts[k] = ssb.getSpanStart(fgSpans[k]);
            fgEnds[k] = ssb.getSpanEnd(fgSpans[k]);
        }
        BackgroundColorSpan[] bgSpans = ssb.getSpans(0, len, BackgroundColorSpan.class);
        int[] bgStarts = new int[bgSpans.length];
        int[] bgEnds = new int[bgSpans.length];
        for (int k = 0; k < bgSpans.length; k++) {
            bgStarts[k] = ssb.getSpanStart(bgSpans[k]);
            bgEnds[k] = ssb.getSpanEnd(bgSpans[k]);
        }
        int i = 0;
        while (i < len) {
            if (!isSingleCellBoxBlockOrBraille(ssb.charAt(i))) {
                i++;
                continue;
            }
            Integer runFg = resolveInnermostFgAt(fgSpans, fgStarts, fgEnds, i);
            Integer runBg = resolveInnermostBgAt(bgSpans, bgStarts, bgEnds, i);
            int runEnd = i + 1;
            while (runEnd < len
                    && isSingleCellBoxBlockOrBraille(ssb.charAt(runEnd))
                    && java.util.Objects.equals(runFg, resolveInnermostFgAt(fgSpans, fgStarts, fgEnds, runEnd))
                    && java.util.Objects.equals(runBg, resolveInnermostBgAt(bgSpans, bgStarts, bgEnds, runEnd))) {
                runEnd++;
            }
            ssb.setSpan(
                    new FixedCellPitchSpan(runEnd - i, cellAdvancePx, runFg, runBg),
                    i,
                    runEnd,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            i = runEnd;
        }
        return SpannedString.valueOf(ssb);
    }

    private static Integer resolveInnermostFgAt(
            ForegroundColorSpan[] spans, int[] starts, int[] ends, int index) {
        Integer found = null;
        for (int k = 0; k < spans.length; k++) {
            if (index >= starts[k] && index < ends[k]) {
                found = spans[k].getForegroundColor();
            }
        }
        return found;
    }

    private static Integer resolveInnermostBgAt(
            BackgroundColorSpan[] spans, int[] starts, int[] ends, int index) {
        Integer found = null;
        for (int k = 0; k < spans.length; k++) {
            if (index >= starts[k] && index < ends[k]) {
                found = spans[k].getBackgroundColor();
            }
        }
        return found;
    }

    static ListAdapter wrapListAdapter(
            Context context, TerminalSessionAdapter delegate, FontSpSupplier fontSpSupplier) {
        final Map<Integer, CachedNormalizedRow> rowCache =
                new LinkedHashMap<Integer, CachedNormalizedRow>(32, 0.75f, true) {
                    @Override
                    protected boolean removeEldestEntry(Map.Entry<Integer, CachedNormalizedRow> eldest) {
                        return size() > MAX_ROW_CACHE_ENTRIES;
                    }
                };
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
                        boolean immutableInput =
                                cur instanceof String || cur instanceof SpannedString;
                        if (immutableInput) {
                            CachedNormalizedRow cached = rowCache.get(position);
                            if (cached != null
                                    && cached.rawRef.get() == cur
                                    && Math.abs(cached.advPx - cellAdv) < 0.05f) {
                                tv.setText(cached.normalized, TextView.BufferType.NORMAL);
                                return row;
                            }
                        }
                        CharSequence normalized = normalizeIfNeeded(cur, cellAdv);
                        if (normalized != cur) {
                            SpannedString immutable =
                                    normalized instanceof SpannedString ss
                                            ? ss
                                            : SpannedString.valueOf(normalized);
                            if (immutableInput) {
                                rowCache.put(
                                        position, new CachedNormalizedRow(cur, cellAdv, immutable));
                            }
                            tv.setText(immutable, TextView.BufferType.NORMAL);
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
