package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.SensitiveTokenRedactor;

/**
 * SIGWINCH-free floating status pill. Labels are redacted and theme colors follow
 * {@link ThemePalette#DARK}/{@link ThemePalette#LIGHT}. Showing the pill never resizes the PTY grid.
 */
public final class StatusPillOverlay {

    private final TextView pill;
    private boolean attached;

    public StatusPillOverlay(Activity activity, ThemePalette palette) {
        this.pill = new TextView(activity);
        applyPalette(palette);
        pill.setTextSize(12f);
        pill.setPadding(24, 12, 24, 12);
        pill.setVisibility(TextView.GONE);
    }

    public void applyPalette(ThemePalette palette) {
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        pill.setTextColor(pal.textPrimary);
        pill.setBackgroundColor(pal.bgElevated);
    }

    public void attach(FrameLayout overlayRoot) {
        if (overlayRoot == null || attached) {
            return;
        }
        FrameLayout.LayoutParams lp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        lp.topMargin = 24;
        overlayRoot.addView(pill, lp);
        attached = true;
    }

    public void show(String rawLabel) {
        show(rawLabel, 0, 0);
    }

    public void show(String rawLabel, int textColor, int backgroundColor) {
        pill.setText(formatLabel(rawLabel));
        if (textColor != 0) {
            pill.setTextColor(textColor);
        }
        if (backgroundColor != 0) {
            pill.setBackgroundColor(backgroundColor);
        }
        pill.setVisibility(TextView.VISIBLE);
    }

    public void hide() {
        pill.setVisibility(TextView.GONE);
    }

    public void setOnClickListener(View.OnClickListener listener) {
        pill.setClickable(listener != null);
        pill.setOnClickListener(listener);
    }

    public static String formatLabel(String rawLabel) {
        if (rawLabel == null) {
            return "";
        }
        return SensitiveTokenRedactor.redact(rawLabel);
    }

    public boolean isVisible() {
        return pill.getVisibility() == TextView.VISIBLE;
    }

    public boolean emitsSigwinch() {
        return false;
    }
}
