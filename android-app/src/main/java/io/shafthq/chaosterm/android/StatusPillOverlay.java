package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.SensitiveTokenRedactor;

/**
 * SIGWINCH-free floating status pill docked below the top session bar. Labels are redacted,
 * single-line ellipsized (tapping opens the inspector sheet), and follow
 * {@link ThemePalette#DARK}/{@link ThemePalette#LIGHT}. Showing the pill never resizes the PTY grid.
 */
public final class StatusPillOverlay {

    static final int TOP_BAR_CLEARANCE_DP = 58;
    static final int HORIZONTAL_MARGIN_DP = 16;

    private final Activity activity;
    private final TextView pill;
    private final GradientDrawable pillBg;
    private ThemePalette activePalette;
    private boolean attached;

    public StatusPillOverlay(Activity activity, ThemePalette palette) {
        this.activity = activity;
        this.pill = new TextView(activity);
        this.pillBg = new GradientDrawable();
        this.pillBg.setShape(GradientDrawable.RECTANGLE);
        this.pillBg.setCornerRadius(TerminalUiKit.dp(activity, 18));
        pill.setSingleLine(true);
        pill.setMaxLines(1);
        pill.setEllipsize(TextUtils.TruncateAt.END);
        pill.setGravity(Gravity.CENTER_VERTICAL);
        pill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        int hPad = TerminalUiKit.dp(activity, 14);
        int vPad = TerminalUiKit.dp(activity, 7);
        pill.setPadding(hPad, vPad, hPad, vPad);
        pill.setBackground(pillBg);
        applyPalette(palette);
        pill.setVisibility(TextView.GONE);
    }

    public void applyPalette(ThemePalette palette) {
        this.activePalette = palette == null ? ThemePalette.DARK : palette;
        pill.setTextColor(activePalette.textPrimary);
        pillBg.setColor(activePalette.bgElevated);
        pillBg.setStroke(Math.max(1, TerminalUiKit.dp(activity, 1)), activePalette.border);
    }

    public void attach(FrameLayout overlayRoot) {
        if (overlayRoot == null || attached) {
            return;
        }
        FrameLayout.LayoutParams lp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        lp.topMargin = TerminalUiKit.dp(activity, TOP_BAR_CLEARANCE_DP);
        int side = TerminalUiKit.dp(activity, HORIZONTAL_MARGIN_DP);
        lp.leftMargin = side;
        lp.rightMargin = side;
        overlayRoot.addView(pill, lp);
        attached = true;
    }

    public void show(String rawLabel) {
        show(rawLabel, 0, 0);
    }

    public void show(String rawLabel, int textColor, int backgroundColor) {
        ThemePalette pal = activePalette == null ? ThemePalette.DARK : activePalette;
        pill.setText(formatLabel(rawLabel));
        int fg = textColor != 0 ? textColor : pal.textPrimary;
        int bg = backgroundColor != 0 ? backgroundColor : pal.bgElevated;
        int stroke = textColor != 0 ? textColor : pal.border;
        pill.setTextColor(fg);
        pillBg.setColor(bg);
        pillBg.setStroke(Math.max(1, TerminalUiKit.dp(activity, 1)), stroke);
        pill.setVisibility(TextView.VISIBLE);
    }

    public void hide() {
        pill.setVisibility(TextView.GONE);
    }

    public void setOnClickListener(View.OnClickListener listener) {
        pill.setClickable(listener != null);
        pill.setFocusable(listener != null);
        pill.setOnClickListener(listener);
    }

    public static String formatLabel(String rawLabel) {
        if (rawLabel == null) {
            return "";
        }
        return SensitiveTokenRedactor.redact(rawLabel);
    }

    public static String formatQuotaBadge(int acpErrorCode) {
        return acpErrorCode == CompanionHudAlerts.ACP_QUOTA_ERROR_CODE
                ? CompanionHudAlerts.PILL_ACP_QUOTA
                : "";
    }

    public boolean isVisible() {
        return pill.getVisibility() == TextView.VISIBLE;
    }

    public boolean emitsSigwinch() {
        return false;
    }
}
