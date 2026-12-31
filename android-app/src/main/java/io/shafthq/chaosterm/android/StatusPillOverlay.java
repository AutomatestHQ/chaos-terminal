package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.SensitiveTokenRedactor;

/**
 * SIGWINCH-free status pill docked in the non-occluding top HUD header slot (with legacy
 * {@link #attach(FrameLayout)} fallback below the top session bar). Labels are redacted,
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
    private Runnable onVisibilityChanged;
    private boolean attached;
    private boolean attachedToHeaderSlot;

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
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        int hPad = TerminalUiKit.dp(activity, 14);
        int vInset = TerminalUiKit.dp(activity, 9);
        int minTouch = TerminalUiKit.dp(activity, TerminalUiKit.MIN_TOUCH_TARGET_DP);
        pill.setMinHeight(minTouch);
        pill.setMinimumHeight(minTouch);
        pill.setPadding(hPad, vInset, hPad, vInset);
        pill.setBackground(new InsetDrawable(pillBg, 0, vInset, 0, vInset));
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

    /**
     * Docks the pill inside the non-occluding top HUD header slot so row 1 of the terminal
     * viewport remains unobstructed. Callers must suppress height-only PTY resize on the
     * accompanying visibility callback to preserve zero-SIGWINCH behavior.
     */
    public void attachToHeaderSlot(LinearLayout headerSlot, Runnable onVisibilityChanged) {
        if (headerSlot == null || attached) {
            return;
        }
        this.onVisibilityChanged = onVisibilityChanged;
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.CENTER_HORIZONTAL;
        int side = TerminalUiKit.dp(activity, 8);
        lp.leftMargin = side;
        lp.rightMargin = side;
        lp.bottomMargin = TerminalUiKit.dp(activity, 2);
        headerSlot.addView(pill, 0, lp);
        attachedToHeaderSlot = true;
        attached = true;
    }

    /**
     * Height (including vertical margins) occupied by the pill when docked in the non-occluding
     * top HUD header slot, or {@code 0} when hidden or using the legacy floating overlay.
     */
    int headerSlotHeightPx() {
        if (!attachedToHeaderSlot || pill.getVisibility() != TextView.VISIBLE) {
            return 0;
        }
        int h = pill.getHeight();
        if (h <= 0) {
            return 0;
        }
        ViewGroup.LayoutParams rawLp = pill.getLayoutParams();
        if (rawLp instanceof ViewGroup.MarginLayoutParams mlp) {
            return h + Math.max(0, mlp.topMargin) + Math.max(0, mlp.bottomMargin);
        }
        return h;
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
        int prevVis = pill.getVisibility();
        pill.setVisibility(TextView.VISIBLE);
        if (prevVis != TextView.VISIBLE && onVisibilityChanged != null) {
            onVisibilityChanged.run();
        }
    }

    public void hide() {
        int prevVis = pill.getVisibility();
        pill.setVisibility(TextView.GONE);
        if (prevVis != TextView.GONE && onVisibilityChanged != null) {
            onVisibilityChanged.run();
        }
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
