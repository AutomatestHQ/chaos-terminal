package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import io.shafthq.chaosterm.core.EmergencyStopFrames;
import java.util.UUID;

/**
 * Out-of-band emergency STOP pill. Hidden by default so it never occludes the top session bar;
 * surfaces below the header only while an active streaming automation lease is running (and can
 * also be triggered on demand from the special-keys tray). Touch handling reuses
 * {@link PhysicalTouchApprovalGuard} and sends a priority {@code CC_EMERGENCY_STOP} frame.
 */
public final class EmergencyStopController {

    public interface Sender {
        void sendStop(String jsonFrame);
    }

    private final Activity activity;
    private final Button pill;
    private final GradientDrawable pillBg;
    private final Sender sender;
    private boolean attached;
    private String lastRequestId = "";

    public EmergencyStopController(Activity activity, ThemePalette palette, Sender sender) {
        this.activity = activity;
        this.sender = sender;
        this.pill = new Button(activity);
        this.pillBg = new GradientDrawable();
        this.pillBg.setShape(GradientDrawable.RECTANGLE);
        this.pillBg.setCornerRadius(TerminalUiKit.dp(activity, 18));
        int vInset = TerminalUiKit.dp(activity, 6);
        int hPad = TerminalUiKit.dp(activity, 14);
        pill.setText("STOP");
        pill.setAllCaps(true);
        pill.setSingleLine(true);
        pill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        pill.setMinHeight(TerminalUiKit.dp(activity, TerminalUiKit.MIN_TOUCH_TARGET_DP));
        pill.setMinimumHeight(TerminalUiKit.dp(activity, TerminalUiKit.MIN_TOUCH_TARGET_DP));
        pill.setMinWidth(TerminalUiKit.dp(activity, 64));
        pill.setMinimumWidth(TerminalUiKit.dp(activity, 64));
        pill.setBackground(new InsetDrawable(pillBg, 0, vInset, 0, vInset));
        pill.setPadding(hPad, vInset, hPad, vInset);
        applyPalette(palette);
        pill.setVisibility(View.GONE);
        PhysicalTouchApprovalGuard.apply(pill);
        pill.setOnTouchListener(
                (v, event) -> {
                    if (!PhysicalTouchApprovalGuard.accept(event)) {
                        return true;
                    }
                    return false;
                });
        pill.setOnClickListener(v -> fire());
    }

    public void applyPalette(ThemePalette palette) {
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        pill.setTextColor(pal.jumpPillText);
        pillBg.setColor(pal.red);
        pillBg.setStroke(Math.max(1, TerminalUiKit.dp(activity, 1)), pal.jumpPillText);
    }

    public void attach(FrameLayout overlayRoot) {
        if (overlayRoot == null || attached) {
            return;
        }
        FrameLayout.LayoutParams lp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.TOP | Gravity.END;
        lp.topMargin = TerminalUiKit.dp(activity, StatusPillOverlay.TOP_BAR_CLEARANCE_DP);
        lp.rightMargin = TerminalUiKit.dp(activity, 12);
        overlayRoot.addView(pill, lp);
        attached = true;
    }

    public void show() {
        pill.setVisibility(View.VISIBLE);
    }

    public void hide() {
        pill.setVisibility(View.GONE);
    }

    public boolean isVisible() {
        return pill.getVisibility() == View.VISIBLE;
    }

    public String fire() {
        lastRequestId = UUID.randomUUID().toString().replace("-", "");
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String json = EmergencyStopFrames.encodeStop(new EmergencyStopFrames.Stop(lastRequestId, nonce, 0L));
        if (sender != null) {
            sender.sendStop(json);
        }
        return json;
    }

    public String lastRequestId() {
        return lastRequestId;
    }
}
