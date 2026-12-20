package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import io.shafthq.chaosterm.core.EmergencyStopFrames;
import java.util.UUID;

/**
 * Out-of-band emergency STOP pill. Touch handling reuses {@link PhysicalTouchApprovalGuard} and
 * sends a priority {@code CC_EMERGENCY_STOP} frame without waiting on PTY stdout.
 */
public final class EmergencyStopController {

    public interface Sender {
        void sendStop(String jsonFrame);
    }

    private final Button pill;
    private final Sender sender;
    private boolean attached;
    private String lastRequestId = "";

    public EmergencyStopController(Activity activity, ThemePalette palette, Sender sender) {
        this.sender = sender;
        this.pill = new Button(activity);
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        pill.setText("STOP");
        pill.setTextColor(pal.jumpPillText);
        pill.setBackgroundColor(pal.red);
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

    public void attach(FrameLayout overlayRoot) {
        if (overlayRoot == null || attached) {
            return;
        }
        FrameLayout.LayoutParams lp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.TOP | Gravity.END;
        lp.topMargin = 24;
        lp.rightMargin = 24;
        overlayRoot.addView(pill, lp);
        attached = true;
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
