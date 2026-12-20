package io.shafthq.chaosterm.android;

import android.view.MotionEvent;
import android.view.View;

/**
 * Shared anti-tapjacking guard for Approve/Reject and Review Confirm controls. Filters obscured
 * touches and drops {@link MotionEvent}s carrying window-obscured flags.
 */
public final class PhysicalTouchApprovalGuard {

    public static final int FLAG_WINDOW_IS_OBSCURED = MotionEvent.FLAG_WINDOW_IS_OBSCURED;
    public static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;

    private PhysicalTouchApprovalGuard() {}

    public static void apply(View view) {
        if (view != null) {
            view.setFilterTouchesWhenObscured(true);
        }
    }

    public static boolean acceptTouchFlags(int flags) {
        return (flags & FLAG_WINDOW_IS_OBSCURED) == 0 && (flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) == 0;
    }

    public static boolean accept(MotionEvent event) {
        if (event == null) {
            return false;
        }
        return acceptTouchFlags(event.getFlags());
    }
}
