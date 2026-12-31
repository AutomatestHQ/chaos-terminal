package io.shafthq.chaosterm.android.caliber;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * Zero-dependency Android pull-to-refresh container styled to the Caliber Chaos v2.1 palette
 * ({@code #162033} dark / {@code #FFFFFF} light, SC 1.4.11 {@code #64748B}/{@code #526378}
 * border), damped via {@link CaliberTerminalMotion.RubberBandBoundary}, and deduplicated through
 * {@link CaliberAsyncAction.Controller} (#352).
 */
public final class CaliberPullToRefreshLayout extends FrameLayout {

    public static final int DARK_CONTAINER_ARGB = CaliberTerminalComponents.DARK_L1_SURFACE; // #162033
    public static final int LIGHT_CONTAINER_ARGB = CaliberTerminalComponents.LIGHT_L0_CANVAS; // #FFFFFF
    public static final float TRIGGER_DISTANCE_DP = 64.0f;
    public static final float MAX_PULL_DIMENSION_DP = 220.0f;
    public static final long SNAP_DURATION_MS = 180L;

    public interface OnRefreshListener {
        void onRefreshRequested();
    }

    private final LinearLayout indicatorPill;
    private final ProgressBar indicatorSpinner;
    private final TextView indicatorLabel;
    private final int touchSlopPx;
    private final float triggerDistancePx;
    private final float maxPullDimensionPx;
    private View scrollableChild;
    private OnRefreshListener onRefreshListener;
    private boolean isLight = false;
    private boolean refreshing = false;
    private boolean showingSuccess = false;
    private boolean trackingPull = false;
    private int activePointerId = MotionEvent.INVALID_POINTER_ID;
    private float startX = 0f;
    private float startY = 0f;
    private float currentOffsetPx = 0f;

    public CaliberPullToRefreshLayout(Context context) {
        super(context);
        float density = context.getResources().getDisplayMetrics().density;
        this.touchSlopPx = ViewConfiguration.get(context).getScaledTouchSlop();
        this.triggerDistancePx = TRIGGER_DISTANCE_DP * density;
        this.maxPullDimensionPx = MAX_PULL_DIMENSION_DP * density;

        // Keep clipChildren=true so translated pull content never spills past the bottom edge;
        // indicatorPill sits inside an 8dp topMargin which exceeds the 1.035x ConfirmPulse border.
        setClipToPadding(false);

        indicatorPill = new LinearLayout(context);
        indicatorPill.setOrientation(LinearLayout.HORIZONTAL);
        indicatorPill.setGravity(Gravity.CENTER);
        indicatorPill.setBaselineAligned(false);
        indicatorPill.setPadding(
                Math.round(12f * density),
                Math.round(6f * density),
                Math.round(12f * density),
                Math.round(6f * density));
        indicatorPill.setVisibility(View.GONE);

        indicatorSpinner =
                new ProgressBar(context, null, android.R.attr.progressBarStyleSmall);
        indicatorSpinner.setIndeterminate(true);
        int spSize = Math.round(14f * density);
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(spSize, spSize);
        spLp.gravity = Gravity.CENTER_VERTICAL;
        spLp.setMarginEnd(Math.round(6f * density));
        indicatorPill.addView(indicatorSpinner, spLp);

        indicatorLabel = new TextView(context);
        indicatorLabel.setText("Pull to sync");
        indicatorLabel.setTypeface(Typeface.DEFAULT_BOLD);
        indicatorLabel.setTextSize(
                TypedValue.COMPLEX_UNIT_SP, CaliberTerminalComponents.CHROME_TEXT_META_SP);
        indicatorLabel.setGravity(Gravity.CENTER);
        indicatorLabel.setIncludeFontPadding(false);
        indicatorLabel.setSingleLine(true);
        CaliberTerminalComponents.applyTabularZero(indicatorLabel);
        LinearLayout.LayoutParams lblLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        lblLp.gravity = Gravity.CENTER_VERTICAL;
        indicatorPill.addView(indicatorLabel, lblLp);

        LayoutParams pillLp =
                new LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        pillLp.topMargin = Math.round(8f * density);
        addView(indicatorPill, pillLp);
        applyTheme(false);
    }

    /** Returns Caliber Chaos pull-to-refresh container fill (#162033 dark / #FFFFFF light). */
    public static int containerBgArgb(boolean isLight) {
        return isLight ? LIGHT_CONTAINER_ARGB : DARK_CONTAINER_ARGB;
    }

    /** Returns SC 1.4.11 interactive border color (#64748B dark / #526378 light). */
    public static int borderArgb(boolean isLight) {
        return CaliberTerminalComponents.interactiveBorderColor(isLight);
    }

    /** Damped pull offset using Caliber RubberBandBoundary (0.55 resistance). */
    public static float computeDampedPullPx(float rawDeltaY, float maxDimensionPx) {
        if (!Float.isFinite(rawDeltaY) || rawDeltaY <= 0f || maxDimensionPx <= 0f) {
            return 0f;
        }
        return (float) CaliberTerminalMotion.RubberBandBoundary.compute(rawDeltaY, maxDimensionPx);
    }

    /** Returns true when a damped pull offset meets the trigger threshold and is not refreshing. */
    public static boolean shouldTriggerRefresh(
            float dampedOffsetPx, float triggerThresholdPx, boolean alreadyRefreshing) {
        return !alreadyRefreshing && dampedOffsetPx >= triggerThresholdPx && triggerThresholdPx > 0f;
    }

    public static long resolveSnapDurationMs(boolean reducedMotion) {
        return reducedMotion ? 0L : SNAP_DURATION_MS;
    }

    public void setScrollableContent(View content) {
        if (scrollableChild != null && scrollableChild.getParent() == this) {
            removeView(scrollableChild);
        }
        scrollableChild = content;
        if (content != null) {
            addView(
                    content,
                    0,
                    new LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
        }
    }

    public void setOnRefreshListener(OnRefreshListener listener) {
        this.onRefreshListener = listener;
    }

    public void applyTheme(boolean isLight) {
        this.isLight = isLight;
        float density = getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(1f * density));
        indicatorPill.setBackground(
                CaliberTerminalComponents.roundedSurface(
                        containerBgArgb(isLight),
                        Math.round(16f * density),
                        strokePx,
                        borderArgb(isLight)));
        int ink = CaliberTerminalComponents.inkColor(isLight);
        indicatorLabel.setTextColor(ink);
        indicatorSpinner.setIndeterminateTintList(ColorStateList.valueOf(ink));
    }

    /** Updates the indicator pill state from a {@link CaliberAsyncAction.Snapshot}. */
    public void renderAsyncSnapshot(CaliberAsyncAction.Snapshot snap) {
        if (snap == null) {
            return;
        }
        boolean reduced =
                snap.reducedMotion
                        || CaliberTerminalMotion.isReducedMotionEnabled(getContext());
        if (snap.phase == CaliberAsyncAction.Phase.LOADING) {
            refreshing = true;
            showingSuccess = false;
            indicatorPill.animate().cancel();
            indicatorPill.setScaleX(1.0f);
            indicatorPill.setScaleY(1.0f);
            indicatorPill.setAlpha(1.0f);
            indicatorSpinner.setVisibility(View.VISIBLE);
            indicatorLabel.setText("Syncing...");
            indicatorLabel.setTextColor(CaliberTerminalComponents.inkColor(isLight));
            indicatorPill.setVisibility(View.VISIBLE);
            setContentOffset(triggerDistancePx * 0.72f, true, reduced);
        } else if (snap.phase == CaliberAsyncAction.Phase.SUCCESS) {
            refreshing = false;
            showingSuccess = true;
            indicatorSpinner.setVisibility(View.GONE);
            indicatorLabel.setText(CaliberAsyncAction.UPDATED_LABEL);
            indicatorLabel.setTextColor(CaliberTerminalComponents.statusConnectedColor(isLight));
            indicatorPill.setVisibility(View.VISIBLE);
            CaliberTerminalMotion.ConfirmPulse.apply(indicatorPill, reduced);
            setContentOffset(triggerDistancePx * 0.72f, true, reduced);
        } else {
            refreshing = false;
            showingSuccess = false;
            indicatorPill.animate().cancel();
            indicatorPill.setScaleX(1.0f);
            indicatorPill.setScaleY(1.0f);
            indicatorPill.setAlpha(1.0f);
            indicatorSpinner.setVisibility(View.GONE);
            indicatorPill.setVisibility(View.GONE);
            setContentOffset(0f, true, reduced);
        }
    }

    public boolean isRefreshing() {
        return refreshing;
    }

    private boolean canChildScrollUp() {
        return scrollableChild != null && scrollableChild.canScrollVertically(-1);
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent ev) {
        if (refreshing || onRefreshListener == null) {
            return false;
        }
        int action = ev.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            activePointerId = ev.getPointerId(0);
            startX = ev.getX();
            startY = ev.getY();
            trackingPull = false;
            return false;
        }
        if (canChildScrollUp()) {
            int ptrIdx =
                    activePointerId != MotionEvent.INVALID_POINTER_ID
                            ? ev.findPointerIndex(activePointerId)
                            : 0;
            if (ptrIdx >= 0) {
                startX = ev.getX(ptrIdx);
                startY = ev.getY(ptrIdx);
            }
            trackingPull = false;
            return false;
        }
        if (action == MotionEvent.ACTION_MOVE) {
            int ptrIdx =
                    activePointerId != MotionEvent.INVALID_POINTER_ID
                            ? ev.findPointerIndex(activePointerId)
                            : 0;
            if (ptrIdx < 0) {
                return false;
            }
            float dx = ev.getX(ptrIdx) - startX;
            float dy = ev.getY(ptrIdx) - startY;
            if (dy > touchSlopPx && Math.abs(dy) > Math.abs(dx) && !canChildScrollUp()) {
                startX = ev.getX(ptrIdx);
                startY = ev.getY(ptrIdx);
                trackingPull = true;
                return true;
            }
        } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            trackingPull = false;
            activePointerId = MotionEvent.INVALID_POINTER_ID;
        }
        return false;
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        boolean reduced = CaliberTerminalMotion.isReducedMotionEnabled(getContext());
        if (refreshing || onRefreshListener == null) {
            if (trackingPull || currentOffsetPx > 0f) {
                trackingPull = false;
                currentOffsetPx = 0f;
                activePointerId = MotionEvent.INVALID_POINTER_ID;
                if (!refreshing) {
                    indicatorPill.setVisibility(View.GONE);
                    setContentOffset(0f, true, reduced);
                }
            }
            return false;
        }
        int action = ev.getActionMasked();
        if (action == MotionEvent.ACTION_POINTER_DOWN) {
            int idx = ev.getActionIndex();
            activePointerId = ev.getPointerId(idx);
            startX = ev.getX(idx);
            startY = ev.getY(idx) - currentOffsetPx;
            return true;
        } else if (action == MotionEvent.ACTION_POINTER_UP) {
            int idx = ev.getActionIndex();
            if (ev.getPointerId(idx) == activePointerId) {
                int nextIdx = (idx == 0) ? 1 : 0;
                if (nextIdx < ev.getPointerCount()) {
                    activePointerId = ev.getPointerId(nextIdx);
                    startX = ev.getX(nextIdx);
                    startY = ev.getY(nextIdx) - currentOffsetPx;
                } else {
                    activePointerId = MotionEvent.INVALID_POINTER_ID;
                }
            }
            return true;
        } else if (action == MotionEvent.ACTION_MOVE) {
            int ptrIdx =
                    activePointerId != MotionEvent.INVALID_POINTER_ID
                            ? ev.findPointerIndex(activePointerId)
                            : 0;
            if (ptrIdx < 0) {
                return false;
            }
            if (!trackingPull) {
                startX = ev.getX(ptrIdx);
                startY = ev.getY(ptrIdx);
                trackingPull = true;
            }
            float rawDy = Math.max(0f, ev.getY(ptrIdx) - startY);
            float damped = computeDampedPullPx(rawDy, maxPullDimensionPx);
            currentOffsetPx = damped;
            indicatorPill.setVisibility(damped > 4f ? View.VISIBLE : View.GONE);
            indicatorSpinner.setVisibility(View.GONE);
            boolean ready = shouldTriggerRefresh(damped, triggerDistancePx, refreshing);
            indicatorLabel.setText(ready ? "Release to sync" : "Pull to sync");
            indicatorLabel.setTextColor(CaliberTerminalComponents.inkColor(isLight));
            setContentOffset(damped, false, reduced);
            return true;
        } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            trackingPull = false;
            activePointerId = MotionEvent.INVALID_POINTER_ID;
            boolean trigger =
                    action == MotionEvent.ACTION_UP
                            && shouldTriggerRefresh(currentOffsetPx, triggerDistancePx, refreshing);
            currentOffsetPx = 0f;
            if (trigger) {
                CaliberAsyncAction.performHaptic(this, CaliberAsyncAction.HapticKind.PRESS_LIGHT);
                onRefreshListener.onRefreshRequested();
                if (!refreshing && !showingSuccess) {
                    indicatorPill.setVisibility(View.GONE);
                    setContentOffset(0f, true, reduced);
                }
            } else {
                indicatorPill.setVisibility(View.GONE);
                setContentOffset(0f, true, reduced);
            }
            return true;
        }
        return super.onTouchEvent(ev);
    }

    private void setContentOffset(float offsetPx, boolean animate, boolean reducedMotion) {
        if (scrollableChild == null) {
            return;
        }
        scrollableChild.animate().cancel();
        long duration = animate ? resolveSnapDurationMs(reducedMotion) : 0L;
        if (duration <= 0L) {
            scrollableChild.setTranslationY(offsetPx);
        } else {
            scrollableChild
                    .animate()
                    .translationY(offsetPx)
                    .setDuration(duration)
                    .setInterpolator(CaliberTerminalMotion.caliberEaseOut())
                    .start();
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        super.onDetachedFromWindow();
        if (scrollableChild != null) {
            scrollableChild.animate().cancel();
            scrollableChild.setTranslationY(0f);
        }
        indicatorPill.animate().cancel();
        indicatorPill.setScaleX(1.0f);
        indicatorPill.setScaleY(1.0f);
        indicatorPill.setAlpha(1.0f);
        indicatorPill.setVisibility(View.GONE);
        refreshing = false;
        showingSuccess = false;
        trackingPull = false;
        activePointerId = MotionEvent.INVALID_POINTER_ID;
        currentOffsetPx = 0f;
    }
}
