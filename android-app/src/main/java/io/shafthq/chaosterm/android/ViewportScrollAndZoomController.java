package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.InsetDrawable;
import android.os.Handler;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Choreographer;
import android.view.GestureDetector;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import io.shafthq.chaosterm.android.ViewportMetricsCalculator.ScalePolicy;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.util.Locale;
import java.util.Objects;

/**
 * Viewport scroll, pinch-to-zoom, and HUD controller ({@code ADV1-UX-02A}, {@code ADV2-UX-01}):
 * unified v4.1.0 viewport font scaling (13.0sp readable default + live 60 Hz pinch-to-zoom),
 * single-truth {@link TerminalSessionModel.ResizeArbitrator} geometry arbitration, non-overlapping
 * top/bottom HUD management, and {@link TerminalScrollController} exact AOSP {@link ListView}
 * bottom placement ({@code stackFromBottom = false}).
 */
final class ViewportScrollAndZoomController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        boolean isActivityStarted();

        String activeSessionId();

        boolean isGlobalAutoFollowEnabled();

        boolean isRawInputMode();

        void focusAndShowSoftKeyboard();

        void openDrawerIfOverlay();

        void onLongPressTerminalLine(StyledLine line, int position);

        void refreshActiveSessionViewport(boolean forceDrawerUpdate, boolean forceViewportUpdate);

        void persistWorkspacePrefsAsync();

        void onUserScrollGestureStarted();
    }

    static final boolean PERMANENT_STACK_FROM_BOTTOM = false;
    static final String PREF_MIGRATED_READABLE_FONT_V410 = "migrated_readable_font_v410";

    private static final long PINCH_WIRE_THROTTLE_MS = 80L;
    static final long HEIGHT_ONLY_RESIZE_DEBOUNCE_MS = 140L;
    private static final int MAX_SCROLL_LAYOUT_RETRIES = 4;

    record StartupFontMigrationResult(float baseFontSp, ScalePolicy scalePolicy, boolean migrated) {}

    static StartupFontMigrationResult resolveStartupFontAndPolicyWithV410Migration(
            float savedFontSp,
            ScalePolicy savedPolicy,
            boolean alreadyMigratedV410,
            Runnable recordMigratedCallback) {
        ScalePolicy safePolicy =
                (savedPolicy != null) ? savedPolicy : ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        float safeSp = ViewportMetricsCalculator.sanitizeBaseFontSp(savedFontSp);
        if (alreadyMigratedV410) {
            return new StartupFontMigrationResult(safeSp, safePolicy, false);
        }
        if (recordMigratedCallback != null) {
            recordMigratedCallback.run();
        }
        float upgradedSp =
                (safeSp <= 11.6f) ? ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP : safeSp;
        ScalePolicy upgradedPolicy =
                (safePolicy == ScalePolicy.LOCK_AUTO_FIT)
                        ? ScalePolicy.AUTO_FIT_UNTIL_INPUT
                        : safePolicy;
        return new StartupFontMigrationResult(upgradedSp, upgradedPolicy, true);
    }

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final TerminalSessionAdapter terminalAdapter;
    private final Handler mainHandler;
    private final HostCallbacks host;

    private final TerminalSessionModel.ResizeArbitrator resizeArbitrator =
            new TerminalSessionModel.ResizeArbitrator();
    private final TerminalScrollController fallbackScrollController =
            new TerminalScrollController();

    private float baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private float effectiveFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private ScalePolicy scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
    private boolean userExplicitFontOverride = false;
    private boolean desktopFitModeEnabled = false;

    private boolean viewportMeasured = false;
    private int usableViewportWidthPx = 0;
    private int basePhoneCols = 80;
    private int basePhoneRows = 24;
    private float pinchLiveBaseSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private long lastPinchWireResizeUptimeMs = 0L;
    private boolean pinchScalingInProgress = false;
    private String pendingPostReplayMobileSyncSessionId = null;

    private boolean postSnapAdjustScheduled = false;
    private String pendingLayoutPinSessionId = null;
    private boolean pendingForceSelectionReset = false;
    private boolean deferredPinCallbackScheduled = false;
    private int snapLayoutRetries = 0;
    private int lastObservedListHeightPx = -1;

    private boolean postLayoutCoalescedScheduled = false;
    private boolean pendingTopHudSync = false;
    private boolean pendingBottomInsetsSync = false;
    private boolean pendingFrameGeometrySync = false;
    private boolean pendingFrameWasUnmeasured = false;
    private boolean pendingFrameWidthChanged = false;
    private boolean pendingFrameHeightOnlyChanged = false;
    private boolean heightSettleResizePending = false;
    private final Runnable settledHeightResizeRunnable =
            new Runnable() {
                @Override
                public void run() {
                    heightSettleResizePending = false;
                    if (activity.isFinishing() || activity.isDestroyed()) {
                        return;
                    }
                    TerminalScrollController ctrl = activeScrollController();
                    captureCurrentAnchorIfBrowsedUp(ctrl);
                    terminalAdapter.setForceWasAtBottomOverride(ctrl.isFollowingTail());
                    recalculateViewportAndArbitrate(false, false);
                    host.refreshActiveSessionViewport(false, true);
                    applyScrollAction(ctrl.onViewportHeightOrFontChanged());
                }
            };

    private boolean activeListTouchDown = false;
    private int currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
    private float touchDownY = 0f;
    private int currentBottomOpaqueInsetPx = 0;

    private FrameLayout viewportFrame;
    private ListView terminalListView;
    private LinearLayout topHudOverlay;
    private LinearLayout bottomHudOverlay;
    private LinearLayout ultrawideSyncStrip;
    private TextView ultrawideDimLabel;
    private TextView ultrawideSyncText;
    private TextView ultrawideFitToggleBtn;
    private TextView ultrawideSyncPtyBtn;
    private boolean partialReplayInlineActive = false;
    private int lastUltrawideSrvCols = 80;
    private Runnable onUltrawideVisibilityChangedCallback = null;
    private TextView jumpLatestButton;
    private FrameLayout.LayoutParams jumpButtonLayoutParams;
    private View opaqueBottomEchoChip;
    private View opaqueBottomChordRow;

    private ScaleGestureDetector pinchZoomDetector;
    private GestureDetector canvasTapDetector;
    private GestureDetector edgeSwipeDetector;

    ViewportScrollAndZoomController(
            Activity activity,
            MtlsWsClient wsClient,
            TerminalSessionAdapter terminalAdapter,
            Handler mainHandler,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.terminalAdapter = terminalAdapter;
        this.mainHandler = mainHandler;
        this.host = host;
        this.terminalAdapter.setPostDeferredCommitCallback(
                () -> {
                    TerminalScrollController ctrl = activeScrollController();
                    if (ctrl.isFollowingTail() && !ctrl.isInteractionHold()) {
                        pinActiveListToExactBottom(true);
                    }
                    syncJumpPillUi();
                });
        this.terminalAdapter.setPostFullRebuildBottomKeepCallback(
                () -> {
                    TerminalScrollController ctrl = activeScrollController();
                    if (ctrl.isFollowingTail() && !ctrl.isInteractionHold()) {
                        pinActiveListToExactBottom();
                    }
                });
    }

    float baseFontSp() {
        return baseFontSp;
    }

    void setInitialBaseFontAndPolicy(float initialSp, ScalePolicy policy) {
        this.baseFontSp = ViewportMetricsCalculator.sanitizeBaseFontSp(initialSp);
        this.effectiveFontSp = this.baseFontSp;
        if (policy != null) {
            this.scalePolicy = policy;
            this.desktopFitModeEnabled = (policy == ScalePolicy.LOCK_AUTO_FIT);
        }
    }

    float effectiveFontSp() {
        return effectiveFontSp;
    }

    ScalePolicy scalePolicy() {
        return scalePolicy;
    }

    void setScalePolicy(ScalePolicy nextPolicy) {
        if (nextPolicy != null) {
            this.scalePolicy = nextPolicy;
            if (nextPolicy == ScalePolicy.LOCK_AUTO_FIT) {
                this.desktopFitModeEnabled = true;
                this.userExplicitFontOverride = false;
            } else {
                this.desktopFitModeEnabled = false;
            }
        }
    }

    boolean isUserExplicitFontOverride() {
        return userExplicitFontOverride;
    }

    boolean isDesktopFitModeEnabled() {
        return desktopFitModeEnabled;
    }

    boolean isViewportMeasured() {
        return viewportMeasured;
    }

    int usableViewportWidthPx() {
        return usableViewportWidthPx;
    }

    float currentScaledDensity() {
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        float spPx = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 1.0f, dm);
        return spPx > 0f ? spPx : Math.max(1.0f, dm.density);
    }

    int basePhoneCols() {
        return basePhoneCols;
    }

    int basePhoneRows() {
        return basePhoneRows;
    }

    boolean isActiveListTouchDown() {
        return activeListTouchDown;
    }

    String pendingPostReplayMobileSyncSessionId() {
        return pendingPostReplayMobileSyncSessionId;
    }

    void clearPendingPostReplayMobileSync() {
        this.pendingPostReplayMobileSyncSessionId = null;
    }

    ListView terminalListView() {
        return terminalListView;
    }

    void resetResizeArbitratorOnReconnect() {
        cancelPendingHeightOnlyResize();
        resizeArbitrator.reset();
    }

    void scheduleDebouncedHeightOnlyResize() {
        heightSettleResizePending = true;
        mainHandler.removeCallbacks(settledHeightResizeRunnable);
        mainHandler.postDelayed(settledHeightResizeRunnable, HEIGHT_ONLY_RESIZE_DEBOUNCE_MS);
    }

    void cancelPendingHeightOnlyResize() {
        if (heightSettleResizePending) {
            heightSettleResizePending = false;
            mainHandler.removeCallbacks(settledHeightResizeRunnable);
        }
    }

    private int currentFirstChildTopOffsetPx(AbsListView view) {
        if (view == null || view.getChildCount() <= 0) {
            return 0;
        }
        View first = view.getChildAt(0);
        return (first != null) ? (first.getTop() - view.getListPaddingTop()) : 0;
    }

    void captureCurrentAnchorIfBrowsedUp(TerminalScrollController ctrl) {
        if (ctrl == null
                || ctrl.mode() != Mode.USER_BROWSED_UP
                || terminalListView == null
                || terminalAdapter == null
                || terminalListView.getChildCount() <= 0) {
            return;
        }
        ScrollAnchor captured =
                TerminalScrollController.captureAnchor(
                        terminalAdapter.getCount() > 0
                                ? snapshotAdapterLines()
                                : java.util.Collections.emptyList(),
                        terminalListView.getFirstVisiblePosition(),
                        currentFirstChildTopOffsetPx(terminalListView));
        if (captured != null) {
            ctrl.setScrollAnchor(captured);
        }
    }

    private java.util.List<StyledLine> snapshotAdapterLines() {
        int n = terminalAdapter.getCount();
        java.util.ArrayList<StyledLine> list = new java.util.ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            list.add(terminalAdapter.getItem(i));
        }
        return list;
    }

    void onWindowInsetsPaddingChanged() {
        if (viewportMeasured) {
            TerminalScrollController ctrl = activeScrollController();
            if (!ctrl.isInteractionHold()) {
                captureCurrentAnchorIfBrowsedUp(ctrl);
                terminalAdapter.setForceWasAtBottomOverride(ctrl.isFollowingTail());
                applyScrollAction(ctrl.onViewportHeightOrFontChanged());
            }
            scheduleDebouncedHeightOnlyResize();
        }
    }

    boolean recalculateViewportOnUserInput() {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (viewportMeasured
                && active != null
                && active.isMobilePtySynced()
                && activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())
                && active.buffer().cols() == basePhoneCols) {
            if (heightSettleResizePending) {
                scheduleDebouncedHeightOnlyResize();
            }
            return false;
        }
        return recalculateViewportAndArbitrate(true, false);
    }

    void releaseMobileSizeOnTabSwitch(String nextSessionId) {
        this.pendingPostReplayMobileSyncSessionId = null;
        String released = resizeArbitrator.releaseOnTabSwitchIfNeeded(nextSessionId);
        if (released != null) {
            TerminalSessionModel prev = wsClient.getSession(released);
            if (prev != null && prev.isDesktopSharedSession()) {
                prev.setMobilePtySynced(false);
                prev.restoreServerGeometryToDesktopBaseline();
                wsClient.releaseSessionSizeConstraint(released);
            }
        }
    }

    /**
     * Exact AOSP {@link ListView} ({@code stackFromBottom = false}) bottom placement:
     * invokes {@code lv.setSelectionFromTop(count - 1, 0)} so {@code ListView.fillSpecific()}
     * measures the actual {@code WRAP_CONTENT} height of {@code count - 1} and runs
     * {@code correctTooHigh()} in the same layout pass with 0px clipping and 0 visits to line 0.
     */
    static void pinToExactBottom(ListView lv, int count) {
        pinToExactBottom(lv, count, false);
    }

    static void pinToExactBottom(ListView lv, int count, boolean forceSelectionReset) {
        if (lv == null || count <= 0 || lv.getHeight() <= 0) {
            return;
        }
        if (!forceSelectionReset) {
            int cc = lv.getChildCount();
            if (cc > 0) {
                int firstVis = lv.getFirstVisiblePosition();
                int lastVis = firstVis + cc - 1;
                int paddingTop = lv.getListPaddingTop();
                int viewportBottom = lv.getHeight() - lv.getListPaddingBottom();
                View firstChild = lv.getChildAt(0);
                View lastChild = lv.getChildAt(cc - 1);
                if (lastVis == count - 1 && firstChild != null && lastChild != null) {
                    int firstTop = firstChild.getTop();
                    int lastBottom = lastChild.getBottom();
                    if ((firstVis == 0 && firstTop >= paddingTop && lastBottom <= viewportBottom)
                            || Math.abs(lastBottom - viewportBottom) <= 1) {
                        return;
                    }
                }
            }
        }
        lv.setSelectionFromTop(count - 1, 0);
    }

    private void cancelMultiTouchHoldAndUnpauseForPinch() {
        pinchScalingInProgress = true;
        activeListTouchDown = false;
        activeScrollController().onTouchCancelledForMultiPointer();
        if (terminalAdapter != null) {
            terminalAdapter.setScrollPaused(false);
        }
    }

    private void handleGestureIdleUnpauseBeforeFlush() {
        TerminalScrollController ctrl = activeScrollController();
        boolean atBottomBeforeFlush = isListViewAtExactPixelBottom(terminalListView);
        ScrollAction preFlushAction = ctrl.onGestureEndedBeforeFlush(atBottomBeforeFlush);
        if (preFlushAction == ScrollAction.RESTORE_ANCHOR) {
            captureCurrentAnchorIfBrowsedUp(ctrl);
        }
        terminalAdapter.setForceWasAtBottomOverride(ctrl.isFollowingTail());
        terminalAdapter.setScrollPaused(false);
        terminalAdapter.setForceWasAtBottomOverride(false);
        if (preFlushAction == ScrollAction.PIN_EXACT_BOTTOM) {
            pinActiveListToExactBottom();
        }
        syncJumpPillUi();
    }

    ListView createTerminalListView() {
        ThemePalette pal = host.currentPalette();
        terminalListView =
                new ListView(activity) {
                    @Override
                    public boolean onTouchEvent(MotionEvent ev) {
                        int pointerCount = ev.getPointerCount();
                        int action = ev.getActionMasked();
                        if (pointerCount > 1 || action == MotionEvent.ACTION_POINTER_DOWN) {
                            cancelMultiTouchHoldAndUnpauseForPinch();
                        }
                        if (pinchZoomDetector != null) {
                            pinchZoomDetector.onTouchEvent(ev);
                        }
                        if (pinchScalingInProgress && pointerCount > 1) {
                            return true;
                        }
                        if (!pinchScalingInProgress
                                && pointerCount == 1
                                && canvasTapDetector != null) {
                            canvasTapDetector.onTouchEvent(ev);
                        }
                        if (action == MotionEvent.ACTION_DOWN) {
                            activeListTouchDown = true;
                            pendingLayoutPinSessionId = null;
                            terminalAdapter.setForceWasAtBottomOverride(false);
                            touchDownY = ev.getY();
                            activeScrollController().onTouchDown();
                            host.onUserScrollGestureStarted();
                            syncAdapterScrollPauseState();
                        } else if (action == MotionEvent.ACTION_MOVE
                                && activeListTouchDown
                                && !pinchScalingInProgress
                                && pointerCount == 1) {
                            int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
                            if ((ev.getY() - touchDownY) > slop && this.canScrollVertically(-1)) {
                                TerminalScrollController ctrl = activeScrollController();
                                ctrl.onTouchDragUpPastSlop(true);
                                captureCurrentAnchorIfBrowsedUp(ctrl);
                                syncJumpPillUi();
                            }
                        } else if (action == MotionEvent.ACTION_UP
                                || action == MotionEvent.ACTION_CANCEL) {
                            boolean wasPinching = pinchScalingInProgress;
                            boolean handled = super.onTouchEvent(ev);
                            activeListTouchDown = false;
                            pinchScalingInProgress = false;
                            if (wasPinching) {
                                activeScrollController().onTouchCancelledForMultiPointer();
                                terminalAdapter.setScrollPaused(false);
                                syncJumpPillUi();
                            } else if (currentListScrollState
                                    == AbsListView.OnScrollListener.SCROLL_STATE_IDLE) {
                                handleGestureIdleUnpauseBeforeFlush();
                            } else {
                                activeScrollController().onFlingStateChanged(true);
                                syncAdapterScrollPauseState();
                            }
                            return handled;
                        }
                        return super.onTouchEvent(ev);
                    }
                };
        terminalListView.setAdapter(terminalAdapter);
        terminalListView.setDivider(null);
        terminalListView.setDividerHeight(0);
        terminalListView.setBackgroundColor(pal.terminalBg);
        terminalListView.setClipToPadding(false);
        terminalListView.setPadding(0, dp(6), 0, dp(12));
        terminalListView.setVerticalScrollBarEnabled(true);
        terminalListView.setScrollbarFadingEnabled(false);
        terminalListView.setFastScrollEnabled(false);
        terminalListView.setTranscriptMode(AbsListView.TRANSCRIPT_MODE_DISABLED);
        terminalListView.setLayoutAnimation(null);
        terminalListView.setScrollingCacheEnabled(false);
        terminalListView.setOverScrollMode(View.OVER_SCROLL_NEVER);
        terminalListView.setStackFromBottom(PERMANENT_STACK_FROM_BOTTOM);

        terminalListView.setOnScrollListener(
                new AbsListView.OnScrollListener() {
                    @Override
                    public void onScrollStateChanged(AbsListView view, int scrollState) {
                        currentListScrollState = scrollState;
                        TerminalScrollController ctrl = activeScrollController();
                        if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL
                                || scrollState == AbsListView.OnScrollListener.SCROLL_STATE_FLING) {
                            if (!pinchScalingInProgress) {
                                ctrl.onFlingStateChanged(
                                        scrollState == AbsListView.OnScrollListener.SCROLL_STATE_FLING);
                                syncAdapterScrollPauseState();
                                boolean rawAtBottom = isListViewAtExactPixelBottom(view);
                                ctrl.onGestureScrollObserved(rawAtBottom);
                                captureCurrentAnchorIfBrowsedUp(ctrl);
                            }
                        } else if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_IDLE
                                && !activeListTouchDown) {
                            handleGestureIdleUnpauseBeforeFlush();
                            return;
                        }
                        syncJumpPillUi();
                    }

                    @Override
                    public void onScroll(
                            AbsListView view,
                            int firstVisibleItem,
                            int visibleItemCount,
                            int totalItemCount) {
                        if (pinchScalingInProgress) {
                            return;
                        }
                        TerminalScrollController ctrl = activeScrollController();
                        int vh = (view != null) ? view.getHeight() : 0;
                        boolean listHeightChangedNow =
                                (lastObservedListHeightPx > 0
                                        && vh > 0
                                        && vh != lastObservedListHeightPx);
                        if (vh > 0) {
                            lastObservedListHeightPx = vh;
                        }
                        if (listHeightChangedNow && !ctrl.isInteractionHold()) {
                            applyScrollAction(ctrl.onViewportHeightOrFontChanged());
                            return;
                        }
                        boolean rawAtBottom = isListViewAtExactPixelBottom(view);
                        ctrl.onGestureScrollObserved(rawAtBottom);
                        if (ctrl.isInteractionHold() && ctrl.mode() == Mode.USER_BROWSED_UP) {
                            captureCurrentAnchorIfBrowsedUp(ctrl);
                        }
                        syncJumpPillUi();
                    }
                });

        terminalListView.setOnItemLongClickListener(
                (parent, view, position, id) -> {
                    if (view != null) {
                        view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    }
                    StyledLine line =
                            (position >= 0 && position < terminalAdapter.getCount())
                                    ? terminalAdapter.getItem(position)
                                    : null;
                    host.onLongPressTerminalLine(line, position);
                    return true;
                });
        return terminalListView;
    }

    static String formatUltrawideSyncLabelText(int srvCols, boolean inlinePartialReplay) {
        return inlinePartialReplay
                ? ("🖥 " + srvCols + "c PTY · ⚡ Tail replay")
                : ("🖥 " + srvCols + "c PTY");
    }

    void setOnUltrawideVisibilityChangedCallback(Runnable callback) {
        this.onUltrawideVisibilityChangedCallback = callback;
    }

    boolean isUltrawideSyncStripVisible() {
        return ultrawideSyncStrip != null && ultrawideSyncStrip.getVisibility() == View.VISIBLE;
    }

    void setPartialReplayInlineIndicator(boolean active) {
        if (this.partialReplayInlineActive == active) {
            return;
        }
        this.partialReplayInlineActive = active;
        if (ultrawideSyncText != null && isUltrawideSyncStripVisible()) {
            ultrawideSyncText.setText(
                    formatUltrawideSyncLabelText(lastUltrawideSrvCols, active));
        }
    }

    View buildUltrawideSyncBanner() {
        ThemePalette pal = host.currentPalette();
        ultrawideSyncStrip = new LinearLayout(activity);
        ultrawideSyncStrip.setOrientation(LinearLayout.HORIZONTAL);
        ultrawideSyncStrip.setGravity(Gravity.CENTER_VERTICAL);
        ultrawideSyncStrip.setMinimumHeight(dp(28));
        ultrawideSyncStrip.setPadding(dp(8), dp(2), dp(6), dp(2));
        ultrawideSyncStrip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(8), dp(1), pal.divider));
        ultrawideSyncStrip.setVisibility(View.GONE);

        ultrawideDimLabel = new TextView(activity);
        ultrawideSyncText = ultrawideDimLabel;
        ultrawideDimLabel.setTextColor(pal.textMuted);
        ultrawideDimLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideDimLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        ultrawideDimLabel.setSingleLine(true);
        ultrawideDimLabel.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams labelLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        labelLp.setMarginEnd(dp(6));
        ultrawideSyncStrip.addView(ultrawideDimLabel, labelLp);

        ultrawideFitToggleBtn = new TextView(activity);
        ultrawideFitToggleBtn.setTextColor(pal.accentCyan);
        ultrawideFitToggleBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideFitToggleBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        ultrawideFitToggleBtn.setGravity(Gravity.CENTER);
        ultrawideFitToggleBtn.setSingleLine(true);
        ultrawideFitToggleBtn.setMinHeight(dp(26));
        ultrawideFitToggleBtn.setMinimumHeight(dp(26));
        ultrawideFitToggleBtn.setPadding(dp(8), dp(2), dp(8), dp(2));
        ultrawideFitToggleBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.deepIonTint, dp(8), dp(1), pal.accentCyan));
        ultrawideFitToggleBtn.setOnClickListener(
                v -> {
                    desktopFitModeEnabled = !desktopFitModeEnabled;
                    if (!desktopFitModeEnabled && scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                        scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
                    }
                    TerminalSessionModel cur =
                            wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                    if (cur != null) {
                        applyPassiveAutoFit(cur);
                    }
                    host.refreshActiveSessionViewport(false, true);
                });
        LinearLayout.LayoutParams fitLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fitLp.setMarginEnd(dp(6));
        ultrawideSyncStrip.addView(ultrawideFitToggleBtn, fitLp);

        ultrawideSyncPtyBtn = new TextView(activity);
        ultrawideSyncPtyBtn.setText("Sync PTY");
        ultrawideSyncPtyBtn.setTextColor(pal.textPrimary);
        ultrawideSyncPtyBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideSyncPtyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        ultrawideSyncPtyBtn.setGravity(Gravity.CENTER);
        ultrawideSyncPtyBtn.setSingleLine(true);
        ultrawideSyncPtyBtn.setMinHeight(dp(26));
        ultrawideSyncPtyBtn.setMinimumHeight(dp(26));
        ultrawideSyncPtyBtn.setPadding(dp(8), dp(2), dp(8), dp(2));
        ultrawideSyncPtyBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(8), dp(1), pal.accentBlue));
        ultrawideSyncPtyBtn.setOnClickListener(v -> syncActivePtyToPhoneNow());
        ultrawideSyncStrip.addView(
                ultrawideSyncPtyBtn,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        return ultrawideSyncStrip;
    }

    TextView buildJumpLatestButton() {
        ThemePalette pal = host.currentPalette();
        jumpLatestButton = new TextView(activity);
        jumpLatestButton.setText("↓ End");
        jumpLatestButton.setTextColor(pal.accentCyan);
        jumpLatestButton.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        jumpLatestButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        jumpLatestButton.setGravity(Gravity.CENTER);
        jumpLatestButton.setSingleLine(true);
        jumpLatestButton.setMinHeight(dp(48));
        jumpLatestButton.setMinimumHeight(dp(48));
        jumpLatestButton.setMinWidth(dp(64));
        jumpLatestButton.setMinimumWidth(dp(64));
        jumpLatestButton.setPadding(dp(12), dp(10), dp(12), dp(10));
        jumpLatestButton.setElevation(dp(6));
        styleJumpPillBackground(pal);
        jumpLatestButton.setContentDescription("Jump to bottom of terminal");
        jumpLatestButton.setVisibility(View.GONE);
        jumpLatestButton.setOnClickListener(
                v -> applyScrollAction(activeScrollController().onJumpPillTapped()));
        return jumpLatestButton;
    }

    private void styleJumpPillBackground(ThemePalette pal) {
        if (jumpLatestButton == null || pal == null) {
            return;
        }
        int translucentFill = pal.isLight ? 0xEAF2F7FF : 0xDC10141C;
        jumpLatestButton.setTextColor(pal.isLight ? pal.accentBlue : pal.accentCyan);
        jumpLatestButton.setBackground(
                new InsetDrawable(
                        TerminalUiKit.roundedSurface(
                                translucentFill, dp(16), Math.max(1, dp(1)), pal.accentCyan),
                        0,
                        dp(7),
                        0,
                        dp(7)));
    }

    void bindViewportContainers(
            FrameLayout frame,
            LinearLayout topHud,
            LinearLayout bottomHud,
            View echoChip,
            View chordRow,
            FrameLayout.LayoutParams jumpLp) {
        this.viewportFrame = frame;
        this.topHudOverlay = topHud;
        this.bottomHudOverlay = bottomHud;
        this.opaqueBottomEchoChip = echoChip;
        this.opaqueBottomChordRow = chordRow;
        this.jumpButtonLayoutParams = jumpLp;

        // P0-AND-02: Never mutate View visibility, sibling LayoutParams, or ListView adapter/selection
        // synchronously inside View.OnLayoutChangeListener.onLayoutChange() (which runs mid-layout and
        // corrupts HWUI/Vulkan RenderNode traversal on API 37). Coalesce all layout notifications into
        // a single deduplicated post-layout frame callback executing only after !isInLayout().
        if (topHud != null) {
            topHud.addOnLayoutChangeListener(
                    (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> {
                        pendingTopHudSync = true;
                        scheduleCoalescedPostLayoutSync();
                    });
        }
        bottomHud.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> {
                    pendingBottomInsetsSync = true;
                    scheduleCoalescedPostLayoutSync();
                });

        frame.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> {
                    int newW = right - left;
                    int newH = bottom - top;
                    int oldW = oldR - oldL;
                    int oldH = oldB - oldT;
                    if (newW == oldW && newH == oldH) {
                        return;
                    }
                    boolean wasUnmeasured = !viewportMeasured;
                    if (wasUnmeasured) {
                        pendingFrameWasUnmeasured = true;
                    }
                    if (wasUnmeasured || oldW <= 0 || newW != oldW) {
                        pendingFrameWidthChanged = true;
                    } else if (newH > 0 && newH != oldH) {
                        pendingFrameHeightOnlyChanged = true;
                    }
                    pendingFrameGeometrySync = true;
                    scheduleCoalescedPostLayoutSync();
                });
    }

    private boolean isAnyBoundContainerInLayout() {
        return (viewportFrame != null && viewportFrame.isInLayout())
                || (terminalListView != null && terminalListView.isInLayout())
                || (topHudOverlay != null && topHudOverlay.isInLayout());
    }

    private boolean isViewportAttachedSafe() {
        if (viewportFrame == null) {
            return false;
        }
        try {
            return viewportFrame.isAttachedToWindow();
        } catch (RuntimeException ignored) {
            return true;
        }
    }

    private void postOnNextPostLayoutFrame(Runnable task) {
        try {
            Choreographer choreographer = Choreographer.getInstance();
            if (choreographer != null) {
                choreographer.postFrameCallback(frameTimeNanos -> task.run());
                return;
            }
        } catch (RuntimeException ignored) {
        }
        if (mainHandler != null && mainHandler.post(task)) {
            return;
        }
        if (viewportFrame != null) {
            viewportFrame.post(task);
        }
    }

    private void scheduleCoalescedPostLayoutSync() {
        if (postLayoutCoalescedScheduled) {
            return;
        }
        postLayoutCoalescedScheduled = true;
        postOnNextPostLayoutFrame(this::executeCoalescedPostLayoutSync);
    }

    private void executeCoalescedPostLayoutSync() {
        postLayoutCoalescedScheduled = false;
        if (activity.isFinishing() || activity.isDestroyed()) {
            pendingTopHudSync = false;
            pendingBottomInsetsSync = false;
            pendingFrameGeometrySync = false;
            pendingFrameWasUnmeasured = false;
            pendingFrameWidthChanged = false;
            pendingFrameHeightOnlyChanged = false;
            return;
        }
        if (isAnyBoundContainerInLayout()) {
            if (isViewportAttachedSafe()) {
                scheduleCoalescedPostLayoutSync();
            }
            return;
        }

        boolean doTopHud = pendingTopHudSync;
        boolean doBottomInsets = pendingBottomInsetsSync;
        boolean doFrameGeometry = pendingFrameGeometrySync;
        boolean wasUnmeasured = pendingFrameWasUnmeasured || !viewportMeasured;
        boolean widthChanged = pendingFrameWidthChanged;
        boolean heightOnlyChange = !widthChanged && pendingFrameHeightOnlyChanged;

        pendingTopHudSync = false;
        pendingBottomInsetsSync = false;
        pendingFrameGeometrySync = false;
        pendingFrameWasUnmeasured = false;
        pendingFrameWidthChanged = false;
        pendingFrameHeightOnlyChanged = false;

        if (doTopHud) {
            syncTopHudVisibility();
        }
        if (doBottomInsets) {
            syncViewportHudInsets();
        }
        if (!doFrameGeometry) {
            return;
        }

        TerminalScrollController ctrl = activeScrollController();
        if (heightOnlyChange && !wasUnmeasured) {
            if (!ctrl.isInteractionHold()) {
                captureCurrentAnchorIfBrowsedUp(ctrl);
                terminalAdapter.setForceWasAtBottomOverride(ctrl.isFollowingTail());
                applyScrollAction(ctrl.onViewportHeightOrFontChanged());
            }
            scheduleDebouncedHeightOnlyResize();
            return;
        }
        cancelPendingHeightOnlyResize();
        recalculateViewportAndArbitrate(false, false);
        if (wasUnmeasured && viewportMeasured) {
            host.refreshActiveSessionViewport(false, true);
            String activeSid = host.activeSessionId();
            if ((Objects.equals(activeSid, pendingLayoutPinSessionId) || ctrl.isFollowingTail())
                    && !activeListTouchDown) {
                pinActiveListToExactBottom(true);
            }
        } else if (!ctrl.isInteractionHold()) {
            applyScrollAction(ctrl.onViewportHeightOrFontChanged());
        }
    }

    void syncTopHudVisibility() {
        if (topHudOverlay == null) {
            return;
        }
        boolean anyVisible = false;
        for (int i = 0, n = topHudOverlay.getChildCount(); i < n; i++) {
            View c = topHudOverlay.getChildAt(i);
            if (c != null && c.getVisibility() == View.VISIBLE) {
                anyVisible = true;
                break;
            }
        }
        int desired = anyVisible ? View.VISIBLE : View.GONE;
        if (topHudOverlay.getVisibility() != desired) {
            if (topHudOverlay.isInLayout() || (viewportFrame != null && viewportFrame.isInLayout())) {
                pendingTopHudSync = true;
                scheduleCoalescedPostLayoutSync();
            } else {
                topHudOverlay.setVisibility(desired);
            }
        }
    }

    void installGestures() {
        pinchZoomDetector =
                new ScaleGestureDetector(
                        activity,
                        new ScaleGestureDetector.SimpleOnScaleGestureListener() {
                            @Override
                            public boolean onScaleBegin(ScaleGestureDetector detector) {
                                cancelMultiTouchHoldAndUnpauseForPinch();
                                pinchLiveBaseSp = effectiveFontSp;
                                baseFontSp = effectiveFontSp;
                                return true;
                            }

                            @Override
                            public boolean onScale(ScaleGestureDetector detector) {
                                cancelMultiTouchHoldAndUnpauseForPinch();
                                pinchLiveBaseSp =
                                        ViewportMetricsCalculator.sanitizeBaseFontSp(
                                                pinchLiveBaseSp * detector.getScaleFactor());
                                if (Math.abs(pinchLiveBaseSp - effectiveFontSp) < 0.04f) {
                                    return true;
                                }
                                baseFontSp = pinchLiveBaseSp;
                                userExplicitFontOverride = true;
                                desktopFitModeEnabled = false;
                                if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                                    scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
                                }
                                long now = SystemClock.uptimeMillis();
                                boolean allowWireNow =
                                        (now - lastPinchWireResizeUptimeMs)
                                                >= PINCH_WIRE_THROTTLE_MS;
                                applyBaseFontPinchStep(allowWireNow);
                                return true;
                            }

                            @Override
                            public void onScaleEnd(ScaleGestureDetector detector) {
                                pinchScalingInProgress = false;
                                userExplicitFontOverride = true;
                                desktopFitModeEnabled = false;
                                if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                                    scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
                                }
                                recalculateViewportAndArbitrate(true, true);
                                host.refreshActiveSessionViewport(false, true);
                                applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
                                host.persistWorkspacePrefsAsync();
                            }
                        });

        canvasTapDetector =
                new GestureDetector(
                        activity,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onSingleTapConfirmed(MotionEvent e) {
                                if (host.isRawInputMode()) {
                                    host.focusAndShowSoftKeyboard();
                                    return true;
                                }
                                if (terminalListView != null && terminalAdapter != null) {
                                    int pos =
                                            terminalListView.pointToPosition(
                                                    Math.round(e.getX()), Math.round(e.getY()));
                                    if (pos >= 0 && pos < terminalAdapter.getCount()) {
                                        StyledLine tapped = terminalAdapter.getItem(pos);
                                        if (tapped != null && tapped.cursorCol() >= 0) {
                                            host.focusAndShowSoftKeyboard();
                                            return true;
                                        }
                                    }
                                }
                                return false;
                            }
                        });
        canvasTapDetector.setIsLongpressEnabled(false);

        edgeSwipeDetector =
                new GestureDetector(
                        activity,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onFling(
                                    MotionEvent e1,
                                    MotionEvent e2,
                                    float velocityX,
                                    float velocityY) {
                                if (e1 == null || e2 == null) {
                                    return false;
                                }
                                boolean fromLeftEdge = e1.getX() <= dp(28);
                                float dx = e2.getX() - e1.getX();
                                float dy = Math.abs(e2.getY() - e1.getY());
                                if (fromLeftEdge && dx > dp(48) && dx > dy && velocityX > 150f) {
                                    host.openDrawerIfOverlay();
                                    return true;
                                }
                                return false;
                            }
                        });
    }

    void onDispatchTouchEvent(MotionEvent ev) {
        if (edgeSwipeDetector != null) {
            edgeSwipeDetector.onTouchEvent(ev);
        }
    }

    void syncViewportHudInsets() {
        syncTopHudVisibility();
        if (terminalListView == null || viewportFrame == null) {
            return;
        }
        int nextBottomOpaqueInset = 0;
        if (bottomHudOverlay != null && bottomHudOverlay.getVisibility() == View.VISIBLE) {
            int overlayH = bottomHudOverlay.getHeight();
            int minOpaqueTop = overlayH;
            if (opaqueBottomEchoChip != null
                    && opaqueBottomEchoChip.getVisibility() == View.VISIBLE
                    && opaqueBottomEchoChip.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, opaqueBottomEchoChip.getTop());
            }
            if (opaqueBottomChordRow != null
                    && opaqueBottomChordRow.getVisibility() == View.VISIBLE
                    && opaqueBottomChordRow.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, opaqueBottomChordRow.getTop());
            }
            if (minOpaqueTop < overlayH) {
                nextBottomOpaqueInset = overlayH - minOpaqueTop;
            }
        }

        if (viewportFrame.isInLayout() || terminalListView.isInLayout()) {
            pendingBottomInsetsSync = true;
            scheduleCoalescedPostLayoutSync();
            return;
        }
        int desiredBottomMargin = dp(8) + nextBottomOpaqueInset;
        boolean marginDiffers =
                jumpButtonLayoutParams != null
                        && jumpLatestButton != null
                        && jumpButtonLayoutParams.bottomMargin != desiredBottomMargin;
        if (nextBottomOpaqueInset == currentBottomOpaqueInsetPx && !marginDiffers) {
            return;
        }
        currentBottomOpaqueInsetPx = nextBottomOpaqueInset;
        if (marginDiffers) {
            jumpButtonLayoutParams.bottomMargin = desiredBottomMargin;
            jumpLatestButton.setLayoutParams(jumpButtonLayoutParams);
        }

        final int targetPadTop = dp(6);
        final int targetPadBottom = dp(12) + nextBottomOpaqueInset;
        if (terminalListView.getPaddingTop() != targetPadTop
                || terminalListView.getPaddingBottom() != targetPadBottom) {
            terminalListView.setPadding(0, targetPadTop, 0, targetPadBottom);
        }
        syncJumpPillUi();
    }

    boolean measureBaseViewportMetrics() {
        if (terminalListView == null || terminalAdapter == null) {
            viewportMeasured = false;
            return false;
        }
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        float density = dm.density;
        int frameWidth =
                (viewportFrame != null && viewportFrame.getWidth() > 0)
                        ? viewportFrame.getWidth()
                        : terminalListView.getWidth();
        int frameHeight =
                (viewportFrame != null && viewportFrame.getHeight() > 0)
                        ? viewportFrame.getHeight()
                        : terminalListView.getHeight();
        int listHorizPad =
                terminalListView.getPaddingLeft() + terminalListView.getPaddingRight();
        int usableWidth =
                ViewportMetricsCalculator.computeUsableRowWidthPx(
                        frameWidth, listHorizPad, density);
        int usableHeight = frameHeight - dp(18);
        if (usableWidth <= 0 || usableHeight <= 0) {
            viewportMeasured = false;
            return false;
        }

        viewportMeasured = true;
        usableViewportWidthPx = usableWidth;
        basePhoneCols = ViewportMetricsCalculator.computeColsForFontSp(usableWidth, baseFontSp, dm);
        basePhoneRows = ViewportMetricsCalculator.computeRowsForFontSp(usableHeight, baseFontSp, dm);
        if (wsClient != null) {
            wsClient.updateViewportDimensions(basePhoneCols, basePhoneRows);
        }
        return true;
    }

    private void applyBaseFontPinchStep(boolean allowWireResizeNow) {
        if (!measureBaseViewportMetrics()) {
            return;
        }
        effectiveFontSp = baseFontSp;
        boolean fontChanged = terminalAdapter.setFontSizeSp(baseFontSp);

        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        if (active == null || !wsClient.isAuthenticated() || active.isReplayInProgress()) {
            if (active != null) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
            }
            if (fontChanged) {
                terminalAdapter.notifyDataSetChanged();
            }
            updateZoomAndFitUi(active);
            applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
            return;
        }
        String sid = active.sessionId();
        active.setMobilePtySynced(true);

        boolean dimsChanged =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows;
        if (!dimsChanged) {
            if (fontChanged) {
                terminalAdapter.notifyDataSetChanged();
            }
            updateZoomAndFitUi(active);
            applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
            return;
        }
        if (allowWireResizeNow) {
            lastPinchWireResizeUptimeMs = SystemClock.uptimeMillis();
            performMobilePtySync(active, true);
        } else {
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, false);
            updateZoomAndFitUi(active);
        }
        host.refreshActiveSessionViewport(false, true);
        applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
    }

    boolean recalculateViewportAndArbitrate(
            boolean userInitiatedInput, boolean explicitForceSync) {
        if (pinchScalingInProgress && !userInitiatedInput && !explicitForceSync) {
            return false;
        }
        String activeSessionId = host.activeSessionId();
        if (!measureBaseViewportMetrics()) {
            updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
            return false;
        }
        if (wsClient == null || activeSessionId == null || activeSessionId.isEmpty()) {
            updateZoomAndFitUi(null);
            return false;
        }
        TerminalSessionModel active = wsClient.getSession(activeSessionId);
        if (active == null) {
            updateZoomAndFitUi(null);
            return false;
        }

        boolean wsAuth = wsClient.isAuthenticated();
        boolean wantsMobilePtySync =
                explicitForceSync
                        || !active.isDesktopSharedSession()
                        || scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS
                        || (userInitiatedInput && scalePolicy != ScalePolicy.LOCK_AUTO_FIT)
                        || (activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())
                                && scalePolicy != ScalePolicy.LOCK_AUTO_FIT);

        if (!wsAuth && (active.isDesktopSharedSession() || active.isCachedOfflineSnapshot())) {
            if (userInitiatedInput || explicitForceSync) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
            }
            applyPassiveAutoFit(active);
            return false;
        }

        if (wantsMobilePtySync) {
            return performMobilePtySync(active, explicitForceSync || userInitiatedInput);
        } else {
            applyPassiveAutoFit(active);
            return false;
        }
    }

    void applyPassiveAutoFit(TerminalSessionModel active) {
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        int srvCols = ViewportMetricsCalculator.clampCols(active.serverCols() <= 0 ? 80 : active.serverCols());
        int srvRows = ViewportMetricsCalculator.clampRows(active.serverRows() <= 0 ? 24 : active.serverRows());
        active.setMobilePtySynced(false);

        if (!active.isReplayInProgress() && active.buffer().cols() != srvCols) {
            wsClient.resizeSessionAsync(active.sessionId(), srvCols, srvRows, false);
        }

        int fitTargetCols = active.isReplayInProgress() ? active.buffer().cols() : srvCols;
        float targetSp;
        if (desktopFitModeEnabled && !userExplicitFontOverride && fitTargetCols > basePhoneCols) {
            targetSp =
                    ViewportMetricsCalculator.solveExactFitSp(
                            usableViewportWidthPx, fitTargetCols, baseFontSp, dm);
        } else {
            targetSp = baseFontSp;
        }
        effectiveFontSp = targetSp;
        terminalAdapter.setFontSizeSp(effectiveFontSp);
        updateZoomAndFitUi(active);
    }

    boolean performMobilePtySync(TerminalSessionModel active, boolean userInitiated) {
        if (active == null) {
            return false;
        }
        // ADV1-UX-02A: Keep effectiveFontSp locked while replay is in progress
        if (!wsClient.isAuthenticated() || active.isReplayInProgress()) {
            if (userInitiated
                    || !active.isDesktopSharedSession()
                    || scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
            }
            applyPassiveAutoFit(active);
            return false;
        }

        if (active.sessionId().equals(pendingPostReplayMobileSyncSessionId)) {
            pendingPostReplayMobileSyncSessionId = null;
        }

        desktopFitModeEnabled = false;
        effectiveFontSp = baseFontSp;
        terminalAdapter.setFontSizeSp(baseFontSp);

        String sid = active.sessionId();
        boolean geomDiff =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows
                        || !active.isMobilePtySynced()
                        || !sid.equals(resizeArbitrator.mobileSizedSessionId());
        boolean arbShouldSend =
                geomDiff
                        || resizeArbitrator.shouldSendWireResize(
                                sid,
                                basePhoneCols,
                                basePhoneRows,
                                userInitiated,
                                active.isDesktopSharedSession());

        boolean sentWireResize = false;
        if (arbShouldSend) {
            String detached =
                    resizeArbitrator.recordWireResizeAndGetDetachedSession(
                            sid, basePhoneCols, basePhoneRows);
            if (detached != null && !detached.equals(sid)) {
                TerminalSessionModel prev = wsClient.getSession(detached);
                if (prev != null && prev.isDesktopSharedSession()) {
                    prev.setMobilePtySynced(false);
                    prev.restoreServerGeometryToDesktopBaseline();
                    wsClient.releaseSessionSizeConstraint(detached);
                }
            }
            active.setMobilePtySynced(true);
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true);
            sentWireResize = true;
        }
        updateZoomAndFitUi(active);
        return sentWireResize;
    }

    void adjustBaseFontSp(float deltaSp) {
        baseFontSp = ViewportMetricsCalculator.sanitizeBaseFontSp(baseFontSp + deltaSp);
        userExplicitFontOverride = true;
        desktopFitModeEnabled = false;
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
        recalculateViewportAndArbitrate(true, true);
        host.refreshActiveSessionViewport(false, true);
        applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
        host.persistWorkspacePrefsAsync();
    }

    void resetBaseFontSpToDefault() {
        baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
        userExplicitFontOverride = false;
        desktopFitModeEnabled = (scalePolicy == ScalePolicy.LOCK_AUTO_FIT);
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            recalculateViewportAndArbitrate(false, false);
        } else {
            recalculateViewportAndArbitrate(true, true);
        }
        host.refreshActiveSessionViewport(false, true);
        applyScrollAction(activeScrollController().onViewportHeightOrFontChanged());
        host.persistWorkspacePrefsAsync();
    }

    void syncActivePtyToPhoneNow() {
        desktopFitModeEnabled = false;
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
        recalculateViewportAndArbitrate(true, true);
        host.refreshActiveSessionViewport(false, true);
        host.persistWorkspacePrefsAsync();
    }

    void releaseToDesktopAutoFit() {
        String activeSessionId = host.activeSessionId();
        if (activeSessionId != null && wsClient != null) {
            if (activeSessionId.equals(pendingPostReplayMobileSyncSessionId)) {
                pendingPostReplayMobileSyncSessionId = null;
            }
            userExplicitFontOverride = false;
            desktopFitModeEnabled = true;
            TerminalSessionModel active = wsClient.getSession(activeSessionId);
            if (active != null) {
                active.setMobilePtySynced(false);
                active.restoreServerGeometryToDesktopBaseline();
            }
            if (activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())) {
                resizeArbitrator.reset();
                wsClient.releaseSessionSizeConstraint(activeSessionId);
            }
            if (wsClient.isAuthenticated()) {
                mainHandler.postDelayed(
                        () -> {
                            if (wsClient.isAuthenticated()) {
                                wsClient.requestSessionList();
                            }
                        },
                        120L);
            }
            if (scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS) {
                scalePolicy = ScalePolicy.LOCK_AUTO_FIT;
            }
            recalculateViewportAndArbitrate(false, false);
            host.refreshActiveSessionViewport(false, true);
            host.persistWorkspacePrefsAsync();
        }
    }

    private static String formatSpBadge(float sp) {
        if (Math.abs(sp - Math.round(sp)) < 0.05f) {
            return Integer.toString(Math.round(sp));
        }
        return String.format(Locale.US, "%.1f", sp);
    }

    void updateZoomAndFitUi(TerminalSessionModel active) {
        int srvCols =
                active != null
                        ? ViewportMetricsCalculator.clampCols(
                                active.serverCols() <= 0 ? 80 : active.serverCols())
                        : basePhoneCols;

        if (ultrawideSyncStrip != null) {
            lastUltrawideSrvCols = srvCols;
            boolean wasVisible = (ultrawideSyncStrip.getVisibility() == View.VISIBLE);
            boolean shouldShow =
                    viewportMeasured
                            && active != null
                            && active.isDesktopSharedSession()
                            && !active.isMobilePtySynced()
                            && !active.sessionId().equals(resizeArbitrator.mobileSizedSessionId())
                            && srvCols > basePhoneCols;
            if (shouldShow) {
                ultrawideSyncText.setText(
                        formatUltrawideSyncLabelText(srvCols, partialReplayInlineActive));
                if (desktopFitModeEnabled && !userExplicitFontOverride) {
                    ultrawideFitToggleBtn.setText("Aa Readable " + formatSpBadge(baseFontSp) + "sp");
                } else {
                    ultrawideFitToggleBtn.setText("⇄ Fit Desktop");
                }
                ultrawideSyncPtyBtn.setText("Sync PTY");
                if (!wasVisible) {
                    ultrawideSyncStrip.setVisibility(View.VISIBLE);
                }
            } else if (wasVisible) {
                ultrawideSyncStrip.setVisibility(View.GONE);
            }
            if (wasVisible != shouldShow && onUltrawideVisibilityChangedCallback != null) {
                onUltrawideVisibilityChangedCallback.run();
            }
            syncTopHudVisibility();
        }
    }

    TerminalScrollController activeScrollController() {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        TerminalScrollController ctrl =
                (active != null && active.scrollController() != null)
                        ? active.scrollController()
                        : fallbackScrollController;
        ctrl.setGlobalAutoFollow(host.isGlobalAutoFollowEnabled());
        ctrl.onAltScreenChanged(active != null && active.buffer().isInAltScreen());
        return ctrl;
    }

    private void syncAdapterScrollPauseState() {
        if (terminalAdapter == null) {
            return;
        }
        boolean shouldPause =
                !pinchScalingInProgress
                        && (activeListTouchDown
                                || currentListScrollState
                                        == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL
                                || currentListScrollState
                                        == AbsListView.OnScrollListener.SCROLL_STATE_FLING);
        terminalAdapter.setScrollPaused(shouldPause);
    }

    boolean isActiveInAltScreen() {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        return active != null && active.buffer().isInAltScreen();
    }

    boolean isListViewAtExactPixelBottom(AbsListView view) {
        if (view == null) {
            return true;
        }
        int totalCount = view.getCount();
        int childCount = view.getChildCount();
        int firstVisiblePos = view.getFirstVisiblePosition();
        int lastChildBottom =
                childCount > 0 ? view.getChildAt(childCount - 1).getBottom() : 0;
        int viewportBottom = view.getHeight() - view.getListPaddingBottom();
        return TerminalScrollController.isAtContentBottom(
                totalCount, firstVisiblePos, childCount, lastChildBottom, viewportBottom);
    }

    void onColdLaunch(boolean replayInFlight) {
        applyScrollAction(activeScrollController().onColdLaunch(replayInFlight));
    }

    void onForegroundResume(boolean replayInFlight) {
        applyScrollAction(activeScrollController().onForegroundResume(replayInFlight));
    }

    void onTabSelected(boolean replayInFlight) {
        ScrollAction action = activeScrollController().onTabSelected(replayInFlight);
        if (action == ScrollAction.PIN_EXACT_BOTTOM) {
            pinActiveListToExactBottom(true);
            syncJumpPillUi();
        } else {
            applyScrollAction(action);
        }
    }

    void onUserPromptSubmitted() {
        applyScrollAction(activeScrollController().onUserPromptSubmitted());
    }

    void onGlobalAutoFollowToggled(boolean autoFollowEnabled) {
        activeScrollController()
                .onGlobalAutoFollowChanged(
                        autoFollowEnabled, isListViewAtExactPixelBottom(terminalListView));
        syncJumpPillUi();
    }

    void applyScrollAction(ScrollAction action) {
        if (action == ScrollAction.PIN_EXACT_BOTTOM) {
            pinActiveListToExactBottom();
        } else if (action == ScrollAction.RESTORE_ANCHOR) {
            restoreActiveAnchorIfPresent();
        }
        syncJumpPillUi();
    }

    private void restoreActiveAnchorIfPresent() {
        if (terminalListView == null || terminalAdapter == null || terminalAdapter.getCount() <= 0) {
            return;
        }
        TerminalScrollController ctrl = activeScrollController();
        ScrollAnchor anchor = ctrl.scrollAnchor();
        if (anchor == null || terminalListView.isInLayout()) {
            return;
        }
        int resolved =
                TerminalScrollController.resolveAnchoredIndex(snapshotAdapterLines(), anchor);
        terminalListView.setSelectionFromTop(resolved, anchor.topOffsetPx());
    }

    void scrollToSearchMatchLine(int targetLineIndex) {
        if (terminalListView == null || terminalAdapter == null) {
            return;
        }
        int count = terminalAdapter.getCount();
        if (targetLineIndex < 0 || targetLineIndex >= count) {
            return;
        }
        TerminalScrollController ctrl = activeScrollController();
        ctrl.enterUserBrowsedUpForSearch();
        int centerOffset = Math.max(dp(18), terminalListView.getHeight() / 3);
        terminalListView.setSelectionFromTop(targetLineIndex, centerOffset);
        captureCurrentAnchorIfBrowsedUp(ctrl);
        syncJumpPillUi();
    }

    void syncJumpPillUi() {
        if (jumpLatestButton == null) {
            return;
        }
        // ADV2-UX-03 & Pillar 4.2: Hide immediately in alt-screen, FOLLOWING_TAIL, or atContentBottom
        TerminalScrollController ctrl = activeScrollController();
        boolean atBottom =
                terminalListView != null
                        && terminalListView.getChildCount() > 0
                        && isListViewAtExactPixelBottom(terminalListView);
        if (isActiveInAltScreen() || ctrl.isFollowingTail() || atBottom) {
            if (atBottom && !ctrl.isInteractionHold() && ctrl.mode() == Mode.USER_BROWSED_UP) {
                ctrl.onGestureScrollObserved(true);
            }
            jumpLatestButton.setVisibility(View.GONE);
            return;
        }
        boolean visible = ctrl.isJumpPillVisible();
        jumpLatestButton.setVisibility(visible ? View.VISIBLE : View.GONE);
        if (visible) {
            String pillText = ctrl.formatJumpPillText();
            if (!Objects.equals(jumpLatestButton.getText().toString(), pillText)) {
                jumpLatestButton.setText(pillText);
            }
            int unread = ctrl.unreadLines();
            jumpLatestButton.setContentDescription(
                    unread > 0
                            ? ("Jump to bottom of terminal, " + unread + " new lines")
                            : "Jump to bottom of terminal");
        }
    }

    void pinActiveListToExactBottom() {
        pinActiveListToExactBottom(false);
    }

    void pinActiveListToExactBottom(boolean forceSelectionReset) {
        if (activity.isFinishing()
                || activity.isDestroyed()
                || terminalListView == null
                || terminalAdapter == null) {
            snapLayoutRetries = 0;
            pendingLayoutPinSessionId = null;
            pendingForceSelectionReset = false;
            deferredPinCallbackScheduled = false;
            return;
        }
        final String targetSid = host.activeSessionId();
        this.pendingForceSelectionReset |= forceSelectionReset;
        if (!pinchScalingInProgress) {
            activeListTouchDown = false;
            terminalAdapter.setScrollPaused(false);
        }

        if (currentListScrollState != AbsListView.OnScrollListener.SCROLL_STATE_IDLE) {
            try {
                terminalListView.smoothScrollBy(0, 0);
            } catch (RuntimeException ignored) {
            }
            currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
        }

        int count = terminalAdapter.getCount();
        if (count <= 0) {
            pendingLayoutPinSessionId = null;
            pendingForceSelectionReset = false;
            snapLayoutRetries = 0;
            syncJumpPillUi();
            return;
        }

        boolean attached = terminalListView.isAttachedToWindow();
        boolean inLayout = terminalListView.isInLayout();
        if (!attached || terminalListView.getHeight() <= 0 || inLayout) {
            pendingLayoutPinSessionId = targetSid;
            if (!attached && snapLayoutRetries >= MAX_SCROLL_LAYOUT_RETRIES) {
                snapLayoutRetries = 0;
                return;
            }
            if (!attached) {
                snapLayoutRetries++;
            }
            if (!deferredPinCallbackScheduled) {
                deferredPinCallbackScheduled = true;
                postOnNextPostLayoutFrame(
                        () -> {
                            deferredPinCallbackScheduled = false;
                            if (Objects.equals(targetSid, pendingLayoutPinSessionId)
                                    && Objects.equals(targetSid, host.activeSessionId())
                                    && !activeListTouchDown) {
                                pinActiveListToExactBottom(pendingForceSelectionReset);
                            }
                        });
            }
            return;
        }

        final boolean effectiveForceReset = this.pendingForceSelectionReset;
        this.pendingForceSelectionReset = false;
        snapLayoutRetries = 0;
        pendingLayoutPinSessionId = null;
        pinToExactBottom(terminalListView, count, effectiveForceReset);
        syncJumpPillUi();

        if (!postSnapAdjustScheduled) {
            postSnapAdjustScheduled = true;
            postOnNextPostLayoutFrame(
                    () -> {
                        postSnapAdjustScheduled = false;
                        TerminalScrollController ctrl = activeScrollController();
                        if (terminalListView == null
                                || terminalAdapter == null
                                || ctrl.isInteractionHold()
                                || !ctrl.isFollowingTail()
                                || !Objects.equals(targetSid, host.activeSessionId())) {
                            return;
                        }
                        int latestCount = terminalAdapter.getCount();
                        if (latestCount <= 0) {
                            return;
                        }
                        if (terminalListView.isInLayout()) {
                            pinActiveListToExactBottom(effectiveForceReset);
                            return;
                        }
                        pinToExactBottom(terminalListView, latestCount, effectiveForceReset);
                        syncJumpPillUi();
                    });
        }
    }

    void snapActiveSessionToBottomOnce() {
        applyScrollAction(activeScrollController().onJumpPillTapped());
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null) {
            return;
        }
        if (terminalListView != null) {
            terminalListView.setBackgroundColor(pal.terminalBg);
        }
        if (ultrawideSyncStrip != null) {
            ultrawideSyncStrip.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.divider));
            ultrawideDimLabel.setTextColor(pal.textMuted);
            ultrawideFitToggleBtn.setTextColor(pal.accentCyan);
            ultrawideFitToggleBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.deepIonTint, dp(8), dp(1), pal.accentCyan));
            ultrawideSyncPtyBtn.setTextColor(pal.textPrimary);
            ultrawideSyncPtyBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(8), dp(1), pal.accentBlue));
        }
        styleJumpPillBackground(pal);
        String activeSessionId = host.activeSessionId();
        updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
