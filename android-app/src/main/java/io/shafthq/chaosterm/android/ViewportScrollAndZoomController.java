package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.os.Build;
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
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.OverScroller;
import android.widget.TextView;
import io.shafthq.chaosterm.android.ViewportMetricsCalculator.ScalePolicy;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.util.AbstractList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.RandomAccess;
import java.util.function.IntFunction;
import java.util.function.IntSupplier;

/**
 * Viewport scroll, pinch-to-zoom, and HUD controller ({@code ADV1-UX-02A}, {@code ADV2-UX-01}):
 * unified v4.1.0 viewport font scaling (13.0sp readable default + live 60 Hz pinch-to-zoom),
 * single-truth {@link TerminalSessionModel.ResizeArbitrator} geometry arbitration, non-overlapping
 * top/bottom HUD management, and {@link TerminalScrollController} exact AOSP {@link ListView}
 * bottom placement ({@code stackFromBottom = false}).
 */
final class ViewportScrollAndZoomController {

    private volatile boolean selectTextBypass = false;

    void setSelectTextBypass(boolean enabled) {
        this.selectTextBypass = enabled;
    }

    boolean selectTextBypass() {
        return selectTextBypass;
    }

    interface HostCallbacks {
        ThemePalette currentPalette();

        boolean isActivityStarted();

        String activeSessionId();

        boolean isGlobalAutoFollowEnabled();

        boolean isRawInputMode();

        void focusAndShowSoftKeyboard();

        void openDrawerIfOverlay();

        void onLongPressTerminalLine(StyledLine line, int position);

        default boolean onSingleTapTerminalCell(
                StyledLine line, ViewportMetricsCalculator.TapCoordinates coords) {
            return false;
        }

        default boolean onDoubleTapTerminalCell(
                StyledLine line, ViewportMetricsCalculator.TapCoordinates coords) {
            return false;
        }

        default boolean onAltScreenMouseWheel(
                ViewportMetricsCalculator.TapCoordinates coords, boolean scrollUp) {
            return false;
        }

        void refreshActiveSessionViewport(boolean forceDrawerUpdate, boolean forceViewportUpdate);

        default boolean hasPendingPausedReplayCommit() {
            return false;
        }

        void persistWorkspacePrefsAsync();

        void onUserScrollGestureStarted();
    }

    static final boolean PERMANENT_STACK_FROM_BOTTOM = false;
    static final String PREF_MIGRATED_READABLE_FONT_V410 = "migrated_readable_font_v410";

    private static final long PINCH_WIRE_THROTTLE_MS = 80L;
    static final long SCROLL_PINCH_LOCKOUT_MS = 250L;
    static final float PINCH_MIN_SCALE_DELTA = 0.04f;
    static final long HEIGHT_ONLY_RESIZE_DEBOUNCE_MS = 140L;
    private static final int MAX_SCROLL_LAYOUT_RETRIES = 4;

    static final int SMOOTH_SCROLL_MAX_ITEMS_BELOW = 20;
    static final int SMOOTH_SCROLL_PRESTAGE_TAIL_ITEMS = 8;
    static final int SMOOTH_SCROLL_MIN_DURATION_MS = 90;
    static final int SMOOTH_SCROLL_MAX_DURATION_MS = 180;
    private static final int MAX_SMOOTH_SCROLL_CONTINUATIONS = 2;

    record StartupFontMigrationResult(float baseFontSp, ScalePolicy scalePolicy, boolean migrated) {}

    record StickyResizeSelection(int anchorPosition, int selectionTopOffsetPx) {}

    record SmoothTailScrollPlan(
            boolean alreadyAtBottom,
            boolean immediateExactSnap,
            int prestageSelectionIndex,
            int smoothDeltaPx,
            int durationMs) {}

    interface ZeroSigwinchHeaderHeightProvider {
        int heightPx();
    }

    static int resolvePtyMeasurementFrameHeightPx(
            int rawFrameHeightPx,
            int extraImeBottomPx,
            boolean imeVisible,
            int previousStableNonImeHeightPx,
            int significantWindowDeltaThresholdPx) {
        return resolvePtyMeasurementFrameHeightPx(
                rawFrameHeightPx,
                extraImeBottomPx,
                imeVisible,
                0,
                previousStableNonImeHeightPx,
                significantWindowDeltaThresholdPx);
    }

    static int resolvePtyMeasurementFrameHeightPx(
            int rawFrameHeightPx,
            int extraImeBottomPx,
            boolean imeVisible,
            int zeroSigwinchHeaderHeightPx,
            int previousStableNonImeHeightPx,
            int significantWindowDeltaThresholdPx) {
        int safeExtra = Math.max(0, extraImeBottomPx);
        int safeHeader = Math.max(0, zeroSigwinchHeaderHeightPx);
        int reconstructed = rawFrameHeightPx + safeExtra + safeHeader;
        if (reconstructed <= 0) {
            return previousStableNonImeHeightPx;
        }
        if (previousStableNonImeHeightPx <= 0) {
            return reconstructed;
        }
        if (imeVisible || safeExtra > 0) {
            return previousStableNonImeHeightPx;
        }
        int threshold = Math.max(1, significantWindowDeltaThresholdPx);
        if (Math.abs(reconstructed - previousStableNonImeHeightPx) >= threshold) {
            return reconstructed;
        }
        return previousStableNonImeHeightPx;
    }

    static int updateStableHeightOnZeroSigwinchHeaderChange(
            boolean imeVisible,
            int extraImeBottomPx,
            int rawFrameHeightPx,
            int zeroSigwinchHeaderHeightPx,
            int previousStableNonImeHeightPx) {
        if (imeVisible || Math.max(0, extraImeBottomPx) > 0 || rawFrameHeightPx <= 0) {
            return previousStableNonImeHeightPx;
        }
        return rawFrameHeightPx + Math.max(0, zeroSigwinchHeaderHeightPx);
    }

    static boolean shouldTriggerDebouncedPtyHeightResize(
            boolean widthChanged,
            boolean imeVisible,
            int extraImeBottomPx,
            boolean wasImeTransition,
            int rawFrameHeightPx,
            int previousStableNonImeHeightPx,
            int significantWindowDeltaThresholdPx) {
        return shouldTriggerDebouncedPtyHeightResize(
                widthChanged,
                imeVisible,
                extraImeBottomPx,
                wasImeTransition,
                rawFrameHeightPx,
                0,
                previousStableNonImeHeightPx,
                significantWindowDeltaThresholdPx);
    }

    static boolean shouldTriggerDebouncedPtyHeightResize(
            boolean widthChanged,
            boolean imeVisible,
            int extraImeBottomPx,
            boolean wasImeTransition,
            int rawFrameHeightPx,
            int zeroSigwinchHeaderHeightPx,
            int previousStableNonImeHeightPx,
            int significantWindowDeltaThresholdPx) {
        if (widthChanged) {
            return true;
        }
        if (imeVisible || extraImeBottomPx > 0 || wasImeTransition) {
            return false;
        }
        if (previousStableNonImeHeightPx <= 0 || rawFrameHeightPx <= 0) {
            return false;
        }
        int compensated = rawFrameHeightPx + Math.max(0, zeroSigwinchHeaderHeightPx);
        int threshold = Math.max(1, significantWindowDeltaThresholdPx);
        return Math.abs(compensated - previousStableNonImeHeightPx) >= threshold;
    }

    static StickyResizeSelection computeStickyViewportResizeSelection(
            int totalItemCount,
            int firstVisiblePos,
            int childCount,
            int bottomChildHeightPx,
            int bottomChildOldBottomPx,
            int oldViewportBottomPx,
            int newViewportBottomPx,
            int listPaddingTopPx,
            boolean followingTail,
            boolean programmaticSmoothScrollInFlight) {
        if (totalItemCount <= 0
                || newViewportBottomPx <= listPaddingTopPx
                || oldViewportBottomPx == newViewportBottomPx
                || !followingTail) {
            return null;
        }
        if (childCount > 0) {
            int lastVis = firstVisiblePos + childCount - 1;
            if (programmaticSmoothScrollInFlight) {
                int anchorPos = Math.min(totalItemCount - 1, Math.max(0, lastVis));
                int oldOffsetFromBottom = oldViewportBottomPx - bottomChildOldBottomPx;
                int newBottom = newViewportBottomPx - oldOffsetFromBottom;
                int targetTop = newBottom - Math.max(0, bottomChildHeightPx);
                return new StickyResizeSelection(anchorPos, targetTop - listPaddingTopPx);
            }
            if (lastVis == totalItemCount - 1 && bottomChildHeightPx > 0) {
                int targetTop = newViewportBottomPx - bottomChildHeightPx;
                return new StickyResizeSelection(totalItemCount - 1, targetTop - listPaddingTopPx);
            }
        }
        return new StickyResizeSelection(totalItemCount - 1, 0);
    }

    static SmoothTailScrollPlan computeSmoothTailScrollPlan(
            int totalItemCount,
            int firstVisiblePos,
            int childCount,
            int firstChildTopPx,
            int lastChildBottomPx,
            int viewportBottomPx,
            int minRowHeightPx,
            int snapThresholdPx) {
        if (totalItemCount <= 0 || childCount <= 0) {
            return new SmoothTailScrollPlan(false, true, -1, 0, 0);
        }
        if (TerminalScrollController.isAtContentBottom(
                totalItemCount, firstVisiblePos, childCount, lastChildBottomPx, viewportBottomPx)) {
            return new SmoothTailScrollPlan(true, false, -1, 0, 0);
        }
        int lastVis = firstVisiblePos + childCount - 1;
        int itemsBelow = Math.max(0, (totalItemCount - 1) - lastVis);
        if (itemsBelow > SMOOTH_SCROLL_MAX_ITEMS_BELOW) {
            int prestage = Math.max(0, (totalItemCount - 1) - SMOOTH_SCROLL_PRESTAGE_TAIL_ITEMS);
            return new SmoothTailScrollPlan(false, false, prestage, 0, 0);
        }
        int safeMinRow = Math.max(8, minRowHeightPx);
        int spanPx = Math.max(safeMinRow, lastChildBottomPx - firstChildTopPx);
        int avgRowPx = Math.max(safeMinRow, Math.round((float) spanPx / Math.max(1, childCount)));
        int visibleOverflowPx = Math.max(0, lastChildBottomPx - viewportBottomPx);
        int totalDeltaPx = visibleOverflowPx + (itemsBelow * avgRowPx);
        if (totalDeltaPx <= Math.max(1, snapThresholdPx)) {
            return new SmoothTailScrollPlan(false, true, -1, 0, 0);
        }
        int durationMs =
                Math.min(
                        SMOOTH_SCROLL_MAX_DURATION_MS,
                        Math.max(SMOOTH_SCROLL_MIN_DURATION_MS, 75 + (totalDeltaPx / 6)));
        return new SmoothTailScrollPlan(false, false, -1, totalDeltaPx, durationMs);
    }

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
    private final List<StyledLine> adapterLinesView;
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
    private long lastActiveVerticalScrollUptimeMs = 0L;
    private int altScreenWheelUpDepth = 0;
    private boolean pinchCommittedChange = false;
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
    private static final long ZERO_SIGWINCH_LATCH_EXPIRY_MS = 250L;
    private final ZeroSigwinchLatchPolicy suppressZeroSigwinchHeaderResize =
            new ZeroSigwinchLatchPolicy();
    private Runnable pendingZeroSigwinchLatchExpiry = null;
    private ZeroSigwinchHeaderHeightProvider zeroSigwinchHeaderHeightProvider = null;

    static final class ZeroSigwinchLatchPolicy {
        private boolean armed;
        private long generation;

        long arm(boolean activityStartedAndFocused) {
            generation++;
            armed = activityStartedAndFocused;
            return generation;
        }

        boolean consumeOnHeightOnlyLayout(boolean activityStartedAndFocused) {
            if (!activityStartedAndFocused) {
                clearOnNonHeightOrDetach();
                return false;
            }
            if (armed) {
                clearOnNonHeightOrDetach();
                return true;
            }
            return false;
        }

        void clearOnNonHeightOrDetach() {
            generation++;
            armed = false;
        }

        boolean expireIfGenerationMatches(long expectedGeneration) {
            if (generation == expectedGeneration) {
                armed = false;
                return true;
            }
            return false;
        }

        boolean isArmed() {
            return armed;
        }
    }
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

    private boolean imeCurrentlyVisible = false;
    private int currentExtraImeBottomPx = 0;
    private int stableNonImeFrameHeightPx = 0;
    private boolean pendingImeOnlyHeightChange = false;

    private boolean programmaticSmoothScrollActive = false;
    private boolean smoothTailFollowFrameScheduled = false;
    private int smoothScrollContinuations = 0;
    private boolean userTouchGestureArmedFling = false;

    private boolean activeListTouchDown = false;
    private int currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
    private float touchDownY = 0f;
    private final io.shafthq.chaosterm.core.AltScreenTouchScrollEngine altScrollEngine =
            new io.shafthq.chaosterm.core.AltScreenTouchScrollEngine();
    private ViewportMetricsCalculator.TapCoordinates latchedAltTouchCoords = null;
    private VelocityTracker altVelocityTracker = null;
    private OverScroller altFlingScroller = null;
    private int lastAltFlingY = 0;
    private boolean altFlingFrameScheduled = false;
    private long altFlingGeneration = 0L;
    private int activeAltPointerId = MotionEvent.INVALID_POINTER_ID;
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
    private String lastUltrawideSyncText = null;
    private String lastUltrawideFitText = null;
    private String lastUltrawideSyncPtyText = null;
    private boolean partialReplayInlineActive = false;
    private int lastUltrawideSrvCols = 80;
    private int lastUltrawideSrvRows = 24;
    private Runnable onUltrawideVisibilityChangedCallback = null;
    private TextView jumpLatestButton;
    private String lastJumpPillText = null;
    private String lastJumpPillContentDesc = null;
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
        this.adapterLinesView =
                (terminalAdapter != null)
                        ? createReadOnlyListView(terminalAdapter::getCount, terminalAdapter::getItem)
                        : Collections.emptyList();
        this.mainHandler = mainHandler;
        this.host = host;
        this.terminalAdapter.setPostDeferredCommitConsumer(
                smoothBottomFollow -> {
                    TerminalScrollController ctrl = activeScrollController();
                    if (ctrl.isFollowingTail() && !ctrl.isInteractionHold()) {
                        if (Boolean.TRUE.equals(smoothBottomFollow)) {
                            smoothScrollActiveListToBottom();
                        } else {
                            pinActiveListToExactBottom(true);
                        }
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

    void setZeroSigwinchHeaderHeightProvider(ZeroSigwinchHeaderHeightProvider provider) {
        this.zeroSigwinchHeaderHeightProvider = provider;
    }

    private int currentZeroSigwinchHeaderHeightPx() {
        ZeroSigwinchHeaderHeightProvider p = this.zeroSigwinchHeaderHeightProvider;
        return p == null ? 0 : Math.max(0, p.heightPx());
    }

    private void clearZeroSigwinchHeaderLatch() {
        suppressZeroSigwinchHeaderResize.clearOnNonHeightOrDetach();
        if (pendingZeroSigwinchLatchExpiry != null) {
            mainHandler.removeCallbacks(pendingZeroSigwinchLatchExpiry);
            pendingZeroSigwinchLatchExpiry = null;
        }
    }

    void suppressNextHeaderHeightResizeForZeroSigwinchPill() {
        clearZeroSigwinchHeaderLatch();
        boolean focused = host.isActivityStarted() && activity.hasWindowFocus();
        final long armedGen = suppressZeroSigwinchHeaderResize.arm(focused);
        if (suppressZeroSigwinchHeaderResize.isArmed()) {
            Runnable expiry =
                    () -> {
                        if (suppressZeroSigwinchHeaderResize.expireIfGenerationMatches(armedGen)) {
                            pendingZeroSigwinchLatchExpiry = null;
                        }
                    };
            pendingZeroSigwinchLatchExpiry = expiry;
            mainHandler.postDelayed(expiry, ZERO_SIGWINCH_LATCH_EXPIRY_MS);
        }
        cancelPendingHeightOnlyResize();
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

    static List<StyledLine> createReadOnlyListView(
            IntSupplier sizeSupplier, IntFunction<StyledLine> itemGetter) {
        Objects.requireNonNull(sizeSupplier, "sizeSupplier");
        Objects.requireNonNull(itemGetter, "itemGetter");
        return new ReadOnlyAdapterListView(sizeSupplier, itemGetter);
    }

    private static final class ReadOnlyAdapterListView extends AbstractList<StyledLine>
            implements RandomAccess {
        private final IntSupplier sizeSupplier;
        private final IntFunction<StyledLine> itemGetter;

        ReadOnlyAdapterListView(IntSupplier sizeSupplier, IntFunction<StyledLine> itemGetter) {
            this.sizeSupplier = sizeSupplier;
            this.itemGetter = itemGetter;
        }

        @Override
        public StyledLine get(int index) {
            int n = size();
            if (index < 0 || index >= n) {
                throw new IndexOutOfBoundsException("Index " + index + " out of bounds for length " + n);
            }
            return itemGetter.apply(index);
        }

        @Override
        public int size() {
            return Math.max(0, sizeSupplier.getAsInt());
        }
    }

    static String formatJumpPillContentDescription(boolean inAlt, int unread) {
        if (inAlt) {
            return "Jump to bottom of screen";
        }
        return unread > 0
                ? ("Jump to bottom of terminal, " + unread + " new lines")
                : "Jump to bottom of terminal";
    }

    private static void setVisibilityIfChanged(View view, int visibility) {
        if (view != null && view.getVisibility() != visibility) {
            view.setVisibility(visibility);
        }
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
                                ? adapterLinesView
                                : Collections.emptyList(),
                        terminalListView.getFirstVisiblePosition(),
                        currentFirstChildTopOffsetPx(terminalListView));
        if (captured != null) {
            ctrl.setScrollAnchor(captured);
        }
    }

    void updateImeInsetsState(boolean imeVisible, int extraImeBottomPx) {
        int safeExtra = Math.max(0, extraImeBottomPx);
        if (this.imeCurrentlyVisible != imeVisible || this.currentExtraImeBottomPx != safeExtra) {
            this.pendingImeOnlyHeightChange = true;
            this.imeCurrentlyVisible = imeVisible;
            this.currentExtraImeBottomPx = safeExtra;
            cancelPendingHeightOnlyResize();
        }
    }

    void onWindowInsetsPaddingChanged(boolean nonImePaddingChanged) {
        if (!nonImePaddingChanged) {
            cancelPendingHeightOnlyResize();
            return;
        }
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

    private void cancelProgrammaticSmoothScroll() {
        this.programmaticSmoothScrollActive = false;
        this.smoothTailFollowFrameScheduled = false;
        this.smoothScrollContinuations = 0;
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
                && active.buffer().cols() == basePhoneCols
                && active.buffer().rows() == basePhoneRows
                && active.serverCols() == basePhoneCols
                && active.serverRows() == basePhoneRows) {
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
        cancelProgrammaticSmoothScroll();
        onLifecycleCleanup();
        userTouchGestureArmedFling = false;
        pinchScalingInProgress = true;
        activeListTouchDown = false;
        TerminalScrollController ctrl = activeScrollController();
        ctrl.onTouchCancelledForMultiPointer();
        if (terminalAdapter != null && ctrl.isFollowingTail()) {
            terminalAdapter.setScrollPaused(false);
        }
    }

    private void handleGestureIdleUnpauseBeforeFlush() {
        userTouchGestureArmedFling = false;
        TerminalScrollController ctrl = activeScrollController();
        boolean atBottomBeforeFlush = isListViewAtExactPixelBottom(terminalListView);
        ScrollAction preFlushAction = ctrl.onGestureEndedBeforeFlush(atBottomBeforeFlush);
        boolean keepPausedForReading =
                !isActiveInAltScreen() && ctrl.mode() == Mode.USER_BROWSED_UP;
        if (keepPausedForReading) {
            captureCurrentAnchorIfBrowsedUp(ctrl);
            if (terminalAdapter != null) {
                terminalAdapter.setScrollPaused(true);
            }
            if (host.hasPendingPausedReplayCommit()) {
                host.refreshActiveSessionViewport(false, false);
                return;
            }
            syncJumpPillUi();
            return;
        }
        if (preFlushAction == ScrollAction.RESTORE_ANCHOR) {
            captureCurrentAnchorIfBrowsedUp(ctrl);
        }
        boolean hadPendingPausedOutput =
                terminalAdapter != null && terminalAdapter.hasPendingPausedUpdate();
        boolean useSmoothFlush =
                preFlushAction == ScrollAction.PIN_EXACT_BOTTOM
                        && !isActiveInAltScreen()
                        && (hadPendingPausedOutput || !atBottomBeforeFlush);
        terminalAdapter.setForceWasAtBottomOverride(!useSmoothFlush && ctrl.isFollowingTail());
        terminalAdapter.setScrollPaused(false);
        terminalAdapter.setForceWasAtBottomOverride(false);
        if (preFlushAction == ScrollAction.PIN_EXACT_BOTTOM) {
            if (useSmoothFlush) {
                smoothScrollActiveListToBottom();
            } else {
                pinActiveListToExactBottom();
            }
        }
        if (host.hasPendingPausedReplayCommit()) {
            host.refreshActiveSessionViewport(false, false);
        } else {
            syncJumpPillUi();
        }
    }

    ListView createTerminalListView() {
        ThemePalette pal = host.currentPalette();
        terminalListView =
                new ListView(activity) {
                    private int lastLaidOutViewportBottomPx = -1;
                    private int lastLaidOutWidthPx = -1;

                    @Override
                    protected void onLayout(boolean changed, int l, int t, int r, int b) {
                        int newW = r - l;
                        int newH = b - t;
                        int padTop = getListPaddingTop();
                        int padBottom = getListPaddingBottom();
                        int newViewportBottom = newH - padBottom;
                        boolean sameWidth =
                                (lastLaidOutWidthPx <= 0 || newW == lastLaidOutWidthPx);
                        if (sameWidth
                                && lastLaidOutViewportBottomPx > 0
                                && newViewportBottom > padTop
                                && newViewportBottom != lastLaidOutViewportBottomPx
                                && !pinchScalingInProgress
                                && terminalAdapter != null) {
                            TerminalScrollController ctrl = activeScrollController();
                            if (!ctrl.isInteractionHold() && ctrl.isFollowingTail()) {
                                int count = terminalAdapter.getCount();
                                int cc = getChildCount();
                                View bottomChild = (cc > 0) ? getChildAt(cc - 1) : null;
                                StickyResizeSelection sel =
                                        computeStickyViewportResizeSelection(
                                                count,
                                                getFirstVisiblePosition(),
                                                cc,
                                                bottomChild != null ? bottomChild.getHeight() : 0,
                                                bottomChild != null ? bottomChild.getBottom() : 0,
                                                lastLaidOutViewportBottomPx,
                                                newViewportBottom,
                                                padTop,
                                                true,
                                                programmaticSmoothScrollActive);
                                if (sel != null) {
                                    setSelectionFromTop(
                                            sel.anchorPosition(), sel.selectionTopOffsetPx());
                                }
                            }
                        }
                        super.onLayout(changed, l, t, r, b);
                        if (newW > 0 && newH > 0) {
                            lastLaidOutWidthPx = newW;
                            lastLaidOutViewportBottomPx = newViewportBottom;
                        }
                    }

                    @Override
                    public boolean onTouchEvent(MotionEvent ev) {
                        int pointerCount = ev.getPointerCount();
                        int action = ev.getActionMasked();
                        long nowUptime = SystemClock.uptimeMillis();
                        boolean inScrollPinchLockout =
                                (nowUptime - lastActiveVerticalScrollUptimeMs)
                                        < SCROLL_PINCH_LOCKOUT_MS;
                        if ((pointerCount > 1 || action == MotionEvent.ACTION_POINTER_DOWN)
                                && !inScrollPinchLockout) {
                            cancelMultiTouchHoldAndUnpauseForPinch();
                        }
                        if (pinchZoomDetector != null && !inScrollPinchLockout) {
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
                        if (action == MotionEvent.ACTION_POINTER_DOWN
                                || action == MotionEvent.ACTION_POINTER_UP) {
                            onLifecycleCleanup();
                        } else if (action == MotionEvent.ACTION_DOWN) {
                            boolean wasProgrammaticSmooth = programmaticSmoothScrollActive;
                            cancelProgrammaticSmoothScroll();
                            if (wasProgrammaticSmooth) {
                                try {
                                    this.smoothScrollBy(0, 0);
                                } catch (RuntimeException ignored) {
                                }
                            }
                            userTouchGestureArmedFling = true;
                            activeListTouchDown = true;
                            pendingLayoutPinSessionId = null;
                            terminalAdapter.setForceWasAtBottomOverride(false);
                            touchDownY = ev.getY();
                            activeAltPointerId = ev.getPointerId(0);
                            cancelAltScreenFling();
                            beginAltScreenTouchTracking(ev);
                            activeScrollController().onTouchDown();
                            host.onUserScrollGestureStarted();
                            syncAdapterScrollPauseState();
                        } else if (action == MotionEvent.ACTION_MOVE
                                && activeListTouchDown
                                && !pinchScalingInProgress
                                && pointerCount == 1) {
                            if (activeAltPointerId == MotionEvent.INVALID_POINTER_ID
                                    || ev.getPointerId(0) != activeAltPointerId) {
                                onLifecycleCleanup();
                            } else {
                                trackAltScreenTouchVelocity(ev);
                                if (dispatchAltScreenWheelIfNeeded(ev)) {
                                    lastActiveVerticalScrollUptimeMs = nowUptime;
                                    return true;
                                }
                            }
                            int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
                            if (Math.abs(ev.getY() - touchDownY) > slop) {
                                lastActiveVerticalScrollUptimeMs = nowUptime;
                            }
                            if ((ev.getY() - touchDownY) > slop && this.canScrollVertically(-1)) {
                                TerminalScrollController ctrl = activeScrollController();
                                ctrl.onTouchDragUpPastSlop(true);
                                captureCurrentAnchorIfBrowsedUp(ctrl);
                                syncJumpPillUi();
                            } else if ((ev.getY() - touchDownY) > slop && !this.canScrollVertically(-1)) {
                                String sid = host.activeSessionId();
                                TerminalSessionModel cur =
                                        (wsClient != null && sid != null) ? wsClient.getSession(sid) : null;
                                if (cur != null
                                        && !cur.isReplayInProgress()
                                        && cur.partialReplay()
                                        && !cur.hasRequestedFullHistory()
                                        && wsClient.isAuthenticated()
                                        && !wsClient.isQuietWatchMode()) {
                                    TerminalScrollController expandCtrl = activeScrollController();
                                    expandCtrl.onLazyHistoryExpansionStarted();
                                    captureCurrentAnchorIfBrowsedUp(expandCtrl);
                                    wsClient.requestFullSessionAttach(sid);
                                }
                            }
                        } else if (action == MotionEvent.ACTION_UP
                                || action == MotionEvent.ACTION_CANCEL) {
                            boolean wasPinching = pinchScalingInProgress;
                            String upSid = host.activeSessionId();
                            TerminalSessionModel upActive =
                                    (wsClient != null && upSid != null)
                                            ? wsClient.getSession(upSid)
                                            : null;
                            boolean altStillAllowed = isAltScreenScrollAllowed(upActive);
                            boolean wasAltCommitted =
                                    !wasPinching
                                            && action == MotionEvent.ACTION_UP
                                            && altScrollEngine.isSlopCommitted()
                                            && altStillAllowed;
                            activeAltPointerId = MotionEvent.INVALID_POINTER_ID;
                            if (!wasPinching && action == MotionEvent.ACTION_UP && altStillAllowed) {
                                maybeStartAltScreenFlingOnUp(ev);
                            } else {
                                recycleAltVelocityTracker();
                                altScrollEngine.resetGesture();
                                latchedAltTouchCoords = null;
                            }
                            boolean handled;
                            if (wasAltCommitted) {
                                MotionEvent cancelEv = MotionEvent.obtain(ev);
                                try {
                                    cancelEv.setAction(MotionEvent.ACTION_CANCEL);
                                    handled = super.onTouchEvent(cancelEv);
                                } finally {
                                    cancelEv.recycle();
                                }
                            } else {
                                handled = super.onTouchEvent(ev);
                            }
                            activeListTouchDown = false;
                            pinchScalingInProgress = false;
                            if (wasPinching) {
                                TerminalScrollController ctrl = activeScrollController();
                                ctrl.onTouchCancelledForMultiPointer();
                                if (ctrl.isFollowingTail()) {
                                    terminalAdapter.setScrollPaused(false);
                                }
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
        terminalListView.setAdapter(
                FixedCellPitchSpan.wrapListAdapter(
                        activity, terminalAdapter, terminalAdapter::fontSizeSp));
        terminalListView.setDivider(null);
        terminalListView.setDividerHeight(0);
        terminalListView.setBackgroundColor(pal.terminalBg);
        terminalListView.setClipToPadding(true);
        terminalListView.setPadding(0, dp(6), 0, dp(12));
        terminalListView.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);
        terminalListView.setVerticalScrollBarEnabled(true);
        terminalListView.setScrollbarFadingEnabled(true);
        terminalListView.setScrollBarDefaultDelayBeforeFade(900);
        terminalListView.setScrollBarFadeDuration(250);
        terminalListView.setFastScrollEnabled(false);
        applyThemedScrollbarDrawables(pal);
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
                        if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL) {
                            cancelProgrammaticSmoothScroll();
                            userTouchGestureArmedFling = true;
                            if (!pinchScalingInProgress) {
                                ctrl.onFlingStateChanged(false);
                                syncAdapterScrollPauseState();
                                boolean rawAtBottom = isListViewAtExactPixelBottom(view);
                                ctrl.onGestureScrollObserved(rawAtBottom);
                                captureCurrentAnchorIfBrowsedUp(ctrl);
                            }
                        } else if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_FLING) {
                            if (programmaticSmoothScrollActive
                                    && !activeListTouchDown
                                    && !userTouchGestureArmedFling) {
                                syncJumpPillUi();
                                return;
                            }
                            if (!pinchScalingInProgress) {
                                ctrl.onFlingStateChanged(true);
                                syncAdapterScrollPauseState();
                                boolean rawAtBottom = isListViewAtExactPixelBottom(view);
                                ctrl.onGestureScrollObserved(rawAtBottom);
                                captureCurrentAnchorIfBrowsedUp(ctrl);
                            }
                        } else if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_IDLE
                                && !activeListTouchDown) {
                            userTouchGestureArmedFling = false;
                            if (programmaticSmoothScrollActive) {
                                handleProgrammaticSmoothScrollSettled();
                                return;
                            }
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
                        if (listHeightChangedNow) {
                            if (!activeListTouchDown
                                    && !userTouchGestureArmedFling
                                    && ctrl.isFollowingTail()) {
                                applyScrollAction(ctrl.onViewportHeightOrFontChanged());
                            } else {
                                syncJumpPillUi(ctrl, ctrl.inAltScreen());
                            }
                            return;
                        }
                        if (programmaticSmoothScrollActive
                                && !activeListTouchDown
                                && !userTouchGestureArmedFling) {
                            syncJumpPillUi(ctrl, ctrl.inAltScreen());
                            return;
                        }
                        boolean rawAtBottom = isListViewAtExactPixelBottom(view);
                        ctrl.onGestureScrollObserved(rawAtBottom);
                        if (ctrl.isInteractionHold() && ctrl.mode() == Mode.USER_BROWSED_UP) {
                            captureCurrentAnchorIfBrowsedUp(ctrl);
                        }
                        syncJumpPillUi(ctrl, ctrl.inAltScreen());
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
            String nextText =
                    formatGeometrySyncLabelText(
                            lastUltrawideSrvCols, lastUltrawideSrvRows, basePhoneCols, active);
            if (!Objects.equals(lastUltrawideSyncText, nextText)) {
                lastUltrawideSyncText = nextText;
                ultrawideSyncText.setText(nextText);
            }
        }
    }

    View buildUltrawideSyncBanner() {
        ThemePalette pal = host.currentPalette();
        ultrawideSyncStrip = new LinearLayout(activity);
        ultrawideSyncStrip.setOrientation(LinearLayout.HORIZONTAL);
        ultrawideSyncStrip.setGravity(Gravity.CENTER_VERTICAL);
        ultrawideSyncStrip.setMinimumHeight(dp(28));
        ultrawideSyncStrip.setPadding(dp(8), 0, dp(6), 0);
        ultrawideSyncStrip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(8), dp(1), pal.divider));
        ultrawideSyncStrip.setVisibility(View.GONE);

        ultrawideDimLabel = new TextView(activity);
        ultrawideSyncText = ultrawideDimLabel;
        lastUltrawideSyncText = null;
        ultrawideDimLabel.setTextColor(pal.textMuted);
        ultrawideDimLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideDimLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        ultrawideDimLabel.setSingleLine(true);
        ultrawideDimLabel.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams labelLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        labelLp.setMarginEnd(dp(6));
        ultrawideSyncStrip.addView(ultrawideDimLabel, labelLp);

        ultrawideFitToggleBtn = new TextView(activity);
        ultrawideFitToggleBtn.setTextColor(pal.accentCyan);
        ultrawideFitToggleBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideFitToggleBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        ultrawideFitToggleBtn.setGravity(Gravity.CENTER);
        ultrawideFitToggleBtn.setSingleLine(true);
        ultrawideFitToggleBtn.setMinHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        ultrawideFitToggleBtn.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        ultrawideFitToggleBtn.setBackground(
                new InsetDrawable(
                        TerminalUiKit.roundedSurface(pal.deepIonTint, dp(8), dp(1), pal.accentCyan),
                        0,
                        dp(10),
                        0,
                        dp(10)));
        ultrawideFitToggleBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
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
        lastUltrawideSyncPtyText = "Sync PTY";
        lastUltrawideFitText = null;
        ultrawideSyncPtyBtn.setText(lastUltrawideSyncPtyText);
        ultrawideSyncPtyBtn.setTextColor(pal.textPrimary);
        ultrawideSyncPtyBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideSyncPtyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        ultrawideSyncPtyBtn.setGravity(Gravity.CENTER);
        ultrawideSyncPtyBtn.setSingleLine(true);
        ultrawideSyncPtyBtn.setMinHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        ultrawideSyncPtyBtn.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        ultrawideSyncPtyBtn.setBackground(
                new InsetDrawable(
                        TerminalUiKit.roundedSurface(pal.bgCarbon, dp(8), dp(1), pal.accentBlue),
                        0,
                        dp(10),
                        0,
                        dp(10)));
        ultrawideSyncPtyBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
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
        lastJumpPillText = "↓ End";
        lastJumpPillContentDesc = "Jump to bottom of terminal";
        jumpLatestButton.setText(lastJumpPillText);
        jumpLatestButton.setTextColor(pal.accentCyan);
        jumpLatestButton.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        jumpLatestButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        jumpLatestButton.setGravity(Gravity.CENTER);
        jumpLatestButton.setSingleLine(true);
        jumpLatestButton.setMinHeight(dp(48));
        jumpLatestButton.setMinimumHeight(dp(48));
        jumpLatestButton.setMinWidth(dp(64));
        jumpLatestButton.setMinimumWidth(dp(64));
        jumpLatestButton.setElevation(dp(6));
        styleJumpPillBackground(pal);
        jumpLatestButton.setContentDescription("Jump to bottom of terminal");
        jumpLatestButton.setVisibility(View.GONE);
        jumpLatestButton.setOnClickListener(
                v -> {
                    if (isActiveInAltScreen() && altScreenWheelUpDepth > 0) {
                        cancelAltScreenFling();
                        String sid = host.activeSessionId();
                        TerminalSessionModel active =
                                (wsClient != null && sid != null) ? wsClient.getSession(sid) : null;
                        int rows =
                                active != null && active.buffer().rows() > 0
                                        ? active.buffer().rows()
                                        : basePhoneRows;
                        int cols =
                                active != null && active.buffer().cols() > 0
                                        ? active.buffer().cols()
                                        : basePhoneCols;
                        int targetSteps = Math.min(altScreenWheelUpDepth + 2, 256);
                        ViewportMetricsCalculator.TapCoordinates center =
                                new ViewportMetricsCalculator.TapCoordinates(
                                        0,
                                        Math.max(1, rows / 2),
                                        Math.max(1, cols / 2),
                                        true);
                        int sent = 0;
                        for (int i = 0; i < targetSteps; i++) {
                            if (!emitSingleAltScreenScrollStep(active, center, false)) {
                                break;
                            }
                            sent++;
                        }
                        altScreenWheelUpDepth = Math.max(0, altScreenWheelUpDepth - sent);
                        syncJumpPillUi();
                        return;
                    }
                    ScrollAction act = activeScrollController().onJumpPillTapped();
                    if (act == ScrollAction.PIN_EXACT_BOTTOM && !isActiveInAltScreen()) {
                        if (terminalAdapter != null) {
                            terminalAdapter.setForceWasAtBottomOverride(false);
                            terminalAdapter.setScrollPaused(false);
                        }
                        smoothScrollActiveListToBottom();
                        syncJumpPillUi();
                    } else {
                        applyScrollAction(act);
                    }
                });
        return jumpLatestButton;
    }

    private void styleJumpPillBackground(ThemePalette pal) {
        if (jumpLatestButton == null || pal == null) {
            return;
        }
        int translucentFill = pal.isLight ? 0xEAFFFFFF : 0xDC0F172A;
        jumpLatestButton.setTextColor(pal.isLight ? pal.accentBlue : pal.textPrimary);
        jumpLatestButton.setBackground(
                new InsetDrawable(
                        TerminalUiKit.roundedSurface(
                                translucentFill, dp(16), Math.max(1, dp(1)), pal.isLight ? pal.accentBlue : pal.accentCyan),
                        0,
                        dp(7),
                        0,
                        dp(7)));
        jumpLatestButton.setPadding(dp(12), dp(10), dp(12), dp(10));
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
            clearZeroSigwinchHeaderLatch();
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
            } else {
                clearZeroSigwinchHeaderLatch();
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
        boolean wasImeTransition = pendingImeOnlyHeightChange;
        pendingImeOnlyHeightChange = false;
        if (heightOnlyChange && !wasUnmeasured) {
            if (!host.isActivityStarted() || !activity.hasWindowFocus()) {
                clearZeroSigwinchHeaderLatch();
                cancelPendingHeightOnlyResize();
                return;
            }
            int rawFrameH =
                    (viewportFrame != null && viewportFrame.getHeight() > 0)
                            ? viewportFrame.getHeight()
                            : (terminalListView != null ? terminalListView.getHeight() : 0);
            int headerH = currentZeroSigwinchHeaderHeightPx();
            if (suppressZeroSigwinchHeaderResize.consumeOnHeightOnlyLayout(true)) {
                if (pendingZeroSigwinchLatchExpiry != null) {
                    mainHandler.removeCallbacks(pendingZeroSigwinchLatchExpiry);
                    pendingZeroSigwinchLatchExpiry = null;
                }
                stableNonImeFrameHeightPx =
                        updateStableHeightOnZeroSigwinchHeaderChange(
                                imeCurrentlyVisible,
                                currentExtraImeBottomPx,
                                rawFrameH,
                                headerH,
                                stableNonImeFrameHeightPx);
                cancelPendingHeightOnlyResize();
                syncJumpPillUi();
                return;
            }
            boolean shouldResizePty =
                    shouldTriggerDebouncedPtyHeightResize(
                            false,
                            imeCurrentlyVisible,
                            currentExtraImeBottomPx,
                            wasImeTransition,
                            rawFrameH,
                            headerH,
                            stableNonImeFrameHeightPx,
                            dp(24));
            if (shouldResizePty) {
                if (!ctrl.isInteractionHold()) {
                    captureCurrentAnchorIfBrowsedUp(ctrl);
                }
                scheduleDebouncedHeightOnlyResize();
            } else {
                cancelPendingHeightOnlyResize();
                syncJumpPillUi();
            }
            return;
        }
        if (widthChanged) {
            stableNonImeFrameHeightPx = 0;
        }
        // #380: Clear any pending zero-SIGWINCH header latch when a non-height-only or
        // unmeasured layout arrives so a zero-delta pill toggle cannot suppress a later
        // real split-screen height resize.
        clearZeroSigwinchHeaderLatch();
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
                                if ((SystemClock.uptimeMillis() - lastActiveVerticalScrollUptimeMs)
                                        < SCROLL_PINCH_LOCKOUT_MS) {
                                    return false;
                                }
                                cancelMultiTouchHoldAndUnpauseForPinch();
                                pinchCommittedChange = false;
                                pinchLiveBaseSp = effectiveFontSp;
                                baseFontSp = effectiveFontSp;
                                return true;
                            }

                            @Override
                            public boolean onScale(ScaleGestureDetector detector) {
                                float factor = detector.getScaleFactor();
                                if (!pinchCommittedChange
                                        && Math.abs(factor - 1.0f) < PINCH_MIN_SCALE_DELTA) {
                                    return false;
                                }
                                cancelMultiTouchHoldAndUnpauseForPinch();
                                pinchLiveBaseSp =
                                        ViewportMetricsCalculator.sanitizeBaseFontSp(
                                                pinchLiveBaseSp * factor);
                                if (Math.abs(pinchLiveBaseSp - effectiveFontSp) < 0.04f) {
                                    return true;
                                }
                                pinchCommittedChange = true;
                                baseFontSp = pinchLiveBaseSp;
                                userExplicitFontOverride = true;
                                desktopFitModeEnabled = false;
                                if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                                    scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
                                }
                                // Defer wire PTY SIGWINCH resize until onScaleEnd() to prevent
                                // mid-gesture column thrash and TUI footer smearing.
                                applyBaseFontPinchStep(false);
                                return true;
                            }

                            @Override
                            public void onScaleEnd(ScaleGestureDetector detector) {
                                pinchScalingInProgress = false;
                                if (!pinchCommittedChange) {
                                    return;
                                }
                                pinchCommittedChange = false;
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
                                ViewportMetricsCalculator.TapCoordinates coords =
                                        resolveTapCoordinates(e);
                                StyledLine tapped =
                                        (coords != null
                                                        && terminalAdapter != null
                                                        && coords.adapterPos() >= 0
                                                        && coords.adapterPos()
                                                                < terminalAdapter.getCount())
                                                ? terminalAdapter.getItem(coords.adapterPos())
                                                : null;
                                if (coords != null
                                        && coords.inLiveViewport()
                                        && host.onSingleTapTerminalCell(tapped, coords)) {
                                    if (terminalListView != null) {
                                        terminalListView.performHapticFeedback(
                                                HapticFeedbackConstants.CLOCK_TICK);
                                    }
                                    return true;
                                }
                                if (host.isRawInputMode()) {
                                    host.focusAndShowSoftKeyboard();
                                    return true;
                                }
                                if (tapped != null && tapped.cursorCol() >= 0) {
                                    host.focusAndShowSoftKeyboard();
                                    return true;
                                }
                                if (coords != null
                                        && coords.inLiveViewport()
                                        && !host.isRawInputMode()) {
                                    host.focusAndShowSoftKeyboard();
                                    return true;
                                }
                                return false;
                            }

                            @Override
                            public boolean onDoubleTap(MotionEvent e) {
                                ViewportMetricsCalculator.TapCoordinates coords =
                                        resolveTapCoordinates(e);
                                if (coords == null || !coords.inLiveViewport()) {
                                    return false;
                                }
                                StyledLine tapped =
                                        (terminalAdapter != null
                                                        && coords.adapterPos() >= 0
                                                        && coords.adapterPos()
                                                                < terminalAdapter.getCount())
                                                ? terminalAdapter.getItem(coords.adapterPos())
                                                : null;
                                if (host.onDoubleTapTerminalCell(tapped, coords)) {
                                    if (terminalListView != null) {
                                        int haptic =
                                                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                                                        ? HapticFeedbackConstants.CONFIRM
                                                        : HapticFeedbackConstants.KEYBOARD_TAP;
                                        terminalListView.performHapticFeedback(haptic);
                                    }
                                    return true;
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
        int listHeight = terminalListView.getHeight();
        int rawFrameHeight =
                listHeight > 0
                        ? listHeight
                        : ((viewportFrame != null && viewportFrame.getHeight() > 0)
                                ? viewportFrame.getHeight()
                                : 0);
        int effectiveFrameHeight =
                resolvePtyMeasurementFrameHeightPx(
                        rawFrameHeight,
                        currentExtraImeBottomPx,
                        imeCurrentlyVisible,
                        currentZeroSigwinchHeaderHeightPx(),
                        stableNonImeFrameHeightPx,
                        dp(24));
        if (effectiveFrameHeight > 0) {
            stableNonImeFrameHeightPx = effectiveFrameHeight;
        }
        int listHorizPad =
                terminalListView.getPaddingLeft() + terminalListView.getPaddingRight();
        int usableWidth =
                ViewportMetricsCalculator.computeUsableRowWidthPx(
                        frameWidth, listHorizPad, density);
        boolean altScreen = isActiveInAltScreen();
        if (terminalAdapter != null) {
            terminalAdapter.setAltScreenFixedRows(altScreen);
        }
        boolean imeOpen = imeCurrentlyVisible || currentExtraImeBottomPx > 0;
        int heightSource =
                (!imeOpen && listHeight > 0)
                        ? listHeight
                        : (effectiveFrameHeight > 0 ? effectiveFrameHeight : listHeight);
        int usableHeight =
                Math.max(
                        0,
                        heightSource
                                - terminalListView.getPaddingTop()
                                - terminalListView.getPaddingBottom());
        if (usableWidth <= 0 || usableHeight <= 0) {
            viewportMeasured = false;
            return false;
        }

        viewportMeasured = true;
        usableViewportWidthPx = usableWidth;
        basePhoneCols = ViewportMetricsCalculator.computeColsForFontSp(usableWidth, baseFontSp, dm);
        float exactPx = ViewportMetricsCalculator.resolveExactFontPx(baseFontSp, dm);
        float rowH = ViewportMetricsCalculator.computeFixedRowHeightPx(exactPx, density, altScreen);
        basePhoneRows = ViewportMetricsCalculator.computeRowsForFixedHeight(usableHeight, rowH);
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
                        || (scalePolicy != ScalePolicy.LOCK_AUTO_FIT
                                && (userInitiatedInput
                                        || !desktopFitModeEnabled
                                        || activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())));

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

    static boolean shouldDeferPassiveDesktopShrink(
            boolean userInitiated,
            boolean desktopShared,
            int serverCols,
            int serverRows,
            int phoneCols,
            int phoneRows) {
        return !userInitiated
                && desktopShared
                && ((serverCols > 0 && phoneCols < serverCols)
                        || (serverRows > 0 && phoneRows < serverRows));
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

        if (shouldDeferPassiveDesktopShrink(
                userInitiated,
                active.isDesktopSharedSession(),
                active.serverCols(),
                active.serverRows(),
                basePhoneCols,
                basePhoneRows)) {
            applyPassiveAutoFit(active);
            return false;
        }

        desktopFitModeEnabled = false;
        effectiveFontSp = baseFontSp;
        terminalAdapter.setFontSizeSp(baseFontSp);

        String sid = active.sessionId();
        boolean geomDiff =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows
                        || active.serverCols() != basePhoneCols
                        || active.serverRows() != basePhoneRows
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
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true, userInitiated);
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
        int srvRows =
                active != null
                        ? ViewportMetricsCalculator.clampRows(
                                active.serverRows() <= 0 ? 24 : active.serverRows())
                        : basePhoneRows;

        if (ultrawideSyncStrip != null) {
            lastUltrawideSrvCols = srvCols;
            lastUltrawideSrvRows = srvRows;
            boolean wasVisible = (ultrawideSyncStrip.getVisibility() == View.VISIBLE);
            boolean shouldShow =
                    viewportMeasured
                            && active != null
                            && active.isDesktopSharedSession()
                            && !active.isMobilePtySynced()
                            && !active.sessionId().equals(resizeArbitrator.mobileSizedSessionId())
                            && io.shafthq.chaosterm.core.AltScreenTouchScrollEngine
                                    .shouldOfferPtyGeometrySync(
                                            srvCols, srvRows, basePhoneCols, basePhoneRows);
            if (shouldShow) {
                String nextSyncText =
                        formatGeometrySyncLabelText(
                                srvCols, srvRows, basePhoneCols, partialReplayInlineActive);
                if (!Objects.equals(lastUltrawideSyncText, nextSyncText)) {
                    lastUltrawideSyncText = nextSyncText;
                    ultrawideSyncText.setText(nextSyncText);
                }
                setVisibilityIfChanged(
                        ultrawideFitToggleBtn, srvCols > basePhoneCols ? View.VISIBLE : View.GONE);
                String nextFitText =
                        (desktopFitModeEnabled && !userExplicitFontOverride)
                                ? ("Aa Readable " + formatSpBadge(baseFontSp) + "sp")
                                : "⇄ Fit Desktop";
                if (!Objects.equals(lastUltrawideFitText, nextFitText)) {
                    lastUltrawideFitText = nextFitText;
                    ultrawideFitToggleBtn.setText(nextFitText);
                }
                if (!Objects.equals(lastUltrawideSyncPtyText, "Sync PTY")) {
                    lastUltrawideSyncPtyText = "Sync PTY";
                    ultrawideSyncPtyBtn.setText(lastUltrawideSyncPtyText);
                }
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
        TerminalScrollController ctrl = activeScrollController();
        boolean readingHistory = !isActiveInAltScreen() && ctrl.mode() == Mode.USER_BROWSED_UP;
        boolean shouldPause =
                !pinchScalingInProgress
                        && !programmaticSmoothScrollActive
                        && (readingHistory
                                || activeListTouchDown
                                || currentListScrollState
                                        == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL
                                || (userTouchGestureArmedFling
                                        && currentListScrollState
                                                == AbsListView.OnScrollListener.SCROLL_STATE_FLING));
        terminalAdapter.setScrollPaused(shouldPause);
    }

    ViewportMetricsCalculator.TapCoordinates resolveTapCoordinates(MotionEvent e) {
        if (e == null || terminalListView == null || terminalAdapter == null) {
            return null;
        }
        int adapterPos =
                terminalListView.pointToPosition(Math.round(e.getX()), Math.round(e.getY()));
        if (adapterPos == AbsListView.INVALID_POSITION || adapterPos < 0) {
            return null;
        }
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (active == null) {
            return null;
        }
        DisplayMetrics dm = terminalListView.getResources().getDisplayMetrics();
        float cellAdvancePx =
                Math.max(
                        1f,
                        ViewportMetricsCalculator.maxMonospaceCellAdvancePx(
                                terminalAdapter.fontSizeSp(), dm));
        return ViewportMetricsCalculator.resolveTapCoordinates(
                adapterPos,
                terminalAdapter.getCount(),
                active.buffer().rows(),
                active.buffer().cols(),
                e.getX(),
                terminalListView.getPaddingLeft(),
                cellAdvancePx,
                dm != null ? dm.density : 1.0f);
    }

    static String formatGeometrySyncLabelText(
            int srvCols, int srvRows, int phoneCols, boolean inlinePartialReplay) {
        if (srvCols > phoneCols) {
            return formatUltrawideSyncLabelText(srvCols, inlinePartialReplay);
        }
        String base = "\uD83D\uDDA5 " + srvCols + "x" + srvRows + " PTY";
        return inlinePartialReplay ? (base + " \u00B7 \u26A1 Tail replay") : base;
    }

    static boolean shouldRouteTouchScrollToTerminal(
            boolean selectTextBypass,
            boolean running,
            boolean authenticated,
            boolean quietWatchMode,
            boolean inAltScreen,
            int mouseTrackingMode,
            boolean alternateScrollEnabled) {
        return !selectTextBypass
                && running
                && authenticated
                && !quietWatchMode
                && io.shafthq.chaosterm.core.AltScreenTouchScrollEngine
                        .shouldRouteTouchScrollToTerminal(
                                inAltScreen, mouseTrackingMode, alternateScrollEnabled);
    }

    private boolean isAltScreenScrollAllowed(TerminalSessionModel active) {
        if (active == null) {
            return false;
        }
        boolean localOrAuthed =
                LocalDeviceShellSession.isLocalSessionId(active.sessionId())
                        || (wsClient != null
                                && wsClient.isAuthenticated()
                                && !wsClient.isQuietWatchMode());
        boolean quiet = wsClient != null && wsClient.isQuietWatchMode()
                && !LocalDeviceShellSession.isLocalSessionId(active.sessionId());
        return shouldRouteTouchScrollToTerminal(
                selectTextBypass,
                active.running(),
                localOrAuthed,
                quiet,
                active.buffer().isInAltScreen(),
                active.buffer().mouseTrackingMode(),
                active.buffer().alternateScrollEnabled());
    }

    private void beginAltScreenTouchTracking(MotionEvent ev) {
        recycleAltVelocityTracker();
        String sid = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && sid != null) ? wsClient.getSession(sid) : null;
        if (!isAltScreenScrollAllowed(active)) {
            altScrollEngine.resetGesture();
            latchedAltTouchCoords = null;
            return;
        }
        int cols = Math.max(1, active.buffer().cols() > 0 ? active.buffer().cols() : basePhoneCols);
        int rows = Math.max(1, active.buffer().rows() > 0 ? active.buffer().rows() : basePhoneRows);
        ViewportMetricsCalculator.TapCoordinates raw = resolveTapCoordinates(ev);
        int candCol = (raw != null && raw.inLiveViewport()) ? raw.col1Based() : -1;
        int candRow = (raw != null && raw.inLiveViewport()) ? raw.screenRow1Based() : -1;
        altScrollEngine.beginGesture(ev.getY(), candCol, candRow, cols, rows);
        latchedAltTouchCoords =
                new ViewportMetricsCalculator.TapCoordinates(
                        raw != null ? raw.adapterPos() : 0,
                        altScrollEngine.latchedRow1Based(),
                        altScrollEngine.latchedCol1Based(),
                        true);
        altVelocityTracker = VelocityTracker.obtain();
        altVelocityTracker.addMovement(ev);
    }

    private void trackAltScreenTouchVelocity(MotionEvent ev) {
        if (altVelocityTracker != null && ev != null) {
            altVelocityTracker.addMovement(ev);
        }
    }

    private void recycleAltVelocityTracker() {
        if (altVelocityTracker != null) {
            try {
                altVelocityTracker.recycle();
            } catch (RuntimeException ignored) {
            }
            altVelocityTracker = null;
        }
    }

    void onLifecycleCleanup() {
        clearZeroSigwinchHeaderLatch();
        cancelAltScreenFling();
        recycleAltVelocityTracker();
        altScrollEngine.resetGesture();
        latchedAltTouchCoords = null;
        activeAltPointerId = MotionEvent.INVALID_POINTER_ID;
    }

    void cancelAltScreenFling() {
        altFlingGeneration++;
        altFlingFrameScheduled = false;
        if (altFlingScroller != null && !altFlingScroller.isFinished()) {
            altFlingScroller.abortAnimation();
        }
    }

    private float resolveActiveAltStepPx() {
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        float fontSp = terminalAdapter != null ? terminalAdapter.fontSizeSp() : effectiveFontSp;
        float exactPx = ViewportMetricsCalculator.resolveExactFontPx(fontSp, dm);
        float rowH = ViewportMetricsCalculator.computeFixedRowHeightPx(exactPx, dm.density, true);
        return io.shafthq.chaosterm.core.AltScreenTouchScrollEngine.computeStepPx(rowH);
    }

    private boolean emitSingleAltScreenScrollStep(
            TerminalSessionModel active,
            ViewportMetricsCalculator.TapCoordinates coords,
            boolean scrollUp) {
        if (!isAltScreenScrollAllowed(active)) {
            return false;
        }
        if (active.buffer().mouseTrackingMode() != 0) {
            return coords != null && host.onAltScreenMouseWheel(coords, scrollUp);
        }
        if (!active.buffer().alternateScrollEnabled()) {
            return false;
        }
        String wire =
                io.shafthq.chaosterm.core.AltScreenTouchScrollEngine
                        .encodeAlternateScrollFallback(
                                scrollUp, active.buffer().applicationCursorKeys());
        wsClient.sendInput(active.sessionId(), wire);
        return true;
    }

    private void maybeStartAltScreenFlingOnUp(MotionEvent ev) {
        VelocityTracker vt = altVelocityTracker;
        altVelocityTracker = null;
        boolean wasCommitted = altScrollEngine.isSlopCommitted();
        if (vt == null) {
            altScrollEngine.resetGesture();
            latchedAltTouchCoords = null;
            return;
        }
        float vy = 0f;
        try {
            if (ev != null) {
                vt.addMovement(ev);
            }
            ViewConfiguration vc = ViewConfiguration.get(activity);
            vt.computeCurrentVelocity(1000, vc.getScaledMaximumFlingVelocity());
            vy = vt.getYVelocity();
            if (!wasCommitted || Math.abs(vy) < vc.getScaledMinimumFlingVelocity()) {
                altScrollEngine.resetGesture();
                latchedAltTouchCoords = null;
                return;
            }
        } finally {
            try {
                vt.recycle();
            } catch (RuntimeException ignored) {
            }
        }
        if (altFlingScroller == null) {
            altFlingScroller = new OverScroller(activity);
        } else {
            altFlingScroller.abortAnimation();
        }
        lastAltFlingY = 0;
        altFlingScroller.fling(
                0, 0, 0, Math.round(vy), 0, 0, -200_000, 200_000);
        scheduleNextAltFlingFrame();
    }

    private void scheduleNextAltFlingFrame() {
        if (altFlingFrameScheduled) {
            return;
        }
        altFlingFrameScheduled = true;
        final long gen = altFlingGeneration;
        postOnNextPostLayoutFrame(() -> stepAltScreenFlingFrame(gen));
    }

    private void stepAltScreenFlingFrame(long gen) {
        if (gen != altFlingGeneration) {
            return;
        }
        altFlingFrameScheduled = false;
        if (activity.isFinishing()
                || activity.isDestroyed()
                || activeListTouchDown
                || pinchScalingInProgress
                || selectTextBypass
                || (wsClient != null && wsClient.isQuietWatchMode())
                || altFlingScroller == null
                || !altFlingScroller.computeScrollOffset()) {
            altScrollEngine.resetGesture();
            latchedAltTouchCoords = null;
            return;
        }
        String sid = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && sid != null) ? wsClient.getSession(sid) : null;
        if (!isAltScreenScrollAllowed(active)) {
            cancelAltScreenFling();
            altScrollEngine.resetGesture();
            latchedAltTouchCoords = null;
            return;
        }
        int currY = altFlingScroller.getCurrY();
        int dy = currY - lastAltFlingY;
        lastAltFlingY = currY;
        io.shafthq.chaosterm.core.AltScreenTouchScrollEngine.StepBatch batch =
                altScrollEngine.onFlingDelta(dy, resolveActiveAltStepPx());
        ViewportMetricsCalculator.TapCoordinates coords = latchedAltTouchCoords;
        int sent = 0;
        for (int i = 0; i < batch.ticks(); i++) {
            if (!emitSingleAltScreenScrollStep(active, coords, batch.scrollUp())) {
                cancelAltScreenFling();
                break;
            }
            sent++;
        }
        if (sent > 0) {
            altScreenWheelUpDepth =
                    batch.scrollUp()
                            ? Math.min(256, altScreenWheelUpDepth + sent)
                            : Math.max(0, altScreenWheelUpDepth - sent);
            lastActiveVerticalScrollUptimeMs = SystemClock.uptimeMillis();
            syncJumpPillUi();
        }
        if (!altFlingScroller.isFinished()) {
            scheduleNextAltFlingFrame();
        } else {
            altScrollEngine.resetGesture();
            latchedAltTouchCoords = null;
        }
    }

    private boolean dispatchAltScreenWheelIfNeeded(MotionEvent ev) {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (!isAltScreenScrollAllowed(active)) {
            if (altScrollEngine.isSlopCommitted() || latchedAltTouchCoords != null) {
                recycleAltVelocityTracker();
                altScrollEngine.resetGesture();
                latchedAltTouchCoords = null;
                activeAltPointerId = MotionEvent.INVALID_POINTER_ID;
                touchDownY = ev.getY();
            }
            return false;
        }
        if (latchedAltTouchCoords == null) {
            beginAltScreenTouchTracking(ev);
        }
        int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
        io.shafthq.chaosterm.core.AltScreenTouchScrollEngine.StepBatch batch =
                altScrollEngine.onTouchMove(ev.getY(), slop, resolveActiveAltStepPx());
        if (!batch.committed()) {
            return false;
        }
        if (batch.ticks() <= 0) {
            touchDownY = ev.getY();
            return true;
        }
        int sent = 0;
        for (int i = 0; i < batch.ticks(); i++) {
            if (!emitSingleAltScreenScrollStep(active, latchedAltTouchCoords, batch.scrollUp())) {
                break;
            }
            sent++;
        }
        if (sent > 0) {
            touchDownY = ev.getY();
            altScreenWheelUpDepth =
                    batch.scrollUp()
                            ? Math.min(256, altScreenWheelUpDepth + sent)
                            : Math.max(0, altScreenWheelUpDepth - sent);
            syncJumpPillUi();
            return true;
        }
        recycleAltVelocityTracker();
        altScrollEngine.resetGesture();
        latchedAltTouchCoords = null;
        activeAltPointerId = MotionEvent.INVALID_POINTER_ID;
        return false;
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
        onLifecycleCleanup();
        altScreenWheelUpDepth = 0;
        ScrollAction action = activeScrollController().onTabSelected(replayInFlight);
        if (action == ScrollAction.PIN_EXACT_BOTTOM) {
            pinActiveListToExactBottom(true);
            syncJumpPillUi();
        } else {
            applyScrollAction(action);
        }
    }

    void onUserPromptSubmitted() {
        cancelAltScreenFling();
        altScreenWheelUpDepth = 0;
        ScrollAction action = activeScrollController().onUserPromptSubmitted();
        if (action == ScrollAction.PIN_EXACT_BOTTOM && !isActiveInAltScreen()) {
            if (terminalAdapter != null) {
                terminalAdapter.setForceWasAtBottomOverride(false);
                terminalAdapter.setScrollPaused(false);
            }
            smoothScrollActiveListToBottom();
            syncJumpPillUi();
        } else {
            applyScrollAction(action);
        }
    }

    void onGlobalAutoFollowToggled(boolean autoFollowEnabled) {
        TerminalScrollController ctrl = activeScrollController();
        ctrl.onGlobalAutoFollowChanged(
                autoFollowEnabled, isListViewAtExactPixelBottom(terminalListView));
        if (terminalAdapter != null && ctrl.isFollowingTail() && !pinchScalingInProgress) {
            terminalAdapter.setForceWasAtBottomOverride(false);
            terminalAdapter.setScrollPaused(false);
        }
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
                TerminalScrollController.resolveAnchoredIndex(adapterLinesView, anchor);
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
        if (terminalListView.isInLayout()) {
            postOnNextPostLayoutFrame(
                    () -> {
                        if (terminalListView != null
                                && !terminalListView.isInLayout()
                                && terminalAdapter != null
                                && targetLineIndex < terminalAdapter.getCount()) {
                            terminalListView.setSelectionFromTop(targetLineIndex, centerOffset);
                            captureCurrentAnchorIfBrowsedUp(activeScrollController());
                            syncJumpPillUi();
                        }
                    });
            return;
        }
        terminalListView.setSelectionFromTop(targetLineIndex, centerOffset);
        captureCurrentAnchorIfBrowsedUp(ctrl);
        syncJumpPillUi();
    }

    void syncJumpPillUi() {
        if (jumpLatestButton == null) {
            return;
        }
        TerminalScrollController ctrl = activeScrollController();
        syncJumpPillUi(ctrl, ctrl.inAltScreen());
    }

    private void syncJumpPillUi(TerminalScrollController ctrl, boolean inAlt) {
        if (jumpLatestButton == null || ctrl == null) {
            return;
        }
        if (terminalListView != null) {
            if (terminalListView.isFastScrollEnabled()) {
                terminalListView.setFastScrollEnabled(false);
            }
        }
        // ADV2-UX-03 & Pillar 4.2: Hide immediately in alt-screen (unless wheel-up escape hatch is active) or FOLLOWING_TAIL.
        if (inAlt) {
            if (altScreenWheelUpDepth > 0) {
                setVisibilityIfChanged(jumpLatestButton, View.VISIBLE);
                if (!Objects.equals(lastJumpPillText, "↓ End")) {
                    lastJumpPillText = "↓ End";
                    jumpLatestButton.setText(lastJumpPillText);
                }
                String altDesc = formatJumpPillContentDescription(true, 0);
                if (!Objects.equals(lastJumpPillContentDesc, altDesc)) {
                    lastJumpPillContentDesc = altDesc;
                    jumpLatestButton.setContentDescription(altDesc);
                }
            } else {
                setVisibilityIfChanged(jumpLatestButton, View.GONE);
            }
            return;
        }
        altScreenWheelUpDepth = 0;
        if (ctrl.isFollowingTail()) {
            setVisibilityIfChanged(jumpLatestButton, View.GONE);
            return;
        }
        // Never mutate ctrl.mode() from USER_BROWSED_UP back to FOLLOWING_TAIL inside a passive UI
        // sync tick. Transient layout/reflow/clear frames can briefly report atBottom == true;
        // only deliberate user scroll gestures or tapping this pill may re-pin to live tail.
        boolean visible = ctrl.isJumpPillVisible();
        setVisibilityIfChanged(jumpLatestButton, visible ? View.VISIBLE : View.GONE);
        if (visible) {
            String pillText = ctrl.formatJumpPillText();
            if (!Objects.equals(lastJumpPillText, pillText)) {
                lastJumpPillText = pillText;
                jumpLatestButton.setText(pillText);
            }
            String desc = formatJumpPillContentDescription(false, ctrl.unreadLines());
            if (!Objects.equals(lastJumpPillContentDesc, desc)) {
                lastJumpPillContentDesc = desc;
                jumpLatestButton.setContentDescription(desc);
            }
        }
    }

    void pinActiveListToExactBottom() {
        pinActiveListToExactBottom(false);
    }

    void smoothScrollActiveListToBottom() {
        if (activity.isFinishing()
                || activity.isDestroyed()
                || terminalListView == null
                || terminalAdapter == null) {
            cancelProgrammaticSmoothScroll();
            return;
        }
        if (isActiveInAltScreen()) {
            pinActiveListToExactBottom();
            return;
        }
        if (terminalAdapter != null && !pinchScalingInProgress && activeScrollController().isFollowingTail()) {
            terminalAdapter.setForceWasAtBottomOverride(false);
            terminalAdapter.setScrollPaused(false);
        }
        this.smoothScrollContinuations = 0;
        scheduleSmoothTailFollowNextFrame();
    }

    private void scheduleSmoothTailFollowNextFrame() {
        if (smoothTailFollowFrameScheduled) {
            return;
        }
        smoothTailFollowFrameScheduled = true;
        postOnNextPostLayoutFrame(this::executeScheduledSmoothTailFollow);
    }

    private void executeScheduledSmoothTailFollow() {
        smoothTailFollowFrameScheduled = false;
        if (activity.isFinishing()
                || activity.isDestroyed()
                || terminalListView == null
                || terminalAdapter == null
                || activeListTouchDown
                || userTouchGestureArmedFling
                || pinchScalingInProgress) {
            return;
        }
        TerminalScrollController ctrl = activeScrollController();
        if (ctrl.isInteractionHold() || !ctrl.isFollowingTail()) {
            cancelProgrammaticSmoothScroll();
            syncJumpPillUi();
            return;
        }
        if (!terminalListView.isAttachedToWindow() || terminalListView.getHeight() <= 0) {
            pinActiveListToExactBottom();
            return;
        }
        if (terminalListView.isInLayout()) {
            if (isViewportAttachedSafe()) {
                scheduleSmoothTailFollowNextFrame();
            }
            return;
        }
        int count = terminalAdapter.getCount();
        if (count <= 0) {
            cancelProgrammaticSmoothScroll();
            syncJumpPillUi();
            return;
        }
        int cc = terminalListView.getChildCount();
        if (cc <= 0) {
            pinActiveListToExactBottom();
            return;
        }
        View firstChild = terminalListView.getChildAt(0);
        View lastChild = terminalListView.getChildAt(cc - 1);
        int viewportBottom =
                terminalListView.getHeight() - terminalListView.getListPaddingBottom();
        SmoothTailScrollPlan plan =
                computeSmoothTailScrollPlan(
                        count,
                        terminalListView.getFirstVisiblePosition(),
                        cc,
                        firstChild != null ? firstChild.getTop() : 0,
                        lastChild != null ? lastChild.getBottom() : 0,
                        viewportBottom,
                        dp(16),
                        dp(3));
        if (plan.alreadyAtBottom()) {
            cancelProgrammaticSmoothScroll();
            syncJumpPillUi();
            return;
        }
        if (plan.immediateExactSnap()) {
            cancelProgrammaticSmoothScroll();
            pinToExactBottom(terminalListView, count, false);
            syncJumpPillUi();
            return;
        }
        if (plan.prestageSelectionIndex() >= 0) {
            programmaticSmoothScrollActive = true;
            terminalListView.setSelectionFromTop(plan.prestageSelectionIndex(), 0);
            scheduleSmoothTailFollowNextFrame();
            syncJumpPillUi();
            return;
        }
        programmaticSmoothScrollActive = true;
        try {
            terminalListView.smoothScrollBy(plan.smoothDeltaPx(), plan.durationMs());
        } catch (RuntimeException ignored) {
            cancelProgrammaticSmoothScroll();
            pinToExactBottom(terminalListView, count, false);
        }
        syncJumpPillUi();
    }

    private void handleProgrammaticSmoothScrollSettled() {
        TerminalScrollController ctrl = activeScrollController();
        if (terminalListView == null
                || terminalAdapter == null
                || activeListTouchDown
                || userTouchGestureArmedFling
                || ctrl.isInteractionHold()
                || !ctrl.isFollowingTail()) {
            cancelProgrammaticSmoothScroll();
            syncJumpPillUi();
            return;
        }
        int count = terminalAdapter.getCount();
        if (count > 0 && !isListViewAtExactPixelBottom(terminalListView)) {
            if (smoothScrollContinuations < MAX_SMOOTH_SCROLL_CONTINUATIONS) {
                smoothScrollContinuations++;
                scheduleSmoothTailFollowNextFrame();
                return;
            }
            cancelProgrammaticSmoothScroll();
            if (!terminalListView.isInLayout()) {
                pinToExactBottom(terminalListView, count, false);
            }
            syncJumpPillUi();
            return;
        }
        cancelProgrammaticSmoothScroll();
        syncJumpPillUi();
    }

    void pinActiveListToExactBottom(boolean forceSelectionReset) {
        cancelProgrammaticSmoothScroll();
        userTouchGestureArmedFling = false;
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

        if (currentListScrollState != AbsListView.OnScrollListener.SCROLL_STATE_IDLE) {
            try {
                terminalListView.smoothScrollBy(0, 0);
            } catch (RuntimeException ignored) {
            }
            currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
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
            applyThemedScrollbarDrawables(pal);
        }
        if (ultrawideSyncStrip != null) {
            ultrawideSyncStrip.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.divider));
            ultrawideDimLabel.setTextColor(pal.textMuted);
            ultrawideFitToggleBtn.setTextColor(pal.accentCyan);
            ultrawideFitToggleBtn.setBackground(
                    new InsetDrawable(
                            TerminalUiKit.roundedSurface(
                                    pal.deepIonTint, dp(8), dp(1), pal.accentCyan),
                            0,
                            dp(10),
                            0,
                            dp(10)));
            ultrawideFitToggleBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
            ultrawideSyncPtyBtn.setTextColor(pal.textPrimary);
            ultrawideSyncPtyBtn.setBackground(
                    new InsetDrawable(
                            TerminalUiKit.roundedSurface(
                                    pal.bgCarbon, dp(8), dp(1), pal.accentBlue),
                            0,
                            dp(10),
                            0,
                            dp(10)));
            ultrawideSyncPtyBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
        }
        styleJumpPillBackground(pal);
        String activeSessionId = host.activeSessionId();
        updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
    }

    private void applyThemedScrollbarDrawables(ThemePalette pal) {
        if (terminalListView == null || pal == null) {
            return;
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            GradientDrawable thumb = new GradientDrawable();
            thumb.setShape(GradientDrawable.RECTANGLE);
            thumb.setColor(pal.scrollbarThumbArgb());
            thumb.setCornerRadius(dp(2));
            thumb.setSize(Math.max(2, dp(3)), Math.max(dp(24), 24));
            terminalListView.setVerticalScrollbarThumbDrawable(
                    new InsetDrawable(thumb, 0, dp(2), dp(2), dp(2)));
            terminalListView.setVerticalScrollbarTrackDrawable(new ColorDrawable(0x00000000));
        }
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
