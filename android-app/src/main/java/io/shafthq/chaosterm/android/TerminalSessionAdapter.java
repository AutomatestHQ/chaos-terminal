package io.shafthq.chaosterm.android;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.text.LineBreaker;
import android.text.Layout;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
import android.text.TextPaint;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.MetricAffectingSpan;
import android.text.style.StrikethroughSpan;
import android.text.style.UnderlineSpan;
import android.util.LruCache;
import android.util.TypedValue;
import android.view.Choreographer;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.ListView;
import android.widget.TextView;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.TerminalScrollController;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import java.lang.ref.WeakReference;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Virtualized 60 Hz {@link ListView} adapter rendering {@link StyledLine} snapshots into
 * zero-span plain {@link String} rows (default-styled BoringLayout fast path) or immutable
 * {@link SpannedString} rows ({@link TextView.BufferType#NORMAL}) with 16 / 256 / 24-bit TrueColor
 * ANSI spans, {@code SGR 2} {@code dim()} blending, command bubbles, visible DECTCEM
 * ({@code ?25h}/{@code ?25l}) Electric Cyan block cursor, and layout-safe dataset notifications.
 *
 * <p>RETRO-CARBON-15: Uses zero-copy {@link #submitLines(List)}, a zero-span plain-{@link String}
 * fast path in {@link #buildSpannable(StyledLine, ThemePalette)}, and a memory-weighted
 * {@link LruCache} preserved across tab switches, pinch-zoom, and geometry resizes (evicted only on
 * {@link #setThemePalette(ThemePalette)} and trimmed on {@code TRIM_MEMORY_UI_HIDDEN}).
 */
public final class TerminalSessionAdapter extends BaseAdapter {

    public static final float MIN_FONT_SP = 7.5f;
    public static final float MIN_BASE_FONT_SP = 7.5f;
    public static final float DEFAULT_FONT_SP = 13.0f;
    public static final float MAX_FONT_SP = 22.0f;

    public static final int CURSOR_BG_ARGB = 0xFFC4162A; // Caliber Cyber Garnet
    public static final int CURSOR_FG_ARGB = 0xFFFFFFFF; // Caliber Calm Canvas

    /** Memory-weighted cache cap (~512 Ki character units including span overhead). */
    private static final int MAX_SPAN_CACHE_WEIGHT_CHARS = 512 * 1024;

    private static final StyledLine EMPTY_STYLED_LINE =
            new StyledLine(0L, Collections.emptyList(), false, "");

    private static final class RowViewHolder {
        final TextView textView;
        int appliedTextColor = 0;
        float appliedFontPx = -1f;

        RowViewHolder(TextView textView) {
            this.textView = textView;
        }
    }

    private final Context context;
    private final Handler mainHandler;
    private final LruCache<StyledLine, CharSequence> spanCache =
            new LruCache<>(MAX_SPAN_CACHE_WEIGHT_CHARS) {
                @Override
                protected int sizeOf(StyledLine key, CharSequence value) {
                    if (value == null) {
                        return 1;
                    }
                    int chars = Math.max(1, value.length());
                    if (value instanceof Spanned spanned) {
                        Object[] spans = spanned.getSpans(0, chars, Object.class);
                        int spanOverhead = (spans != null) ? (spans.length * 32) : 0;
                        return chars + spanOverhead;
                    }
                    return chars;
                }
            };

    public record ScrollAnchor(
            String sessionId,
            int firstVisiblePos,
            long anchorLineNumber,
            int topOffsetPx,
            long oldMaxLineNumber,
            boolean wasAtBottom,
            TerminalScrollController.ScrollAnchor coreAnchor) {
        public ScrollAnchor(
                String sessionId,
                int firstVisiblePos,
                long anchorLineNumber,
                int topOffsetPx,
                long oldMaxLineNumber,
                boolean wasAtBottom) {
            this(sessionId, firstVisiblePos, anchorLineNumber, topOffsetPx, oldMaxLineNumber, wasAtBottom, null);
        }

        public ScrollAnchor(
                String sessionId, int firstVisiblePos, long anchorLineNumber, int topOffsetPx) {
            this(sessionId, firstVisiblePos, anchorLineNumber, topOffsetPx, -1L, false, null);
        }
    }

    static final class ScrollPauseCoordinator {
        private List<StyledLine> committedLines = Collections.emptyList();
        private String committedSessionId = null;
        private String pendingSessionId = null;
        private boolean pendingSessionIdAssigned = false;
        private boolean viewportFrozen = false;
        private boolean scrollPaused = false;
        private List<StyledLine> pendingPausedLines = null;
        private boolean hasPendingPausedLines = false;
        private boolean pendingPausedSmoothFollow = false;
        private boolean pendingPausedNotify = false;

        List<StyledLine> committedLines() {
            return this.committedLines;
        }

        String committedSessionId() {
            return this.committedSessionId;
        }

        String pendingSessionId() {
            return this.pendingSessionIdAssigned ? this.pendingSessionId : this.committedSessionId;
        }

        String currentSessionId() {
            return pendingSessionId();
        }

        boolean isViewportFrozen() {
            return this.viewportFrozen;
        }

        void setViewportFrozen(boolean frozen) {
            this.viewportFrozen = frozen;
        }

        boolean isScrollPaused() {
            return this.scrollPaused;
        }

        boolean hasPendingPausedUpdate() {
            return this.hasPendingPausedLines || this.pendingPausedNotify;
        }

        void markPendingPausedNotify() {
            this.pendingPausedNotify = true;
        }

        void forceCommitLines(List<StyledLine> next) {
            forceCommitLines(pendingSessionId(), next);
        }

        void forceCommitLines(String sessionId, List<StyledLine> next) {
            this.committedLines = (next != null) ? next : Collections.emptyList();
            this.committedSessionId = sessionId;
            if (!this.pendingSessionIdAssigned) {
                this.pendingSessionId = sessionId;
            }
        }

        void resetOnDetach() {
            this.scrollPaused = false;
            this.pendingPausedNotify = false;
            if (this.hasPendingPausedLines) {
                this.committedLines =
                        (this.pendingPausedLines != null)
                                ? this.pendingPausedLines
                                : Collections.emptyList();
                this.committedSessionId = pendingSessionId();
                this.pendingPausedLines = null;
                this.hasPendingPausedLines = false;
                this.pendingPausedSmoothFollow = false;
            }
        }

        record SubmitDisposition(
                boolean shouldCommitNow,
                boolean sessionChanged,
                List<StyledLine> snapshotToCommit,
                boolean smoothFollow) {}

        SubmitDisposition onSubmit(String sessionId, List<StyledLine> nextLines) {
            return onSubmit(sessionId, nextLines, false);
        }

        SubmitDisposition onSubmit(
                String sessionId, List<StyledLine> nextLines, boolean smoothFollow) {
            return onSubmitInternal(sessionId, nextLines, smoothFollow, false);
        }

        SubmitDisposition onSubmitBypassingReadingPause(
                String sessionId, List<StyledLine> nextLines, boolean smoothFollow) {
            return onSubmitInternal(sessionId, nextLines, smoothFollow, true);
        }

        private SubmitDisposition onSubmitInternal(
                String sessionId,
                List<StyledLine> nextLines,
                boolean smoothFollow,
                boolean bypassReadingPause) {
            boolean changedFromPending =
                    !this.pendingSessionIdAssigned || !Objects.equals(this.pendingSessionId, sessionId);
            boolean changedFromCommitted = !Objects.equals(this.committedSessionId, sessionId);
            boolean sessionChanged = changedFromPending || changedFromCommitted;
            this.pendingSessionId = sessionId;
            this.pendingSessionIdAssigned = true;
            if (!sessionChanged
                    && this.viewportFrozen
                    && !this.committedLines.isEmpty()
                    && nextLines != null
                    && !nextLines.isEmpty()) {
                return new SubmitDisposition(false, false, this.committedLines, false);
            }
            List<StyledLine> snapshot =
                    (nextLines == null || nextLines.isEmpty())
                            ? Collections.emptyList()
                            : nextLines;
            if (changedFromPending && this.scrollPaused) {
                this.scrollPaused = false;
                this.pendingPausedLines = null;
                this.hasPendingPausedLines = false;
                this.pendingPausedSmoothFollow = false;
                this.pendingPausedNotify = false;
            }
            if (this.scrollPaused) {
                if (bypassReadingPause) {
                    // Commit unfrozen replay / lazy-history expansion once while keeping
                    // scrollPaused armed so subsequent live spinner ticks stay deferred.
                    this.pendingPausedLines = null;
                    this.hasPendingPausedLines = false;
                    this.pendingPausedSmoothFollow = false;
                    this.pendingPausedNotify = false;
                    return new SubmitDisposition(true, sessionChanged, snapshot, false);
                }
                this.pendingPausedLines = snapshot;
                this.hasPendingPausedLines = true;
                this.pendingPausedSmoothFollow = !sessionChanged && smoothFollow;
                return new SubmitDisposition(false, false, snapshot, false);
            }
            return new SubmitDisposition(true, sessionChanged, snapshot, !sessionChanged && smoothFollow);
        }

        record UnpauseFlush(
                boolean flushLines,
                List<StyledLine> latestLines,
                boolean flushNotifyOnly,
                boolean smoothFollow) {
            UnpauseFlush(boolean flushLines, List<StyledLine> latestLines, boolean flushNotifyOnly) {
                this(flushLines, latestLines, flushNotifyOnly, false);
            }
        }

        UnpauseFlush setScrollPaused(boolean paused) {
            if (this.scrollPaused == paused) {
                return new UnpauseFlush(false, Collections.emptyList(), false, false);
            }
            this.scrollPaused = paused;
            if (!paused) {
                if (this.hasPendingPausedLines) {
                    List<StyledLine> latest = this.pendingPausedLines;
                    boolean smooth = this.pendingPausedSmoothFollow;
                    this.pendingPausedLines = null;
                    this.hasPendingPausedLines = false;
                    this.pendingPausedSmoothFollow = false;
                    this.pendingPausedNotify = false;
                    return new UnpauseFlush(true, latest, false, smooth);
                }
                if (this.pendingPausedNotify) {
                    this.pendingPausedNotify = false;
                    return new UnpauseFlush(false, Collections.emptyList(), true, false);
                }
            }
            return new UnpauseFlush(false, Collections.emptyList(), false, false);
        }
    }

    interface LayoutStateBridge {
        boolean isInLayout();

        boolean isAttachedToWindow();

        boolean postNextFrame(Runnable action);
    }

    /**
     * Pure-Java post-layout dataset commit coordinator used by {@link TerminalSessionAdapter}
     * (and directly testable against stubbed {@code android.jar} without {@code BaseAdapter.<init>}).
     */
    static final class DeferredLayoutCommitMachine {
        interface CommitHooks {
            ScrollAnchor capturePreCommitAnchor(
                    String committedSessionId, List<StyledLine> committedLines);

            void onDatasetCommitted(
                    ScrollAnchor capturedAnchor,
                    List<StyledLine> newCommittedLines,
                    boolean wasSessionSwitch,
                    boolean wasDeferred);

            default void onDatasetCommitted(
                    ScrollAnchor capturedAnchor,
                    List<StyledLine> newCommittedLines,
                    boolean wasSessionSwitch,
                    boolean wasDeferred,
                    boolean smoothBottomFollow) {
                onDatasetCommitted(capturedAnchor, newCommittedLines, wasSessionSwitch, wasDeferred);
            }
        }

        private final ScrollPauseCoordinator pauseCoordinator;
        private final LayoutStateBridge layoutBridge;
        private final CommitHooks commitHooks;

        private List<StyledLine> deferredLayoutLines = null;
        private String deferredLayoutSessionId = null;
        private boolean hasDeferredLayoutLines = false;
        private boolean deferredSessionChanged = false;
        private boolean deferredSmoothBottomFollow = false;
        private boolean pendingLayoutNotify = false;

        DeferredLayoutCommitMachine(
                ScrollPauseCoordinator pauseCoordinator,
                LayoutStateBridge layoutBridge,
                CommitHooks commitHooks) {
            this.pauseCoordinator = pauseCoordinator;
            this.layoutBridge = layoutBridge;
            this.commitHooks = commitHooks;
        }

        ScrollPauseCoordinator pauseCoordinator() {
            return pauseCoordinator;
        }

        int committedCount() {
            return pauseCoordinator.committedLines().size();
        }

        String committedSessionId() {
            return pauseCoordinator.committedSessionId();
        }

        boolean hasDeferredLayoutUpdatePending() {
            return hasDeferredLayoutLines || pendingLayoutNotify;
        }

        boolean isDeferredSessionChangedPending() {
            return deferredSessionChanged;
        }

        void resetOnDetach() {
            this.pendingLayoutNotify = false;
            this.pauseCoordinator.resetOnDetach();
            if (this.hasDeferredLayoutLines) {
                this.pauseCoordinator.forceCommitLines(
                        this.deferredLayoutSessionId, this.deferredLayoutLines);
                this.deferredLayoutLines = null;
                this.deferredLayoutSessionId = null;
                this.hasDeferredLayoutLines = false;
                this.deferredSessionChanged = false;
                this.deferredSmoothBottomFollow = false;
            }
        }

        boolean submitLines(String sessionId, List<StyledLine> nextLines) {
            return submitLines(sessionId, nextLines, false);
        }

        boolean submitLines(
                String sessionId, List<StyledLine> nextLines, boolean smoothBottomFollow) {
            ScrollPauseCoordinator.SubmitDisposition disp =
                    this.pauseCoordinator.onSubmit(sessionId, nextLines, smoothBottomFollow);
            if (disp.shouldCommitNow()) {
                commitOrDeferSnapshot(
                        sessionId,
                        disp.snapshotToCommit(),
                        disp.sessionChanged(),
                        disp.smoothFollow());
                return true;
            }
            return false;
        }

        boolean submitLinesBypassingReadingPause(
                String sessionId, List<StyledLine> nextLines, boolean smoothBottomFollow) {
            ScrollPauseCoordinator.SubmitDisposition disp =
                    this.pauseCoordinator.onSubmitBypassingReadingPause(
                            sessionId, nextLines, smoothBottomFollow);
            if (disp.shouldCommitNow()) {
                commitOrDeferSnapshot(
                        sessionId,
                        disp.snapshotToCommit(),
                        disp.sessionChanged(),
                        disp.smoothFollow());
                return true;
            }
            return false;
        }

        void setScrollPaused(boolean paused) {
            ScrollPauseCoordinator.UnpauseFlush flush = this.pauseCoordinator.setScrollPaused(paused);
            if (flush.flushLines()) {
                String targetSessionId = this.pauseCoordinator.pendingSessionId();
                boolean changedFromCommitted =
                        !Objects.equals(this.pauseCoordinator.committedSessionId(), targetSessionId);
                commitOrDeferSnapshot(
                        targetSessionId,
                        flush.latestLines(),
                        changedFromCommitted,
                        !changedFromCommitted && flush.smoothFollow());
            } else if (flush.flushNotifyOnly()) {
                requestSafeNotify();
            }
        }

        void commitOrDeferSnapshot(
                String sessionId, List<StyledLine> snapshot, boolean sessionChanged) {
            commitOrDeferSnapshot(sessionId, snapshot, sessionChanged, false);
        }

        void commitOrDeferSnapshot(
                String sessionId,
                List<StyledLine> snapshot,
                boolean sessionChanged,
                boolean smoothBottomFollow) {
            boolean effectiveSessionChanged =
                    sessionChanged
                            || !Objects.equals(this.pauseCoordinator.committedSessionId(), sessionId);
            if (this.layoutBridge.isInLayout()) {
                this.deferredLayoutLines = snapshot;
                this.deferredLayoutSessionId = sessionId;
                this.hasDeferredLayoutLines = true;
                this.deferredSessionChanged |= effectiveSessionChanged;
                this.deferredSmoothBottomFollow =
                        !this.deferredSessionChanged && smoothBottomFollow;
                requestSafeNotify();
                return;
            }
            ScrollAnchor anchor =
                    (!effectiveSessionChanged)
                            ? this.commitHooks.capturePreCommitAnchor(
                                    this.pauseCoordinator.committedSessionId(),
                                    this.pauseCoordinator.committedLines())
                            : null;
            this.deferredLayoutLines = null;
            this.deferredLayoutSessionId = null;
            this.hasDeferredLayoutLines = false;
            this.deferredSessionChanged = false;
            this.deferredSmoothBottomFollow = false;
            this.pauseCoordinator.forceCommitLines(sessionId, snapshot);
            this.commitHooks.onDatasetCommitted(
                    anchor,
                    this.pauseCoordinator.committedLines(),
                    effectiveSessionChanged,
                    false,
                    !effectiveSessionChanged && smoothBottomFollow);
        }

        void requestSafeNotify() {
            if (this.pauseCoordinator.isScrollPaused()) {
                this.pauseCoordinator.markPendingPausedNotify();
                return;
            }
            // P0-AND-01: NEVER mutate committedLines / notifyDataSetChanged / setSelectionFromTop
            // while ListView.isInLayout() is true. Reschedule to next post-layout frame until
            // !isInLayout(), stopping cleanly if detached from window.
            if (this.layoutBridge.isInLayout()) {
                if (!this.layoutBridge.isAttachedToWindow()) {
                    this.pendingLayoutNotify = false;
                    return;
                }
                if (!this.pendingLayoutNotify) {
                    this.pendingLayoutNotify = true;
                    Runnable deferredFlush =
                            () -> {
                                this.pendingLayoutNotify = false;
                                if (this.pauseCoordinator.isScrollPaused()) {
                                    this.pauseCoordinator.markPendingPausedNotify();
                                    return;
                                }
                                if (this.layoutBridge.isInLayout()) {
                                    if (this.layoutBridge.isAttachedToWindow()) {
                                        requestSafeNotify();
                                    }
                                    return;
                                }
                                flushDeferredCommitNow(true);
                            };
                    if (!this.layoutBridge.postNextFrame(deferredFlush)) {
                        this.pendingLayoutNotify = false;
                    }
                }
                return;
            }
            flushDeferredCommitNow(false);
        }

        private void flushDeferredCommitNow(boolean fromDeferredCallback) {
            boolean hadDeferred = this.hasDeferredLayoutLines;
            boolean effectiveSessionChanged = false;
            boolean smoothFollow = false;
            ScrollAnchor anchor = null;
            if (hadDeferred) {
                effectiveSessionChanged =
                        this.deferredSessionChanged
                                || !Objects.equals(
                                        this.pauseCoordinator.committedSessionId(),
                                        this.deferredLayoutSessionId);
                smoothFollow = !effectiveSessionChanged && this.deferredSmoothBottomFollow;
                if (!effectiveSessionChanged) {
                    anchor =
                            this.commitHooks.capturePreCommitAnchor(
                                    this.pauseCoordinator.committedSessionId(),
                                    this.pauseCoordinator.committedLines());
                }
                this.pauseCoordinator.forceCommitLines(
                        this.deferredLayoutSessionId, this.deferredLayoutLines);
                this.deferredLayoutLines = null;
                this.deferredLayoutSessionId = null;
                this.hasDeferredLayoutLines = false;
                this.deferredSessionChanged = false;
                this.deferredSmoothBottomFollow = false;
            }
            this.commitHooks.onDatasetCommitted(
                    anchor,
                    this.pauseCoordinator.committedLines(),
                    effectiveSessionChanged,
                    fromDeferredCallback && hadDeferred,
                    smoothFollow);
        }
    }

    private final ScrollPauseCoordinator pauseCoordinator = new ScrollPauseCoordinator();
    private WeakReference<ListView> attachedListViewRef = null;
    private final DeferredLayoutCommitMachine commitMachine;
    private java.util.function.Consumer<Boolean> postDeferredCommitConsumer = null;
    private Runnable postFullRebuildBottomKeepCallback = null;
    private boolean forceWasAtBottomOverride = false;
    private float fontSizeSp = DEFAULT_FONT_SP;
    private boolean altScreenFixedRows;
    private ThemePalette themePalette = ThemePalette.DARK;

    public TerminalSessionAdapter(Context context) {
        this.context = context;
        Handler resolvedHandler = null;
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                resolvedHandler = new Handler(mainLooper);
            }
        } catch (RuntimeException ignored) {
            // Pure-JVM unit test fallback against stubbed android.jar
        }
        this.mainHandler = resolvedHandler;
        this.commitMachine =
                new DeferredLayoutCommitMachine(
                        this.pauseCoordinator,
                        new LayoutStateBridge() {
                            @Override
                            public boolean isInLayout() {
                                ListView lv =
                                        (attachedListViewRef != null)
                                                ? attachedListViewRef.get()
                                                : null;
                                return lv != null && lv.isInLayout();
                            }

                            @Override
                            public boolean isAttachedToWindow() {
                                ListView lv =
                                        (attachedListViewRef != null)
                                                ? attachedListViewRef.get()
                                                : null;
                                return isTargetAttachedToWindow(lv);
                            }

                            @Override
                            public boolean postNextFrame(Runnable action) {
                                ListView lv =
                                        (attachedListViewRef != null)
                                                ? attachedListViewRef.get()
                                                : null;
                                return postToNextPostLayoutFrame(lv, action);
                            }
                        },
                        new DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public ScrollAnchor capturePreCommitAnchor(
                                    String committedSessionId, List<StyledLine> committedLines) {
                                ListView lv =
                                        (attachedListViewRef != null)
                                                ? attachedListViewRef.get()
                                                : null;
                                return captureScrollAnchor(
                                        lv,
                                        committedSessionId,
                                        committedLines,
                                        forceWasAtBottomOverride);
                            }

                            @Override
                            public void onDatasetCommitted(
                                    ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred) {
                                onDatasetCommitted(
                                        capturedAnchor,
                                        newCommittedLines,
                                        wasSessionSwitch,
                                        wasDeferred,
                                        false);
                            }

                            @Override
                            public void onDatasetCommitted(
                                    ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred,
                                    boolean smoothBottomFollow) {
                                TerminalSessionAdapter.super.notifyDataSetChanged();
                                if (!wasSessionSwitch) {
                                    ListView lv =
                                            (attachedListViewRef != null)
                                                    ? attachedListViewRef.get()
                                                    : null;
                                    restoreScrollAnchorIfShifted(
                                            lv,
                                            capturedAnchor,
                                            newCommittedLines,
                                            smoothBottomFollow);
                                }
                                if (wasDeferred && postDeferredCommitConsumer != null) {
                                    postDeferredCommitConsumer.accept(smoothBottomFollow);
                                }
                            }
                        });
    }

    public void setPostDeferredCommitCallback(Runnable callback) {
        this.postDeferredCommitConsumer = (callback != null) ? (smooth -> callback.run()) : null;
    }

    public void setPostDeferredCommitConsumer(java.util.function.Consumer<Boolean> consumer) {
        this.postDeferredCommitConsumer = consumer;
    }

    public void setPostFullRebuildBottomKeepCallback(Runnable callback) {
        this.postFullRebuildBottomKeepCallback = callback;
    }

    public void setForceWasAtBottomOverride(boolean forceAtBottom) {
        this.forceWasAtBottomOverride = forceAtBottom;
    }

    public void attachListView(ListView listView) {
        this.attachedListViewRef = (listView != null) ? new WeakReference<>(listView) : null;
        if (listView == null) {
            this.commitMachine.resetOnDetach();
        }
    }

    /**
     * RETRO-CARBON-15: Zero-copy assignment of immutable {@link StyledLine} snapshot views
     * (paired with {@code AnsiTerminalBuffer.BlockSnapshotList}) eliminating 20,000-element
     * {@code ArrayList} allocations on 60 Hz output frames.
     */
    public void setViewportFrozen(boolean frozen) {
        this.pauseCoordinator.setViewportFrozen(frozen);
    }

    public boolean isViewportFrozen() {
        return this.pauseCoordinator.isViewportFrozen();
    }

    public boolean isScrollPaused() {
        return this.pauseCoordinator.isScrollPaused();
    }

    public boolean hasPendingPausedUpdate() {
        return this.pauseCoordinator.hasPendingPausedUpdate();
    }

    public void setScrollPaused(boolean paused) {
        this.commitMachine.setScrollPaused(paused);
    }

    public boolean submitLines(List<StyledLine> nextLines) {
        return submitLines(this.pauseCoordinator.currentSessionId(), nextLines);
    }

    public boolean submitLines(String sessionId, List<StyledLine> nextLines) {
        return this.commitMachine.submitLines(sessionId, nextLines, false);
    }

    public boolean submitLines(
            String sessionId, List<StyledLine> nextLines, boolean smoothBottomFollow) {
        return this.commitMachine.submitLines(sessionId, nextLines, smoothBottomFollow);
    }

    public boolean submitLinesBypassingReadingPause(
            String sessionId, List<StyledLine> nextLines, boolean smoothBottomFollow) {
        return this.commitMachine.submitLinesBypassingReadingPause(
                sessionId, nextLines, smoothBottomFollow);
    }

    private static boolean isTargetAttachedToWindow(ListView attachedListView) {
        if (attachedListView == null) {
            return false;
        }
        try {
            return attachedListView.isAttachedToWindow();
        } catch (RuntimeException ignored) {
            return true;
        }
    }

    private boolean postToNextPostLayoutFrame(ListView attachedListView, Runnable action) {
        try {
            Choreographer choreographer = Choreographer.getInstance();
            if (choreographer != null) {
                choreographer.postFrameCallback(frameTimeNanos -> action.run());
                return true;
            }
        } catch (RuntimeException ignored) {
            // Pure-JVM stubbed android.jar fallback
        }
        if (attachedListView != null) {
            try {
                if (attachedListView.post(action)) {
                    return true;
                }
            } catch (RuntimeException ignored) {
            }
        }
        if (mainHandler != null) {
            try {
                return mainHandler.post(action);
            } catch (RuntimeException ignored) {
            }
        }
        return false;
    }

    static long findMaxLineNumber(List<StyledLine> lines) {
        if (lines == null || lines.isEmpty()) {
            return -1L;
        }
        for (int i = lines.size() - 1; i >= 0; i--) {
            StyledLine sl = lines.get(i);
            if (sl != null && sl.lineNumber() >= 0L) {
                return sl.lineNumber();
            }
        }
        return -1L;
    }

    static boolean isFullTranscriptLineNumberReplacement(
            List<StyledLine> nextLines, long anchorLineNumber, long oldMaxLineNumber) {
        if (nextLines == null || nextLines.isEmpty() || anchorLineNumber < 0L) {
            return false;
        }
        long headLineNum = -1L;
        for (int i = 0, n = nextLines.size(); i < n; i++) {
            StyledLine sl = nextLines.get(i);
            if (sl != null && sl.lineNumber() >= 0L) {
                headLineNum = sl.lineNumber();
                break;
            }
        }
        long tailLineNum = findMaxLineNumber(nextLines);
        if (headLineNum < 0L) {
            return false;
        }
        if (oldMaxLineNumber >= 0L && headLineNum > oldMaxLineNumber) {
            return true;
        }
        return tailLineNum >= 0L && tailLineNum < anchorLineNumber;
    }

    static ScrollAnchor captureScrollAnchor(
            ListView lv, String sessionId, List<StyledLine> oldLines) {
        return captureScrollAnchor(lv, sessionId, oldLines, false);
    }

    static ScrollAnchor captureScrollAnchor(
            ListView lv,
            String sessionId,
            List<StyledLine> oldLines,
            boolean forceWasAtBottom) {
        if (lv == null || oldLines == null || oldLines.isEmpty() || lv.getChildCount() <= 0) {
            return null;
        }
        int firstPos = lv.getFirstVisiblePosition();
        if (firstPos < 0 || firstPos >= oldLines.size()) {
            return null;
        }
        View firstChild = lv.getChildAt(0);
        if (firstChild == null) {
            return null;
        }
        int topPx = firstChild.getTop() - lv.getListPaddingTop();
        TerminalScrollController.ScrollAnchor coreAnchor =
                TerminalScrollController.captureAnchor(oldLines, firstPos, topPx);
        long lineNum = (coreAnchor != null) ? coreAnchor.anchorLineId() : -1L;
        long oldMaxLineNum = (coreAnchor != null) ? coreAnchor.oldMaxLineId() : -1L;
        int childCount = lv.getChildCount();
        int lastVis = lv.getLastVisiblePosition();
        boolean wasAtBottom = forceWasAtBottom;
        if (!wasAtBottom && childCount > 0 && lastVis >= oldLines.size() - 1) {
            View lastChild = lv.getChildAt(childCount - 1);
            int bottomEdge = lv.getHeight() - lv.getListPaddingBottom();
            wasAtBottom = (lastChild != null) && (lastChild.getBottom() <= bottomEdge + 2);
        }
        return new ScrollAnchor(sessionId, firstPos, lineNum, topPx, oldMaxLineNum, wasAtBottom, coreAnchor);
    }

    public static int resolveAnchoredPosition(
            List<StyledLine> nextLines, int oldFirstPos, long anchorLineNumber) {
        return resolveAnchoredPosition(nextLines, oldFirstPos, anchorLineNumber, -1L, false);
    }

    public static int resolveAnchoredPosition(
            List<StyledLine> nextLines,
            int oldFirstPos,
            long anchorLineNumber,
            long oldMaxLineNumber,
            boolean wasAtBottom) {
        if (nextLines == null || nextLines.isEmpty()) {
            return 0;
        }
        if (wasAtBottom && isFullTranscriptLineNumberReplacement(nextLines, anchorLineNumber, oldMaxLineNumber)) {
            return nextLines.size() - 1;
        }
        TerminalScrollController.ScrollAnchor synth =
                new TerminalScrollController.ScrollAnchor(
                        oldFirstPos, 0, anchorLineNumber, oldMaxLineNumber, 0L, 0L, 0L);
        return TerminalScrollController.resolveAnchoredIndex(nextLines, synth);
    }

    private void restoreScrollAnchorIfShifted(
            ListView lv,
            ScrollAnchor anchor,
            List<StyledLine> nextLines,
            boolean smoothBottomFollow) {
        if (lv == null || anchor == null || nextLines == null || nextLines.isEmpty()) {
            return;
        }
        if (smoothBottomFollow) {
            // Preserve exact pre-scroll visible line across 20k ring-buffer top eviction without
            // teleporting to count - 1 before ViewportScrollAndZoomController smooth-scrolls down.
            int newFirstPos =
                    (anchor.coreAnchor() != null)
                            ? TerminalScrollController.resolveAnchoredIndex(
                                    nextLines, anchor.coreAnchor())
                            : resolveAnchoredPosition(
                                    nextLines,
                                    anchor.firstVisiblePos(),
                                    anchor.anchorLineNumber(),
                                    anchor.oldMaxLineNumber(),
                                    false);
            if (newFirstPos != anchor.firstVisiblePos()) {
                lv.setSelectionFromTop(newFirstPos, anchor.topOffsetPx());
            }
            return;
        }
        if (this.forceWasAtBottomOverride || anchor.wasAtBottom()) {
            ViewportScrollAndZoomController.pinToExactBottom(lv, nextLines.size());
            if (this.postFullRebuildBottomKeepCallback != null) {
                this.postFullRebuildBottomKeepCallback.run();
            }
            return;
        }
        boolean fullReplaced =
                isFullTranscriptLineNumberReplacement(
                        nextLines, anchor.anchorLineNumber(), anchor.oldMaxLineNumber());
        int newFirstPos =
                (anchor.coreAnchor() != null)
                        ? TerminalScrollController.resolveAnchoredIndex(nextLines, anchor.coreAnchor())
                        : resolveAnchoredPosition(
                                nextLines,
                                anchor.firstVisiblePos(),
                                anchor.anchorLineNumber(),
                                anchor.oldMaxLineNumber(),
                                false);
        int maxIdx = nextLines.size() - 1;
        int clampedPos = Math.max(0, Math.min(newFirstPos, maxIdx));
        if (fullReplaced || clampedPos != anchor.firstVisiblePos()) {
            lv.setSelectionFromTop(clampedPos, anchor.topOffsetPx());
        }
    }

    public void clearCache() {
        spanCache.evictAll();
    }

    /** Trims rendered span cache to 25% capacity when UI moves to background. */
    public void trimMemory() {
        spanCache.trimToSize(MAX_SPAN_CACHE_WEIGHT_CHARS / 4);
    }

    public void invalidateAllSpans() {
        spanCache.evictAll();
        safeNotifyDataSetChanged();
    }

    public void setThemePalette(ThemePalette palette) {
        ThemePalette next = (palette != null) ? palette : ThemePalette.DARK;
        if (this.themePalette == next) {
            return;
        }
        this.themePalette = next;
        spanCache.evictAll();
        safeNotifyDataSetChanged();
    }

    public float fontSizeSp() {
        return fontSizeSp;
    }

    public void setAltScreenFixedRows(boolean fixed) {
        if (this.altScreenFixedRows == fixed) {
            return;
        }
        this.altScreenFixedRows = fixed;
        safeNotifyDataSetChanged();
    }

    public boolean altScreenFixedRows() {
        return altScreenFixedRows;
    }

    public boolean setFontSizeSp(float requestedSp) {
        if (Float.isNaN(requestedSp) || Float.isInfinite(requestedSp)) {
            return false;
        }
        float clamped = Math.max(MIN_FONT_SP, Math.min(MAX_FONT_SP, requestedSp));
        if (Math.round(Math.abs(clamped - this.fontSizeSp) * 10_000f) < 100) {
            return false;
        }
        this.fontSizeSp = clamped;
        if (this.pauseCoordinator.isScrollPaused()) {
            requestVisualRepaintKeepingPausedSnapshot();
        } else {
            safeNotifyDataSetChanged();
        }
        return true;
    }

    private void requestVisualRepaintKeepingPausedSnapshot() {
        WeakReference<ListView> ref = this.attachedListViewRef;
        ListView lv = (ref != null) ? ref.get() : null;
        if (lv == null) {
            return;
        }
        if (lv.isInLayout()) {
            if (isTargetAttachedToWindow(lv)) {
                postToNextPostLayoutFrame(
                        lv,
                        () -> {
                            WeakReference<ListView> curRef = this.attachedListViewRef;
                            ListView cur = (curRef != null) ? curRef.get() : null;
                            if (cur != null && isTargetAttachedToWindow(cur) && !cur.isInLayout()) {
                                super.notifyDataSetChanged();
                            }
                        });
            }
            return;
        }
        super.notifyDataSetChanged();
    }

    @Override
    public void notifyDataSetChanged() {
        safeNotifyDataSetChanged();
    }

    private void safeNotifyDataSetChanged() {
        this.commitMachine.requestSafeNotify();
    }

    /**
     * Returns the session ID currently backing the adapter's committed rows, or {@code null}
     * if unbound.
     */
    public String committedSessionId() {
        return this.pauseCoordinator.committedSessionId();
    }

    /**
     * Returns a defensive snapshot copy of the exact {@link StyledLine} rows currently rendered
     * by this adapter, preserving frozen reading coordinates while scroll-pause is active.
     */
    public List<StyledLine> snapshotCommittedLines() {
        return new java.util.ArrayList<>(this.pauseCoordinator.committedLines());
    }

    @Override
    public int getCount() {
        return this.pauseCoordinator.committedLines().size();
    }

    @Override
    public StyledLine getItem(int position) {
        List<StyledLine> snapshot = this.pauseCoordinator.committedLines();
        if (position < 0 || position >= snapshot.size()) {
            return EMPTY_STYLED_LINE;
        }
        StyledLine item = snapshot.get(position);
        return (item != null) ? item : EMPTY_STYLED_LINE;
    }

    @Override
    public long getItemId(int position) {
        List<StyledLine> snapshot = this.pauseCoordinator.committedLines();
        if (position < 0 || position >= snapshot.size()) {
            return -1L;
        }
        StyledLine item = snapshot.get(position);
        return (item != null) ? item.lineNumber() : -1L;
    }

    @Override
    public boolean hasStableIds() {
        return false;
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        RowViewHolder holder;
        TextView row;
        if (convertView instanceof TextView existingRow) {
            row = existingRow;
            Object tag = row.getTag();
            if (tag instanceof RowViewHolder existingHolder) {
                holder = existingHolder;
            } else {
                holder = new RowViewHolder(row);
                row.setTag(holder);
            }
        } else {
            row = new TextView(context);
            float density = context.getResources().getDisplayMetrics().density;
            int hPad = Math.round(ViewportMetricsCalculator.ROW_HORIZ_PAD_DP * density);
            int vPad = altScreenFixedRows ? 0 : Math.round(1.5f * density);
            row.setLayoutParams(
                    new AbsListView.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));
            row.setPadding(hPad, vPad, hPad, vPad);
            row.setTypeface(Typeface.MONOSPACE);
            row.setIncludeFontPadding(false);
            row.setHorizontallyScrolling(false);
            row.setBreakStrategy(LineBreaker.BREAK_STRATEGY_SIMPLE);
            row.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
            holder = new RowViewHolder(row);
            row.setTag(holder);
        }

        int targetFg = themePalette.terminalFg;
        if (holder.appliedTextColor != targetFg) {
            row.setTextColor(targetFg);
            holder.appliedTextColor = targetFg;
        }
        float exactFontPx =
                ViewportMetricsCalculator.resolveExactFontPx(
                        fontSizeSp, context.getResources().getDisplayMetrics());
        if (Float.compare(holder.appliedFontPx, exactFontPx) != 0) {
            row.setTextSize(TypedValue.COMPLEX_UNIT_PX, exactFontPx);
            holder.appliedFontPx = exactFontPx;
        }
        float density = context.getResources().getDisplayMetrics().density;
        int hPad = Math.round(ViewportMetricsCalculator.ROW_HORIZ_PAD_DP * density);
        int vPad = altScreenFixedRows ? 0 : Math.round(1.5f * density);
        row.setPadding(hPad, vPad, hPad, vPad);
        row.setSingleLine(altScreenFixedRows);
        row.setMaxLines(altScreenFixedRows ? 1 : Integer.MAX_VALUE);
        ViewGroup.LayoutParams lp = row.getLayoutParams();
        int wantH =
                altScreenFixedRows
                        ? Math.round(
                                ViewportMetricsCalculator.computeFixedRowHeightPx(
                                        exactFontPx, density, true))
                        : ViewGroup.LayoutParams.WRAP_CONTENT;
        if (lp == null) {
            row.setLayoutParams(
                    new AbsListView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, wantH));
        } else if (lp.height != wantH) {
            lp.height = wantH;
            row.setLayoutParams(lp);
        }

        List<StyledLine> snapshot = this.pauseCoordinator.committedLines();
        if (position < 0 || position >= snapshot.size()) {
            row.setText("", TextView.BufferType.NORMAL);
            return row;
        }
        StyledLine styledLine = snapshot.get(position);
        if (styledLine == null) {
            row.setText("", TextView.BufferType.NORMAL);
            return row;
        }
        CharSequence rendered = spanCache.get(styledLine);
        if (rendered == null) {
            rendered = buildSpannable(styledLine, themePalette, composerCaretActive);
            spanCache.put(styledLine, rendered);
        }
        row.setText(rendered, TextView.BufferType.NORMAL);
        return row;
    }

    /**
     * Blends RGB ~55% toward the active cell background color for {@code SGR 2} ({@code dim()}).
     */
    public static int applyDimColor(int fgArgb, int bgArgb) {
        int effBg = ((bgArgb >>> 24) == 0) ? AnsiTerminalBuffer.DEFAULT_BG_ARGB : bgArgb;
        int fgR = (fgArgb >>> 16) & 0xFF;
        int fgG = (fgArgb >>> 8) & 0xFF;
        int fgB = fgArgb & 0xFF;
        int bgR = (effBg >>> 16) & 0xFF;
        int bgG = (effBg >>> 8) & 0xFF;
        int bgB = effBg & 0xFF;
        int r = Math.round(fgR * 0.45f + bgR * 0.55f);
        int g = Math.round(fgG * 0.45f + bgG * 0.55f);
        int b = Math.round(fgB * 0.45f + bgB * 0.55f);
        return 0xFF000000 | (Math.min(255, r) << 16) | (Math.min(255, g) << 8) | Math.min(255, b);
    }

    static final int COMPOSER_ACTIVE_CURSOR_ALPHA = 0x61; // ~38% alpha

    private boolean composerCaretActive = false;

    public void setComposerCaretActive(boolean active) {
        if (this.composerCaretActive == active) {
            return;
        }
        this.composerCaretActive = active;
        this.spanCache.evictAll();
        safeNotifyDataSetChanged();
    }

    public boolean isComposerCaretActive() {
        return this.composerCaretActive;
    }

    static int resolveCursorBgColor(int solidCursorBg, boolean composerCaretActive) {
        if (!composerCaretActive) {
            return solidCursorBg;
        }
        return (solidCursorBg & 0x00FFFFFF) | (COMPOSER_ACTIVE_CURSOR_ALPHA << 24);
    }

    public static CharSequence buildSpannable(StyledLine line) {
        return buildSpannable(line, ThemePalette.DARK, false);
    }

    public static CharSequence buildSpannable(StyledLine line, ThemePalette palette) {
        return buildSpannable(line, palette, false);
    }

    public static CharSequence buildSpannable(
            StyledLine line, ThemePalette palette, boolean composerCaretActive) {
        ThemePalette p = (palette != null) ? palette : ThemePalette.DARK;
        if (line == null) {
            return "";
        }
        if (line.isCommandBubble()) {
            return buildCommandBubbleSpannable(line, p);
        }
        List<StyledSpan> spans = line.spans();
        int cursorCol = line.cursorCol();
        if (spans.isEmpty() && cursorCol < 0) {
            return "";
        }
        // RETRO-CARBON-15: Zero-span plain-String fast path for single-span unstyled rows
        // (activates Android BoringLayout with zero SpannableStringBuilder/Span allocations).
        if (cursorCol < 0 && spans.size() == 1) {
            StyledSpan single = spans.get(0);
            if (single == null || single.text() == null || single.text().isEmpty()) {
                return "";
            }
            if (!single.bold()
                    && !single.italic()
                    && !single.underline()
                    && !single.strikethrough()
                    && !single.dim()) {
                int rawBg = single.bgArgb();
                int mappedBg = p.mapTerminalBg(rawBg);
                if ((mappedBg >>> 24) == 0
                        && p.mapTerminalFg(single.fgArgb(), rawBg) == p.terminalFg) {
                    return single.text();
                }
            }
        }

        SpannableStringBuilder ssb = new SpannableStringBuilder();
        for (int i = 0; i < spans.size(); i++) {
            StyledSpan span = spans.get(i);
            if (span == null) {
                continue;
            }
            String text = span.text();
            if (text == null || text.isEmpty()) {
                continue;
            }
            int start = ssb.length();
            ssb.append(text);
            int end = ssb.length();

            int rawBg = span.bgArgb();
            int mappedBg = p.mapTerminalBg(rawBg);
            int mappedFg = p.mapTerminalFg(span.fgArgb(), rawBg);
            int fgColor = span.dim() ? p.applyDimColor(mappedFg, rawBg) : mappedFg;
            if (fgColor != p.terminalFg) {
                ssb.setSpan(
                        new ForegroundColorSpan(fgColor),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if ((mappedBg >>> 24) != 0) {
                ssb.setSpan(
                        new BackgroundColorSpan(mappedBg),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if (span.bold() || span.italic()) {
                ssb.setSpan(
                        new MonospaceStyleSpan(span.bold(), span.italic()),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if (span.underline()) {
                ssb.setSpan(
                        new UnderlineSpan(), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            if (span.strikethrough()) {
                ssb.setSpan(
                        new StrikethroughSpan(), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
        }

        if (cursorCol >= 0) {
            applyCursorHighlight(ssb, Math.min(cursorCol, 512), p, composerCaretActive);
        }
        if (ssb.length() == 0) {
            return "";
        }
        return new SpannedString(ssb);
    }

    private static CharSequence buildCommandBubbleSpannable(StyledLine line, ThemePalette p) {
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        String prefix = " ❯ ";
        ssb.append(prefix);
        ssb.setSpan(
                new ForegroundColorSpan(p.cursorBg),
                0,
                prefix.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new MonospaceStyleSpan(true, false),
                0,
                prefix.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

        int cmdStart = ssb.length();
        String cmdText = line.plainText() != null ? line.plainText() : "";
        ssb.append(cmdText).append(' ');
        int cmdEnd = ssb.length();
        ssb.setSpan(
                new ForegroundColorSpan(p.cmdBubbleFg),
                cmdStart,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new MonospaceStyleSpan(true, false),
                cmdStart,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new BackgroundColorSpan(p.cmdBubbleBg),
                0,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

        String ts = line.timestamp();
        if (ts != null && !ts.isEmpty()) {
            int tsStart = ssb.length();
            ssb.append("  ").append(ts);
            ssb.setSpan(
                    new ForegroundColorSpan(p.textMuted),
                    tsStart,
                    ssb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return new SpannedString(ssb);
    }

    private static void applyCursorHighlight(
            SpannableStringBuilder ssb,
            int targetCol,
            ThemePalette p,
            boolean composerCaretActive) {
        int cursorBg = resolveCursorBgColor(p.cursorBg, composerCaretActive);
        int cursorFg = composerCaretActive ? p.terminalFg : p.cursorFg;
        AnsiTerminalBuffer.CursorClusterHit hit =
                AnsiTerminalBuffer.resolveCursorCluster(ssb, targetCol);
        if (hit.matched()) {
            ssb.setSpan(
                    new BackgroundColorSpan(cursorBg),
                    hit.start(),
                    hit.end(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            ssb.setSpan(
                    new ForegroundColorSpan(cursorFg),
                    hit.start(),
                    hit.end(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            return;
        }

        int pad = hit.padSpaces();
        for (int pIdx = 0; pIdx < pad; pIdx++) {
            ssb.append(' ');
        }
        int cStart = ssb.length();
        ssb.append(' ');
        int cEnd = ssb.length();
        ssb.setSpan(
                new BackgroundColorSpan(cursorBg),
                cStart,
                cEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new ForegroundColorSpan(cursorFg),
                cStart,
                cEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /**
     * Keeps SGR 1 (bold) and SGR 3 (italic) spans locked strictly to {@link Typeface#MONOSPACE}
     * via {@link TextPaint#setFakeBoldText(boolean)} and {@link TextPaint#setTextSkewX(float)},
     * preventing OEM Android ROMs from swapping bold spans to a proportional sans-serif typeface.
     */
    private static final class MonospaceStyleSpan extends MetricAffectingSpan {
        private final boolean bold;
        private final boolean italic;

        MonospaceStyleSpan(boolean bold, boolean italic) {
            this.bold = bold;
            this.italic = italic;
        }

        @Override
        public void updateDrawState(TextPaint tp) {
            apply(tp);
        }

        @Override
        public void updateMeasureState(TextPaint tp) {
            apply(tp);
        }

        private void apply(TextPaint tp) {
            if (tp == null) {
                return;
            }
            tp.setTypeface(Typeface.MONOSPACE);
            if (bold) {
                tp.setFakeBoldText(true);
            }
            if (italic) {
                tp.setTextSkewX(-0.20f);
            }
        }
    }
}
