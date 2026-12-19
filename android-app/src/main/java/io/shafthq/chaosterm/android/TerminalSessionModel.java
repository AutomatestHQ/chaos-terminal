package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.TerminalScrollController;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Thread-safe session metadata, byte-offset {@code outputWatermark}, and ANSI scrollback buffer
 * model for a remote ChaosTerminal tab.
 */
public final class TerminalSessionModel {

    private static final int DEFAULT_COLS = 80;
    private static final int DEFAULT_ROWS = 24;
    private static final int MAX_SCROLLBACK_LINES = 20_000;
    private static final int RAW_ANSI_TAIL_CAPACITY = 64 * 1024;
    private static final long REPLAY_IN_PROGRESS_MAX_NS = 1_800_000_000L;
    static final long REDRAW_FREEZE_QUIET_SETTLE_MS = 48L;


    public static final String STATE_IDLE = "IDLE";
    public static final String STATE_WORKING = "WORKING";
    public static final String STATE_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String STATE_TASK_FINISHED = "TASK_FINISHED";

    private static volatile int configuredScrollbackLines = MAX_SCROLLBACK_LINES;

    public static void setConfiguredScrollbackLines(int maxLines) {
        configuredScrollbackLines =
                TerminalSessionDiskCache.sanitizeScrollbackLines(maxLines);
    }

    public static int configuredScrollbackLines() {
        return configuredScrollbackLines;
    }

    private final String sessionId;
    private final AnsiTerminalBuffer buffer;
    private volatile String title;
    private volatile String backend;
    private volatile String cwd;
    private volatile String shell;
    private volatile boolean running;
    private volatile int exitCode;
    private volatile boolean partialReplay;
    private volatile boolean customTitleLocked = false;
    private volatile long outputWatermark = 0L;
    private volatile String activityState = STATE_IDLE;
    private volatile String activeCommand = "";
    private volatile int activeSubagentCount = 0;
    private volatile int hiddenSubagentCount = 0;
    private volatile List<TerminalAgentStateDetector.SubagentInfo> subagents = Collections.emptyList();
    private final Object clientSubagentCacheLock = new Object();
    private long cachedClientSubagentBufferRev = -1L;
    private int cachedClientSubagentSrvActive = -1;
    private int cachedClientSubagentSrvHidden = -1;
    private int cachedClientSubagentSrvSize = -1;
    private long serverSubagentRosterGen = 0L;
    private long cachedClientSubagentRosterGen = -1L;
    private long lastClientSubagentScanNanos = 0L;
    private boolean cachedClientSubagentWasDeep = false;
    private static final ExecutorService SUBAGENT_SCAN_EXECUTOR =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-subagent-scan");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicBoolean clientSubagentScanInFlight = new AtomicBoolean(false);
    private boolean pendingDeepSubagentScan = false;
    private final List<Consumer<TerminalAgentStateDetector.ClientSubagentSnapshot>>
            pendingDeepSubagentCallbacks = new ArrayList<>();
    private TerminalAgentStateDetector.ClientSubagentSnapshot cachedClientSubagentSnapshot =
            new TerminalAgentStateDetector.ClientSubagentSnapshot(0, 0, Collections.emptyList());
    private volatile TerminalAgentStateDetector.AgentQuestionPrompt latestQuestionPrompt = null;
    private volatile int serverCols;
    private volatile int serverRows;
    private int desktopBaselineCols = 80;
    private int desktopBaselineRows = 24;
    private volatile boolean cachedOfflineSnapshot = false;
    private volatile boolean mobilePtySynced = false;
    private volatile boolean mobileOriginSession = false;
    private long lastReplayGeneration = -1L;
    private volatile boolean replayInProgress = false;
    private volatile long replayStartedNanos = 0L;
    private volatile boolean fullHistoryRequested = false;
    private volatile boolean pendingExplicitAttachReset = false;
    private boolean activeReplayStreamOpen = false;
    private boolean preResetForNextReplayStream = false;
    private final AtomicBoolean cacheInvalidationPending = new AtomicBoolean(false);
    private volatile List<AnsiTerminalBuffer.StyledLine> frozenPreReplayLines = null;
    private final TerminalScrollController scrollController = new TerminalScrollController();
    private long lastObservedCommittedLines = -1L;

    private final Object rawTailLock = new Object();
    private final byte[] rawTailRing = new byte[RAW_ANSI_TAIL_CAPACITY];
    private int rawTailWritePos = 0;
    private int rawTailSize = 0;

    public TerminalSessionModel(
            String sessionId,
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay) {
        this(
                sessionId,
                title,
                backend,
                cwd,
                shell,
                running,
                exitCode,
                partialReplay,
                DEFAULT_COLS,
                DEFAULT_ROWS);
    }

    public TerminalSessionModel(
            String sessionId,
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay,
            int initialCols,
            int initialRows) {
        this.sessionId = sessionId;
        this.title =
                (title == null || title.trim().isEmpty()) ? "chaos-shell" : title.trim();
        this.backend = (backend == null || backend.trim().isEmpty()) ? "PTY" : backend.trim();
        this.cwd = (cwd == null || cwd.trim().isEmpty()) ? "~" : cwd.trim();
        this.shell = (shell == null || shell.trim().isEmpty()) ? "/bin/bash" : shell.trim();
        this.running = running;
        this.exitCode = exitCode;
        this.partialReplay = partialReplay;
        int safeCols =
                initialCols > 0
                        ? ViewportMetricsCalculator.clampCols(initialCols)
                        : DEFAULT_COLS;
        int safeRows =
                initialRows > 0
                        ? ViewportMetricsCalculator.clampRows(initialRows)
                        : DEFAULT_ROWS;
        this.serverCols = safeCols;
        this.serverRows = safeRows;
        this.desktopBaselineCols = safeCols;
        this.desktopBaselineRows = safeRows;
        this.buffer =
                new AnsiTerminalBuffer(safeCols, safeRows, configuredScrollbackLines);
    }

    public String sessionId() {
        return sessionId;
    }



    public AnsiTerminalBuffer buffer() {
        return buffer;
    }

    public TerminalScrollController scrollController() {
        return scrollController;
    }

    public boolean isInAltScreen() {
        return this.buffer.isInAltScreen();
    }

    public long outputWatermark() {
        return outputWatermark;
    }

    public synchronized void updateOutputWatermark(long nextWatermark) {
        if (nextWatermark >= 0L) {
            this.outputWatermark = nextWatermark;
        }
    }

    public boolean isCustomTitleLocked() {
        return customTitleLocked;
    }

    public void setCustomTitleLocked(boolean locked) {
        this.customTitleLocked = locked;
    }

    public void setCustomTitleLocal(String newTitle) {
        if (newTitle != null && !newTitle.trim().isEmpty()) {
            this.title = newTitle.trim();
            this.customTitleLocked = true;
        } else {
            this.customTitleLocked = false;
        }
    }

    public synchronized int consumeNewlyCommittedPrimaryLines() {
        long cur = this.buffer.committedPrimaryLinesCounter();
        if (isReplayInProgress()
                || this.pendingExplicitAttachReset
                || this.buffer.isInAltScreen()
                || this.lastObservedCommittedLines < 0L
                || cur < this.lastObservedCommittedLines) {
            this.lastObservedCommittedLines = cur;
            return 0;
        }
        long delta = cur - this.lastObservedCommittedLines;
        this.lastObservedCommittedLines = cur;
        if (delta <= 0L) {
            return 0;
        }
        return (int) Math.min((long) Integer.MAX_VALUE, delta);
    }

    public String title() {
        return title;
    }

    /**
     * ADV2-05: Combines distinct server tab ordinal/title with live {@code OSC 0/2}
     * {@link AnsiTerminalBuffer#latestTitle()} when set by TUIs/shells.
     */
    public String displayTitle() {
        String base = this.title;
        if (this.customTitleLocked) {
            return base;
        }
        String osc = buffer.latestTitle();
        if (osc == null) {
            return base;
        }
        String cleanOsc = osc.trim();
        if (cleanOsc.isEmpty() || cleanOsc.equals(base)) {
            return base;
        }
        if (base.startsWith("desk #")) {
            int dot = base.indexOf('·');
            String prefix = (dot > 0) ? base.substring(0, dot).trim() : base;
            return prefix + " · " + cleanOsc;
        }
        return cleanOsc;
    }

    public boolean isMobileOriginSession() {
        return mobileOriginSession;
    }

    public void setMobileOriginSession(boolean mobileOrigin) {
        this.mobileOriginSession = mobileOrigin;
    }

    public boolean isDesktopSharedSession() {
        if (this.mobileOriginSession) {
            return false;
        }
        String b = this.backend;
        if ("desk".equalsIgnoreCase(b) || "headed".equalsIgnoreCase(b)) {
            return true;
        }
        if ("tmux".equalsIgnoreCase(b)) {
            return this.sessionId != null && this.sessionId.startsWith("tmux:");
        }
        return false;
    }

    public boolean isCachedOfflineSnapshot() {
        return cachedOfflineSnapshot;
    }

    public void setCachedOfflineSnapshot(boolean cached) {
        this.cachedOfflineSnapshot = cached;
    }

    public boolean isMobilePtySynced() {
        return mobilePtySynced;
    }

    public void setMobilePtySynced(boolean synced) {
        this.mobilePtySynced = synced;
    }

    static byte[] trimLeadingUtf8Continuations(byte[] data) {
        if (data == null || data.length == 0) {
            return new byte[0];
        }
        int off = 0;
        int maxSkip = Math.min(3, data.length);
        while (off < maxSkip && (data[off] & 0xC0) == 0x80) {
            off++;
        }
        if (off == 0) {
            return data;
        }
        if (off >= data.length) {
            return new byte[0];
        }
        byte[] trimmed = new byte[data.length - off];
        System.arraycopy(data, off, trimmed, 0, trimmed.length);
        return trimmed;
    }

    void seedCachedRawAnsiTail(byte[] rawTail) {
        if (rawTail == null || rawTail.length == 0) {
            return;
        }
        byte[] cleanTail = trimLeadingUtf8Continuations(rawTail);
        if (cleanTail.length == 0) {
            return;
        }
        appendRawTailBytes(cleanTail, 0, cleanTail.length);
        this.buffer.feedBytes(cleanTail);
        this.buffer.endSynchronizedOutputIfActive();
        synchronized (this) {
            this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
        }
        this.cacheInvalidationPending.set(true);
    }

    public byte[] snapshotRecentRawAnsiTail(int maxBytes) {
        if (maxBytes <= 0) {
            return new byte[0];
        }
        int cap = Math.min(maxBytes, RAW_ANSI_TAIL_CAPACITY);
        synchronized (rawTailLock) {
            if (rawTailSize > 0) {
                int take = Math.min(cap, rawTailSize);
                byte[] out = new byte[take];
                int start =
                        (rawTailWritePos - take + RAW_ANSI_TAIL_CAPACITY) % RAW_ANSI_TAIL_CAPACITY;
                int first = Math.min(take, RAW_ANSI_TAIL_CAPACITY - start);
                System.arraycopy(rawTailRing, start, out, 0, first);
                if (take > first) {
                    System.arraycopy(rawTailRing, 0, out, first, take - first);
                }
                return trimLeadingUtf8Continuations(out);
            }
        }
        String plain = this.buffer.snapshotPlainText();
        if (plain.isEmpty()) {
            return new byte[0];
        }
        byte[] fallback = plain.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
        if (fallback.length <= cap) {
            return trimLeadingUtf8Continuations(fallback);
        }
        byte[] tail = new byte[cap];
        System.arraycopy(fallback, fallback.length - cap, tail, 0, cap);
        return trimLeadingUtf8Continuations(tail);
    }

    private void appendRawTailBytes(byte[] data, int offset, int length) {
        if (data == null || length <= 0) {
            return;
        }
        synchronized (rawTailLock) {
            if (length >= RAW_ANSI_TAIL_CAPACITY) {
                System.arraycopy(
                        data,
                        offset + length - RAW_ANSI_TAIL_CAPACITY,
                        rawTailRing,
                        0,
                        RAW_ANSI_TAIL_CAPACITY);
                rawTailWritePos = 0;
                rawTailSize = RAW_ANSI_TAIL_CAPACITY;
                return;
            }
            int first = Math.min(length, RAW_ANSI_TAIL_CAPACITY - rawTailWritePos);
            System.arraycopy(data, offset, rawTailRing, rawTailWritePos, first);
            if (length > first) {
                System.arraycopy(data, offset + first, rawTailRing, 0, length - first);
            }
            rawTailWritePos = (rawTailWritePos + length) % RAW_ANSI_TAIL_CAPACITY;
            rawTailSize = Math.min(RAW_ANSI_TAIL_CAPACITY, rawTailSize + length);
        }
    }

    private void clearRawTail() {
        synchronized (rawTailLock) {
            rawTailWritePos = 0;
            rawTailSize = 0;
        }
    }

    /**
     * Updates session metadata from server {@code SESSION_LIST} / {@code SESSION_UPDATED}.
     * Non-sticky {@code partialReplay} assignment allows full attach or watermark catch-up to clear
     * the partial banner once complete.
     */
    public void updateMetadata(
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay) {
        if (title != null && !title.trim().isEmpty()) {
            this.title = title.trim();
        }
        if (backend != null && !backend.trim().isEmpty()) {
            this.backend = backend.trim();
        }
        if (cwd != null && !cwd.trim().isEmpty()) {
            this.cwd = cwd.trim();
        }
        if (shell != null && !shell.trim().isEmpty()) {
            this.shell = shell.trim();
        }
        this.running = running;
        this.exitCode = exitCode;
        this.partialReplay = partialReplay;
    }

    public synchronized void updateServerGeometry(int cols, int rows) {
        if (cols > 0) {
            int safeCols = ViewportMetricsCalculator.clampCols(cols);
            this.serverCols = safeCols;
            if (!this.mobilePtySynced) {
                this.desktopBaselineCols = safeCols;
            }
        }
        if (rows > 0) {
            int safeRows = ViewportMetricsCalculator.clampRows(rows);
            this.serverRows = safeRows;
            if (!this.mobilePtySynced) {
                this.desktopBaselineRows = safeRows;
            }
        }
        resizeBufferToServerGeometryIfIdleLocked(this.serverCols, this.serverRows);
    }

    public synchronized int desktopBaselineCols() {
        return desktopBaselineCols;
    }

    public synchronized int desktopBaselineRows() {
        return desktopBaselineRows;
    }

    public synchronized void restoreServerGeometryToDesktopBaseline() {
        if (this.desktopBaselineCols > 0) {
            this.serverCols = this.desktopBaselineCols;
        }
        if (this.desktopBaselineRows > 0) {
            this.serverRows = this.desktopBaselineRows;
        }
        resizeBufferToServerGeometryIfIdleLocked(this.serverCols, this.serverRows);
    }

    private void resizeBufferToServerGeometryIfIdleLocked(int targetCols, int targetRows) {
        if (!isReplayInProgress()
                && !this.mobilePtySynced
                && targetCols > 0
                && targetRows > 0) {
            synchronized (this.buffer) {
                if (this.buffer.cols() != targetCols || this.buffer.rows() != targetRows) {
                    this.buffer.resize(targetCols, targetRows);
                    this.cacheInvalidationPending.set(true);
                }
            }
        }
    }

    public int serverCols() {
        return serverCols;
    }

    public int serverRows() {
        return serverRows;
    }

    /**
     * Cleans up transient attach/replay flags on socket disconnect so an interrupted
     * {@code SESSION_ATTACH} never leaves {@code pendingExplicitAttachReset} permanently armed.
     */
    public synchronized void onTransportDisconnected() {
        this.pendingExplicitAttachReset = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.replayInProgress = false;
        this.frozenPreReplayLines = null;
        clearRedrawFreezeLocked();
    }

    private void clearRedrawFreezeLocked() {
        this.buffer.expirePendingFreezeIfDue(Long.MAX_VALUE / 2L);
    }

    void feedLiveChunkAtForTest(byte[] payloadBytes, long nowMs) {
        if (payloadBytes == null || payloadBytes.length == 0) {
            return;
        }
        final long nanos = nowMs * 1_000_000L;
        this.buffer.setNanoClock(() -> nanos);
        appendRawTailBytes(payloadBytes, 0, payloadBytes.length);
        this.buffer.feedBytes(payloadBytes);
    }

    public boolean isHoldingRedrawFreeze() {
        return this.buffer.isHoldingShadowEraseFreeze();
    }

    synchronized boolean isHoldingRedrawFreezeAt(long nowMs) {
        final long nanos = nowMs * 1_000_000L;
        this.buffer.setNanoClock(() -> nanos);
        return this.buffer.isHoldingShadowEraseFreeze(nanos);
    }

    public synchronized boolean pollAndReleaseRedrawFreezeIfReady() {
        boolean released = this.buffer.expirePendingFreezeIfDue(System.nanoTime());
        if (released) {
            this.cacheInvalidationPending.set(true);
        }
        return released;
    }

    synchronized boolean pollAndReleaseRedrawFreezeIfReadyAt(long nowMs) {
        final long nanos = nowMs * 1_000_000L;
        this.buffer.setNanoClock(() -> nanos);
        boolean released = this.buffer.expirePendingFreezeIfDue(nanos);
        if (released) {
            this.cacheInvalidationPending.set(true);
        }
        return released;
    }

    private void captureFrozenViewportIfNonEmpty() {
        if (this.frozenPreReplayLines != null) {
            return;
        }
        List<AnsiTerminalBuffer.StyledLine> snap = this.buffer.snapshotLines(true);
        if (snap != null && !snap.isEmpty()) {
            for (int i = 0, n = snap.size(); i < n; i++) {
                AnsiTerminalBuffer.StyledLine sl = snap.get(i);
                if (sl != null && sl.plainText() != null && !sl.plainText().trim().isEmpty()) {
                    this.frozenPreReplayLines = snap;
                    return;
                }
            }
        }
    }

    public boolean isHoldingFrozenViewport() {
        List<AnsiTerminalBuffer.StyledLine> frozen = this.frozenPreReplayLines;
        return (isReplayInProgress() || this.pendingExplicitAttachReset)
                && frozen != null
                && !frozen.isEmpty();
    }

    public synchronized List<AnsiTerminalBuffer.StyledLine> snapshotDisplayLines() {
        List<AnsiTerminalBuffer.StyledLine> frozen = this.frozenPreReplayLines;
        if ((isReplayInProgress() || this.pendingExplicitAttachReset)
                && frozen != null
                && !frozen.isEmpty()) {
            return frozen;
        }
        return this.buffer.snapshotLines(true);
    }

    synchronized List<AnsiTerminalBuffer.StyledLine> snapshotDisplayLinesAt(long nowMs) {
        final long nanos = nowMs * 1_000_000L;
        this.buffer.setNanoClock(() -> nanos);
        return snapshotDisplayLines();
    }

    public synchronized boolean prepareForReplayGeneration(long generation) {
        if (this.lastReplayGeneration == generation) {
            this.replayInProgress = true;
            this.replayStartedNanos = System.nanoTime();
            return false;
        }
        captureFrozenViewportIfNonEmpty();
        this.lastReplayGeneration = generation;
        this.fullHistoryRequested = false;
        this.pendingExplicitAttachReset = false;
        this.partialReplay = false;
        this.cachedOfflineSnapshot = false;
        this.replayInProgress = true;
        this.replayStartedNanos = System.nanoTime();
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = true;
        clearRedrawFreezeLocked();
        clearRawTail();
        this.buffer.resetForReplay(this.serverCols, this.serverRows);
        this.lastObservedCommittedLines = -1L;
        this.cacheInvalidationPending.set(true);
        return true;
    }

    public synchronized void onQuietWatchArmed() {
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.replayInProgress = false;
        this.pendingExplicitAttachReset = false;
        this.frozenPreReplayLines = null;
        clearRedrawFreezeLocked();
    }

    public synchronized void armExplicitAttachReplay() {
        captureFrozenViewportIfNonEmpty();
        this.fullHistoryRequested = true;
        this.pendingExplicitAttachReset = true;
    }

    public synchronized void prepareForExplicitFullAttach() {
        armExplicitAttachReplay();
    }

    public boolean isPendingExplicitAttachReset() {
        return pendingExplicitAttachReset;
    }

    public synchronized boolean beginOrContinueReplay(
            long generation, int cols, int rows, boolean partial) {
        if (cols > 0) {
            this.serverCols = ViewportMetricsCalculator.clampCols(cols);
        }
        if (rows > 0) {
            this.serverRows = ViewportMetricsCalculator.clampRows(rows);
        }
        boolean genChanged = (generation > 0L && this.lastReplayGeneration != generation);
        boolean needsFreshReset =
                this.pendingExplicitAttachReset
                        || (!this.activeReplayStreamOpen
                                && (!this.preResetForNextReplayStream || genChanged));
        if (genChanged) {
            this.lastReplayGeneration = generation;
            this.fullHistoryRequested = false;
        }
        this.preResetForNextReplayStream = false;
        this.activeReplayStreamOpen = true;
        this.cachedOfflineSnapshot = false;
        this.replayInProgress = true;
        this.replayStartedNanos = System.nanoTime();
        clearRedrawFreezeLocked();
        if (needsFreshReset) {
            captureFrozenViewportIfNonEmpty();
            this.pendingExplicitAttachReset = false;
            this.partialReplay = partial;
            clearRawTail();
            this.buffer.resetForReplay(this.serverCols, this.serverRows);
            this.lastObservedCommittedLines = -1L;
            this.cacheInvalidationPending.set(true);
            return true;
        }
        if (partial) {
            this.partialReplay = true;
        }
        return false;
    }

    public synchronized boolean finishReplay(long generation, boolean partial) {
        boolean wasReplaying =
                isReplayInProgress()
                        || this.activeReplayStreamOpen
                        || this.pendingExplicitAttachReset;
        this.pendingExplicitAttachReset = false;
        this.replayInProgress = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.cachedOfflineSnapshot = false;
        if (this.frozenPreReplayLines != null) {
            this.frozenPreReplayLines = null;
            this.cacheInvalidationPending.set(true);
        }
        if (generation > 0L) {
            this.lastReplayGeneration = generation;
        }
        this.partialReplay = wasReplaying ? partial : (this.partialReplay || partial);
        this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
        return wasReplaying;
    }

    public synchronized void markReplayCompleted() {
        this.pendingExplicitAttachReset = false;
        this.replayInProgress = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        if (this.frozenPreReplayLines != null) {
            this.frozenPreReplayLines = null;
            this.cacheInvalidationPending.set(true);
        }
        this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
    }

    public synchronized boolean isReplayInProgress() {
        if (!replayInProgress) {
            return false;
        }
        if (System.nanoTime() - replayStartedNanos > REPLAY_IN_PROGRESS_MAX_NS) {
            replayInProgress = false;
            frozenPreReplayLines = null;
            return false;
        }
        return true;
    }

    public synchronized boolean resizeBufferIfIdle(int targetCols, int targetRows) {
        if (isReplayInProgress() || targetCols <= 0 || targetRows <= 0) {
            return false;
        }
        int safeCols = ViewportMetricsCalculator.clampCols(targetCols);
        int safeRows = ViewportMetricsCalculator.clampRows(targetRows);
        synchronized (this.buffer) {
            if (this.buffer.cols() != safeCols || this.buffer.rows() != safeRows) {
                long beforeCommitted = this.buffer.committedPrimaryLinesCounter();
                this.buffer.resize(safeCols, safeRows);
                long afterCommitted = this.buffer.committedPrimaryLinesCounter();
                if (this.lastObservedCommittedLines >= 0L && afterCommitted != beforeCommitted) {
                    this.lastObservedCommittedLines =
                            Math.max(
                                    0L,
                                    this.lastObservedCommittedLines
                                            + (afterCommitted - beforeCommitted));
                }
                this.cacheInvalidationPending.set(true);
                return true;
            }
            return false;
        }
    }

    public boolean resizeBufferImmediateAndScheduleCold(
            int targetCols,
            int targetRows,
            Executor coldReflowScheduler,
            Runnable onColdReflowCommitted) {
        final AnsiTerminalBuffer.ColdReflowJob job;
        synchronized (this) {
            if (isReplayInProgress() || targetCols <= 0 || targetRows <= 0) {
                return false;
            }
            int safeCols = ViewportMetricsCalculator.clampCols(targetCols);
            int safeRows = ViewportMetricsCalculator.clampRows(targetRows);
            synchronized (this.buffer) {
                if (this.buffer.cols() == safeCols && this.buffer.rows() == safeRows) {
                    return false;
                }
                long beforeCommitted = this.buffer.committedPrimaryLinesCounter();
                if (coldReflowScheduler == null) {
                    this.buffer.resize(safeCols, safeRows);
                    long afterCommitted = this.buffer.committedPrimaryLinesCounter();
                    if (this.lastObservedCommittedLines >= 0L && afterCommitted != beforeCommitted) {
                        this.lastObservedCommittedLines =
                                Math.max(
                                        0L,
                                        this.lastObservedCommittedLines
                                                + (afterCommitted - beforeCommitted));
                    }
                    this.cacheInvalidationPending.set(true);
                    return true;
                }
                job = this.buffer.resizeImmediateHotTail(safeCols, safeRows);
                long afterCommitted = this.buffer.committedPrimaryLinesCounter();
                if (this.lastObservedCommittedLines >= 0L && afterCommitted != beforeCommitted) {
                    this.lastObservedCommittedLines =
                            Math.max(
                                    0L,
                                    this.lastObservedCommittedLines
                                            + (afterCommitted - beforeCommitted));
                }
                this.cacheInvalidationPending.set(true);
            }
        }
        if (job != null) {
            final int oldColdCount = job.coldPrefix().size();
            coldReflowScheduler.execute(
                    () -> {
                        if (this.buffer.geometryGeneration() != job.generation()) {
                            return;
                        }
                        List<AnsiTerminalBuffer.StyledLine> reflowedCold =
                                AnsiTerminalBuffer.computeColdHistoryReflowLockFree(job);
                        if (this.buffer.commitColdHistoryReflow(
                                job.generation(), oldColdCount, reflowedCold)) {
                            this.cacheInvalidationPending.set(true);
                            if (onColdReflowCommitted != null) {
                                onColdReflowCommitted.run();
                            }
                        }
                    });
        }
        return true;
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows) {
        applySessionOutputFrame(
                gen,
                rawChunk,
                ansiText,
                isReplay,
                partialReplayFlag,
                replayComplete,
                viewportCols,
                viewportRows,
                !isDesktopSharedSession() || mobilePtySynced,
                null,
                null);
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize) {
        applySessionOutputFrame(
                gen,
                rawChunk,
                ansiText,
                isReplay,
                partialReplayFlag,
                replayComplete,
                viewportCols,
                viewportRows,
                allowLocalViewportResize,
                null,
                null);
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize,
            Long startOffset,
            Long endOffset) {
        this.cachedOfflineSnapshot = false;

        byte[] effectiveRaw = rawChunk;
        if (!isReplay
                && startOffset != null
                && endOffset != null
                && effectiveRaw != null
                && effectiveRaw.length > 0) {
            long curWatermark = this.outputWatermark;
            if (curWatermark > 0L && endOffset <= curWatermark) {
                // Duplicate delta chunk already applied prior to reconnect; skip cleanly.
                if (replayComplete) {
                    onWatermarkedReplayComplete(
                            gen,
                            partialReplayFlag,
                            endOffset,
                            viewportCols,
                            viewportRows,
                            allowLocalViewportResize);
                }
                return;
            }
            if (curWatermark > startOffset && curWatermark < endOffset) {
                long skipBytes = curWatermark - startOffset;
                if (skipBytes > 0L && skipBytes < effectiveRaw.length) {
                    effectiveRaw =
                            Arrays.copyOfRange(
                                    effectiveRaw, (int) skipBytes, effectiveRaw.length);
                }
            }
        }

        boolean hasPayload =
                (effectiveRaw != null && effectiveRaw.length > 0)
                        || (ansiText != null && !ansiText.isEmpty());
        if (isReplay && (!replayComplete || hasPayload || isPendingExplicitAttachReset())) {
            beginOrContinueReplay(gen, this.serverCols, this.serverRows, partialReplayFlag);
        } else if (!isReplay && !isPendingExplicitAttachReset()) {
            synchronized (this) {
                this.activeReplayStreamOpen = false;
                this.preResetForNextReplayStream = false;
                if (gen > 0L && this.lastReplayGeneration != gen) {
                    this.lastReplayGeneration = gen;
                }
            }
        }
        if (effectiveRaw != null && effectiveRaw.length > 0) {
            appendRawTailBytes(effectiveRaw, 0, effectiveRaw.length);
            this.buffer.feedBytes(effectiveRaw);
            if (isReplay) {
                this.buffer.expirePendingFreezeIfDue(Long.MAX_VALUE / 2L);
            }
        } else if (ansiText != null && !ansiText.isEmpty()) {
            byte[] utf8 = ansiText.getBytes(StandardCharsets.UTF_8);
            appendRawTailBytes(utf8, 0, utf8.length);
            this.buffer.feedBytes(utf8);
            if (isReplay) {
                this.buffer.expirePendingFreezeIfDue(Long.MAX_VALUE / 2L);
            }
        }
        if (endOffset != null && endOffset >= 0L) {
            if (isReplay) {
                updateOutputWatermark(endOffset);
            } else {
                updateOutputWatermark(Math.max(this.outputWatermark, endOffset));
            }
        }
        if (isReplay) {
            synchronized (this) {
                this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
            }
        }
        if (replayComplete) {
            onWatermarkedReplayComplete(
                    gen,
                    partialReplayFlag,
                    endOffset,
                    viewportCols,
                    viewportRows,
                    allowLocalViewportResize);
        } else if (!isReplay && !isPendingExplicitAttachReset() && isReplayInProgress()) {
            boolean wasReplaying;
            synchronized (this) {
                wasReplaying = isReplayInProgress();
                this.replayInProgress = false;
                if (wasReplaying) {
                    this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
                }
            }
            if (wasReplaying
                    && allowLocalViewportResize
                    && viewportCols > 0
                    && viewportRows > 0) {
                resizeBufferIfIdle(viewportCols, viewportRows);
            }
        }
    }

    public void onWatermarkedReplayComplete(
            long gen,
            boolean partialReplayFlag,
            Long endOffset,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize) {
        synchronized (this) {
            boolean replayAlreadyOpened =
                    isReplayInProgress() || this.activeReplayStreamOpen;
            if (!replayAlreadyOpened
                    && endOffset != null
                    && endOffset >= 0L
                    && endOffset < this.outputWatermark) {
                clearRawTail();
                this.buffer.resetForReplay(this.serverCols, this.serverRows);
                this.lastObservedCommittedLines = -1L;
                this.cacheInvalidationPending.set(true);
            }
            if (endOffset != null && endOffset >= 0L) {
                updateOutputWatermark(endOffset);
            }
        }
        boolean wasReplaying = finishReplay(gen, partialReplayFlag);
        if ((wasReplaying || allowLocalViewportResize)
                && allowLocalViewportResize
                && viewportCols > 0
                && viewportRows > 0) {
            resizeBufferIfIdle(viewportCols, viewportRows);
        }
    }

    public static final class ResizeArbitrator {
        private String lastSyncedSessionId = null;
        private int lastSyncedCols = -1;
        private int lastSyncedRows = -1;
        private String mobileSizedSessionId = null;

        public void reset() {
            this.lastSyncedSessionId = null;
            this.lastSyncedCols = -1;
            this.lastSyncedRows = -1;
            this.mobileSizedSessionId = null;
        }

        public String releaseOnTabSwitchIfNeeded(String nextSessionId) {
            if (mobileSizedSessionId != null && !mobileSizedSessionId.equals(nextSessionId)) {
                String released = mobileSizedSessionId;
                mobileSizedSessionId = null;
                lastSyncedSessionId = null;
                lastSyncedCols = -1;
                lastSyncedRows = -1;
                return released;
            }
            return null;
        }

        public boolean shouldSendWireResize(
                String activeSessionId,
                int cols,
                int rows,
                boolean userInitiatedInteraction,
                boolean isDesktopSharedSession) {
            if (activeSessionId == null || activeSessionId.isEmpty() || cols <= 0 || rows <= 0) {
                return false;
            }
            boolean sendWireResize =
                    userInitiatedInteraction
                            || activeSessionId.equals(mobileSizedSessionId)
                            || !isDesktopSharedSession;
            return sendWireResize
                    && (!activeSessionId.equals(lastSyncedSessionId)
                            || cols != lastSyncedCols
                            || rows != lastSyncedRows);
        }

        public String recordWireResizeAndGetDetachedSession(
                String activeSessionId, int cols, int rows) {
            String detached = null;
            if (mobileSizedSessionId != null && !mobileSizedSessionId.equals(activeSessionId)) {
                detached = mobileSizedSessionId;
                lastSyncedSessionId = null;
                lastSyncedCols = -1;
                lastSyncedRows = -1;
            }
            mobileSizedSessionId = activeSessionId;
            lastSyncedSessionId = activeSessionId;
            lastSyncedCols = cols;
            lastSyncedRows = rows;
            return detached;
        }

        public String mobileSizedSessionId() {
            return mobileSizedSessionId;
        }

        public String lastSyncedSessionId() {
            return lastSyncedSessionId;
        }
    }

    public boolean hasRequestedFullHistory() {
        return fullHistoryRequested;
    }

    public synchronized long lastReplayGeneration() {
        return lastReplayGeneration;
    }

    public boolean consumeCacheInvalidationPending() {
        return cacheInvalidationPending.getAndSet(false);
    }

    public void markExited(int exitCode) {
        this.running = false;
        this.exitCode = exitCode;
        this.activityState = STATE_IDLE;
        this.activeCommand = "";
        this.activeSubagentCount = 0;
        this.hiddenSubagentCount = 0;
        this.subagents = Collections.emptyList();
        this.latestQuestionPrompt = null;
    }

    public String activityState() {
        return activityState;
    }

    public void setActivityState(String state) {
        if (state == null) {
            this.activityState = STATE_IDLE;
            return;
        }
        String norm = state.trim().toUpperCase(java.util.Locale.ROOT);
        if (norm.isEmpty() || "SESSION_EXITED".equals(norm)) {
            this.activityState = STATE_IDLE;
        } else if (STATE_WORKING.equals(norm)
                || STATE_NEEDS_INPUT.equals(norm)
                || STATE_TASK_FINISHED.equals(norm)
                || STATE_IDLE.equals(norm)) {
            this.activityState = norm;
        } else {
            this.activityState = STATE_IDLE;
        }
    }

    public String activeCommand() {
        return activeCommand;
    }

    public void setActiveCommand(String cmd) {
        this.activeCommand = (cmd == null) ? "" : cmd.trim();
    }

    public boolean isWorking() {
        return running && STATE_WORKING.equals(activityState);
    }

    public boolean needsInput() {
        return running && STATE_NEEDS_INPUT.equals(activityState);
    }

    public boolean isTaskFinished() {
        return STATE_TASK_FINISHED.equals(activityState);
    }

    private TerminalAgentStateDetector.ClientSubagentSnapshot resolveMergedSubagentSnapshot(
            boolean forceDeepHistory) {
        return resolveMergedSubagentSnapshotInternal(forceDeepHistory, null);
    }

    private TerminalAgentStateDetector.ClientSubagentSnapshot resolveMergedSubagentSnapshotInternal(
            boolean forceDeepHistory, boolean[] abortedAsStaleOut) {
        long bufRev = buffer.outputRevision();
        long nowNs = System.nanoTime();
        final int srvActive;
        final int srvHidden;
        final List<TerminalAgentStateDetector.SubagentInfo> srvList;
        final int srvSize;
        final long rosterGen;

        synchronized (clientSubagentCacheLock) {
            srvActive = running ? activeSubagentCount : 0;
            srvHidden = running ? hiddenSubagentCount : 0;
            srvList = subagents;
            srvSize = srvList != null ? srvList.size() : 0;
            rosterGen = serverSubagentRosterGen;
            boolean exactMatch =
                    bufRev == cachedClientSubagentBufferRev
                            && rosterGen == cachedClientSubagentRosterGen
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize
                            && (!forceDeepHistory || cachedClientSubagentWasDeep);
            if (exactMatch) {
                return cachedClientSubagentSnapshot;
            }
            boolean onlyBufRevChanged =
                    !forceDeepHistory
                            && cachedClientSubagentBufferRev >= 0L
                            && rosterGen == cachedClientSubagentRosterGen
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize;
            if (onlyBufRevChanged && (nowNs - lastClientSubagentScanNanos) < 160_000_000L) {
                return cachedClientSubagentSnapshot;
            }
        }

        List<AnsiTerminalBuffer.StyledLine> snap = snapshotDisplayLines();
        int historyDepth = forceDeepHistory ? 4_000 : 320;
        TerminalAgentStateDetector.ClientSubagentSnapshot computed =
                TerminalAgentStateDetector.scanClientBufferSubagents(
                        snap, historyDepth, srvActive, srvHidden, srvList);

        synchronized (clientSubagentCacheLock) {
            boolean staleBuffer = bufRev < cachedClientSubagentBufferRev;
            int liveSrvActive = running ? activeSubagentCount : 0;
            int liveSrvHidden = running ? hiddenSubagentCount : 0;
            List<TerminalAgentStateDetector.SubagentInfo> liveSrvList = subagents;
            int liveSrvSize = liveSrvList != null ? liveSrvList.size() : 0;
            boolean staleServerRoster =
                    rosterGen != serverSubagentRosterGen
                            || srvActive != liveSrvActive
                            || srvHidden != liveSrvHidden
                            || srvSize != liveSrvSize;
            boolean downgradesDeep =
                    bufRev == cachedClientSubagentBufferRev
                            && rosterGen == cachedClientSubagentRosterGen
                            && cachedClientSubagentWasDeep
                            && !forceDeepHistory
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize;
            if (staleBuffer || staleServerRoster || downgradesDeep) {
                if (abortedAsStaleOut != null && abortedAsStaleOut.length > 0) {
                    abortedAsStaleOut[0] = true;
                }
                return cachedClientSubagentSnapshot;
            }
            cachedClientSubagentBufferRev = bufRev;
            cachedClientSubagentRosterGen = rosterGen;
            cachedClientSubagentSrvActive = srvActive;
            cachedClientSubagentSrvHidden = srvHidden;
            cachedClientSubagentSrvSize = srvSize;
            lastClientSubagentScanNanos = nowNs;
            cachedClientSubagentWasDeep = forceDeepHistory;
            cachedClientSubagentSnapshot = computed;
            return computed;
        }
    }

    /**
     * Non-blocking snapshot read for UI-thread callers; schedules a coalesced background scan
     * when buffer revision or server subagent metadata is stale.
     */
    public TerminalAgentStateDetector.ClientSubagentSnapshot cachedSubagentSnapshot() {
        if (!running) {
            return new TerminalAgentStateDetector.ClientSubagentSnapshot(
                    0, 0, Collections.emptyList());
        }
        long bufRev = buffer.outputRevision();
        long nowNs = System.nanoTime();
        final TerminalAgentStateDetector.ClientSubagentSnapshot current;
        boolean needsAsyncScan;
        synchronized (clientSubagentCacheLock) {
            int srvActive = activeSubagentCount;
            int srvHidden = hiddenSubagentCount;
            List<TerminalAgentStateDetector.SubagentInfo> srvList = subagents;
            int srvSize = srvList != null ? srvList.size() : 0;
            long rosterGen = serverSubagentRosterGen;
            current = cachedClientSubagentSnapshot;
            boolean exactMatch =
                    bufRev == cachedClientSubagentBufferRev
                            && rosterGen == cachedClientSubagentRosterGen
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize;
            boolean onlyBufRevChanged =
                    cachedClientSubagentBufferRev >= 0L
                            && rosterGen == cachedClientSubagentRosterGen
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize;
            needsAsyncScan =
                    !exactMatch
                            && (!onlyBufRevChanged
                                    || (nowNs - lastClientSubagentScanNanos) >= 160_000_000L);
        }
        if (needsAsyncScan) {
            scheduleBackgroundSubagentScan(false, null);
        }
        return current;
    }

    public int cachedActiveSubagentCount() {
        return running ? cachedSubagentSnapshot().activeCount() : 0;
    }

    public int cachedHiddenSubagentCount() {
        return running ? cachedSubagentSnapshot().hiddenCount() : 0;
    }

    public List<TerminalAgentStateDetector.SubagentInfo> cachedSubagents() {
        return running ? cachedSubagentSnapshot().subagents() : Collections.emptyList();
    }

    /**
     * Schedules a deep (4,000-row) scrollback scan on the background worker and invokes
     * {@code onReady} with the fresh snapshot (or the cached snapshot if already fresh).
     */
    public void resolveDeepSubagentSnapshotAsync(
            Consumer<TerminalAgentStateDetector.ClientSubagentSnapshot> onReady) {
        if (!running) {
            if (onReady != null) {
                onReady.accept(
                        new TerminalAgentStateDetector.ClientSubagentSnapshot(
                                0, 0, Collections.emptyList()));
            }
            return;
        }
        long bufRev = buffer.outputRevision();
        synchronized (clientSubagentCacheLock) {
            int srvActive = activeSubagentCount;
            int srvHidden = hiddenSubagentCount;
            List<TerminalAgentStateDetector.SubagentInfo> srvList = subagents;
            int srvSize = srvList != null ? srvList.size() : 0;
            boolean exactDeep =
                    bufRev == cachedClientSubagentBufferRev
                            && serverSubagentRosterGen == cachedClientSubagentRosterGen
                            && srvActive == cachedClientSubagentSrvActive
                            && srvHidden == cachedClientSubagentSrvHidden
                            && srvSize == cachedClientSubagentSrvSize
                            && cachedClientSubagentWasDeep;
            if (exactDeep) {
                if (onReady != null) {
                    onReady.accept(cachedClientSubagentSnapshot);
                }
                return;
            }
        }
        scheduleBackgroundSubagentScan(true, onReady);
    }

    private void scheduleBackgroundSubagentScan(
            boolean deep,
            Consumer<TerminalAgentStateDetector.ClientSubagentSnapshot> onReady) {
        synchronized (clientSubagentCacheLock) {
            if (deep) {
                pendingDeepSubagentScan = true;
                if (onReady != null) {
                    pendingDeepSubagentCallbacks.add(onReady);
                }
            }
        }
        if (!clientSubagentScanInFlight.compareAndSet(false, true)) {
            return;
        }
        SUBAGENT_SCAN_EXECUTOR.execute(
                () -> {
                    boolean reschedule = false;
                    try {
                        while (true) {
                            final boolean runDeep;
                            final List<Consumer<TerminalAgentStateDetector.ClientSubagentSnapshot>>
                                    callbacks;
                            synchronized (clientSubagentCacheLock) {
                                runDeep = pendingDeepSubagentScan;
                                if (!pendingDeepSubagentCallbacks.isEmpty()) {
                                    callbacks = new ArrayList<>(pendingDeepSubagentCallbacks);
                                    pendingDeepSubagentCallbacks.clear();
                                } else {
                                    callbacks = Collections.emptyList();
                                }
                                pendingDeepSubagentScan = false;
                            }
                            boolean[] aborted = new boolean[1];
                            TerminalAgentStateDetector.ClientSubagentSnapshot res =
                                    resolveMergedSubagentSnapshotInternal(runDeep, aborted);
                            for (int attempt = 0;
                                    runDeep && aborted[0] && running && attempt < 3;
                                    attempt++) {
                                aborted[0] = false;
                                res = resolveMergedSubagentSnapshotInternal(true, aborted);
                            }
                            RuntimeException firstCallbackEx = null;
                            for (int i = 0; i < callbacks.size(); i++) {
                                try {
                                    callbacks.get(i).accept(res);
                                } catch (RuntimeException ex) {
                                    if (firstCallbackEx == null) {
                                        firstCallbackEx = ex;
                                    } else {
                                        firstCallbackEx.addSuppressed(ex);
                                    }
                                }
                            }
                            if (firstCallbackEx != null) {
                                throw firstCallbackEx;
                            }
                            synchronized (clientSubagentCacheLock) {
                                if (!pendingDeepSubagentScan && pendingDeepSubagentCallbacks.isEmpty()) {
                                    break;
                                }
                            }
                        }
                    } finally {
                        clientSubagentScanInFlight.set(false);
                        synchronized (clientSubagentCacheLock) {
                            reschedule =
                                    pendingDeepSubagentScan || !pendingDeepSubagentCallbacks.isEmpty();
                        }
                        if (reschedule) {
                            scheduleBackgroundSubagentScan(false, null);
                        }
                    }
                });
    }

    public int activeSubagentCount() {
        return running ? resolveMergedSubagentSnapshot(false).activeCount() : 0;
    }

    public int hiddenSubagentCount() {
        return running ? resolveMergedSubagentSnapshot(false).hiddenCount() : 0;
    }

    public List<TerminalAgentStateDetector.SubagentInfo> subagents() {
        return running ? resolveMergedSubagentSnapshot(false).subagents() : Collections.emptyList();
    }

    public TerminalAgentStateDetector.ClientSubagentSnapshot resolveDeepSubagentSnapshot() {
        return resolveMergedSubagentSnapshot(true);
    }

    public void updateSubagentRoster(
            int activeCount,
            int hiddenCount,
            List<TerminalAgentStateDetector.SubagentInfo> nextSubagents) {
        int safeActive = Math.max(0, activeCount);
        int safeHidden = Math.max(0, hiddenCount);
        List<TerminalAgentStateDetector.SubagentInfo> cleanList =
                (nextSubagents == null || nextSubagents.isEmpty())
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(nextSubagents));
        synchronized (clientSubagentCacheLock) {
            this.activeSubagentCount = safeActive;
            this.hiddenSubagentCount = safeHidden;
            this.subagents = cleanList;
            serverSubagentRosterGen++;
            // Expose authoritative server roster immediately to UI callers without waiting on
            // background scrollback merge; invalidate buffer rev so next async scan re-merges.
            cachedClientSubagentBufferRev = -1L;
            cachedClientSubagentRosterGen = serverSubagentRosterGen;
            cachedClientSubagentSrvActive = safeActive;
            cachedClientSubagentSrvHidden = safeHidden;
            cachedClientSubagentSrvSize = cleanList.size();
            cachedClientSubagentWasDeep = false;
            cachedClientSubagentSnapshot =
                    new TerminalAgentStateDetector.ClientSubagentSnapshot(
                            safeActive, safeHidden, cleanList);
        }
    }

    public TerminalAgentStateDetector.AgentQuestionPrompt latestQuestionPrompt() {
        return running ? latestQuestionPrompt : null;
    }

    public void setLatestQuestionPrompt(
            TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt) {
        this.latestQuestionPrompt = questionPrompt;
    }

    public void clearQuestionPrompt() {
        this.latestQuestionPrompt = null;
    }

    public void markPartialReplay(boolean partial) {
        this.partialReplay = partial;
    }

    public String backend() {
        return backend;
    }

    public String cwd() {
        return cwd;
    }

    public String shell() {
        return shell;
    }

    public boolean running() {
        return running;
    }

    public int exitCode() {
        return exitCode;
    }

    public boolean partialReplay() {
        return partialReplay;
    }

    public String previewLine() {
        String last = buffer.lastNonEmptyPreviewLine();
        if (!last.isEmpty()) {
            return last;
        }
        return running ? "" : "Exited (" + exitCode + ")";
    }
}
