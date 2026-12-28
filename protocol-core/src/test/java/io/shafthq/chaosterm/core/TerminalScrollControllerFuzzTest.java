package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Deterministic 10,000-step property & fuzz verification suite for {@link TerminalScrollController}
 * and parser-native {@link AnsiTerminalBuffer} double-buffering (v4.1.0).
 */
public final class TerminalScrollControllerFuzzTest {

    public static final int FUZZ_STEPS = 10_000;
    private static final int RING_MAX_LINES = 4_000;

    private static final class SimulatedListView {
        int cols = 80;
        int rows = 28;
        int viewportHeightPx = 840;
        int rowBaseHeightPx = 30;
        List<StyledLine> committedLines = java.util.Collections.emptyList();
        List<StyledLine> pendingPausedLines = null;
        boolean paused = false;
        int firstVis = 0;
        int topOffsetPx = 0;
        boolean pinnedAtBottom = true;

        int rowHeightPx(StyledLine line) {
            if (line == null) {
                return rowBaseHeightPx;
            }
            int len = line.plainText().length();
            int wraps = Math.max(1, (len + Math.max(1, cols) - 1) / Math.max(1, cols));
            return wraps * rowBaseHeightPx;
        }

        void pinToExactBottom() {
            if (committedLines.isEmpty()) {
                firstVis = 0;
                topOffsetPx = 0;
                pinnedAtBottom = true;
                return;
            }
            int rem = viewportHeightPx;
            int idx = committedLines.size() - 1;
            while (idx > 0) {
                int h = rowHeightPx(committedLines.get(idx));
                if (rem - h < 0 && idx < committedLines.size() - 1) {
                    idx++;
                    break;
                }
                rem -= h;
                if (rem <= 0) {
                    break;
                }
                idx--;
            }
            firstVis = Math.max(0, idx);
            topOffsetPx = Math.min(0, rem);
            pinnedAtBottom = true;
        }

        void setSelectionFromTop(int pos, int offsetPx) {
            if (committedLines.isEmpty()) {
                firstVis = 0;
                topOffsetPx = 0;
                pinnedAtBottom = true;
                return;
            }
            firstVis = Math.max(0, Math.min(pos, committedLines.size() - 1));
            topOffsetPx = offsetPx;
            pinnedAtBottom = computeAtContentBottom();
        }

        boolean canScrollUp() {
            if (committedLines.size() <= 1) {
                return false;
            }
            int totalH = 0;
            for (int i = 0; i < committedLines.size(); i++) {
                totalH += rowHeightPx(committedLines.get(i));
                if (totalH > viewportHeightPx) {
                    return true;
                }
            }
            return false;
        }

        boolean computeAtContentBottom() {
            if (committedLines.isEmpty()) {
                return true;
            }
            if (pinnedAtBottom && firstVis <= committedLines.size() - 1) {
                int sum = topOffsetPx;
                for (int i = firstVis; i < committedLines.size(); i++) {
                    sum += rowHeightPx(committedLines.get(i));
                    if (sum > viewportHeightPx + TerminalScrollController.BOTTOM_TOLERANCE_PX) {
                        return false;
                    }
                }
                return true;
            }
            int y = topOffsetPx;
            int childCount = 0;
            int lastBottom = 0;
            for (int i = firstVis; i < committedLines.size(); i++) {
                int h = rowHeightPx(committedLines.get(i));
                childCount++;
                y += h;
                lastBottom = y;
                if (y >= viewportHeightPx) {
                    break;
                }
            }
            return TerminalScrollController.isAtContentBottom(
                    committedLines.size(), firstVis, childCount, lastBottom, viewportHeightPx);
        }
    }

    @Test
    public void test10000StepDeterministicTerminalScrollControllerAndShadowBufferFuzz() {
        SplittableRandom rng = new SplittableRandom(0xC4A05_410_20261214L);
        AtomicLong nanoClock = new AtomicLong(1_000_000_000_000L);

        AnsiTerminalBuffer buffer = new AnsiTerminalBuffer(80, 28, RING_MAX_LINES);
        buffer.setNanoClock(nanoClock::get);
        TerminalScrollController ctrl = new TerminalScrollController();
        SimulatedListView lv = new SimulatedListView();

        long logicalSeq = 1L;
        long lastCommittedCounter = 0L;
        int involuntaryTailDrops = 0;
        int anchorDriftViolations = 0;

        Assertions.assertThat(ctrl.onColdLaunch(false)).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
        StringBuilder initSb = new StringBuilder();
        for (int i = 0; i < 80; i++) {
            initSb.append("seed-row-").append(logicalSeq++).append("-payload\r\n");
        }
        buffer.feedBytes(initSb.toString().getBytes(StandardCharsets.UTF_8));
        lastCommittedCounter = buffer.committedPrimaryLinesCounter();
        lv.committedLines = buffer.snapshotLines(true);
        lv.pinToExactBottom();

        for (int step = 0; step < FUZZ_STEPS; step++) {
            nanoClock.addAndGet(12_000_000L);
            if (buffer.expirePendingFreezeIfDue(nanoClock.get())) {
                commitSnapshotStep(buffer, ctrl, lv, lastCommittedCounter);
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
            }

            Mode prevMode = ctrl.mode();
            boolean prevAutoFollow = ctrl.globalAutoFollow();
            boolean intentionalUserUnpin = false;
            int op = rng.nextInt(100);

            if (op < 28) {
                int linesToEmit = 1 + rng.nextInt(200);
                StringBuilder sb = new StringBuilder(linesToEmit * 40);
                for (int i = 0; i < linesToEmit; i++) {
                    sb.append("stream-").append(step).append("-seq-").append(logicalSeq++);
                    if ((i & 7) == 0) {
                        sb.append("-wrapped-segment-alpha-beta-gamma-delta-epsilon-zeta-1234567890");
                    }
                    sb.append("\r\n");
                }
                if ((step & 15) == 0 && !buffer.isInAltScreen()) {
                    int savedRow = Math.min(buffer.rows(), 6);
                    sb.append("\u001B[").append(savedRow).append(";1H");
                    for (int pad = savedRow; pad < buffer.rows(); pad++) {
                        sb.append("                                        \r\n");
                    }
                    sb.append("\u001B[").append(savedRow).append(";1H");
                }
                buffer.feedBytes(sb.toString().getBytes(StandardCharsets.UTF_8));
                commitSnapshotStep(buffer, ctrl, lv, lastCommittedCounter);
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                if (!prevAutoFollow) {
                    intentionalUserUnpin = true;
                }
            } else if (op < 38) {
                if (!buffer.isInAltScreen()) {
                    List<StyledLine> preSnap = lv.committedLines;
                    int targetLines = Math.max(1500, Math.min(RING_MAX_LINES - 50, preSnap.size() + 12));
                    int chunks = 6;
                    int emitted = 0;
                    for (int c = 0; c < chunks; c++) {
                        nanoClock.addAndGet(15_000_000L);
                        int chunkEnd = ((c + 1) * targetLines) / chunks;
                        StringBuilder csb = new StringBuilder();
                        if (c == 0) {
                            csb.append("\u001B[2J\u001B[3J\u001B[H");
                        }
                        while (emitted < chunkEnd) {
                            if (emitted > 0) {
                                csb.append("\r\n");
                            }
                            if (emitted < preSnap.size()) {
                                String orig = preSnap.get(emitted).plainText().trim();
                                csb.append(orig.isEmpty() ? ("redraw-fill-" + emitted) : orig);
                            } else {
                                csb.append("redraw-tail-").append(logicalSeq++);
                            }
                            emitted++;
                        }
                        buffer.feedBytes(csb.toString().getBytes(StandardCharsets.UTF_8));
                        if (c < chunks - 1 && preSnap.size() > 2) {
                            Assertions.assertThat(buffer.snapshotLines(true).size() >= preSnap.size()).as("%s", "Shadow freeze dropped mid-redraw at step " + step).isTrue();
                        }
                    }
                    nanoClock.addAndGet(25_000_000L);
                    buffer.expirePendingFreezeIfDue(nanoClock.get());
                    commitSnapshotStep(buffer, ctrl, lv, lastCommittedCounter);
                    lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                    if (!prevAutoFollow) {
                        intentionalUserUnpin = true;
                    }
                }
            } else if (op < 46) {
                List<StyledLine> beforeSync = buffer.snapshotLines(true);
                buffer.feedBytes(
                        ("\u001B[?2026hSyncFrame-" + (logicalSeq++) + "\r\nSyncLineB\r\n")
                                .getBytes(StandardCharsets.UTF_8));
                Assertions.assertThat(buffer.snapshotLines(true).size()).as("%s", "?2026h must hold pre-sync frame before ?2026l").isEqualTo(beforeSync.size());
                if ((step & 3) == 0) {
                    nanoClock.addAndGet(AnsiTerminalBuffer.SYNC_OUTPUT_TIMEOUT_NANOS + 5_000_000L);
                    Assertions.assertThat(buffer.expirePendingFreezeIfDue(nanoClock.get())).isTrue();
                } else {
                    long revBeforeExit = buffer.outputRevision();
                    buffer.feedBytes("\u001B[?2026l".getBytes(StandardCharsets.UTF_8));
                    Assertions.assertThat(buffer.outputRevision() > revBeforeExit).isTrue();
                }
                commitSnapshotStep(buffer, ctrl, lv, lastCommittedCounter);
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                if (!prevAutoFollow) {
                    intentionalUserUnpin = true;
                }
            } else if (op < 55) {
                if (!ctrl.inAltScreen() && lv.canScrollUp() && lv.committedLines.size() > 8) {
                    intentionalUserUnpin = true;
                    ctrl.onTouchDown();
                    lv.paused = true;
                    ctrl.onTouchDragUpPastSlop(true);
                    int browseIdx = Math.max(1, rng.nextInt(Math.max(2, lv.committedLines.size() - 5)));
                    lv.pinnedAtBottom = false;
                    lv.setSelectionFromTop(browseIdx, -6);
                    ctrl.onGestureScrollObserved(false);
                    ctrl.setScrollAnchor(
                            TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                    ScrollAction endAct = ctrl.onGestureEndedBeforeFlush(false);
                    Assertions.assertThat(endAct).isEqualTo(ScrollAction.RESTORE_ANCHOR);
                    flushPausedIfAny(ctrl, lv);
                }
            } else if (op < 64) {
                if (!ctrl.inAltScreen() && lv.canScrollUp() && lv.committedLines.size() > 10) {
                    boolean flingToBottom = rng.nextBoolean();
                    ctrl.onTouchDown();
                    ctrl.onFlingStateChanged(true);
                    lv.paused = true;

                    String duringFling = "paused-during-fling-" + (logicalSeq++) + "\r\n";
                    buffer.feedBytes(duringFling.getBytes(StandardCharsets.UTF_8));
                    lv.pendingPausedLines = buffer.snapshotLines(true);

                    if (flingToBottom) {
                        lv.pinToExactBottom();
                        boolean atBottomBeforeFlush = lv.computeAtContentBottom();
                        Assertions.assertThat(atBottomBeforeFlush).isTrue();
                        ScrollAction preFlush = ctrl.onGestureEndedBeforeFlush(atBottomBeforeFlush);
                        Assertions.assertThat(preFlush).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
                        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
                        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(0);
                        flushPausedIfAny(ctrl, lv);
                        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
                        Assertions.assertThat(lv.computeAtContentBottom()).isTrue();
                    } else {
                        intentionalUserUnpin = true;
                        int targetIdx = Math.max(1, lv.committedLines.size() / 2);
                        lv.pinnedAtBottom = false;
                        lv.setSelectionFromTop(targetIdx, -4);
                        ctrl.onGestureScrollObserved(false);
                        ctrl.setScrollAnchor(
                                TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                        ScrollAction preFlush = ctrl.onGestureEndedBeforeFlush(false);
                        Assertions.assertThat(preFlush).isEqualTo(ScrollAction.RESTORE_ANCHOR);
                        flushPausedIfAny(ctrl, lv);
                        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.USER_BROWSED_UP);
                    }
                    lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                }
            } else if (op < 70) {
                ScrollAction act = ctrl.onJumpPillTapped();
                Assertions.assertThat(act).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
                Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
                Assertions.assertThat(ctrl.unreadLines()).isEqualTo(0);
                lv.pinToExactBottom();
            } else if (op < 78) {
                boolean toggleAuto = (rng.nextInt(4) == 0);
                if (toggleAuto) {
                    boolean nextAf = !ctrl.globalAutoFollow();
                    ctrl.onGlobalAutoFollowChanged(nextAf, lv.computeAtContentBottom());
                    if (!nextAf) {
                        intentionalUserUnpin = true;
                    }
                }
                if (!ctrl.inAltScreen()) {
                    ScrollAction act = ctrl.onUserPromptSubmitted();
                    Assertions.assertThat(act).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
                    lv.pinToExactBottom();
                    buffer.appendCommandBubble("cmd-" + step, "16:35");
                    buffer.feedBytes(("reply-" + (logicalSeq++) + "\r\n").getBytes(StandardCharsets.UTF_8));
                    commitSnapshotStep(buffer, ctrl, lv, lastCommittedCounter);
                    lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                    if (!ctrl.globalAutoFollow()) {
                        intentionalUserUnpin = true;
                    }
                }
            } else if (op < 85) {
                int nextRows = (lv.rows == 28) ? 14 : 28;
                lv.rows = nextRows;
                lv.viewportHeightPx = nextRows * lv.rowBaseHeightPx;
                if (ctrl.mode() == Mode.USER_BROWSED_UP && ctrl.scrollAnchor() == null) {
                    ctrl.setScrollAnchor(
                            TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                }
                buffer.resize(lv.cols, nextRows);
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                List<StyledLine> resizedSnap = buffer.snapshotLines(true);
                assertUniquePositiveLineIds(resizedSnap, step);
                lv.committedLines = resizedSnap;
                ScrollAction act = ctrl.onViewportHeightOrFontChanged();
                if (act == ScrollAction.PIN_EXACT_BOTTOM) {
                    lv.pinToExactBottom();
                } else if (ctrl.scrollAnchor() != null) {
                    int resolved = TerminalScrollController.resolveAnchoredIndex(lv.committedLines, ctrl.scrollAnchor());
                    lv.pinnedAtBottom = false;
                    lv.setSelectionFromTop(resolved, ctrl.scrollAnchor().topOffsetPx());
                    ctrl.setScrollAnchor(
                            TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                }
            } else if (op < 91) {
                int[] colChoices = {54, 68, 80, 96};
                int nextCols = colChoices[rng.nextInt(colChoices.length)];
                lv.cols = nextCols;
                lv.rowBaseHeightPx = (nextCols < 68) ? 36 : 28;
                if (ctrl.mode() == Mode.USER_BROWSED_UP && ctrl.scrollAnchor() == null) {
                    ctrl.setScrollAnchor(
                            TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                }
                ctrl.onTouchCancelledForMultiPointer();
                buffer.resize(nextCols, lv.rows);
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                lv.committedLines = buffer.snapshotLines(true);
                ScrollAction act = ctrl.onViewportHeightOrFontChanged();
                if (act == ScrollAction.PIN_EXACT_BOTTOM) {
                    lv.pinToExactBottom();
                } else if (ctrl.scrollAnchor() != null) {
                    int resolved = TerminalScrollController.resolveAnchoredIndex(lv.committedLines, ctrl.scrollAnchor());
                    lv.pinnedAtBottom = false;
                    lv.setSelectionFromTop(resolved, ctrl.scrollAnchor().topOffsetPx());
                    ctrl.setScrollAnchor(
                            TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
                }
            } else if (op < 95) {
                if (!buffer.isInAltScreen()) {
                    buffer.feedBytes("\u001B[?1049hAltTUI Frame\r\nStatus OK".getBytes(StandardCharsets.UTF_8));
                    ctrl.onAltScreenChanged(true);
                    Assertions.assertThat(ctrl.isJumpPillVisible()).isFalse();
                } else {
                    buffer.feedBytes("\u001B[?1049l".getBytes(StandardCharsets.UTF_8));
                    ctrl.onAltScreenChanged(false);
                }
                lastCommittedCounter = buffer.committedPrimaryLinesCounter();
                lv.committedLines = buffer.snapshotLines(true);
                if (ctrl.mode() == Mode.FOLLOWING_TAIL || ctrl.inAltScreen()) {
                    lv.pinToExactBottom();
                }
            } else {
                if (buffer.isInAltScreen()) {
                    buffer.feedBytes("\u001B[?1049l".getBytes(StandardCharsets.UTF_8));
                    ctrl.onAltScreenChanged(false);
                }
                boolean replayInFlight = rng.nextBoolean();
                ScrollAction act = rng.nextBoolean()
                        ? ctrl.onTabSelected(replayInFlight)
                        : ctrl.onForegroundResume(replayInFlight);
                Assertions.assertThat(act).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
                lv.pinToExactBottom();
                if (replayInFlight) {
                    Assertions.assertThat(ctrl.onReplaySettled()).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
                    lv.pinToExactBottom();
                }
            }

            if (prevMode == Mode.FOLLOWING_TAIL
                    && ctrl.globalAutoFollow()
                    && !intentionalUserUnpin
                    && ctrl.mode() != Mode.FOLLOWING_TAIL) {
                involuntaryTailDrops++;
                Assertions.fail("Involuntary FOLLOWING_TAIL -> USER_BROWSED_UP drop at step " + step + " (op=" + op + ")");
            }

            if (ctrl.mode() == Mode.FOLLOWING_TAIL && ctrl.globalAutoFollow()) {
                Assertions.assertThat(ctrl.unreadLines()).as("%s", "Non-zero unreadLines in FOLLOWING_TAIL at step " + step).isEqualTo(0);
                Assertions.assertThat(ctrl.isJumpPillVisible()).as("%s", "Jump pill visible in FOLLOWING_TAIL at step " + step).isFalse();
            }

            if (ctrl.mode() == Mode.USER_BROWSED_UP && !lv.committedLines.isEmpty()) {
                if (lv.firstVis < 0 || lv.firstVis >= lv.committedLines.size()) {
                    anchorDriftViolations++;
                    Assertions.fail("Out-of-bounds anchor index " + lv.firstVis + " at step " + step);
                }
            }
        }

        Assertions.assertThat(involuntaryTailDrops).isEqualTo(0);
        Assertions.assertThat(anchorDriftViolations).isEqualTo(0);
    }

    private static void flushPausedIfAny(TerminalScrollController ctrl, SimulatedListView lv) {
        lv.paused = false;
        if (lv.pendingPausedLines != null) {
            List<StyledLine> next = lv.pendingPausedLines;
            lv.pendingPausedLines = null;
            if (ctrl.mode() == Mode.FOLLOWING_TAIL) {
                lv.committedLines = next;
                lv.pinToExactBottom();
            } else {
                ScrollAnchor anchor = ctrl.scrollAnchor();
                if (anchor == null) {
                    anchor = TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx);
                }
                int resolved = TerminalScrollController.resolveAnchoredIndex(next, anchor);
                lv.committedLines = next;
                lv.pinnedAtBottom = false;
                lv.setSelectionFromTop(resolved, anchor != null ? anchor.topOffsetPx() : 0);
                ctrl.setScrollAnchor(
                        TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
            }
        }
    }

    private static void commitSnapshotStep(
            AnsiTerminalBuffer buffer,
            TerminalScrollController ctrl,
            SimulatedListView lv,
            long prevCommittedCounter) {
        List<StyledLine> next = buffer.snapshotLines(true);
        long curCommitted = buffer.committedPrimaryLinesCounter();
        int netAdded = buffer.isInAltScreen()
                ? 0
                : (int) Math.max(0L, curCommitted - prevCommittedCounter);

        ScrollAnchor preAnchor = null;
        if (ctrl.mode() == Mode.USER_BROWSED_UP) {
            preAnchor = TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx);
            ctrl.setScrollAnchor(preAnchor);
        }

        lv.committedLines = next;
        boolean atBottomNow = lv.computeAtContentBottom();
        ScrollAction act = ctrl.onOutputSnapshotCommitted(netAdded, atBottomNow);
        if (act == ScrollAction.PIN_EXACT_BOTTOM) {
            lv.pinToExactBottom();
        } else if (act == ScrollAction.RESTORE_ANCHOR && preAnchor != null && !next.isEmpty()) {
            int resolved = TerminalScrollController.resolveAnchoredIndex(next, preAnchor);
            int exactIdx = -1;
            if (preAnchor.anchorLineId() >= 0L) {
                for (int i = 0; i < next.size(); i++) {
                    if (next.get(i).lineId() == preAnchor.anchorLineId()) {
                        exactIdx = i;
                        break;
                    }
                }
            }
            if (exactIdx >= 0) {
                Assertions.assertThat(resolved).as("%s", "Anchor drifted from exact lineId!").isEqualTo(exactIdx);
            }
            lv.pinnedAtBottom = false;
            lv.setSelectionFromTop(resolved, preAnchor.topOffsetPx());
            ctrl.setScrollAnchor(
                    TerminalScrollController.captureAnchor(lv.committedLines, lv.firstVis, lv.topOffsetPx));
        }
    }

    private static void assertUniquePositiveLineIds(List<StyledLine> lines, int step) {
        Set<Long> seenHardParagraphIds = new HashSet<>();
        long prevId = -1L;
        for (int i = 0; i < lines.size(); i++) {
            StyledLine sl = lines.get(i);
            long id = sl.lineId();
            if (id > 0L) {
                boolean prevWrappedSamePara = (i > 0 && lines.get(i - 1).lineId() == id && lines.get(i - 1).softWrapped());
                if (!prevWrappedSamePara && id != prevId) {
                    Assertions.assertThat(seenHardParagraphIds.add(id)).as("%s", "Duplicate non-contiguous positive lineId " + id + " at step " + step).isTrue();
                }
                prevId = id;
            }
        }
    }

    @Test
    public void passiveGestureScrollObservedNeverSilentlyRepinsUserBrowsedUp() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        ctrl.onGestureScrollObserved(false);
        ScrollAnchor anchor = new ScrollAnchor(10, -4, 123L, 456L, 0L, 0L, 0L);
        ctrl.setScrollAnchor(anchor);
        ctrl.onGestureEndedBeforeFlush(false);
        ctrl.onOutputSnapshotCommitted(12, false);
        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(12);
        Assertions.assertThat(ctrl.isInteractionHold()).isFalse();

        // Passive layout/reflow/erase tick reporting atBottom=true while !isInteractionHold must NOT repin.
        ctrl.onGestureScrollObserved(true);
        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(12);
        Assertions.assertThat(ctrl.scrollAnchor()).isNotNull();
    }

    @Test
    public void sparseShadowEraseHoldsPastQuietWindowUntilRepaintOrMaxHold() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 2000);
        buf.feedBytes("line1\r\nline2\r\nline3\r\nline4\r\n".getBytes(StandardCharsets.UTF_8));
        // Clear screen + scrollback and draw only 1 sparse footer row.
        buf.feedBytes("\u001B[2J\u001B[3J\u001B[HFooter row 0".getBytes(StandardCharsets.UTF_8));
        long t0 = System.nanoTime();
        Assertions.assertThat(buf.isHoldingShadowEraseFreeze(t0)).isTrue();
        // Past 80ms quiet window (200ms) sparse single-row redraw must still hold pre-erase snapshot.
        Assertions.assertThat(buf.isHoldingShadowEraseFreeze(t0 + 200_000_000L)).isTrue();
        Assertions.assertThat(buf.nextPendingFreezeExpiryDelayMs(t0 + 200_000_000L) > 0L).isTrue();

        // Once >= 2 rows repaint and 80ms quiet elapses, freeze releases cleanly.
        buf.feedBytes("\r\nline2 repainted".getBytes(StandardCharsets.UTF_8));
        long tRepaint = System.nanoTime();
        Assertions.assertThat(buf.isHoldingShadowEraseFreeze(tRepaint + 120_000_000L)).isFalse();

        // Explicit clear with 0/1 row still releases cleanly once 800ms max hold elapses.
        buf.feedBytes("\r\nline3\r\nline4\r\n".getBytes(StandardCharsets.UTF_8));
        buf.feedBytes("\u001B[2J\u001B[3J\u001B[H".getBytes(StandardCharsets.UTF_8));
        long tClear = System.nanoTime();
        Assertions.assertThat(buf.isHoldingShadowEraseFreeze(tClear + 200_000_000L)).isTrue();
        Assertions.assertThat(buf.isHoldingShadowEraseFreeze(tClear + 850_000_000L)).isFalse();
    }
}
