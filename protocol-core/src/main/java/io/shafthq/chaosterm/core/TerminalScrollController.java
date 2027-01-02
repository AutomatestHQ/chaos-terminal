package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import java.util.List;

/**
 * Unified pure-JVM per-session scroll state machine replacing the former 5-way split scroll
 * guards with a single deterministic owner for {@link Mode}, unread primary-line counts,
 * interaction holds, post-replay bottom pins, and 64-bit FNV-1a trigram {@link ScrollAnchor}
 * restoration.
 */
public final class TerminalScrollController {

    public static final int BOTTOM_TOLERANCE_PX = 2;
    public static final int MAX_UNREAD_LINES = 9999;
    public static final int FNV_SPIRAL_RADIUS = 256;

    public enum Mode {
        FOLLOWING_TAIL,
        USER_BROWSED_UP
    }

    public enum ScrollAction {
        NONE,
        PIN_EXACT_BOTTOM,
        RESTORE_ANCHOR
    }

    public record ScrollAnchor(
            int oldFirstPos,
            int topOffsetPx,
            long anchorLineId,
            long oldMaxLineId,
            long prevHash64,
            long anchorHash64,
            long nextHash64) {}

    private Mode mode = Mode.FOLLOWING_TAIL;
    private int unreadLines = 0;
    private boolean inAltScreen = false;
    private boolean touchDown = false;
    private boolean coastingFling = false;
    private boolean globalAutoFollow = true;
    private boolean pendingPostReplayPin = false;
    private boolean pendingOneShotPromptPin = false;
    private ScrollAnchor scrollAnchor = null;

    public Mode mode() {
        return mode;
    }

    public boolean isFollowingTail() {
        return mode == Mode.FOLLOWING_TAIL;
    }

    public int unreadLines() {
        return unreadLines;
    }

    public boolean inAltScreen() {
        return inAltScreen;
    }

    public boolean touchDown() {
        return touchDown;
    }

    public boolean coastingFling() {
        return coastingFling;
    }

    public boolean isInteractionHold() {
        return touchDown || coastingFling;
    }

    public boolean globalAutoFollow() {
        return globalAutoFollow;
    }

    public void setGlobalAutoFollow(boolean enabled) {
        this.globalAutoFollow = enabled;
    }

    public boolean pendingPostReplayPin() {
        return pendingPostReplayPin;
    }

    public boolean pendingOneShotPromptPin() {
        return pendingOneShotPromptPin;
    }

    public ScrollAnchor scrollAnchor() {
        return scrollAnchor;
    }

    public void setScrollAnchor(ScrollAnchor anchor) {
        this.scrollAnchor = anchor;
    }

    public boolean isJumpPillVisible() {
        return !inAltScreen && mode == Mode.USER_BROWSED_UP;
    }

    public String formatJumpPillText() {
        if (unreadLines <= 0) {
            return "↓ End";
        }
        if (unreadLines > 999) {
            return "↓ 999+ new";
        }
        return "↓ " + unreadLines + " new";
    }

    public ScrollAction onColdLaunch() {
        return onColdLaunch(true);
    }

    public ScrollAction onColdLaunch(boolean replayInFlight) {
        this.mode = Mode.FOLLOWING_TAIL;
        this.unreadLines = 0;
        this.pendingOneShotPromptPin = false;
        this.pendingPostReplayPin = replayInFlight;
        this.scrollAnchor = null;
        return ScrollAction.PIN_EXACT_BOTTOM;
    }

    public ScrollAction onForegroundResume() {
        return onForegroundResume(false);
    }

    public ScrollAction onForegroundResume(boolean replayInFlight) {
        this.touchDown = false;
        this.coastingFling = false;
        this.mode = Mode.FOLLOWING_TAIL;
        this.unreadLines = 0;
        this.pendingOneShotPromptPin = false;
        this.pendingPostReplayPin = replayInFlight;
        this.scrollAnchor = null;
        return ScrollAction.PIN_EXACT_BOTTOM;
    }

    public ScrollAction onTabSelected() {
        return onTabSelected(false);
    }

    public ScrollAction onTabSelected(boolean replayInFlight) {
        this.touchDown = false;
        this.coastingFling = false;
        this.mode = Mode.FOLLOWING_TAIL;
        this.unreadLines = 0;
        this.pendingOneShotPromptPin = false;
        this.pendingPostReplayPin = replayInFlight;
        this.scrollAnchor = null;
        return ScrollAction.PIN_EXACT_BOTTOM;
    }

    public ScrollAction onJumpPillTapped() {
        this.touchDown = false;
        this.coastingFling = false;
        this.mode = Mode.FOLLOWING_TAIL;
        this.unreadLines = 0;
        this.pendingOneShotPromptPin = false;
        this.pendingPostReplayPin = false;
        this.scrollAnchor = null;
        return ScrollAction.PIN_EXACT_BOTTOM;
    }

    public ScrollAction onReplaySettled() {
        if (!this.pendingPostReplayPin) {
            return ScrollAction.NONE;
        }
        this.pendingPostReplayPin = false;
        if (this.mode == Mode.FOLLOWING_TAIL) {
            this.unreadLines = 0;
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        return ScrollAction.NONE;
    }

    public void onAltScreenChanged(boolean nextInAltScreen) {
        this.inAltScreen = nextInAltScreen;
        if (nextInAltScreen) {
            this.unreadLines = 0;
        }
    }

    public ScrollAction onUserPromptSubmitted() {
        if (this.inAltScreen) {
            return ScrollAction.NONE;
        }
        this.touchDown = false;
        this.coastingFling = false;
        this.pendingPostReplayPin = false;
        this.unreadLines = 0;
        this.scrollAnchor = null;
        if (this.globalAutoFollow) {
            this.mode = Mode.FOLLOWING_TAIL;
            this.pendingOneShotPromptPin = false;
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        this.pendingOneShotPromptPin = true;
        return ScrollAction.PIN_EXACT_BOTTOM;
    }

    public void onTouchDown() {
        this.touchDown = true;
        this.pendingPostReplayPin = false;
    }

    public void onTouchCancelledForMultiPointer() {
        this.touchDown = false;
        this.coastingFling = false;
    }

    public void onFlingStateChanged(boolean flingActive) {
        this.coastingFling = flingActive;
    }

    public void onTouchDragUpPastSlop() {
        onTouchDragUpPastSlop(true);
    }

    public void onTouchDragUpPastSlop(boolean canScrollVerticallyUp) {
        if (this.inAltScreen || !canScrollVerticallyUp) {
            return;
        }
        this.pendingPostReplayPin = false;
        this.pendingOneShotPromptPin = false;
        if (this.mode != Mode.USER_BROWSED_UP) {
            this.mode = Mode.USER_BROWSED_UP;
            this.unreadLines = 0;
        }
    }

    public void onGestureScrollObserved(boolean atContentBottom) {
        if (this.inAltScreen) {
            return;
        }
        if (isInteractionHold()) {
            if (atContentBottom) {
                this.mode = Mode.FOLLOWING_TAIL;
                this.unreadLines = 0;
                this.scrollAnchor = null;
            } else {
                this.pendingPostReplayPin = false;
                this.pendingOneShotPromptPin = false;
                if (this.mode != Mode.USER_BROWSED_UP) {
                    this.mode = Mode.USER_BROWSED_UP;
                    this.unreadLines = 0;
                }
            }
        }
        // Passive layout/reflow/output ticks (!isInteractionHold) must NEVER silently flip
        // USER_BROWSED_UP back to FOLLOWING_TAIL; only explicit user actions (jump pill tap,
        // prompt submit, or deliberate drag/fling reaching bottom) re-pin the viewport.
    }

    /**
     * Unpause-Before-Flush Invariant: Must be evaluated on {@code ACTION_UP} / {@code SCROLL_STATE_IDLE}
     * against the currently rendered {@code ListView} BEFORE flushing {@code pendingPausedLines}.
     */
    public ScrollAction onGestureEndedBeforeFlush(boolean atContentBottom) {
        this.touchDown = false;
        this.coastingFling = false;
        if (!this.inAltScreen && atContentBottom) {
            this.mode = Mode.FOLLOWING_TAIL;
            this.unreadLines = 0;
            this.scrollAnchor = null;
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        return (this.mode == Mode.FOLLOWING_TAIL)
                ? ScrollAction.PIN_EXACT_BOTTOM
                : ScrollAction.RESTORE_ANCHOR;
    }

    public void onGlobalAutoFollowChanged(boolean enabled, boolean currentlyAtContentBottom) {
        this.globalAutoFollow = enabled;
        if (!enabled && !this.inAltScreen && !currentlyAtContentBottom && this.mode != Mode.USER_BROWSED_UP) {
            this.mode = Mode.USER_BROWSED_UP;
            this.unreadLines = 0;
        }
    }

    public ScrollAction onOutputSnapshotCommitted(int netAddedLines) {
        return onOutputSnapshotCommitted(netAddedLines, this.mode == Mode.FOLLOWING_TAIL);
    }

    public ScrollAction onOutputSnapshotCommitted(int netAddedLines, boolean currentlyAtContentBottom) {
        if (this.inAltScreen) {
            this.unreadLines = 0;
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        if (this.pendingOneShotPromptPin) {
            this.pendingOneShotPromptPin = false;
            this.unreadLines = 0;
            this.scrollAnchor = null;
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        if (this.mode == Mode.FOLLOWING_TAIL) {
            if (this.globalAutoFollow) {
                this.unreadLines = 0;
                this.scrollAnchor = null;
                return ScrollAction.PIN_EXACT_BOTTOM;
            }
            if (!currentlyAtContentBottom && netAddedLines > 0) {
                this.mode = Mode.USER_BROWSED_UP;
                this.unreadLines = Math.min(MAX_UNREAD_LINES, Math.max(0, netAddedLines));
                return ScrollAction.RESTORE_ANCHOR;
            }
            return ScrollAction.NONE;
        }
        this.unreadLines = Math.min(MAX_UNREAD_LINES, this.unreadLines + Math.max(0, netAddedLines));
        return ScrollAction.RESTORE_ANCHOR;
    }

    public void onDeferredOutputWhilePaused(int netAddedLines) {
        if (!this.inAltScreen
                && this.mode == Mode.USER_BROWSED_UP
                && netAddedLines > 0) {
            this.unreadLines = Math.min(MAX_UNREAD_LINES, this.unreadLines + netAddedLines);
        }
    }

    public void onLazyHistoryExpansionStarted() {
        this.pendingPostReplayPin = false;
        this.pendingOneShotPromptPin = false;
    }

    public ScrollAction onViewportHeightOrFontChanged() {
        if (this.mode == Mode.FOLLOWING_TAIL) {
            return ScrollAction.PIN_EXACT_BOTTOM;
        }
        return ScrollAction.RESTORE_ANCHOR;
    }

    public void enterUserBrowsedUpForSearch() {
        if (!this.inAltScreen) {
            this.pendingPostReplayPin = false;
            this.pendingOneShotPromptPin = false;
            if (this.mode != Mode.USER_BROWSED_UP) {
                this.mode = Mode.USER_BROWSED_UP;
                this.unreadLines = 0;
            }
        }
    }

    public static boolean isAtContentBottom(
            int totalCount,
            int firstVisiblePos,
            int childCount,
            int lastChildBottom,
            int viewportBottom) {
        if (totalCount <= 0 || childCount <= 0) {
            return true;
        }
        int lastVis = firstVisiblePos + childCount - 1;
        if (lastVis < totalCount - 1) {
            return false;
        }
        return (lastChildBottom - viewportBottom) <= BOTTOM_TOLERANCE_PX;
    }

    public static long findMaxLineId(List<StyledLine> lines) {
        if (lines == null || lines.isEmpty()) {
            return -1L;
        }
        for (int i = lines.size() - 1; i >= 0; i--) {
            StyledLine sl = lines.get(i);
            if (sl != null && sl.lineId() >= 0L) {
                return sl.lineId();
            }
        }
        return -1L;
    }

    public static long findHeadLineId(List<StyledLine> lines) {
        if (lines == null || lines.isEmpty()) {
            return -1L;
        }
        for (int i = 0, n = lines.size(); i < n; i++) {
            StyledLine sl = lines.get(i);
            if (sl != null && sl.lineId() >= 0L) {
                return sl.lineId();
            }
        }
        return -1L;
    }

    public static ScrollAnchor captureAnchor(List<StyledLine> lines, int firstPos, int topOffsetPx) {
        if (lines == null || lines.isEmpty()) {
            return null;
        }
        int size = lines.size();
        int idx = Math.max(0, Math.min(firstPos, size - 1));
        StyledLine cur = lines.get(idx);
        long anchorId = (cur != null) ? cur.lineId() : -1L;
        long oldMaxId = findMaxLineId(lines);
        long prevH = (idx > 0 && lines.get(idx - 1) != null)
                ? lines.get(idx - 1).contentHash64()
                : 0L;
        long curH = (cur != null) ? cur.contentHash64() : 0L;
        long nextH = (idx + 1 < size && lines.get(idx + 1) != null)
                ? lines.get(idx + 1).contentHash64()
                : 0L;
        return new ScrollAnchor(idx, topOffsetPx, anchorId, oldMaxId, prevH, curH, nextH);
    }

    public static int resolveAnchoredIndex(List<StyledLine> nextLines, ScrollAnchor anchor) {
        if (nextLines == null || nextLines.isEmpty() || anchor == null) {
            return 0;
        }
        int size = nextLines.size();
        int clampedOld = Math.max(0, Math.min(anchor.oldFirstPos(), size - 1));
        long targetId = anchor.anchorLineId();

        // 1. Direct or spiral search by monotonic lineId (normalized to paragraph head)
        if (targetId >= 0L) {
            StyledLine direct = nextLines.get(clampedOld);
            if (direct != null && direct.lineId() == targetId) {
                int head = clampedOld;
                while (head > 0 && nextLines.get(head - 1) != null && nextLines.get(head - 1).lineId() == targetId) {
                    head--;
                }
                return head;
            }
            int maxDelta = Math.max(clampedOld, (size - 1) - clampedOld);
            for (int d = 1; d <= maxDelta; d++) {
                int left = clampedOld - d;
                if (left >= 0) {
                    StyledLine lItem = nextLines.get(left);
                    if (lItem != null && lItem.lineId() == targetId) {
                        int head = left;
                        while (head > 0 && nextLines.get(head - 1) != null && nextLines.get(head - 1).lineId() == targetId) {
                            head--;
                        }
                        return head;
                    }
                }
                int right = clampedOld + d;
                if (right < size) {
                    StyledLine rItem = nextLines.get(right);
                    if (rItem != null && rItem.lineId() == targetId) {
                        int head = right;
                        while (head > 0 && nextLines.get(head - 1) != null && nextLines.get(head - 1).lineId() == targetId) {
                            head--;
                        }
                        return head;
                    }
                }
            }
        }

        // 2. CSI 3 J full-transcript lineId re-minting (headId > oldMaxLineId) or screen-row anchor:
        //    Spiral outward d = 0..256 from clampedOld matching 3-line FNV-1a trigram, then single non-blank hash.
        int radius = Math.min(FNV_SPIRAL_RADIUS, Math.max(clampedOld, (size - 1) - clampedOld));
        boolean nonBlankTrigram =
                (anchor.anchorHash64() != 0L && anchor.anchorHash64() != StyledLine.EMPTY_CONTENT_HASH64)
                        || (anchor.prevHash64() != 0L && anchor.prevHash64() != StyledLine.EMPTY_CONTENT_HASH64)
                        || (anchor.nextHash64() != 0L && anchor.nextHash64() != StyledLine.EMPTY_CONTENT_HASH64);
        if (nonBlankTrigram) {
            for (int d = 0; d <= radius; d++) {
                if (d == 0) {
                    if (matchesTrigram(nextLines, clampedOld, anchor)) {
                        return clampedOld;
                    }
                } else {
                    int left = clampedOld - d;
                    if (left >= 0 && matchesTrigram(nextLines, left, anchor)) {
                        return left;
                    }
                    int right = clampedOld + d;
                    if (right < size && matchesTrigram(nextLines, right, anchor)) {
                        return right;
                    }
                }
            }
        }

        long targetHash = anchor.anchorHash64();
        if (targetHash != 0L && targetHash != StyledLine.EMPTY_CONTENT_HASH64) {
            for (int d = 0; d <= radius; d++) {
                if (d == 0) {
                    if (lineHashAt(nextLines, clampedOld) == targetHash) {
                        return clampedOld;
                    }
                } else {
                    int left = clampedOld - d;
                    if (left >= 0 && lineHashAt(nextLines, left) == targetHash) {
                        return left;
                    }
                    int right = clampedOld + d;
                    if (right < size && lineHashAt(nextLines, right) == targetHash) {
                        return right;
                    }
                }
            }
        }

        return clampedOld;
    }

    private static long lineHashAt(List<StyledLine> lines, int idx) {
        if (idx < 0 || idx >= lines.size()) {
            return 0L;
        }
        StyledLine sl = lines.get(idx);
        return (sl != null) ? sl.contentHash64() : 0L;
    }

    private static boolean matchesTrigram(List<StyledLine> lines, int idx, ScrollAnchor anchor) {
        if (lineHashAt(lines, idx) != anchor.anchorHash64()) {
            return false;
        }
        long prevH = (idx > 0) ? lineHashAt(lines, idx - 1) : 0L;
        if (prevH != anchor.prevHash64()) {
            return false;
        }
        long nextH = (idx + 1 < lines.size()) ? lineHashAt(lines, idx + 1) : 0L;
        return nextH == anchor.nextHash64();
    }
}
