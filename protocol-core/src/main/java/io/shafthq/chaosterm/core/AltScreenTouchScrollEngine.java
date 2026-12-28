package io.shafthq.chaosterm.core;

/**
 * Pure-JVM sub-pixel row-step accumulator, latched start-cell coordinate resolver, xterm Alternate
 * Scroll ({@code DECSET ?1007h}) fallback encoder, and bidirectional PTY geometry sync predicate
 * for {@code ?1049h} alternate-screen TUIs (Grok CLI, vim, lazygit, htop, tmux).
 */
public final class AltScreenTouchScrollEngine {

    public static final int MAX_TICKS_PER_FRAME = 8;
    public static final float STEP_ROW_HEIGHT_FRACTION = 0.85f;
    public static final float MIN_STEP_PX = 10.0f;

    private boolean slopCommitted = false;
    private float lastTouchY = 0f;
    private float residualDyPx = 0f;
    private int latchedCol1Based = 1;
    private int latchedRow1Based = 1;

    public record StepBatch(boolean committed, boolean scrollUp, int ticks) {
        public static final StepBatch NONE = new StepBatch(false, false, 0);
    }

    public void beginGesture(
            float startY,
            int candidateCol1Based,
            int candidateRow1Based,
            int bufferCols,
            int bufferRows) {
        this.slopCommitted = false;
        this.lastTouchY = startY;
        this.residualDyPx = 0f;
        int safeCols = Math.max(1, bufferCols);
        int safeRows = Math.max(1, bufferRows);
        this.latchedCol1Based =
                candidateCol1Based >= 1 && candidateCol1Based <= safeCols
                        ? candidateCol1Based
                        : Math.max(1, safeCols / 2);
        this.latchedRow1Based =
                candidateRow1Based >= 1 && candidateRow1Based <= safeRows
                        ? candidateRow1Based
                        : Math.max(1, safeRows / 2);
    }

    public void resetGesture() {
        this.slopCommitted = false;
        this.residualDyPx = 0f;
    }

    public boolean isSlopCommitted() {
        return slopCommitted;
    }

    public int latchedCol1Based() {
        return latchedCol1Based;
    }

    public int latchedRow1Based() {
        return latchedRow1Based;
    }

    public static float computeStepPx(float rowHeightPx) {
        if (Float.isNaN(rowHeightPx) || Float.isInfinite(rowHeightPx) || rowHeightPx <= 0f) {
            return 28.0f;
        }
        return Math.max(MIN_STEP_PX, rowHeightPx * STEP_ROW_HEIGHT_FRACTION);
    }

    /**
     * Processes a touch {@code ACTION_MOVE} sample. Returns {@link StepBatch#NONE} with {@code
     * committed == false} while total displacement remains below {@code touchSlopPx} so single taps
     * and long presses are never swallowed.
     */
    public StepBatch onTouchMove(float currentY, float touchSlopPx, float stepPx) {
        float safeSlop = Math.max(1f, touchSlopPx);
        float safeStep = Math.max(MIN_STEP_PX, stepPx);
        if (!this.slopCommitted) {
            float totalDy = currentY - this.lastTouchY;
            if (Math.abs(totalDy) < safeSlop) {
                return StepBatch.NONE;
            }
            this.slopCommitted = true;
            float excess =
                    totalDy > 0f
                            ? Math.max(0f, totalDy - safeSlop)
                            : Math.min(0f, totalDy + safeSlop);
            this.lastTouchY = currentY;
            this.residualDyPx = excess + Math.copySign(safeStep, totalDy);
        } else {
            float frameDy = currentY - this.lastTouchY;
            this.lastTouchY = currentY;
            this.residualDyPx += frameDy;
        }
        return drainTicks(safeStep);
    }

    /** Feeds an {@code OverScroller} frame delta (in pixels) during kinetic fling coasting. */
    public StepBatch onFlingDelta(float deltaYPx, float stepPx) {
        if (Float.isNaN(deltaYPx) || Float.isInfinite(deltaYPx) || deltaYPx == 0f) {
            return this.slopCommitted ? new StepBatch(true, false, 0) : StepBatch.NONE;
        }
        this.slopCommitted = true;
        this.residualDyPx += deltaYPx;
        return drainTicks(Math.max(MIN_STEP_PX, stepPx));
    }

    private StepBatch drainTicks(float safeStep) {
        int rawTicks = (int) (this.residualDyPx / safeStep);
        if (rawTicks == 0) {
            return new StepBatch(true, this.residualDyPx >= 0f, 0);
        }
        this.residualDyPx -= rawTicks * safeStep;
        boolean scrollUp = rawTicks > 0;
        int clampedTicks = Math.min(MAX_TICKS_PER_FRAME, Math.abs(rawTicks));
        return new StepBatch(true, scrollUp, clampedTicks);
    }

    /**
     * Encodes an xterm {@code DECSET ?1007h} Alternate Scroll fallback sequence when {@code
     * inAltScreen && mouseTrackingMode == 0}, honoring {@code DECCKM (?1h)} application cursor keys.
     */
    public static String encodeAlternateScrollFallback(
            boolean scrollUp, boolean applicationCursorKeys) {
        if (scrollUp) {
            return applicationCursorKeys ? "\u001BOA" : "\u001B[A";
        }
        return applicationCursorKeys ? "\u001BOB" : "\u001B[B";
    }

    /**
     * Returns {@code true} whenever a desktop-shared / {@code tmux:*} session's authoritative PTY
     * geometry differs from the phone viewport in EITHER columns OR rows (covering ultrawide
     * desktop panes, narrow multi-client-clamped panes, and shorter height-clamped panes).
     */
    public static boolean shouldOfferPtyGeometrySync(
            int serverCols, int serverRows, int phoneCols, int phoneRows) {
        if (serverCols <= 0 || serverRows <= 0 || phoneCols <= 0 || phoneRows <= 0) {
            return false;
        }
        return serverCols != phoneCols || serverRows != phoneRows;
    }

    /**
     * Returns {@code true} when touch drag and fling gestures should be routed to terminal mouse
     * wheel / alternate-scroll events instead of local primary-scrollback scrolling: either the
     * terminal is in alternate screen ({@code ?1049h}) with mouse tracking or {@code ?1007h}, OR a
     * primary-screen inline TUI (Codex CLI, Claude Code) has enabled DEC mouse tracking
     * ({@code ?1000h/?1002h/?1003h}).
     */
    public static boolean shouldRouteTouchScrollToTerminal(
            boolean inAltScreen, int mouseTrackingMode, boolean alternateScrollEnabled) {
        if (mouseTrackingMode != 0) {
            return true;
        }
        return inAltScreen && alternateScrollEnabled;
    }

    public static boolean containsSingleCellBoxOrBlockGlyph(CharSequence text) {
        if (text == null) {
            return false;
        }
        for (int i = 0, n = text.length(); i < n; i++) {
            char c = text.charAt(i);
            if ((c >= '\u2500' && c <= '\u259F') || (c >= '\u2800' && c <= '\u28FF')) {
                return true;
            }
        }
        return false;
    }
}
