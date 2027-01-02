package io.shafthq.chaosterm.protocol;

/** Pure JDK-17 mobile cursor, edge-fade, and viewport-tier policy (ADR-MOB-ARCH-004/005). */
public final class MobileCursorAndStripPolicy {
  public static final int ALPHA_ACTIVE_SOLID = 0xFF;
  public static final int ALPHA_DIMMED_CONTEXT = 0x61;
  public static final int ALPHA_MUTED_ANCHOR = 0x38;

  private MobileCursorAndStripPolicy() {}

  public record CursorFocusState(
      boolean composerCaretVisible, int terminalCursorAlpha, boolean blinkAllowed) {}

  public enum ViewportTier {
    ULTRA_NARROW,
    MOBILE_PORTRAIT,
    COMPACT_TABLET,
    DESKTOP
  }

  public static CursorFocusState resolveCursorFocus(
      boolean rawInputMode,
      boolean imeVisible,
      boolean hasDraftText,
      boolean hasWindowFocus,
      boolean modalOrDrawerOpen,
      boolean reducedMotion) {
    if (modalOrDrawerOpen || !hasWindowFocus) {
      return new CursorFocusState(false, ALPHA_MUTED_ANCHOR, false);
    }
    boolean composerCaret = !rawInputMode && (imeVisible || hasDraftText);
    int termAlpha = composerCaret ? ALPHA_DIMMED_CONTEXT : ALPHA_ACTIVE_SOLID;
    return new CursorFocusState(composerCaret, termAlpha, !reducedMotion && composerCaret);
  }

  public static float computeProportionalEdgeFadeStrength(
      int scrollOffsetPx, int viewportExtentPx, int contentRangePx, int fadeZonePx) {
    if (fadeZonePx <= 0 || viewportExtentPx <= 0 || contentRangePx <= viewportExtentPx || scrollOffsetPx <= 0) {
      return 0.0f;
    }
    long remainingPx = (long) contentRangePx - viewportExtentPx - scrollOffsetPx;
    return remainingPx <= 0 ? 0.0f : (float) Math.min(1.0, remainingPx / (double) fadeZonePx);
  }

  public static ViewportTier classifyColumns(int cols) {
    if (cols < 45) return ViewportTier.ULTRA_NARROW;
    if (cols <= 74) return ViewportTier.MOBILE_PORTRAIT;
    if (cols <= 99) return ViewportTier.COMPACT_TABLET;
    return ViewportTier.DESKTOP;
  }

  public static int safeAutowrapBudget(int cols) {
    return (cols <= 1) ? 1 : (cols - 1);
  }

  public static int recommendedUrlWrapJoinRows(int cols) {
    if (cols < 80) return 6;
    if (cols < 120) return 3;
    return 2;
  }
}
