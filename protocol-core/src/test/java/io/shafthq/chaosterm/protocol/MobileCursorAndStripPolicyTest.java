package io.shafthq.chaosterm.protocol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import io.shafthq.chaosterm.protocol.MobileCursorAndStripPolicy.CursorFocusState;
import io.shafthq.chaosterm.protocol.MobileCursorAndStripPolicy.ViewportTier;
import org.testng.annotations.Test;

/** Unit tests for {@link MobileCursorAndStripPolicy} (ADR-MOB-ARCH-004/005). */
public final class MobileCursorAndStripPolicyTest {
  @Test
  public void resolveCursorFocusSatisfiesSinglePrimaryCursorAll64States() {
    int count = 0;
    for (int mask = 0; mask < 64; mask++) {
      boolean raw = (mask & 1) != 0, ime = (mask & 2) != 0, draft = (mask & 4) != 0;
      boolean focus = (mask & 8) != 0, modal = (mask & 16) != 0, reduced = (mask & 32) != 0;
      CursorFocusState s = MobileCursorAndStripPolicy.resolveCursorFocus(raw, ime, draft, focus, modal, reduced);
      assertThat(s.composerCaretVisible() && s.terminalCursorAlpha() == 0xFF).isFalse();
      if (modal || !focus) {
        assertThat(s).isEqualTo(new CursorFocusState(false, 0x38, false));
      } else if (!raw && (ime || draft)) {
        assertThat(s).isEqualTo(new CursorFocusState(true, 0x61, !reduced));
      } else {
        assertThat(s).isEqualTo(new CursorFocusState(false, 0xFF, false));
      }
      count++;
    }
    assertThat(count).isEqualTo(64);
  }

  @Test
  public void edgeFadeRespectsBoundariesRampAndOverflowSafety() {
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(0, 200, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(-5, 200, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, 0, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, -1, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, 400, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, 500, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(200, 200, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(201, 200, 400, 40)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, 200, 400, 0)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(10, 200, 400, -1)).isEqualTo(0.0f);
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(180, 200, 400, 40)).isCloseTo(0.5f, within(1e-5f));
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(190, 200, 400, 40)).isCloseTo(0.25f, within(1e-5f));
    assertThat(MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(50, 200, 400, 40)).isEqualTo(1.0f);
    assertThat(
        MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(
            Integer.MAX_VALUE - 1020, 1000, Integer.MAX_VALUE, 40))
        .isCloseTo(0.5f, within(1e-5f));
    assertThat(
        MobileCursorAndStripPolicy.computeProportionalEdgeFadeStrength(
            Integer.MAX_VALUE - 20, 1000, Integer.MAX_VALUE, 40))
        .isEqualTo(0.0f);
  }

  @Test
  public void viewportTiersAnd69ColBudgetsMatchContract() {
    assertThat(MobileCursorAndStripPolicy.classifyColumns(44)).isEqualTo(ViewportTier.ULTRA_NARROW);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(45)).isEqualTo(ViewportTier.MOBILE_PORTRAIT);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(69)).isEqualTo(ViewportTier.MOBILE_PORTRAIT);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(74)).isEqualTo(ViewportTier.MOBILE_PORTRAIT);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(75)).isEqualTo(ViewportTier.COMPACT_TABLET);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(99)).isEqualTo(ViewportTier.COMPACT_TABLET);
    assertThat(MobileCursorAndStripPolicy.classifyColumns(100)).isEqualTo(ViewportTier.DESKTOP);
    assertThat(MobileCursorAndStripPolicy.safeAutowrapBudget(-1)).isEqualTo(1);
    assertThat(MobileCursorAndStripPolicy.safeAutowrapBudget(0)).isEqualTo(1);
    assertThat(MobileCursorAndStripPolicy.safeAutowrapBudget(1)).isEqualTo(1);
    assertThat(MobileCursorAndStripPolicy.safeAutowrapBudget(69)).isEqualTo(68);
    assertThat(MobileCursorAndStripPolicy.recommendedUrlWrapJoinRows(69)).isEqualTo(6);
    assertThat(MobileCursorAndStripPolicy.recommendedUrlWrapJoinRows(79)).isEqualTo(6);
    assertThat(MobileCursorAndStripPolicy.recommendedUrlWrapJoinRows(80)).isEqualTo(3);
    assertThat(MobileCursorAndStripPolicy.recommendedUrlWrapJoinRows(119)).isEqualTo(3);
    assertThat(MobileCursorAndStripPolicy.recommendedUrlWrapJoinRows(120)).isEqualTo(2);
  }
}
