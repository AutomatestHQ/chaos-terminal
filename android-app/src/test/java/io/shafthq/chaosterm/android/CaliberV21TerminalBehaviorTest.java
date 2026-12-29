package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.ComponentId;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.ComponentState;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.StateStyle;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.DohertyFlowBudget;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FittsHitTargetGuard;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FrequencyZeroGate;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FrequencyZeroGate.PathKind;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.HicksProgressiveDisclosure;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.MaskedDirectionalReveal;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.MaskedDirectionalReveal.Direction;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.RubberBandBoundary;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.StagedFocusScrim;
import java.lang.reflect.Method;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM behavioral tests exercising real {@link CaliberTerminalMotion} and
 * {@link CaliberTerminalComponents} methods without android.jar stub failures.
 */
public final class CaliberV21TerminalBehaviorTest {

    private static final List<String> ALL_FACTORY_METHODS = List.of(
            "createSquircleBadge",
            "createActionButton",
            "createCalmPill",
            "createCardSurface",
            "createSharedModalSheet",
            "createSegmentedSwitch",
            "createStatusIndicator",
            "createDisclosurePanel",
            "createToastBanner",
            "createSearchCommandBar",
            "createMetricTile",
            "createEmptyErrorState");

    @Test
    public void testFrequencyZeroGateAndReducedMotion() {
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.PTY_OUTPUT, 220L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.KEYBAR_KEYSTROKE, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.COMMAND_PALETTE_NAV, 240L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.ARROW_NAV, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.TAB_MODIFIER, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_CONFIRM, 220L, true)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_SHEET, 320L, true)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_CONFIRM, 220L, false)).isEqualTo(220L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_SHEET, 900L, false))
                .isEqualTo(DohertyFlowBudget.MAX_SETTLE_MS);
        Assertions.assertThat(FrequencyZeroGate.durationMs(null, 200L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.allowsSigwinch(PathKind.LOW_FREQ_SHEET)).isFalse();
        Assertions.assertThat(FrequencyZeroGate.allowsSigwinch(PathKind.PTY_OUTPUT)).isFalse();
    }

    @Test
    public void testBlurCapAndRubberBandOverflowSafety() {
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(20.0f)).isEqualTo(8.0f);
        Assertions.assertThat(FrequencyZeroGate.sanitizedBlurPx(20.0f)).isEqualTo(8.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(5.0f)).isEqualTo(5.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(-3.0f)).isEqualTo(0.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(Float.NaN)).isEqualTo(0.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(Float.POSITIVE_INFINITY)).isEqualTo(0.0f);

        double huge = RubberBandBoundary.compute(1e20, 1e20);
        Assertions.assertThat(Double.isFinite(huge)).isTrue();
        Assertions.assertThat(huge).isGreaterThan(0.0d).isLessThan(1e20);

        double hugeNeg = RubberBandBoundary.compute(-1e20, 1e20);
        Assertions.assertThat(Double.isFinite(hugeNeg)).isTrue();
        Assertions.assertThat(hugeNeg).isEqualTo(-huge);

        double maxFinite = RubberBandBoundary.compute(Double.MAX_VALUE, Double.MAX_VALUE);
        Assertions.assertThat(Double.isFinite(maxFinite)).isTrue();
        Assertions.assertThat(maxFinite).isGreaterThan(0.0d);

        Assertions.assertThat(RubberBandBoundary.compute(100.0d, 400.0d)).isCloseTo(68.75d, Assertions.within(1e-9));
        Assertions.assertThat(RubberBandBoundary.compute(0.0d, 400.0d)).isEqualTo(0.0d);
        Assertions.assertThat(RubberBandBoundary.compute(100.0d, 0.0d)).isEqualTo(0.0d);
        Assertions.assertThat(RubberBandBoundary.compute(Double.NaN, 400.0d)).isEqualTo(0.0d);
    }

    @Test
    public void testMaskedDirectionalRevealRtlInversion() {
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, false, false))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, false, true))
                .isEqualTo(-24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.END, 2.0f, false, false))
                .isEqualTo(-24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.END, 2.0f, false, true))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.UP, 2.0f, false, true))
                .isEqualTo(0.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, true, true))
                .isEqualTo(0.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationY(Direction.UP, 2.0f, false))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationY(Direction.DOWN, 2.0f, false))
                .isEqualTo(-24.0f);
    }

    @Test
    public void testHicksFittsAndDohertyGuards() {
        Assertions.assertThat(HicksProgressiveDisclosure.requireSinglePrimaryCta(0)).isEqualTo(0);
        Assertions.assertThat(HicksProgressiveDisclosure.requireSinglePrimaryCta(1)).isEqualTo(1);
        Assertions.assertThatThrownBy(() -> HicksProgressiveDisclosure.requireSinglePrimaryCta(2))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> HicksProgressiveDisclosure.requireSinglePrimaryCta(-1))
                .isInstanceOf(IllegalArgumentException.class);

        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createActionButton(
                        null, "Save", true, 0, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createActionButton(
                        null, "Save", true, 2, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createCardSurface(
                        null, 1, 8, 12, 2, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createSharedModalSheet(
                        null, "Sheet", 2, false, ComponentState.DEFAULT, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createDisclosurePanel(
                        null, "Details", 2, false, ComponentState.DEFAULT, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createEmptyErrorState(
                        null, "Empty", "None", "Retry", 0, true, false, ComponentState.ERROR, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createEmptyErrorState(
                        null, "Empty", "None", "Retry", 2, true, false, ComponentState.ERROR, null))
                .isInstanceOf(IllegalArgumentException.class);

        Assertions.assertThat(FittsHitTargetGuard.ANDROID_MIN_DP).isEqualTo(48);
        Assertions.assertThat(FittsHitTargetGuard.IOS_MIN_PT).isEqualTo(48);
        Assertions.assertThat(FittsHitTargetGuard.meetsAndroidFloorDp(48)).isTrue();
        Assertions.assertThat(FittsHitTargetGuard.meetsAndroidFloorDp(44)).isFalse();
        Assertions.assertThat(FittsHitTargetGuard.expandInsetPx(34, 48)).isEqualTo(7);

        DohertyFlowBudget.requireWithinBudget(100L, 380L);
        Assertions.assertThatThrownBy(() -> DohertyFlowBudget.requireWithinBudget(101L, 300L))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> DohertyFlowBudget.requireWithinBudget(50L, 381L))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThat(CaliberTerminalMotion.isReducedMotionEnabled(null)).isFalse();
    }

    @Test
    public void testTwelveComponentsEightStatesColorsAndFactoriesPresent() {
        Assertions.assertThat(CaliberTerminalComponents.ALL_COMPONENTS).hasSize(12);
        Assertions.assertThat(CaliberTerminalComponents.ALL_STATES).hasSize(8);
        Assertions.assertThat(CaliberTerminalComponents.concentricOuterRadiusDp(8, 12)).isEqualTo(20);

        Assertions.assertThat(CaliberTerminalComponents.DARK_CTA).isEqualTo(0xFFE11D48);
        Assertions.assertThat(CaliberTerminalComponents.statusErrorColor(false)).isEqualTo(0xFFF87171);
        Assertions.assertThat(CaliberTerminalComponents.statusErrorColor(true)).isEqualTo(0xFFC4162A);
        Assertions.assertThat(CaliberTerminalComponents.statusConnectedColor(true)).isEqualTo(0xFF15803D);
        Assertions.assertThat(CaliberTerminalComponents.statusConnectedColor(false)).isEqualTo(0xFF22C55E);
        Assertions.assertThat(CaliberTerminalComponents.statusReconnectingColor(true)).isEqualTo(0xFFB45309);
        Assertions.assertThat(CaliberTerminalComponents.statusReconnectingColor(false)).isEqualTo(0xFFF59E0B);
        Assertions.assertThat(CaliberTerminalComponents.statusInactiveColor(false)).isEqualTo(0xFF64748B);

        for (ComponentId id : CaliberTerminalComponents.ALL_COMPONENTS) {
            for (ComponentState state : CaliberTerminalComponents.ALL_STATES) {
                for (boolean isLight : new boolean[] {true, false}) {
                    StateStyle style = CaliberTerminalComponents.resolveStateStyle(id, state, isLight);
                    Assertions.assertThat(style).isNotNull();
                    if (state == ComponentState.LOADING) {
                        Assertions.assertThat(style.showSpinner).isTrue();
                        Assertions.assertThat(style.enabled).isFalse();
                    }
                    if (state == ComponentState.FOCUS_VISIBLE) {
                        Assertions.assertThat(style.focusRingArgb).isNotEqualTo(0);
                        Assertions.assertThat(style.borderWidthDp).isEqualTo(2);
                    }
                }
            }
        }

        StateStyle defaultPrimary =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_ACTION_BUTTON, ComponentState.DEFAULT, false);
        Assertions.assertThat(defaultPrimary.bgArgb).isEqualTo(0xFFE11D48);
        Assertions.assertThat(defaultPrimary.borderWidthDp).isEqualTo(0);

        StateStyle darkCardTier2 =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_CARD_SURFACE, ComponentState.DEFAULT, false, 2);
        Assertions.assertThat(darkCardTier2.bgArgb).isEqualTo(CaliberTerminalComponents.DARK_L2_ELEVATED);

        StateStyle darkErrorCard =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_CARD_SURFACE, ComponentState.ERROR, false);
        Assertions.assertThat(darkErrorCard.fgArgb).isEqualTo(0xFFF87171);

        Method[] methods = CaliberTerminalComponents.class.getDeclaredMethods();
        for (String name : ALL_FACTORY_METHODS) {
            boolean found = false;
            for (Method m : methods) {
                if (m.getName().equals(name)) {
                    found = true;
                    break;
                }
            }
            Assertions.assertThat(found).as("Missing factory method %s", name).isTrue();
        }
    }
}
