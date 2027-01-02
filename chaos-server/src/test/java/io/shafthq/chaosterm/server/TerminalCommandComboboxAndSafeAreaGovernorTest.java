// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.TerminalCommandComboboxAndSafeAreaGovernor.ClockStripMetrics;
import io.shafthq.chaosterm.server.TerminalCommandComboboxAndSafeAreaGovernor.DrawerMotionState;
import io.shafthq.chaosterm.server.TerminalCommandComboboxAndSafeAreaGovernor.SafeAreaInsetsDp;
import io.shafthq.chaosterm.server.TerminalCommandComboboxAndSafeAreaGovernor.SessionItem;
import java.util.Arrays;
import java.util.List;
import org.testng.annotations.Test;

public final class TerminalCommandComboboxAndSafeAreaGovernorTest {

    @Test
    public void reducesComboboxWithImeGuardAndNullSafety() {
        List<SessionItem> items = List.of(
                new SessionItem("s-01", "build-runner", "ci"),
                new SessionItem("s-02", "chaos-daemon", "core"),
                new SessionItem("s-03", "log-tail", "ops"));

        var composing = TerminalCommandComboboxAndSafeAreaGovernor.reduceCombobox(items, "cd", true, 0, true);
        assertThat(composing.matches()).hasSize(1);
        assertThat(composing.committed()).isFalse();

        var ready = TerminalCommandComboboxAndSafeAreaGovernor.reduceCombobox(items, "cd", false, 0, true);
        assertThat(ready.committed()).isTrue();
        assertThat(ready.ariaActiveDescendantId()).isEqualTo("s-02");

        var nullQuery = TerminalCommandComboboxAndSafeAreaGovernor.reduceCombobox(items, null, false, -1, false);
        assertThat(nullQuery.matches()).hasSize(3);
        assertThat(nullQuery.activeIndex()).isEqualTo(2);

        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.fuzzyMatch(null, "a")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.fuzzyMatch("abc", null)).isTrue();

        List<SessionItem> withNull = Arrays.asList(items.get(0), null);
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.reduceCombobox(withNull, "b", false, 0, false))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new SessionItem("   ", "label", "group"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void enforcesSafeAreaTouchTargetClockStaggerSpringAndAltScreenRules() {
        SafeAreaInsetsDp insets = new SafeAreaInsetsDp(24, 36, 16, 280);
        assertThat(insets.effectiveTop()).isEqualTo(36);
        assertThat(insets.effectiveBottom()).isEqualTo(280);
        assertThat(insets.usableHeight(800)).isEqualTo(484);

        SafeAreaInsetsDp huge = new SafeAreaInsetsDp(Integer.MAX_VALUE, 0, Integer.MAX_VALUE, 0);
        assertThat(huge.usableHeight(100)).isZero();

        assertThatThrownBy(() -> new SafeAreaInsetsDp(-1, 0, 0, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> insets.usableHeight(Integer.MIN_VALUE))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isTouchTargetCompliant(48, 8)).isTrue();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isTouchTargetCompliant(44, 8)).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isTouchTargetCompliant(48, 4)).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isTouchTargetCompliant(Integer.MIN_VALUE, 8)).isFalse();

        ClockStripMetrics c1 = TerminalCommandComboboxAndSafeAreaGovernor.formatClockStrip(12, 65);
        ClockStripMetrics c2 = TerminalCommandComboboxAndSafeAreaGovernor.formatClockStrip(987, 36000);
        assertThat(c1.tabularNums()).isTrue();
        assertThat(c1.formatted().length()).isEqualTo(c2.formatted().length());
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.formatClockStrip(-1L, 0L))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.formatClockStrip(0L, -1L))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ClockStripMetrics(-1L, 0L, "x", true))
                .isInstanceOf(IllegalArgumentException.class);

        double step = TerminalCommandComboboxAndSafeAreaGovernor.cappedDrawerStaggerMs(7, 50.0);
        assertThat(step).isEqualTo(30.0);
        assertThat((7 - 1) * step).isLessThanOrEqualTo(180.0);
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.cappedDrawerStaggerMs(1, 50.0)).isZero();
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.cappedDrawerStaggerMs(-1, 10.0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.cappedDrawerStaggerMs(3, Double.NaN))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.cappedDrawerStaggerMs(3, -1.0))
                .isInstanceOf(IllegalArgumentException.class);

        DrawerMotionState cur = new DrawerMotionState(40.0, 240.0, 300.0);
        DrawerMotionState retargeted = TerminalCommandComboboxAndSafeAreaGovernor.retargetDrawerSpring(cur, 0.0);
        assertThat(retargeted.positionPx()).isEqualTo(40.0);
        assertThat(retargeted.velocityPxPerSec()).isEqualTo(240.0);
        assertThat(retargeted.targetPx()).isZero();
        assertThatThrownBy(() -> new DrawerMotionState(Double.NaN, 0.0, 0.0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalCommandComboboxAndSafeAreaGovernor.retargetDrawerSpring(cur, Double.POSITIVE_INFINITY))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("ok")).isTrue();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1049h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1049l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u009B?1049h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u009B?1049l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1047h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u009B?1047l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?47h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u009B?47l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1;1049h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?01049h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1;0047;2l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?1049;1l")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u009B?1;47;2h")).isFalse();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?10490h")).isTrue();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("\u001B[?" + ";".repeat(4000) + "x")).isTrue();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("x".repeat(16_384))).isTrue();
        assertThat(TerminalCommandComboboxAndSafeAreaGovernor.isSigwinchFreePayloadWithinCap("x".repeat(16_385))).isFalse();
    }
}
