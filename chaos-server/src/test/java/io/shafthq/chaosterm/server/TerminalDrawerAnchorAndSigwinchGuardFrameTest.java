package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.TerminalDrawerAnchorAndSigwinchGuardFrame.DrawerGestureSample;
import io.shafthq.chaosterm.server.TerminalDrawerAnchorAndSigwinchGuardFrame.GuardReport;

/**
 * Pure-JDK 17 test suite for {@link TerminalDrawerAnchorAndSigwinchGuardFrame}.
 * Run with {@code java -ea}.
 */
public final class TerminalDrawerAnchorAndSigwinchGuardFrameTest {

    private TerminalDrawerAnchorAndSigwinchGuardFrameTest() {
    }

    public static void main(String[] args) {
        // 1. Clean 120Hz touch swipe drawer open
        GuardReport ok120 = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(0.0, 0.0, 0, 120, 7.8, 210.0, false, false, "ACTIVE", "#4ADE32"));
        assert ok120.ok() : "Expected 120Hz clean pass: " + ok120.violations();
        assert ok120.frameBudgetMs() == 8.33;

        // 2. Clean 60Hz hardware-keyboard instant 0ms switch
        GuardReport okKbd = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(0.0, 0.0, 0, 60, 4.2, 0.0, true, false, "RUNNING", "#C4162A"));
        assert okKbd.ok();
        assert okKbd.frameBudgetMs() == 16.67;

        // 3. SIGWINCH storm + header drift detected
        GuardReport sig = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(2.0, 0.0, 3, 120, 7.0, 200.0, false, false, "IDLE", "#526378"));
        assert sig.violations().contains("HUD_OR_MODIFIER_ANCHOR_DRIFT");
        assert sig.violations().contains("SIGWINCH_REFLOW_DURING_DRAWER_GESTURE");

        // 4. Non-zero duration under reduced motion rejected
        GuardReport rm = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(0.0, 0.0, 0, 60, 6.0, 180.0, false, true, "ALERT", "#C4162A"));
        assert rm.violations().contains("INSTANT_ZERO_MS_SNAP_REQUIRED");

        // 5. Invalid status key + forbidden legacy blue rejected
        GuardReport badColor = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(0.0, 0.0, 0, 120, 12.5, 200.0, false, false, "UNKNOWN", "#" + "005596"));
        assert badColor.violations().contains("FRAME_BUDGET_EXCEEDED");
        assert badColor.violations().contains("INVALID_FOUR_COLOR_STATUS_KEY");
        assert badColor.violations().contains("FORBIDDEN_LEGACY_BLUE_HEX");

        // 6. NaN / negative values fail closed (never silently pass IEEE 754 comparisons)
        GuardReport nanSample = TerminalDrawerAnchorAndSigwinchGuardFrame.verify(
                new DrawerGestureSample(Double.NaN, 0.0, 0, 120, -1.0, Double.NaN, false, false, "ACTIVE", "#4ADE32"));
        assert !nanSample.ok();
        assert nanSample.violations().contains("HUD_OR_MODIFIER_ANCHOR_DRIFT");
        assert nanSample.violations().contains("FRAME_BUDGET_EXCEEDED");
        assert nanSample.violations().contains("DRAWER_SETTLE_OUT_OF_BOUNDS");

        boolean threwNpe = false;
        try {
            TerminalDrawerAnchorAndSigwinchGuardFrame.verify(null);
        } catch (NullPointerException expected) {
            threwNpe = true;
        }
        assert threwNpe;

        System.out.println("TerminalDrawerAnchorAndSigwinchGuardFrameTest: 6/6 tests PASS");
    }
}
