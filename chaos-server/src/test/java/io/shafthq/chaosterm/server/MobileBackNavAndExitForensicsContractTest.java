package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.MobileBackNavAndExitForensicsContract.BackAction;
import io.shafthq.chaosterm.server.MobileBackNavAndExitForensicsContract.BackDecision;
import io.shafthq.chaosterm.server.MobileBackNavAndExitForensicsContract.SurfaceState;
import org.testng.annotations.Test;

/**
 * Self-contained JDK 17 and TestNG unit test for {@link MobileBackNavAndExitForensicsContract}.
 */
// assert-justified: verifies back-navigation dedup, exit confirmation window, and exit forensics contract
public final class MobileBackNavAndExitForensicsContractTest {

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    @Test
    public void testBackSwipeDedupAndExitWindow() {
        // assert-justified: verifies drawer pop, 180ms dedup, 2200ms toast/exit confirm
        BackDecision d1 = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.SESSION_DRAWER, 1_000L, 0L, false, 0L);
        assertTrue(d1.action() == BackAction.CLOSE_SESSION_DRAWER, "drawer must pop to root");

        BackDecision dedup = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 1_100L, 1_000L, false, 0L);
        assertTrue(dedup.action() == BackAction.IGNORED_DEDUP, "100ms bounce must dedup");

        BackDecision arm = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 2_000L, 1_000L, false, 0L);
        assertTrue(arm.action() == BackAction.SHOW_FLOATING_EXIT_TOAST && arm.exitArmed(), "1st root swipe must show toast");

        BackDecision expired = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 5_000L, 2_000L, true, 2_000L);
        assertTrue(expired.action() == BackAction.SHOW_FLOATING_EXIT_TOAST, "expired window must re-arm toast");

        BackDecision exit = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 6_500L, 5_000L, true, 5_000L);
        assertTrue(exit.action() == BackAction.EXIT_APP, "2nd swipe within 2200ms must exit");
    }

    @Test
    public void testExitForensicsAndFrameInvariants() {
        // assert-justified: verifies exit classification, neutral summary cap, null surface, and banned hex rejection
        assertTrue("ACTIONABLE_OOM_SIGKILL_9".equals(
                MobileBackNavAndExitForensicsContract.classifyExitReason("REASON_SIGNALED", 9)), "SIGKILL 9 folding failed");
        assertTrue("BENIGN_LIFECYCLE".equals(
                MobileBackNavAndExitForensicsContract.classifyExitReason("REASON_USER_REQUESTED", 0)), "benign filter failed");
        assertTrue(MobileBackNavAndExitForensicsContract.encodeProcessStateSummary("workstation-main", "dark", 120, 40).length <= 128,
                "ProcessStateSummary exceeded 128B");

        String frame = MobileBackNavAndExitForensicsContract.encodeDiagnosticFrame("458fd1000bce52cd", "ACTIONABLE_REASON_ANR", 10, "#162033");
        assertTrue(frame.contains("\"sigwinch\":false") && !frame.contains("#005596"), "frame invariants failed");

        String[] rejectedHexes = {
                "#005596", " #005596 ", "#005596\n", "#00!5596", "not-hex", "", "   ", null
        };
        for (String bad : rejectedHexes) {
            boolean threw = false;
            try {
                MobileBackNavAndExitForensicsContract.encodeDiagnosticFrame(
                        "458fd1000bce52cd", "ACTIONABLE_REASON_ANR", 10, bad);
            } catch (IllegalArgumentException expected) {
                threw = true;
            }
            assertTrue(threw, "surfaceHex must throw IllegalArgumentException: " + bad);
        }

        String normalizedFrame = MobileBackNavAndExitForensicsContract.encodeDiagnosticFrame(
                "458fd1000bce52cd", "ACTIONABLE_REASON_ANR", 10, " #1a2b3c ");
        assertTrue(normalizedFrame.contains("\"surface_hex\":\"#1A2B3C\""),
                "surfaceHex must trim and uppercase-normalize: " + normalizedFrame);

        boolean nullThrew = false;
        try {
            MobileBackNavAndExitForensicsContract.evaluateBackSwipe(null, 1_000L, 0L, false, 0L);
        } catch (NullPointerException expected) {
            nullThrew = true;
        }
        assertTrue(nullThrew, "null surface state must throw");
    }

    @Test
    public void testNegativeClockDeltaAndClampedGrid() {
        // assert-justified: verifies monotonic clock guards prevent false dedup/exit and grid clamps to [1, 999]
        BackDecision backwardDedup = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.SESSION_DRAWER, 500L, 1_000L, false, 0L);
        assertTrue(backwardDedup.action() == BackAction.CLOSE_SESSION_DRAWER,
                "negative clock delta must not falsely dedup");

        BackDecision backwardExit = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 500L, 0L, true, 1_000L);
        assertTrue(backwardExit.action() == BackAction.SHOW_FLOATING_EXIT_TOAST
                        && backwardExit.exitArmed()
                        && backwardExit.exitArmedAtMs() == 500L,
                "negative exit clock delta must re-arm toast instead of exiting");

        BackDecision zeroArmedExit = MobileBackNavAndExitForensicsContract.evaluateBackSwipe(
                SurfaceState.TERMINAL_ROOT, 500L, 0L, true, 0L);
        assertTrue(zeroArmedExit.action() == BackAction.SHOW_FLOATING_EXIT_TOAST,
                "exitArmedAtMs <= 0 must not falsely exit");

        String low = new String(
                MobileBackNavAndExitForensicsContract.encodeProcessStateSummary("workstation-main", "dark", -5, 0),
                java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(low.endsWith("grid=1x1"), "cols/rows below 1 must clamp to 1: " + low);

        String high = new String(
                MobileBackNavAndExitForensicsContract.encodeProcessStateSummary("workstation-main", "dark", 5000, 9999),
                java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(high.endsWith("grid=999x999"), "cols/rows above 999 must clamp to 999: " + high);
    }

    public static void main(String[] args) {
        MobileBackNavAndExitForensicsContractTest t = new MobileBackNavAndExitForensicsContractTest();
        t.testBackSwipeDedupAndExitWindow();
        t.testExitForensicsAndFrameInvariants();
        t.testNegativeClockDeltaAndClampedGrid();
        System.out.println("PASS: MobileBackNavAndExitForensicsContractTest (3/3 tests)");
    }
}
