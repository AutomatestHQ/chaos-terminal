package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.DashboardLiveRunPocketHudFrame.HudSnapshot;
import org.testng.annotations.Test;

/**
 * Deterministic standalone and TestNG assertion suite for SDB-CT-E1 (#369).
 */
// assert-justified: verifies monotonic SSE seq, gap resync, SIGWINCH-free clamping, and Caliber v2.1 color tokens
public final class DashboardLiveRunPocketHudFrameTest {

    @Test
    public void testMonotonicSeqGapCountersColorAndClamping() {
        // assert-justified: checks SDB-CT-E1 core 6-gate contract end-to-end
        DashboardLiveRunPocketHudFrame hud = new DashboardLiveRunPocketHudFrame();

        // 1. Monotonic seq acceptance & duplicate rejection
        if (!hud.applyEvent(1, "TEST_COMPLETED", "PASSED", "")) {
            throw new AssertionError("seq=1 must apply");
        }
        if (hud.applyEvent(1, "TEST_COMPLETED", "PASSED", "")) {
            throw new AssertionError("duplicate seq=1 must be rejected");
        }
        if (hud.lastSeq() != 1L) {
            throw new AssertionError("lastSeq must remain 1");
        }
        if (!DashboardLiveRunPocketHudFrame.COLOR_PASS_BRIGHT.equals(hud.statusColor())) {
            throw new AssertionError("Clean pass must use #4ADE32 token");
        }

        // 2. Gap detection on skipped seq and explicit gap event
        if (!hud.applySseEvent(5, "TEST_COMPLETED", "FLAKY", "")) {
            throw new AssertionError("seq=5 must apply");
        }
        if (!hud.gapResyncNeeded()) {
            throw new AssertionError("skipped seq must trigger gapResyncNeeded");
        }
        hud.clearGapFlag();
        if (hud.gapResyncNeeded()) {
            throw new AssertionError("clearGapFlag must reset flag");
        }
        hud.applyEvent(5, "gap", "", "");
        if (!hud.gapResyncNeeded()) {
            throw new AssertionError("explicit gap event must set flag");
        }

        // 3. Counters for healed & quarantined
        hud.applyEvent(6, "SELF_HEAL", "HEALED", "");
        hud.applyEvent(7, "QUARANTINE", "QUARANTINED", "");
        String wide = hud.renderLine(80);
        if (!wide.contains("P:1 F:0 FL:1 H:1 Q:1") || !wide.contains("[GAP]")) {
            throw new AssertionError("HUD counters mismatch: " + wide);
        }

        // 4. Failed event updates topErrorFp and Caliber v2.1 status color
        hud.applyEvent(8, "TEST_COMPLETED", "FAILED", "deadbeef01234567");
        if (!DashboardLiveRunPocketHudFrame.COLOR_FAIL.equals(hud.statusColor())) {
            throw new AssertionError("Failure must use #C4162A token");
        }
        HudSnapshot snap = hud.snapshot();
        if (!"deadbeef01234567".equals(snap.topErrorFp())
                || snap.failed() != 1
                || snap.passed() != 1
                || !DashboardLiveRunPocketHudFrame.COLOR_FAIL.equals(snap.statusColor())) {
            throw new AssertionError("Snapshot state mismatch: " + snap);
        }

        // 5. Column budget clamping (no soft-wrap overflow / PTY reflow)
        String narrow = hud.formatPocketStrip(24);
        if (narrow.length() > 24 || !narrow.endsWith("...")) {
            throw new AssertionError("HUD line must clamp to 24 cols: " + narrow);
        }

        // 6. Caliber v2.1 dark background and pass tokens check
        if (!"#0F172A".equals(DashboardLiveRunPocketHudFrame.COLOR_BG_DARK)
                || !"#3C8527".equals(DashboardLiveRunPocketHudFrame.COLOR_PASS)
                || !"#4ADE32".equals(DashboardLiveRunPocketHudFrame.COLOR_PASS_BRIGHT)) {
            throw new AssertionError("Caliber v2.1 color token mismatch");
        }
    }

    @Test
    public void testSanitizesMaliciousErrorFpAndEnforcesMinColFloor() {
        // assert-justified: rejects ANSI CSI/OSC/newline injection in errorFp and enforces 12-col floor
        DashboardLiveRunPocketHudFrame hud = new DashboardLiveRunPocketHudFrame();
        String injected = "\u001B[?1049h\u001B]52;c;SECRET\u0007cafe_1234\r\n\u2014";
        hud.applyEvent(1, "TEST_COMPLETED", "FAILED", injected);
        String line = hud.renderLine(80);
        if (line.contains("\u001B")
                || line.contains("\r")
                || line.contains("\n")
                || line.contains("\u0007")
                || line.contains("SECRET")
                || line.indexOf((char) 0x2014) >= 0) {
            throw new AssertionError("Untrusted control or em-dash leaked into HUD: " + line);
        }
        if (!line.contains("fp=cafe_1234")) {
            throw new AssertionError("Expected sanitized fingerprint in HUD: " + line);
        }
        String tiny = hud.renderLine(4);
        if (tiny.length() > DashboardLiveRunPocketHudFrame.MIN_RENDER_COLS) {
            throw new AssertionError("Expected 12-col floor clamp: " + tiny);
        }
    }

    public static void runAllAssertions() {
        DashboardLiveRunPocketHudFrameTest t = new DashboardLiveRunPocketHudFrameTest();
        t.testMonotonicSeqGapCountersColorAndClamping();
        t.testSanitizesMaliciousErrorFpAndEnforcesMinColFloor();
    }

    public static void main(String[] args) {
        runAllAssertions();
        System.out.println("SDB-CT-E1 PASS assertions=6");
    }
}
