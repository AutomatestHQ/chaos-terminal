package io.shafthq.chaosterm.server;

import org.testng.annotations.Test;

// assert-justified: verifies ATQL trajectory HUD formatting, VRAM caps, and verdict colors
public final class AgentTrajectoryEvalHudFrameTest {

    private static void require(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    @Test
    public void testWideAndNarrowFormatting() {
        // assert-justified: checks wide/narrow SIGWINCH-safe HUD line formatting and VRAM flags
        String wide = AgentTrajectoryEvalHudFrame.formatHudLine("PASS", 0.82, 0.45, 3900, 80);
        require(wide.contains("ATQL:PASS"), "Missing ATQL:PASS: " + wide);
        require(wide.contains("CACHE:82%"), "Missing CACHE:82%: " + wide);
        require(
                wide.contains("VRAM:3900/" + AgentTrajectoryEvalHudFrame.WORKSTATION_VRAM_CAP_MIB + "MiB(OK)"),
                "Missing VRAM OK: " + wide);
        require(!wide.contains("\u2014"), "Em-dash forbidden");

        String narrow = AgentTrajectoryEvalHudFrame.formatHudLine("LOOP", 0.50, 0.25, 4900, 24);
        require(narrow.length() <= 24, "Narrow line exceeded column budget: " + narrow);
        require(narrow.contains("HI"), "Expected HI flag over VRAM cap: " + narrow);
        require(!narrow.contains("\u2014"), "Em-dash forbidden");
    }

    @Test
    public void testColorsAndEdgeBounds() {
        // assert-justified: checks verdict color mapping, null verdict, and ratio clamping
        require(
                AgentTrajectoryEvalHudFrame.COLOR_SIGNAL.equals(AgentTrajectoryEvalHudFrame.colorForVerdict("PASS")),
                "PASS color mismatch");
        require(
                AgentTrajectoryEvalHudFrame.COLOR_DANGER.equals(AgentTrajectoryEvalHudFrame.colorForVerdict("DENY")),
                "DENY color mismatch");
        require(
                AgentTrajectoryEvalHudFrame.COLOR_FOREST.equals(AgentTrajectoryEvalHudFrame.colorForVerdict("LOOP")),
                "LOOP color mismatch");
        String clamped = AgentTrajectoryEvalHudFrame.formatHudLine(null, 2.5, -1.0, AgentTrajectoryEvalHudFrame.WORKSTATION_VRAM_CAP_MIB, 80);
        require(clamped.contains("ATQL:DENY"), "Null verdict should default to DENY: " + clamped);
        require(clamped.contains("CACHE:100%"), "Cache ratio should clamp to 100%: " + clamped);
        require(clamped.contains("ACT:0%"), "Active ratio should clamp to 0%: " + clamped);
        require(clamped.contains("(OK)"), "Exact cap should report OK: " + clamped);
        String minCols = AgentTrajectoryEvalHudFrame.formatHudLine(null, 2.5, -1.0, AgentTrajectoryEvalHudFrame.WORKSTATION_VRAM_CAP_MIB, 12);
        require(minCols.length() <= AgentTrajectoryEvalHudFrame.MIN_COLUMNS, "Min cols should clamp to MIN_COLUMNS: " + minCols);
    }

    @Test
    public void testVerdictSanitizationAndInvalidMetricsRejected() {
        // assert-justified: checks ANSI/OSC-52/C1/DEL/em-dash stripping and NaN/Infinity/negative VRAM rejection
        String dirty = "\u001b[32mPA\u001b]52;c;AAAA\u0007\u001b]0;title\u001b\\\u009b31mS\u009d52;c;BBBB\u009c\u001b7\u001bXsos\u001b\\\u007f\u0001\u2014S\u001b[0m";
        String line = AgentTrajectoryEvalHudFrame.formatHudLine(dirty, 0.5, 0.5, 1024, 80);
        require(line.contains("ATQL:PASS"), "Dirty verdict must sanitize to PASS: " + line);
        require(!line.contains("\u001b") && !line.contains("\u2014") && !line.contains("\u0007"),
                "Sanitized HUD line must not contain control chars or em-dash: " + line);
        require(AgentTrajectoryEvalHudFrame.COLOR_SIGNAL.equals(AgentTrajectoryEvalHudFrame.colorForVerdict(dirty)),
                "colorForVerdict must sanitize ANSI/OSC-52 before matching");

        String blankAfterStrip = "\u001b]52;c;AAAA\u0007\u001b[2J\u2014\u007f";
        String fallbackLine = AgentTrajectoryEvalHudFrame.formatHudLine(blankAfterStrip, 0.2, 0.3, 0, 80);
        require(fallbackLine.contains("ATQL:DENY"), "Blank verdict after strip must default to DENY: " + fallbackLine);

        double[] badRatios = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY};
        for (double bad : badRatios) {
            boolean cacheThrew = false;
            try {
                AgentTrajectoryEvalHudFrame.formatHudLine("PASS", bad, 0.5, 100, 80);
            } catch (IllegalArgumentException expected) {
                cacheThrew = true;
            }
            require(cacheThrew, "Non-finite cacheHitRatio must throw: " + bad);

            boolean activeThrew = false;
            try {
                AgentTrajectoryEvalHudFrame.formatHudLine("PASS", 0.5, bad, 100, 80);
            } catch (IllegalArgumentException expected) {
                activeThrew = true;
            }
            require(activeThrew, "Non-finite activeRatio must throw: " + bad);
        }

        boolean vramThrew = false;
        try {
            AgentTrajectoryEvalHudFrame.formatHudLine("PASS", 0.5, 0.5, -1, 80);
        } catch (IllegalArgumentException expected) {
            vramThrew = true;
        }
        require(vramThrew, "Negative vramMib must throw");
    }

    public static void main(String[] args) {
        AgentTrajectoryEvalHudFrameTest t = new AgentTrajectoryEvalHudFrameTest();
        t.testWideAndNarrowFormatting();
        t.testColorsAndEdgeBounds();
        t.testVerdictSanitizationAndInvalidMetricsRejected();
        System.out.println("AgentTrajectoryEvalHudFrameTest: PASS (3/3 tests)");
    }
}
