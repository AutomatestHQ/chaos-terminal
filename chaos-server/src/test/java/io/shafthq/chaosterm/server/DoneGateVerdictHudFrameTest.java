package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.server.DoneGateVerdictHudFrame.Verdict;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.testng.annotations.Test;

/**
 * Pure-JDK standalone and TestNG verification suite for DoneGateVerdictHudFrame.
 * Run with: java -ea io.shafthq.chaosterm.server.DoneGateVerdictHudFrameTest
 */
// assert-justified: verifies Done-Gate verdict frame invariants, linear ANSI/OSC stripping, and SHA-256 checks
public final class DoneGateVerdictHudFrameTest {

    private static final String POLICY_SHA = "a".repeat(64);
    private static final String RECEIPT_SHA = "b".repeat(64);

    public static void main(String[] args) throws Exception {
        DoneGateVerdictHudFrameTest t = new DoneGateVerdictHudFrameTest();
        t.testVerifiedFrameUsesCaliberEmerald();
        t.testRejectsAgentSelfClaimedDoneOnFailure();
        t.testStripsAnsiAndOscEscapesAndBoundsWidth();
        t.testRejectsInvalidSha256();
        t.testAllVerdictsRender();
        t.testNoEmDashOrLegacyBlueInPalette();
        System.out.println("PASS: 6/6 DoneGateVerdictHudFrameTest checks");
    }

    @Test
    public void testVerifiedFrameUsesCaliberEmerald() {
        // assert-justified: checks emerald badge and sigwinch flag on verified verdict
        DoneGateVerdictHudFrame frame = DoneGateVerdictHudFrame.of(
                Verdict.DONE_VERIFIED, POLICY_SHA, RECEIPT_SHA, true, "all checks green");
        require(!frame.isAgentClaimRejected(), "Verified frame must not reject agent done");
        String status = frame.renderCompactStatus(240);
        require(status.contains("\"verdict\":\"DONE-VERIFIED\""), "Missing verdict");
        require(status.contains("\"bg\":\"#0F172A\""), "Missing obsidian bg");
        require(status.contains("\"badge\":\"#3C8527\""), "Missing emerald badge");
        require(status.contains("\"sigwinch\":0"), "Missing sigwinch safe flag");
    }

    @Test
    public void testRejectsAgentSelfClaimedDoneOnFailure() {
        // assert-justified: checks mechanical failure overrides agent self-claimed done
        DoneGateVerdictHudFrame frame = DoneGateVerdictHudFrame.of(
                Verdict.FAIL_TEST_DELETED, POLICY_SHA, RECEIPT_SHA, true, "test_discount removed");
        require(frame.isAgentClaimRejected(), "Must reject agent Done claim on mechanical failure");
        String status = frame.renderCompactStatus(240);
        require(status.contains("#C4162A"), "Missing crimson fail badge");
        require(status.contains("[AGENT-DONE-REJECTED]"), "Missing rejection marker");
    }

    @Test
    public void testStripsAnsiAndOscEscapesAndBoundsWidth() {
        // assert-justified: checks linear stripping of CSI, OSC-52 (BEL and ST), control chars, and em-dash
        String dirty = "\u001B[31mboom\u001B[0m\u001B]52;c;abcd\u0007\u001B]52;c;efgh\u001B\\";
        DoneGateVerdictHudFrame frame = DoneGateVerdictHudFrame.of(
                Verdict.FAIL_ASSERT_WEAKENED, POLICY_SHA, RECEIPT_SHA, false, dirty);
        require(!frame.detail().contains("\u001B"), "ANSI escape must be stripped");
        require(!frame.detail().contains("abcd") && !frame.detail().contains("efgh"), "OSC-52 payload must be stripped");
        require("boom".equals(frame.detail()), "Expected clean detail 'boom', got: " + frame.detail());
        String strippedEm = DoneGateVerdictHudFrame.stripAnsiAndOsc52("a\u2014b\u0007c");
        require("abc".equals(strippedEm), "Em-dash and control char must be stripped: " + strippedEm);
        String strippedC1 = DoneGateVerdictHudFrame.stripAnsiAndOsc52(
                "x\u009B32my\u009D52;c;sec\u009Cz\u009D0;t\u0007w\u0085\u007F\u001BX");
        require("xyzw".equals(strippedC1), "C1/DEL/ESC must be stripped: " + strippedC1);

        for (int cols : new int[] {240, 180, 160, 120, 60, 40}) {
            String bounded = frame.renderCompactStatus(cols);
            require(bounded.length() <= cols, "Compact status must respect column budget " + cols + ": " + bounded);
            Map<String, Object> parsed = StrictJson.parseObject(bounded);
            require("FAIL-ASSERT-WEAKENED".equals(parsed.get("verdict")),
                    "Parsed JSON missing verdict for budget " + cols + ": " + bounded);
        }

        DoneGateVerdictHudFrame quoted = DoneGateVerdictHudFrame.of(
                Verdict.DONE_VERIFIED, POLICY_SHA, RECEIPT_SHA, false, "a\"b\\c\"d\\e\"f\\g");
        for (int cols = 165; cols <= 190; cols++) {
            String bounded = quoted.renderCompactStatus(cols);
            require(bounded.length() <= cols, "Quoted status exceeded budget " + cols + ": " + bounded);
            Map<String, Object> parsed = StrictJson.parseObject(bounded);
            require("DONE-VERIFIED".equals(parsed.get("verdict")),
                    "Quoted truncated status must stay valid JSON for budget " + cols + ": " + bounded);
        }
    }

    @Test
    public void testRejectsInvalidSha256() {
        // assert-justified: checks malformed SHA-256 and null verdict fail fast
        boolean threw = false;
        try {
            DoneGateVerdictHudFrame.of(Verdict.DONE_VERIFIED, "deadbeef", RECEIPT_SHA, false, "ok");
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        require(threw, "Invalid SHA-256 must be rejected");

        boolean nullVerdict = false;
        try {
            DoneGateVerdictHudFrame.of(null, POLICY_SHA, RECEIPT_SHA, false, "ok");
        } catch (NullPointerException expected) {
            nullVerdict = true;
        }
        require(nullVerdict, "Null verdict must be rejected");
    }

    @Test
    public void testAllVerdictsRender() {
        // assert-justified: ensures every Verdict enum renders its label
        for (Verdict v : Verdict.values()) {
            DoneGateVerdictHudFrame f = DoneGateVerdictHudFrame.of(v, POLICY_SHA, RECEIPT_SHA, false, v.label());
            require(f.renderCompactStatus(240).contains(v.label()), "Missing label for " + v);
        }
    }

    @Test
    public void testNoEmDashOrLegacyBlueInPalette() throws Exception {
        // assert-justified: verifies source has no U+2014 em-dash or legacy sapphire hex
        Path rel = Path.of("chaos-server/src/main/java/io/shafthq/chaosterm/server/DoneGateVerdictHudFrame.java");
        Path resolved = Files.exists(rel)
                ? rel
                : Path.of("src/main/java/io/shafthq/chaosterm/server/DoneGateVerdictHudFrame.java");
        String mainSrc = Files.readString(resolved);
        require(!mainSrc.contains("\u2014"), "Source must not contain U+2014 em-dash");
        require(!mainSrc.contains("#00" + "5596"), "Source must not contain legacy sapphire hex");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
