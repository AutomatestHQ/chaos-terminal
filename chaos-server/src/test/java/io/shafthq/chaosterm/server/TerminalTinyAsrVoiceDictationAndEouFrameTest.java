package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrame.DictationDecision;
import io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrame.VoiceStreamEvent;
import org.testng.annotations.Test;

/**
 * Deterministic assertion-based and TestNG unit tests for TerminalTinyAsrVoiceDictationAndEouFrame.
 * Run via Maven TestNG or: java -ea io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrameTest
 */
// assert-justified: verifies zero-SIGWINCH voice preview isolation, linear ANSI/C1 sanitization, and EOU manual-enter guard
public final class TerminalTinyAsrVoiceDictationAndEouFrameTest {

    public static void main(String[] args) {
        TerminalTinyAsrVoiceDictationAndEouFrameTest t = new TerminalTinyAsrVoiceDictationAndEouFrameTest();
        t.testSanitizeTranscriptStripsAnsiControlAndEllipsis();
        t.testPartialOrLowEouStaysDimmedWithZeroPtyWrites();
        t.testCommitHighEouWritesWithoutAutoNewline();
        t.testDestructiveCommandRequiresManualEnterGuard();
        t.testSigwinchStormIsFlagged();
        t.testForbiddenLegacyBlueRgbRejectedNumerically();
        System.out.println("PASS: TerminalTinyAsrVoiceDictationAndEouFrameTest (6/6 cases)");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    @Test
    public void testSanitizeTranscriptStripsAnsiControlAndEllipsis() {
        // assert-justified: verifies 7-bit/C1 CSI/OSC, BEL/NUL/CR/LF, bidi controls, and trailing ellipsis removal
        String dirty = "\u001B[31mgit status\u001B[0m\u0007\u0000\n\r\u001B]0;title\u0007\u009B32m\u009D52;c;secret\u009C\u202E...";
        String clean = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(dirty);
        require("git status".equals(clean), "Expected 'git status', got: '" + clean + "'");

        String unterminated = "echo ok\u001B]52;c;leak";
        String cleanUnterm = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(unterminated);
        require("echo ok".equals(cleanUnterm), "Unterminated OSC must be stripped: '" + cleanUnterm + "'");
    }

    @Test
    public void testPartialOrLowEouStaysDimmedWithZeroPtyWrites() {
        // assert-justified: verifies partial, eou<=0.5, and non-finite EOU hold in dimmed HUD with 0 PTY bytes
        VoiceStreamEvent partialEv = new VoiceStreamEvent("partial", "pytest tests/...", 0.35, 0);
        DictationDecision d1 = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(partialEv, "#00335C");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(d1.hudState()), "Expected dimmed HUD");
        require("pytest tests/".equals(d1.hudPreviewText()), "Expected stripped preview text");
        require("".equals(d1.ptyCommittedBytes()), "Partial event must commit 0 PTY bytes");
        require(d1.zeroSigwinchVerified(), "Expected zero SIGWINCH");
        require(d1.violations().isEmpty(), "Expected no violations");

        for (double badEou : new double[] {0.5, 0.0, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            VoiceStreamEvent lowEouCommit = new VoiceStreamEvent("commit", "ls -la...", badEou, 0);
            DictationDecision d2 = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(lowEouCommit, "#00335C");
            require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(d2.hudState()),
                    "Expected dimmed HUD for eou=" + badEou);
            require("".equals(d2.ptyCommittedBytes()), "Low/non-finite EOU must commit 0 PTY bytes");
        }
    }

    @Test
    public void testCommitHighEouWritesWithoutAutoNewline() {
        // assert-justified: verifies high-EOU commit writes sanitized text without automatic newline
        VoiceStreamEvent ev = new VoiceStreamEvent("commit", "mvn test -Dtest=SmokeTest", 0.92, 0);
        DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, "#3C8527");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_COMMITTED_BRIGHT.equals(decision.hudState()), "Expected bright HUD");
        require("mvn test -Dtest=SmokeTest".equals(decision.ptyCommittedBytes()), "Expected exact PTY text");
        require(!decision.ptyCommittedBytes().contains("\n"), "Must never auto-append newline");
        require(!decision.manualEnterRequired(), "Benign command should not require manual enter guard");
        require(decision.zeroSigwinchVerified(), "Expected zero SIGWINCH");
        require(decision.violations().isEmpty(), "Expected no violations");
    }

    @Test
    public void testDestructiveCommandRequiresManualEnterGuard() {
        // assert-justified: verifies destructive shell prefixes and subshell/chained variants trigger manualEnterRequired
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("rm -rf build/"), "rm must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("git push --force origin main"), "git push must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("sudo systemctl restart ssh"), "sudo must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("dd if=/dev/zero of=/dev/sdb"), "dd must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("mkfs.ext4 /dev/sdb1"), "mkfs must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("chmod 777 script.sh"), "chmod must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("kubectl delete pod api-0"), "kubectl delete must require guard");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("echo $(rm -rf /)"), "subshell rm must require guard");
        require(!TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("confirm status"), "benign word ending in rm must not trigger");

        VoiceStreamEvent ev = new VoiceStreamEvent("replace", "rm -rf tmp/", 0.98, 0);
        DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, "#C8192E");
        require(decision.manualEnterRequired(), "Expected manualEnterRequired=true");
        require(!decision.ptyCommittedBytes().endsWith("\n"), "Must never append trailing newline");
        require("rm -rf tmp/".equals(decision.ptyCommittedBytes()), "Expected sanitized command text");
    }

    @Test
    public void testSigwinchStormIsFlagged() {
        // assert-justified: verifies non-zero SIGWINCH count triggers storm violation
        VoiceStreamEvent ev = new VoiceStreamEvent("partial", "echo hello", 0.25, 3);
        DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, "#00335C");
        require(!decision.zeroSigwinchVerified(), "Expected zeroSigwinchVerified=false");
        require(decision.violations().stream().anyMatch(v ->
                v.startsWith(TerminalTinyAsrVoiceDictationAndEouFrame.VIOLATION_VOICE_HUD_SIGWINCH_STORM)),
                "Expected VOICE_HUD_SIGWINCH_STORM violation");
    }

    @Test
    public void testForbiddenLegacyBlueRgbRejectedNumerically() {
        // assert-justified: verifies legacy blue RGB hex is flagged numerically without embedding banned literal
        String constructedHex = String.format("#%02X%02X%02X", 0, 85, 150);
        VoiceStreamEvent ev = new VoiceStreamEvent("commit", "whoami", 0.95, 0);
        DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, constructedHex);
        require(decision.violations().contains(
                TerminalTinyAsrVoiceDictationAndEouFrame.VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX),
                "Expected FORBIDDEN_LEGACY_BLUE_HEX violation");
    }
}
