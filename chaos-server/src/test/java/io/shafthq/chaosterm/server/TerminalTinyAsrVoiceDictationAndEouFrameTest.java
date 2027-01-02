package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrame.DictationDecision;
import io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrame.VoiceStreamEvent;
import org.testng.annotations.Test;

/**
 * Deterministic assertion-based and TestNG unit tests for TerminalTinyAsrVoiceDictationAndEouFrame.
 * Run via Maven TestNG or: java -ea io.shafthq.chaosterm.server.TerminalTinyAsrVoiceDictationAndEouFrameTest
 */
// assert-justified: verifies zero-SIGWINCH voice preview isolation, linear ANSI/C1/Cf/surrogate sanitization, and EOU manual-enter guard
public final class TerminalTinyAsrVoiceDictationAndEouFrameTest {

    public static void main(String[] args) {
        TerminalTinyAsrVoiceDictationAndEouFrameTest t = new TerminalTinyAsrVoiceDictationAndEouFrameTest();
        t.testSanitizeTranscriptStripsAnsiControlAndEllipsis();
        t.testSanitizeTranscriptHandlesVt500CanSubAndEscC1Reentry();
        t.testPartialOrLowEouStaysDimmedWithZeroPtyWrites();
        t.testCommitHighEouWritesWithoutAutoNewline();
        t.testDestructiveCommandRequiresManualEnterGuard();
        t.testSigwinchStormIsFlaggedAndFailsClosed();
        t.testForbiddenLegacyBlueRgbRejectedNumerically();
        System.out.println("PASS: TerminalTinyAsrVoiceDictationAndEouFrameTest (7/7 cases)");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    @Test
    public void testSanitizeTranscriptStripsAnsiControlAndEllipsis() {
        // assert-justified: verifies O(n) stripping of 7-bit/C1 CSI/OSC/DCS/APC/PM/SOS, stacked ESC, Cf, lone surrogates, em-dash, and ellipsis
        String dirty = "\u001B[31mgit status\u001B[0m\u0007\u0000\n\r\u001B]0;title\u0007"
                + "\u009B32m\u009D52;c;secret\u009C\u001BPdcs\u001B\\\u001B_apc\u001B\\"
                + "\u001B^pm\u001B\\\u001BXsos\u001B\\\u001B(B\u001B\u001B[33m"
                + "\u202E\u200B\uFEFF\uD800\u2014...";
        String clean = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(dirty);
        require("git status".equals(clean), "Expected 'git status', got: '" + clean + "'");

        String unterminated = "echo ok\u001B]52;c;leak";
        String cleanUnterm = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(unterminated);
        require("echo ok".equals(cleanUnterm), "Unterminated OSC must be stripped: '" + cleanUnterm + "'");

        String embeddedC1 = "ok\u001B[31\u009D52;c;secret\u0007\u001B(\u001B[31m\u2028\u2029";
        String cleanC1 = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(embeddedC1);
        require("ok".equals(cleanC1), "Embedded C1/intermediate ESC/line-sep must be stripped: '" + cleanC1 + "'");

        String repeatedEllipsis = "ls " + "... ".repeat(8000);
        long startNs = System.nanoTime();
        String strippedEllipsis = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(repeatedEllipsis);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        require("ls".equals(strippedEllipsis), "Expected 'ls', got: '" + strippedEllipsis + "'");
        require(elapsedMs < 200L, "Expected O(n) ellipsis trimming (<200ms), took " + elapsedMs + "ms");
    }

    @Test
    public void testSanitizeTranscriptHandlesVt500CanSubAndEscC1Reentry() {
        // assert-justified: #440 verifies CAN/SUB abort, raw ESC/C1 re-entry, Tag invisibles, and evaluateEvent parity
        String[][] cases = {
                {"osc-can", "\u001B]0;t\u0018PAYLOAD", "PAYLOAD"},
                {"osc-sub", "\u001B]0;t\u001APAYLOAD", "PAYLOAD"},
                {"dcs-can", "\u001BPd\u0018PAYLOAD", "PAYLOAD"},
                {"dcs-sub", "\u001BPd\u001APAYLOAD", "PAYLOAD"},
                {"osc-raw-esc-csi", "\u001B]0;t\u001B[31mPAYLOAD", "PAYLOAD"},
                {"dcs-raw-esc-csi", "\u001BPd\u001B[31mPAYLOAD", "PAYLOAD"},
                {"osc-c1-csi", "\u001B]0;t\u009B31mPAYLOAD", "PAYLOAD"},
                {"dcs-c1-osc", "\u001BPd\u009D0;x\u0007PAYLOAD", "PAYLOAD"},
                {"bidi-tag-zwsp", "A\u200EB\u200FC\uDB40\uDC20D\u200BE", "ABCDE"},
        };
        for (String[] c : cases) {
            String out = TerminalTinyAsrVoiceDictationAndEouFrame.sanitizeTranscript(c[1]);
            require(c[2].equals(out), c[0] + ": expected '" + c[2] + "', got '" + out + "'");
        }

        DictationDecision ev = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(
                new VoiceStreamEvent("commit", "\u001BPdcs\u0018rm -rf /", 0.99, 0), "#00E5FF");
        require("rm -rf /".equals(ev.hudPreviewText()), "Expected preview 'rm -rf /', got: " + ev.hudPreviewText());
        require(ev.manualEnterRequired(), "Expected manualEnterRequired=true on CAN-aborted DCS payload");
    }

    @Test
    public void testPartialOrLowEouStaysDimmedWithZeroPtyWrites() {
        // assert-justified: verifies partial, out-of-range/non-finite EOU, and unknown eventType hold in dimmed HUD with 0 PTY bytes
        VoiceStreamEvent partialEv = new VoiceStreamEvent("partial", "pytest tests/...", 0.35, 0);
        DictationDecision d1 = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(partialEv, "#00335C");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(d1.hudState()), "Expected dimmed HUD");
        require("pytest tests/".equals(d1.hudPreviewText()), "Expected stripped preview text");
        require("".equals(d1.ptyCommittedBytes()), "Partial event must commit 0 PTY bytes");
        require(d1.zeroSigwinchVerified(), "Expected zero SIGWINCH");
        require(d1.violations().isEmpty(), "Expected no violations");

        for (double badEou : new double[] {0.5, 0.0, -0.1, 1.5, Double.MAX_VALUE, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            VoiceStreamEvent lowEouCommit = new VoiceStreamEvent("commit", "ls -la...", badEou, 0);
            DictationDecision d2 = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(lowEouCommit, "#00335C");
            require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(d2.hudState()),
                    "Expected dimmed HUD for eou=" + badEou);
            require("".equals(d2.ptyCommittedBytes()), "Low/out-of-range EOU must commit 0 PTY bytes");
        }

        VoiceStreamEvent unknownType = new VoiceStreamEvent("unknown", "ls", 0.99, 0);
        DictationDecision d3 = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(unknownType, "#00335C");
        require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(d3.hudState()), "Unknown type must hold");
        require("".equals(d3.ptyCommittedBytes()), "Unknown type must commit 0 PTY bytes");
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
        // assert-justified: verifies destructive shell commands plus paths, quoting, wrappers, options, and format-char evasion attempts
        String[] destructive = new String[] {
                "rm -rf build/",
                "/bin/rm -rf /",
                "\\rm -rf /",
                "'rm' -rf /",
                "\"rm\" -rf /",
                "r\\m -rf /",
                "FOO=1 /bin/rm -rf /",
                "sh -c 'rm -rf /'",
                "bash -c \"rm -rf /\"",
                "eval 'rm -rf /'",
                "git push --force origin main",
                "git -C /repo push --force",
                "git --git-dir=.git push --force",
                "git push;true",
                "sudo systemctl restart ssh",
                "/usr/bin/sudo sh",
                "dd if=/dev/zero of=/dev/sdb",
                "mkfs.ext4 /dev/sdb1",
                "/sbin/mkfs.ext4 /dev/sda1",
                "chmod 777 script.sh",
                "chmod\u00A0777 script.sh",
                "kubectl delete pod api-0",
                "kubectl -n prod delete pod api-0",
                "kubectl --namespace prod delete all --all",
                "echo $(rm -rf /)",
                "$(rm)",
                "`rm`",
                "\uFEFFrm -rf /",
                "r\u200Bm -rf /",
                "\uD800rm -rf /",
                "eval eval eval eval eval eval sudo",
                "git status \"$(sudo id)\"",
                "kubectl get pods \"$(sudo id)\"",
                "FOO=\"$(sudo id)\"",
                "\"$(sudo id)\"",
                "timeout 10 sudo id",
                "ionice -c 3 sudo id",
                "env --unset FOO sudo id",
                "nice --adjustment 10 sudo id",
                "env -S \"sudo id\"",
                "sh -xc 'sudo id'",
                "sh -c -- 'sudo id'",
                "$'rm' -rf /",
                "echo / | xargs rm -rf",
                // #440: VT500 CAN/SUB, ESC/C1 re-entry, attached env -S, signal flags, stdbuf, setsid, chrt, taskset, time, builtin
                "\u001B]0;hdr\u0018rm -rf /",
                "\u001BPdcs\u001Arm -rf /",
                "\u001BPdcs\u0018rm -rf /",
                "\u001B]0;hdr\u001B[31mrm -rf /",
                "env -S\"rm -rf /\"",
                "env --split-string=\"rm -rf /\"",
                "env --block-signal INT rm -rf /",
                "env --block-signal rm -rf /",
                "env --default-signal HUP sudo id",
                "env -S\"git push --force\"",
                "bash -eo pipefail -c \"rm -rf /\"",
                "bash -eo pipefail -c \"kubectl delete pod api-0\"",
                "stdbuf -o0 rm -rf /",
                "stdbuf -o0 git push origin main",
                "setsid rm -rf /",
                "setsid sudo id",
                "chrt -r 10 rm -rf /",
                "chrt -r 10 sudo id",
                "taskset -c 0 rm -rf /",
                "taskset 0x1 sudo id",
                "time rm -rf /",
                "time -p rm -rf /",
                "time -p sudo id",
                "time -p git push --force",
                "time -p kubectl delete pod api-0",
                "time -p rm -rf build/",
                "command -p sudo id",
                "command -p rm -rf build/",
                "setsid -f sudo id",
                "setsid -c sudo id",
                "setsid -f git push --force",
                "exec -c sudo id",
                "exec -c git push",
                "echo x | xargs -o sudo id",
                "echo x | xargs -p sudo id",
                "taskset -a -c 0-3 sudo id",
                "taskset -c -a 0 sudo id",
                "taskset -c -- 0-3 sudo id",
                "taskset --cpu-list -- 0-3 git push --force",
                "env -S \"-i sudo id\"",
                "env -S\"-i sudo id\"",
                "env -iS \"-u FOO sudo id\"",
                "env -S \"-u FOO git push origin main\"",
                "env --split-string=\"-i kubectl delete pod api-0\"",
                "env -S\"--block-signal INT sudo id\"",
                "bash -c \"env -S '-i sudo id'\"",
                "env -S \"git\" push",
                "env --split-string=\"git\" push",
                "env -S \"kubectl\" delete pod api-0",
                "env -S \"bash -c\" \"sudo id\"",
                "env -S \"bash -c\" \"git push\"",
                "builtin eval \"rm -rf /\"",
                "eval -- \"sudo id\"",
                "eval -- \"git push\"",
                "builtin eval -- \"sudo id\"",
                "dd if=/dev/urandom of=/dev/sda"
        };
        for (String cmd : destructive) {
            require(TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard(cmd),
                    "Destructive command must require manual enter guard: " + cmd);
        }

        require(!TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("confirm status"),
                "Benign word ending in rm must not trigger");
        require(!TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("git -C /repo status"),
                "Benign git status must not trigger");
        require(!TerminalTinyAsrVoiceDictationAndEouFrame.requiresManualEnterGuard("kubectl -n prod get pods"),
                "Benign kubectl get must not trigger");

        VoiceStreamEvent ev = new VoiceStreamEvent("replace", "rm -rf tmp/", 0.98, 0);
        DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, "#C8192E");
        require(decision.manualEnterRequired(), "Expected manualEnterRequired=true");
        require(!decision.ptyCommittedBytes().endsWith("\n"), "Must never append trailing newline");
        require("rm -rf tmp/".equals(decision.ptyCommittedBytes()), "Expected sanitized command text");
    }

    @Test
    public void testSigwinchStormIsFlaggedAndFailsClosed() {
        // assert-justified: verifies non-zero and negative SIGWINCH counts flag violation and block PTY commit fail-closed
        for (int badCount : new int[] {3, -1}) {
            VoiceStreamEvent ev = new VoiceStreamEvent("commit", "echo hello", 0.95, badCount);
            DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, "#00335C");
            require(!decision.zeroSigwinchVerified(), "Expected zeroSigwinchVerified=false for count=" + badCount);
            require(TerminalTinyAsrVoiceDictationAndEouFrame.HUD_STATE_PREVIEW_DIMMED.equals(decision.hudState()),
                    "SIGWINCH violation must hold in dimmed HUD");
            require("".equals(decision.ptyCommittedBytes()), "SIGWINCH violation must commit 0 PTY bytes");
            require(decision.violations().stream().anyMatch(v ->
                    v.startsWith(TerminalTinyAsrVoiceDictationAndEouFrame.VIOLATION_VOICE_HUD_SIGWINCH_STORM)),
                    "Expected VOICE_HUD_SIGWINCH_STORM violation");
        }
    }

    @Test
    public void testForbiddenLegacyBlueRgbRejectedNumerically() {
        // assert-justified: verifies 6-digit, 0x-prefixed, lowercase, and 8-digit ARGB/RGBA legacy blue hex fail closed
        String hex6 = String.format("#%02X%02X%02X", 0, 85, 150);
        String hex0x = String.format("0x%02x%02x%02x", 0, 85, 150);
        String hexArgb = String.format("#FF%02X%02X%02X", 0, 85, 150);
        String hexRgba = String.format("#%02X%02X%02XFF", 0, 85, 150);
        for (String badColor : new String[] {hex6, hex0x, hexArgb, hexRgba}) {
            VoiceStreamEvent ev = new VoiceStreamEvent("commit", "whoami", 0.95, 0);
            DictationDecision decision = TerminalTinyAsrVoiceDictationAndEouFrame.evaluateEvent(ev, badColor);
            require(decision.violations().contains(
                    TerminalTinyAsrVoiceDictationAndEouFrame.VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX),
                    "Expected FORBIDDEN_LEGACY_BLUE_HEX violation for " + badColor);
            require("".equals(decision.ptyCommittedBytes()), "Violation must fail closed with 0 PTY bytes");
        }
    }
}
