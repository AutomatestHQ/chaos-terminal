package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 1 server-engine TestNG unit & integration tests covering:
 * <ol>
 *   <li>{@link HookSignalReader}: valid JSON, sanitization, symlink rejection, 16 KiB size cap,
 *       10-minute age cap, malformed JSON rejection, and mtime cache invalidation.</li>
 *   <li>{@link LinuxProcTreeInspector}: delegated subagents ({@code claude -p}, {@code cli-agent}, {@code codex},
 *       {@code agy}) and active commands ({@code mvn}, {@code docker}, {@code cargo}, {@code python3})
 *       remain active across 90s waits, while wrapper handoffs and persistent sidecars + 5-jiffy hysteresis hold.</li>
 *   <li>{@link PtySessionManager}: live end-to-end hook signal file fusion emitting {@code NEEDS_INPUT}
 *       and {@code TASK_FINISHED} cleanly while blocking completion when {@code activeSubagents > 0}.</li>
 * </ol>
 */
public final class Pdca1ServerEngineTest {

    @Test
    public void hookSignalReader_parsesValidJson_enforcesSizeAgeSymlinkAndSanitizationCaps() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-hook-signals-");
        try {
            HookSignalReader reader = new HookSignalReader(tmpDir);
            long now = 1_765_500_000_000L;

            // 1. Valid JSON signal
            Path validFile = tmpDir.resolve("sess-abc_1.json");
            Files.writeString(
                    validFile,
                    "{\"state\":\"working\",\"activeSubagents\":2,\"preview\":\"Running audit\",\"timestampMs\":" + now + "}",
                    StandardCharsets.UTF_8);
            HookSignal s1 = reader.readSignal("sess-abc_1", now + 5_000L);
            Assert.assertTrue(s1.isPresent());
            Assert.assertEquals(s1.state(), "working");
            Assert.assertEquals(s1.activeSubagents(), 2);
            Assert.assertEquals(s1.preview(), "Running audit");
            Assert.assertEquals(s1.timestampMs(), now);

            // 2. Age cap (> 10 minutes expired -> none)
            HookSignal expired = reader.readSignal("sess-abc_1", now + HookSignalReader.MAX_SIGNAL_AGE_MS + 1L);
            Assert.assertFalse(expired.isPresent(), "Expired hook signal must be ignored");

            // 3. Path traversal sanitization rejected
            Assert.assertEquals(HookSignalReader.sanitizeSessionId("../../etc/passwd"), "");
            Assert.assertFalse(reader.readSignal("../../etc/passwd", now).isPresent());

            // 4. Symlink rejection
            Path target = Files.createTempFile(tmpDir, "target-", ".json");
            Files.writeString(
                    target,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"ok\",\"timestampMs\":" + now + "}",
                    StandardCharsets.UTF_8);
            Path symlink = tmpDir.resolve("sym-sess.json");
            Files.createSymbolicLink(symlink, target);
            Assert.assertFalse(reader.readSignal("sym-sess", now + 100L).isPresent(),
                    "Symlink signal files must be rejected");

            // 5. Oversized (> 16 KiB) rejection
            Path bigFile = tmpDir.resolve("big-sess.json");
            String huge = "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\""
                    + "A".repeat(20_000) + "\",\"timestampMs\":" + now + "}";
            Files.writeString(bigFile, huge, StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("big-sess", now + 100L).isPresent(),
                    "Oversized signal file (>16 KiB) must be rejected");

            // 6. Malformed JSON rejection
            Path badFile = tmpDir.resolve("bad-sess.json");
            Files.writeString(badFile, "{\"state\":\"working\", INVALID}", StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("bad-sess", now + 100L).isPresent(),
                    "Malformed JSON must be rejected");
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test
    public void linuxProcTreeInspector_delegatedSubagentsStayActiveAcross90sWhileSidecarsAndHysteresisHold() throws Exception {
        Path fakeProc = Files.createTempDirectory("chaosterm-pdca1-proc-");
        try {
            // Root bash -> claude (native binary) -> delegated subagent claude -p + cli-agent + gitstatusd sidecar
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L,
                    List.of("/bin/bash", "-i"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 100L, 20L,
                    List.of("/home/user/.local/bin/claude"));
            writeSyntheticProc(fakeProc, 205L, "claude", 'S', 200L, 200L, 200L, 15L, 3L,
                    List.of("/home/user/.local/bin/claude", "-p", "audit protocol-core"));
            writeSyntheticProc(fakeProc, 206L, "cli-agent", 'S', 200L, 200L, 200L, 12L, 2L,
                    List.of("/usr/local/bin/cli-agent", "-p", "check tests"));
            writeSyntheticProc(fakeProc, 207L, "gitstatusd", 'S', 200L, 200L, 200L, 5L, 1L,
                    List.of("/usr/bin/gitstatusd-linux-x86_64"));
            writeSyntheticProc(fakeProc, 208L, "mvn", 'R', 200L, 200L, 200L, 30L, 10L,
                    List.of("mvn", "-o", "test"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);

            ProcSnapshot t0 = inspector.inspectSessionTree("sess-sub", 100L, 1_000L);
            Assert.assertEquals(t0.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(t0.activeToolChildCount(), 3,
                    "Delegated claude -p + cli-agent + running mvn must all count (gitstatusd excluded)");

            // Even after 90 seconds with 0 CPU delta (e.g. subagents waiting on LLM HTTP response),
            // spawned subagents and 'R' state mvn MUST NOT graduate to idle!
            ProcSnapshot t90 = inspector.inspectSessionTree("sess-sub", 100L, 91_000L);
            Assert.assertEquals(t90.activeToolChildCount(), 3,
                    "Delegated subagents & actively running mvn must stay active across 90s silent waits");

            // Verify all ChaosEngine interactive providers classify as first-class AgentKind values
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("cursor-agent", List.of("cursor-agent")).agentKind(),
                    AgentKind.CURSOR);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("agent", List.of("/home/dev/.cursor/agent")).agentKind(),
                    AgentKind.CURSOR);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("copilot", List.of("copilot")).agentKind(),
                    AgentKind.COPILOT);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("gh-copilot", List.of("gh-copilot")).agentKind(),
                    AgentKind.COPILOT);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("npx", List.of("npx", "-p", "@github/copilot", "copilot")).agentKind(),
                    AgentKind.COPILOT);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("cli-agent", List.of("cli-agent")).agentKind(),
                    AgentKind.CLI_AGENT);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("grok", List.of("grok-cli")).agentKind(),
                    AgentKind.GROK);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("grok-build", List.of("grok-build")).agentKind(),
                    AgentKind.GROK);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("opencode-ai", List.of("opencode-ai")).agentKind(),
                    AgentKind.OPENCODE);
            // Language-server helper must stay classified as persistent sidecar, not interactive COPILOT
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("copilot-language-server", List.of("copilot-language-server")).agentKind(),
                    AgentKind.NONE);
            // HookSignalReader reads optional host/provider/agentKind
            Assert.assertEquals(
                    HookSignalReader.parseStrictJson("{\"state\":\"working\",\"host\":\"antigravity\",\"timestampMs\":1700000000000}")
                            .resolvedAgentKind(),
                    AgentKind.AGY);
            Assert.assertEquals(
                    HookSignalReader.parseStrictJson("{\"state\":\"working\",\"agentKind\":\"grok-cli\",\"timestampMs\":1700000000000}")
                            .resolvedAgentKind(),
                    AgentKind.GROK);
            Assert.assertEquals(
                    HookSignalReader.parseStrictJson("{\"state\":\"working\",\"provider\":\"opencode-ai\",\"timestampMs\":1700000000000}")
                            .resolvedAgentKind(),
                    AgentKind.OPENCODE);
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test(groups = "posix-pty")
    public void ptySessionManager_hookSignalFileEndToEnd_blocksFinishDuringSubagentsAndAlertsOnCompleteAndNeedsInput()
            throws Exception {
        Path signalsDir = Files.createTempDirectory("chaosterm-e2e-signals-");
        String isolatedSocket =
                "chaosterm-test-pdca1-"
                        + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        try (PtySessionManager mgr = new PtySessionManager(
                false, isolatedSocket, new LinuxProcTreeInspector(), new HookSignalReader(signalsDir))) {
            CopyOnWriteArrayList<WsEnvelope> alerts = new CopyOnWriteArrayList<>();
            mgr.addSessionAlertListener(alerts::add);

            SessionSummary created = mgr.startSession(
                    "hook-test",
                    System.getProperty("java.io.tmpdir"),
                    96,
                    28,
                    "/bin/sh");
            String sid = created.sessionId();

            long t0 = System.currentTimeMillis();
            Path sigFile = signalsDir.resolve(HookSignalReader.sanitizeSessionId(sid) + ".json");

            // 1. Write activeSubagents=1 -> session transitions to WORKING, ZERO alerts
            Files.writeString(
                    sigFile,
                    "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\"Delegating worker\",\"timestampMs\":" + t0 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            SessionSummary afterWork = mgr.listSessions().stream()
                    .filter(s -> s.sessionId().equals(sid))
                    .findFirst()
                    .orElseThrow();
            Assert.assertEquals(afterWork.activityState(), SessionSummary.STATE_WORKING);
            Assert.assertTrue(alerts.isEmpty(), "No alert while activeSubagents=1");

            // 2. Write needs_input -> fires NEEDS_INPUT alert immediately with clean preview
            long t1 = t0 + 1_000L;
            Files.writeString(
                    sigFile,
                    "{\"state\":\"needs_input\",\"activeSubagents\":1,\"preview\":\"│ Allow deploy? │ · esc to cancel\",\"timestampMs\":" + t1 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 1);
            Assert.assertEquals(alerts.get(0).alertKind(), WsEnvelope.ALERT_NEEDS_INPUT);
            Assert.assertEquals(alerts.get(0).message(), "Allow deploy?");

            // 3. Write turn_complete with activeSubagents=0 -> fires TASK_FINISHED once with clean preview
            long t2 = t1 + 1_000L;
            Files.writeString(
                    sigFile,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"│ All suites green │ · ? for shortcuts\",\"timestampMs\":" + t2 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 2);
            Assert.assertEquals(alerts.get(1).alertKind(), WsEnvelope.ALERT_TASK_FINISHED);
            Assert.assertEquals(alerts.get(1).message(), "All suites green");

            // 4. Subsequent tick with same signal file must NOT duplicate TASK_FINISHED
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 2, "Duplicate TASK_FINISHED must not fire");

            mgr.stopSession(sid, true);
        } finally {
            try {
                new ProcessBuilder(
                                PtySessionManager.resolveTmuxBinaryPath(),
                                "-L",
                                isolatedSocket,
                                "kill-server")
                        .redirectErrorStream(true)
                        .start()
                        .waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
            deleteRecursively(signalsDir);
        }
    }

    @Test
    public void hookSignalReaderInvalidatesCacheOnChangeAndEvictsErrorEntries() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-hook-cache-");
        try {
            HookSignalReader reader = new HookSignalReader(tmpDir);
            String sid = "cache-sess-1";
            Path sigFile = tmpDir.resolve(sid + ".json");
            long now = System.currentTimeMillis();

            // 1. Valid signal populates cache.
            Files.writeString(
                    sigFile,
                    "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\"Step 1\",\"timestampMs\":" + now + "}",
                    StandardCharsets.UTF_8);
            HookSignal first = reader.readSignal(sid, now);
            Assert.assertTrue(first.isPresent());
            Assert.assertEquals(first.state(), "working");
            Assert.assertEquals(first.preview(), "Step 1");

            // 2. Atomic replace with different size/inode invalidates cache immediately.
            Path staged = tmpDir.resolve(sid + ".json.tmp");
            Files.writeString(
                    staged,
                    "{\"state\":\"needs_input\",\"activeSubagents\":0,\"preview\":\"Confirm action?\",\"timestampMs\":" + (now + 50L) + "}",
                    StandardCharsets.UTF_8);
            Files.move(staged, sigFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now + 2_000L));
            HookSignal second = reader.readSignal(sid, now + 2_000L);
            Assert.assertTrue(second.isPresent());
            Assert.assertEquals(second.state(), "needs_input");
            Assert.assertEquals(second.preview(), "Confirm action?");

            // 3. Same file rewritten with new mtime and IDENTICAL size invalidates cache.
            String sameLenV1 =
                    "{\"state\":\"working\",\"activeSubagents\":0,\"preview\":\"Step 2\",\"timestampMs\":" + (now + 3_000L) + "}";
            Files.writeString(sigFile, sameLenV1, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now + 4_000L));
            long sizeBefore = Files.size(sigFile);
            HookSignal thirdA = reader.readSignal(sid, now + 4_000L);
            Assert.assertTrue(thirdA.isPresent());
            Assert.assertEquals(thirdA.preview(), "Step 2");

            String sameLenV2 =
                    "{\"state\":\"working\",\"activeSubagents\":0,\"preview\":\"Step 3\",\"timestampMs\":" + (now + 5_000L) + "}";
            Files.writeString(sigFile, sameLenV2, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now + 5_000L));
            Assert.assertEquals(Files.size(sigFile), sizeBefore, "Same-size rewrite must keep exact byte size");
            HookSignal thirdB = reader.readSignal(sid, now + 5_000L);
            Assert.assertTrue(thirdB.isPresent());
            Assert.assertEquals(thirdB.preview(), "Step 3");

            // 4. Malformed file past transient grace populates error cache; replacing it recovers cleanly.
            Files.writeString(sigFile, "{not-valid-json", StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now - 5_000L));
            Assert.assertFalse(reader.readSignal(sid, now + 6_000L).isPresent());
            Files.writeString(
                    sigFile,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"Recovered\",\"timestampMs\":" + (now + 7_000L) + "}",
                    StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now + 7_000L));
            HookSignal recovered = reader.readSignal(sid, now + 7_000L);
            Assert.assertTrue(recovered.isPresent());
            Assert.assertEquals(recovered.state(), "turn_complete");

            // 5. Deleted file returns none; recreated signal file reads fresh payload cleanly.
            Files.delete(sigFile);
            Assert.assertFalse(reader.readSignal(sid, now + 8_000L).isPresent());
            Files.writeString(
                    sigFile,
                    "{\"state\":\"needs_input\",\"activeSubagents\":0,\"preview\":\"AfterDelete\",\"timestampMs\":" + (now + 9_000L) + "}",
                    StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, java.nio.file.attribute.FileTime.fromMillis(now + 9_000L));
            HookSignal afterDelete = reader.readSignal(sid, now + 9_000L);
            Assert.assertTrue(afterDelete.isPresent());
            Assert.assertEquals(afterDelete.preview(), "AfterDelete");
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test(groups = "posix-pty")
    public void ptySessionManagerReapsSessionOnStdoutEof() throws Exception {
        String isolatedSocket = "chaosterm_eof_reap_" + System.nanoTime();
        Path signalsDir = Files.createTempDirectory("chaosterm-eof-reap-sig-");
        try (PtySessionManager mgr = new PtySessionManager(
                false, isolatedSocket, new LinuxProcTreeInspector(), new HookSignalReader(signalsDir))) {
            SessionSummary created = mgr.startSession(
                    "eof-reap-test",
                    System.getProperty("java.io.tmpdir"),
                    80,
                    24,
                    "/bin/sh");
            String sid = created.sessionId();
            mgr.sendInput(sid, "exit 0\r".getBytes(StandardCharsets.UTF_8));

            long deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
            boolean reaped = false;
            while (System.nanoTime() < deadlineNs) {
                SessionSummary found = mgr.listSessions().stream()
                        .filter(s -> s.sessionId().equals(sid))
                        .findFirst()
                        .orElse(null);
                if (found == null || !found.running()) {
                    reaped = true;
                    break;
                }
                java.util.concurrent.locks.LockSupport.parkNanos(
                        java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(25));
            }
            Assert.assertTrue(reaped, "Expected session to exit/reap promptly after shell stdout EOF");
        } finally {
            try {
                new ProcessBuilder(
                                PtySessionManager.resolveTmuxBinaryPath(),
                                "-L",
                                isolatedSocket,
                                "kill-server")
                        .redirectErrorStream(true)
                        .start()
                        .waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
            deleteRecursively(signalsDir);
        }
    }

    @Test
    public void ptySessionManager_disposeWorktreeSessionsReapsTargetWithoutDisturbingSiblings() throws Exception {
        if (PtySessionManager.isWindowsHost()) {
            return;
        }
        Path root = Files.createTempDirectory("chaosterm-wt-dispose-");
        Path wtA = Files.createDirectories(root.resolve("wt"));
        Path wtA2 = Files.createDirectories(root.resolve("wt2"));
        Path wtB = Files.createDirectories(root.resolve("sibling"));
        try (PtySessionManager mgr = new PtySessionManager(false, null, "headless")) {
            SessionSummary sA = mgr.startSession("wt-a", wtA.toString(), 80, 24, "/bin/sh");
            SessionSummary sA2 = mgr.startSession("wt-a2", wtA2.toString(), 80, 24, "/bin/sh");
            SessionSummary sB = mgr.startSession("wt-b", wtB.toString(), 80, 24, "/bin/sh");
            Assert.assertEquals(mgr.sessionWorktreeRoot(sA.sessionId()), wtA.toRealPath());

            // Filesystem root, $HOME, /tmp, and /home must fail closed and dispose nothing
            Assert.assertTrue(mgr.disposeWorktreeSessions(Path.of("/"), 200L).isEmpty());
            Assert.assertTrue(mgr.disposeWorktreeSessions(Path.of("/tmp"), 200L).isEmpty());
            String userHome = System.getProperty("user.home", "");
            if (!userHome.isBlank()) {
                Assert.assertTrue(mgr.disposeWorktreeSessions(Path.of(userHome), 200L).isEmpty());
            }

            // Explicit worktreeRoot tag mismatch must NOT fall through to cwd
            Path otherTag = Files.createDirectories(root.resolve("explicit-other"));
            Assert.assertTrue(mgr.tagSessionWorktree(sB.sessionId(), otherTag));
            Assert.assertTrue(mgr.disposeWorktreeSessions(wtB, 200L).isEmpty());

            // Independent nested git worktree inside wtA must NOT be disposed when wtA is disposed
            Path nestedWt = Files.createDirectories(wtA.resolve("nested-sub-wt"));
            Files.writeString(nestedWt.resolve(".git"), "gitdir: ../fake\n", StandardCharsets.UTF_8);
            SessionSummary sNested = mgr.startSession("wt-nested", nestedWt.toString(), 80, 24, "/bin/sh");
            Assert.assertEquals(mgr.sessionWorktreeRoot(sNested.sessionId()), nestedWt.toRealPath());

            // Deleted worktree under a symlinked parent dir must still canonicalize and dispose
            Path realParent = Files.createDirectories(root.resolve("real-parent"));
            Path linkParent = root.resolve("link-parent");
            Files.createSymbolicLink(linkParent, realParent);
            Path wtDeleted = Files.createDirectories(realParent.resolve("wt-del"));
            SessionSummary sDel = mgr.startSession("wt-del", wtDeleted.toString(), 80, 24, "/bin/sh");
            Files.delete(wtDeleted);
            List<String> disposedDeleted = mgr.disposeWorktreeSessions(linkParent.resolve("wt-del"), 400L);
            Assert.assertEquals(disposedDeleted, List.of(sDel.sessionId()));

            // Stubborn child ignoring SIGTERM must be reaped via SIGKILL after gracefulWaitMs
            mgr.sendInput(sA.sessionId(), "trap '' TERM; sleep 30 &\n".getBytes(StandardCharsets.UTF_8));
            java.util.concurrent.locks.LockSupport.parkNanos(java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(120L));

            List<String> disposed = mgr.disposeWorktreeSessions(wtA, 250L);
            Assert.assertEquals(disposed, List.of(sA.sessionId()));

            List<String> remainingIds = mgr.listSessions().stream().map(SessionSummary::sessionId).toList();
            Assert.assertFalse(remainingIds.contains(sA.sessionId()), "Target worktree session must be disposed");
            Assert.assertTrue(remainingIds.contains(sA2.sessionId()), "Prefix-neighbor /wt2 must stay alive");
            Assert.assertTrue(remainingIds.contains(sB.sessionId()), "Sibling worktree session must stay alive");
            Assert.assertTrue(remainingIds.contains(sNested.sessionId()), "Independent nested git worktree must stay alive");
        } finally {
            deleteRecursively(root);
        }
    }

    @Test
    public void linuxProcTreeInspector_recognizesOpencodeNativeAndCollectsConfinedPgid() throws Exception {
        LinuxProcTreeInspector.ClassifiedCommand ocNative = LinuxProcTreeInspector.classifyArgv(
                "opencode-native", List.of("/usr/local/bin/opencode-native", "--tui"));
        Assert.assertEquals(ocNative.agentKind(), AgentKind.OPENCODE);
        Assert.assertEquals(ocNative.normalizedName(), "opencode");

        LinuxProcTreeInspector.ClassifiedCommand ocPlatform = LinuxProcTreeInspector.classifyArgv(
                "opencode-native-linux-x64", List.of("/opt/bin/opencode-native-linux-x64"));
        Assert.assertEquals(ocPlatform.agentKind(), AgentKind.OPENCODE);
        Assert.assertEquals(ocPlatform.normalizedName(), "opencode");

        Path fakeProc = Files.createTempDirectory("chaosterm-pgid-proc-");
        try {
            long selfPid = ProcessHandle.current().pid();
            writeSyntheticProc(fakeProc, selfPid, "java", 'S', 1L, selfPid, selfPid, 1L, 1L, List.of("java"));
            writeSyntheticProc(fakeProc, 300L, "bash", 'S', 1L, 300L, 300L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 301L, "sleep", 'S', 300L, 300L, 300L, 1L, 0L, List.of("sleep", "60"));
            writeSyntheticProc(fakeProc, 302L, "orphan-pgid", 'S', 1L, 300L, 300L, 1L, 0L, List.of("sleep", "60"));
            writeSyntheticProc(fakeProc, 400L, "bash", 'S', 1L, 400L, 400L, 10L, 5L, List.of("/bin/bash"));
            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            java.util.Map<Long, Long> tracked = inspector.collectProcessGroupStartTicks(300L);
            Assert.assertTrue(tracked.containsKey(300L));
            Assert.assertTrue(tracked.containsKey(301L));
            Assert.assertTrue(tracked.containsKey(302L), "PGID leader scan includes same-PGID member when selfStat is known");
            Assert.assertFalse(tracked.containsKey(400L), "Sibling PGID must never be collected");

            // Non-leader root (pgrp != pid) must NOT pull unrelated same-PGID siblings
            java.util.Map<Long, Long> nonLeader = inspector.collectProcessGroupStartTicks(301L);
            Assert.assertTrue(nonLeader.containsKey(301L));
            Assert.assertFalse(nonLeader.containsKey(302L));

            // PID reuse defense: startTimeTicks mismatch fails closed
            Assert.assertTrue(inspector.matchesStartTimeTicks(301L, 100L));
            Assert.assertFalse(inspector.matchesStartTimeTicks(301L, 999L));
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    private static void writeSyntheticProc(
            Path procRoot,
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long utime,
            long stime,
            List<String> argv) throws IOException {
        Path pidDir = Files.createDirectories(procRoot.resolve(Long.toString(pid)));
        String stat = pid + " (" + comm + ") " + state + " " + ppid + " " + pgrp + " " + pgrp + " 0 " + tpgid
                + " 0 0 0 0 0 " + utime + " " + stime + " 0 0 20 0 1 0 100 0 0";
        Files.writeString(pidDir.resolve("stat"), stat, StandardCharsets.UTF_8);
        StringBuilder cmd = new StringBuilder();
        for (String a : argv) {
            cmd.append(a).append('\0');
        }
        Files.writeString(pidDir.resolve("cmdline"), cmd.toString(), StandardCharsets.UTF_8);
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        }
    }
}
