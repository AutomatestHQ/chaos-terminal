package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.Test;

/**
 * End-to-end regression suite for Task 1 P0 `+ New Terminal` flash/crash under {@code systemd --user}:
 * <ul>
 *   <li>Verifies {@code ~} and {@code ~/...} working-directory expansion and resilient shell fallback.</li>
 *   <li>Spawns {@code + New Terminal} with {@code stdin=/dev/null} (matching {@code systemd --user})
 *       and {@code scripts/desktop-terminal-hook.sh} actively sourced in interactive bash with
 *       {@code DISPLAY=:0}, confirming multi-turn I/O ({@code echo READY}) stays {@code active}
 *       with {@code 0} unexpected {@code retained} dead sessions.</li>
 *   <li>Simulates a transient failing Linux GUI terminal attach ({@code < 2.0s}) on a {@code headed}
 *       mobile-spawned {@code tmux} session and proves {@code external_gui_watchdog()} keeps the
 *       session alive instead of running {@code tmux kill-session}.</li>
 * </ul>
 */
public class NewTerminalSystemdSpawnRegressionTest {

    private static final Set<String> TRACKED_TMUX_SOCKETS = ConcurrentHashMap.newKeySet();

    private static String newIsolatedSocket() {
        String sock = "ct_newterm_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        TRACKED_TMUX_SOCKETS.add(sock);
        return sock;
    }

    @AfterMethod(alwaysRun = true)
    public void cleanupIsolatedTmuxSockets() {
        for (String sock : TRACKED_TMUX_SOCKETS) {
            try {
                new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                        .redirectErrorStream(true)
                        .start()
                        .waitFor(2, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
        }
        TRACKED_TMUX_SOCKETS.clear();
    }

    @Test
    public void verifyTildeWorkingDirectoryExpansionAndPosixShellFallback() throws Exception {
        String resolvedHome = PtySessionManager.resolveUserHomeDirectory();
        Assert.assertFalse(resolvedHome.isBlank());
        Assert.assertEquals(
                PtySessionManager.resolveWorkingDirectory("~"),
                resolvedHome,
                "`~` from Android `+ New Terminal` must expand to user home directory");

        Path tempSub = Files.createTempDirectory(Path.of(resolvedHome), ".ct-tilde-test-");
        try {
            String relName = tempSub.getFileName().toString();
            Assert.assertEquals(
                    PtySessionManager.resolveWorkingDirectory("~/" + relName),
                    tempSub.toAbsolutePath().normalize().toString());
        } finally {
            Files.deleteIfExists(tempSub);
        }

        if (PtySessionManager.isWindowsHost()) {
            List<String> winFallback =
                    PtySessionManager.resolveShellCommand("/nonexistent/path/to/bash", true);
            Assert.assertEquals(winFallback, List.of("cmd.exe"));
        } else {
            List<String> nonExistentBash =
                    PtySessionManager.resolveShellCommand("/nonexistent/path/to/bash", false);
            Assert.assertFalse(nonExistentBash.isEmpty());
            Assert.assertTrue(
                    Files.isExecutable(Path.of(nonExistentBash.get(0))),
                    "Fallback POSIX shell must resolve to an existing executable: "
                            + nonExistentBash);
        }
    }

    @Test(groups = "posix-pty")
    public void verifyNewTerminalStaysActiveUnderSystemdDevNullStdinWithDesktopHookSourcedAndTransientGuiFailure()
            throws Exception {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win")) {
            return;
        }
        Path hookPath = resolveRepoHookScript();
        Assert.assertTrue(Files.isRegularFile(hookPath), "Missing hook script: " + hookPath);

        Path wrapperDir = Files.createTempDirectory("ct-hooked-shell-");
        Path rcFile = wrapperDir.resolve("bashrc_with_hook.sh");
        Path shellWrapper = wrapperDir.resolve("hooked-bash.sh");
        Files.writeString(
                rcFile,
                "export DISPLAY=:0\n"
                        + "source '"
                        + hookPath.toAbsolutePath()
                        + "'\n"
                        + "PS1='CT_PROMPT> '\n",
                StandardCharsets.UTF_8);
        String bashBin = Files.isExecutable(Path.of("/bin/bash")) ? "/bin/bash" : "/usr/bin/bash";
        Files.writeString(
                shellWrapper,
                "#!" + bashBin + "\n"
                        + "exec "
                        + bashBin
                        + " --noprofile --rcfile '"
                        + rcFile.toAbsolutePath()
                        + "' -i\n",
                StandardCharsets.UTF_8);
        shellWrapper.toFile().setExecutable(true, true);

        InputStream prevIn = System.in;
        String sock = newIsolatedSocket();
        ServerRetrospectiveStore retro = ServerRetrospectiveStore.inMemory();
        try {
            // Match `systemd --user` daemon stdin=/dev/null
            System.setIn(InputStream.nullInputStream());

            try (PtySessionManager mgr =
                    new PtySessionManager(
                            true,
                            sock,
                            1_200L,
                            16,
                            PtySessionManager.SCROLLBACK_BUFFER_BYTES,
                            PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                            24,
                            300_000L,
                            wrapperDir,
                            null,
                            "headless",
                            retro,
                            new LinuxProcTreeInspector(),
                            new HookSignalReader(wrapperDir.resolve("signals")))) {
                if (!mgr.isTmuxAvailable()) {
                    return;
                }

                // 1) Default v4.1.1 `+ New Terminal` (`tmux`, `headed = false`, `cwd = "~"`)
                SessionSummary bgSession =
                        mgr.startSession(
                                "term-2",
                                "~",
                                46,
                                34,
                                shellWrapper.toAbsolutePath().toString(),
                                "tmux",
                                Boolean.FALSE);
                Assert.assertNotNull(bgSession);
                Assert.assertEquals(bgSession.backend(), "headless");
                Assert.assertEquals(bgSession.cwd(), PtySessionManager.resolveUserHomeDirectory());

                ByteArrayOutputStream bgOut = new ByteArrayOutputStream();
                Assert.assertTrue(
                        mgr.subscribeWithReplay(
                                bgSession.sessionId(),
                                (sid, chunk, isReplay) -> {
                                    synchronized (bgOut) {
                                        bgOut.writeBytes(chunk);
                                    }
                                }));

                mgr.sendInput(
                        bgSession.sessionId(),
                        "echo READY_TURN_1\n".getBytes(StandardCharsets.UTF_8));
                waitForOutputSubstring(bgOut, "READY_TURN_1", 5_000L);

                mgr.sendInput(
                        bgSession.sessionId(),
                        "echo READY_TURN_2\n".getBytes(StandardCharsets.UTF_8));
                waitForOutputSubstring(bgOut, "READY_TURN_2", 5_000L);

                Assert.assertEquals(
                        mgr.retainedExitedSessionsCount(),
                        0,
                        "Background `+ New Terminal` must NOT exit into retained sessions");

                // 2) `headed = true` (`Desktop Window`) with simulated transient failing GUI client (< 2.0s)
                SessionSummary headedSession =
                        mgr.startSession(
                                "term-3",
                                "~",
                                46,
                                34,
                                shellWrapper.toAbsolutePath().toString(),
                                "tmux",
                                Boolean.TRUE);
                Assert.assertEquals(headedSession.backend(), "headed");

                ByteArrayOutputStream headedOut = new ByteArrayOutputStream();
                Assert.assertTrue(
                        mgr.subscribeWithReplay(
                                headedSession.sessionId(),
                                (sid, chunk, isReplay) -> {
                                    synchronized (headedOut) {
                                        headedOut.writeBytes(chunk);
                                    }
                                }));

                // Find the `headed-term-3-*` tmux session name on the isolated socket
                Process lsProc =
                        new ProcessBuilder(
                                        PtySessionManager.resolveTmuxBinaryPath(),
                                        "-L",
                                        sock,
                                        "list-sessions",
                                        "-F",
                                        "#{session_name}")
                                .redirectErrorStream(true)
                                .start();
                String lsStdout =
                        new String(lsProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                lsProc.waitFor(2, TimeUnit.SECONDS);
                String headedTmuxName = null;
                for (String ln : lsStdout.split("\\R")) {
                    if (ln.trim().startsWith("headed-")) {
                        headedTmuxName = ln.trim();
                        break;
                    }
                }
                Assert.assertNotNull(headedTmuxName, "Expected headed-* tmux session in: " + lsStdout);

                // Attach a transient external PTY client for 450ms and exit (simulating locked-screen GUI failure)
                String transientGuiPy =
                        "import fcntl,os,pty,struct,subprocess,sys,termios,time\n"
                                + "tmux_bin,sock,target=sys.argv[1],sys.argv[2],sys.argv[3]\n"
                                + "m,s=pty.openpty()\n"
                                + "fcntl.ioctl(s,termios.TIOCSWINSZ,struct.pack('HHHH',34,46,0,0))\n"
                                + "p=subprocess.Popen([tmux_bin,'-L',sock,'attach-session','-t',target],"
                                + "stdin=s,stdout=s,stderr=s,close_fds=True,start_new_session=True)\n"
                                + "os.close(s)\n"
                                + "time.sleep(0.45)\n"
                                + "p.terminate()\n"
                                + "try:\n p.wait(timeout=1.0)\nexcept Exception:\n p.kill()\n"
                                + "os.close(m)\n";
                Optional<BoundedProcessRunner.ProcessResult> transientGuiRes =
                        BoundedProcessRunner.run(
                                List.of(
                                        resolveAbsolutePython3Binary(),
                                        "-c",
                                        transientGuiPy,
                                        PtySessionManager.resolveTmuxBinaryPath(),
                                        sock,
                                        headedTmuxName),
                                15_000L,
                                4_096);
                Assert.assertTrue(transientGuiRes.isPresent(), "Failed to spawn transient GUI client");
                Assert.assertTrue(
                        transientGuiRes.get().isSuccess(),
                        "transient GUI client failed (exit="
                                + transientGuiRes.get().exitCode()
                                + ", timedOut="
                                + transientGuiRes.get().timedOut()
                                + "): "
                                + transientGuiRes.get().stdout());

                // Measured negative non-occurrence window (> 4 watchdog ticks after transient client exit):
                // verify the mobile-spawned headed session stays alive without being falsely reaped.
                TestWaitHelper.holdWhile(
                        () -> mgr.listSessions(false).size() == 2
                                && mgr.retainedExitedSessionsCount() == 0,
                        1_200L,
                        50L,
                        () -> "Transient failing GUI client must NOT kill mobile-spawned headed session; active="
                                + mgr.listSessions(true)
                                + ", retained="
                                + mgr.retainedExitedSessionsCount()
                                + ", events="
                                + retro.recentEventSummaries(10));
                List<SessionSummary> activeNow = mgr.listSessions(true);
                Assert.assertEquals(
                        activeNow.size(),
                        2,
                        "Transient failing GUI client must NOT kill mobile-spawned headed session: "
                                + activeNow);
                Assert.assertEquals(
                        mgr.retainedExitedSessionsCount(),
                        0,
                        "Zero sessions should have died into retained: " + retro.recentEventSummaries(10));

                mgr.sendInput(
                        headedSession.sessionId(),
                        "echo READY_HEADED_SURVIVED\n".getBytes(StandardCharsets.UTF_8));
                waitForOutputSubstring(headedOut, "READY_HEADED_SURVIVED", 5_000L);

                List<String> recentBreadcrumbs = retro.recentEventSummaries(10);
                Assert.assertTrue(
                        recentBreadcrumbs.stream().anyMatch(e -> e.contains("SESSION_CREATED")),
                        "Expected SESSION_CREATED breadcrumb in daemon health events: "
                                + recentBreadcrumbs);

                Assert.assertTrue(mgr.stopSession(bgSession.sessionId(), true));
                Assert.assertTrue(mgr.stopSession(headedSession.sessionId(), true));
            }
        } finally {
            System.setIn(prevIn);
            try (var walk = Files.walk(wrapperDir)) {
                walk.sorted((a, b) -> b.compareTo(a))
                        .forEach(
                                p -> {
                                    try {
                                        Files.deleteIfExists(p);
                                    } catch (Exception ignored) {
                                    }
                                });
            }
        }
    }

    @Test(groups = "posix-pty")
    public void verifyP1Srv01ExpiredExitedPruningZeroByteRapidExitSkipAndP1Srv02StartupDiscoveryAudit()
            throws Exception {
        if (PtySessionManager.isWindowsHost()) {
            return;
        }
        // Unit check for P1-SRV-01 rapid-exit 0-byte retention filter
        Assert.assertFalse(PtySessionManager.shouldRetainExitedSessionScrollback(150L, 0, 0L));
        Assert.assertTrue(PtySessionManager.shouldRetainExitedSessionScrollback(150L, 12, 12L));
        Assert.assertTrue(PtySessionManager.shouldRetainExitedSessionScrollback(3_000L, 0, 0L));

        Path tmpDir = Files.createTempDirectory("ct-p1-srv-audit-");
        String emptySock = newIsolatedSocket();
        String populatedSock = newIsolatedSocket();
        try {
            // 1) Empty tmux socket -> failure/no-server path must emit EXACTLY ONE TMUX/STARTUP_DISCOVERY event
            ServerRetrospectiveStore emptyRetro = ServerRetrospectiveStore.inMemory();
            try (PtySessionManager emptyMgr =
                    new PtySessionManager(
                            true,
                            emptySock,
                            60_000L,
                            16,
                            PtySessionManager.SCROLLBACK_BUFFER_BYTES,
                            PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                            24,
                            1_000L,
                            tmpDir,
                            null,
                            "headless",
                            emptyRetro,
                            new LinuxProcTreeInspector(),
                            new HookSignalReader(tmpDir.resolve("sig-empty")))) {
                if (!emptyMgr.isTmuxAvailable()) {
                    return;
                }
                emptyMgr.listSessions(true);
                long discoveryLogs =
                        emptyRetro.recentEventSummaries(20).stream()
                                .filter(s -> s.contains("TMUX/STARTUP_DISCOVERY"))
                                .count();
                Assert.assertEquals(
                        discoveryLogs,
                        1L,
                        "P1-SRV-02: No-server startup discovery must emit exactly 1 TMUX/STARTUP_DISCOVERY event: "
                                + emptyRetro.recentEventSummaries(20));
            }

            // 2) Pre-existing tmux session -> success path must emit TMUX/STARTUP_DISCOVERY with discovered=1, reattached=1
            String bashBin = Files.isExecutable(Path.of("/bin/bash")) ? "/bin/bash" : "/bin/sh";
            Process seedTmux =
                    new ProcessBuilder(
                                    PtySessionManager.resolveTmuxBinaryPath(),
                                    "-L",
                                    populatedSock,
                                    "new-session",
                                    "-d",
                                    "-s",
                                    "preexisting-dev",
                                    bashBin)
                            .redirectErrorStream(true)
                            .start();
            Assert.assertTrue(seedTmux.waitFor(5, TimeUnit.SECONDS));

            ServerRetrospectiveStore popRetro = ServerRetrospectiveStore.inMemory();
            try (PtySessionManager popMgr =
                    new PtySessionManager(
                            true,
                            populatedSock,
                            60_000L,
                            16,
                            PtySessionManager.SCROLLBACK_BUFFER_BYTES,
                            PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                            24,
                            1_000L,
                            tmpDir,
                            null,
                            "headless",
                            popRetro,
                            new LinuxProcTreeInspector(),
                            new HookSignalReader(tmpDir.resolve("sig-pop")))) {
                List<SessionSummary> found = popMgr.listSessions(true);
                Assert.assertEquals(found.size(), 1);
                List<String> events = popRetro.recentEventSummaries(20);
                List<String> disc =
                        events.stream()
                                .filter(s -> s.contains("TMUX/STARTUP_DISCOVERY"))
                                .toList();
                Assert.assertEquals(
                        disc.size(),
                        1,
                        "P1-SRV-02: Populated startup discovery must emit exactly 1 TMUX/STARTUP_DISCOVERY event: "
                                + events);
                Assert.assertTrue(
                        disc.get(0).contains("discovered=1") && disc.get(0).contains("reattached=1"),
                        "Expected discovered=1 and reattached=1 in: " + disc.get(0));

                // 3) P1-SRV-01: 0-byte <2.5s rapid exit must NOT pollute retainedExitedSessionsCount()
                Path silentFailScript = tmpDir.resolve("silent-fail.sh");
                Files.writeString(silentFailScript, "#!/bin/sh\nexit 1\n", StandardCharsets.UTF_8);
                silentFailScript.toFile().setExecutable(true, true);
                SessionSummary rapidZero =
                        popMgr.startSession(
                                "rapid-zero",
                                tmpDir.toString(),
                                80,
                                24,
                                silentFailScript.toAbsolutePath().toString(),
                                "pty",
                                Boolean.FALSE);
                TestWaitHelper.awaitConditionOrFail(
                        () -> popMgr.listSessions(false).stream()
                                .noneMatch(s -> s.sessionId().equals(rapidZero.sessionId())),
                        3_000L,
                        25L,
                        "P1-SRV-01: rapid-zero session did not exit within 3s");
                parkMsWithInterrupt(80L);
                Assert.assertEquals(
                        popMgr.retainedExitedSessionsCount(),
                        0,
                        "P1-SRV-01: 0-byte <2.5s rapid exit must not pollute retained scrollbacks");

                // 4) Non-empty exited session IS retained, and retainedExitedSessionsCountAt(future) prunes expired entries
                Path noisyExitScript = tmpDir.resolve("noisy-exit.sh");
                Files.writeString(
                        noisyExitScript,
                        "#!/bin/sh\necho NON_EMPTY_EXIT_LOG\nexit 2\n",
                        StandardCharsets.UTF_8);
                noisyExitScript.toFile().setExecutable(true, true);
                SessionSummary noisy =
                        popMgr.startSession(
                                "noisy-exit",
                                tmpDir.toString(),
                                80,
                                24,
                                noisyExitScript.toAbsolutePath().toString(),
                                "pty",
                                Boolean.FALSE);
                TestWaitHelper.awaitConditionOrFail(
                        () -> popMgr.getRecentExitedScrollback(noisy.sessionId(), System.currentTimeMillis()) != null,
                        3_000L,
                        25L,
                        "P1-SRV-01: noisy-exit scrollback was not retained within 3s");
                Assert.assertEquals(popMgr.retainedExitedSessionsCount(), 1);
                Assert.assertEquals(
                        popMgr.retainedExitedSessionsCountAt(System.currentTimeMillis() + 5_000L),
                        0,
                        "P1-SRV-01: retainedExitedSessionsCount must prune expired TTL entries");
            }
        } finally {
            try (var walk = Files.walk(tmpDir)) {
                walk.sorted((a, b) -> b.compareTo(a))
                        .forEach(
                                p -> {
                                    try {
                                        Files.deleteIfExists(p);
                                    } catch (Exception ignored) {
                                    }
                                });
            }
        }
    }

    private static String resolveAbsolutePython3Binary() {
        for (String cand :
                new String[] {
                    "/usr/bin/python3",
                    "/usr/local/bin/python3",
                    "/opt/homebrew/bin/python3",
                    "/bin/python3"
                }) {
            if (Files.isExecutable(Path.of(cand))) {
                return cand;
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String dir : pathEnv.split(java.io.File.pathSeparator)) {
                if (!dir.isBlank()) {
                    Path p = Path.of(dir.trim(), "python3").toAbsolutePath().normalize();
                    if (Files.isExecutable(p)) {
                        return p.toString();
                    }
                }
            }
        }
        return "/usr/bin/python3";
    }

    private static Path resolveRepoHookScript() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        Path direct = cwd.resolve("scripts/desktop-terminal-hook.sh");
        if (Files.isRegularFile(direct)) {
            return direct;
        }
        return cwd.getParent().resolve("scripts/desktop-terminal-hook.sh");
    }

    private static void waitForOutputSubstring(
            ByteArrayOutputStream out, String expected, long timeoutMs)
            throws InterruptedException {
        boolean found = TestWaitHelper.awaitCondition(
                () -> {
                    synchronized (out) {
                        return out.toString(StandardCharsets.UTF_8).contains(expected);
                    }
                },
                timeoutMs,
                40L);
        if (!found) {
            String finalOut;
            synchronized (out) {
                finalOut = out.toString(StandardCharsets.UTF_8);
            }
            Assert.fail("Timed out waiting for '" + expected + "' in PTY output: " + finalOut);
        }
    }

    private static void parkMsWithInterrupt(long ms) throws InterruptedException {
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
        java.util.concurrent.locks.LockSupport.parkNanos(
                java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(Math.max(1L, ms)));
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
    }
}
