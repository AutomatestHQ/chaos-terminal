package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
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

        List<String> nonExistentBash =
                PtySessionManager.resolveShellCommand("/nonexistent/path/to/bash", false);
        Assert.assertFalse(nonExistentBash.isEmpty());
        Assert.assertTrue(
                Files.isExecutable(Path.of(nonExistentBash.get(0))),
                "Fallback POSIX shell must resolve to an existing executable: " + nonExistentBash);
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
                Process transientGui =
                        new ProcessBuilder(
                                        "python3",
                                        "-c",
                                        transientGuiPy,
                                        PtySessionManager.resolveTmuxBinaryPath(),
                                        sock,
                                        headedTmuxName)
                                .redirectErrorStream(true)
                                .start();
                Assert.assertTrue(transientGui.waitFor(5, TimeUnit.SECONDS));

                // Wait 1.2s (> 4 watchdog ticks after transient client exit) and verify session is STILL alive!
                Thread.sleep(1_200L);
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
            Files.walk(wrapperDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (Exception ignored) {
                                }
                            });
        }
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
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            String current;
            synchronized (out) {
                current = out.toString(StandardCharsets.UTF_8);
            }
            if (current.contains(expected)) {
                return;
            }
            Thread.sleep(40L);
        }
        String finalOut;
        synchronized (out) {
            finalOut = out.toString(StandardCharsets.UTF_8);
        }
        Assert.fail("Timed out waiting for '" + expected + "' in PTY output: " + finalOut);
    }
}
