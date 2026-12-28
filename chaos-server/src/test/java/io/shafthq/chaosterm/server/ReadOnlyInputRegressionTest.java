package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ReadOnlyInputRegressionTest {

    @Test
    public void testDynamicActivePaneSelectionSupportsNonZeroBaseIndexAndMultiPane() {
        String listing =
                "%11\t0\t1\t0\t\n"
                        + "%12\t1\t0\t0\t\n"
                        + "%15\t1\t1\t1\tcopy-mode\n";
        String selected = PtySessionManager.selectActivePaneFromTmuxList(listing);
        Assertions.assertThat(selected).isEqualTo("%15");
        Assertions.assertThat(PtySessionManager.isPaneInCopyModeFromTmuxList(listing, "%15")).isTrue();
        Assertions.assertThat(PtySessionManager.isPaneInCopyModeFromTmuxList(listing, "%11")).isFalse();
    }

    @Test(groups = "posix-pty")
    public void testEnsureLiveOutputSubscriptionReceivesEchoBeforeExplicitAttach() throws Exception {
        try (PtySessionManager mgr = new PtySessionManager(false, newIsolatedTestTmuxSocket())) {
            SessionSummary started =
                    mgr.startSession("ro-preattach", null, 80, 24, "/bin/sh", "PTY", false);
            CountDownLatch markerSeen = new CountDownLatch(1);
            List<String> chunks = new CopyOnWriteArrayList<>();
            boolean subOk =
                    mgr.ensureLiveOutputSubscription(
                            started.sessionId(),
                            (sessionId, data, isReplay) -> {
                                String txt = new String(data, StandardCharsets.UTF_8);
                                chunks.add(txt);
                                if (String.join("", chunks).contains("PREATTACH_OK_17")) {
                                    markerSeen.countDown();
                                }
                            });
            Assertions.assertThat(subOk).isTrue();
            mgr.sendInput(
                    started.sessionId(),
                    "echo PREATTACH_OK_17\n".getBytes(StandardCharsets.UTF_8));
            Assertions.assertThat(markerSeen.await(5, TimeUnit.SECONDS)).as("%s", "Expected live output auto-subscription before SESSION_ATTACH").isTrue();
        }
    }

    @Test(groups = "posix-pty")
    public void testTmuxBaseIndexOneCopyModeAutoExitAndDirectSendKeysFallback() throws Exception {
        boolean hasTmux =
                BoundedProcessRunner.run(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-V"), 1_500L, 4_096)
                        .map(BoundedProcessRunner.ProcessResult::isSuccess)
                        .orElse(false);
        if (!hasTmux) {
            return;
        }
        String sock = "chaosterm-ro17-" + UUID.randomUUID().toString().substring(0, 8);
        Path tmpCfg = Files.createTempFile("chaosterm-tmux-ro17-", ".conf");
        Path outMarker = Files.createTempFile("chaosterm-ro17-out-", ".txt");
        Files.writeString(
                tmpCfg,
                "set -g base-index 1\nsetw -g pane-base-index 1\n",
                StandardCharsets.UTF_8);
        try {
            String sessName = "desk-ro17";
            BoundedProcessRunner.run(
                    List.of(
                            PtySessionManager.resolveTmuxBinaryPath(),
                            "-L",
                            sock,
                            "-f",
                            tmpCfg.toString(),
                            "new-session",
                            "-d",
                            "-s",
                            sessName,
                            "/bin/sh"),
                    3_000L,
                    8_192);
            BoundedProcessRunner.run(
                    List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "split-window", "-t", sessName, "/bin/sh"),
                    3_000L,
                    8_192);
            String activeBefore =
                    BoundedProcessRunner.runForSuccessStdout(
                                    List.of(
                                            PtySessionManager.resolveTmuxBinaryPath(),
                                            "-L",
                                            sock,
                                            "display-message",
                                            "-p",
                                            "-t",
                                            sessName,
                                            "#{pane_id}"),
                                    1_500L,
                                    4_096)
                            .orElse("")
                            .trim();
            Assertions.assertThat(activeBefore.startsWith("%")).isTrue();
            BoundedProcessRunner.run(
                    List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "copy-mode", "-t", activeBefore),
                    1_500L,
                    4_096);

            try (PtySessionManager mgr = new PtySessionManager(true, sock, "headless")) {
                String prepped = mgr.resolveAndPrepareActiveTmuxPaneForInput(sessName);
                Assertions.assertThat(prepped).isEqualTo(activeBefore);

                String modeAfter =
                        BoundedProcessRunner.runForSuccessStdout(
                                        List.of(
                                                "tmux",
                                                "-L",
                                                sock,
                                                "display-message",
                                                "-p",
                                                "-t",
                                                activeBefore,
                                                "#{pane_mode}"),
                                        1_500L,
                                        4_096)
                                .orElse("")
                                .trim();
                Assertions.assertThat(modeAfter).as("%s", "copy-mode must auto-exit before mobile input").isNotEqualTo("copy-mode");

                byte[] cmdBytes =
                        ("echo FALLBACK_OK_17 > " + outMarker + "\n")
                                .getBytes(StandardCharsets.UTF_8);
                boolean injected =
                        mgr.injectDirectTmuxSendKeysFallback(
                                sessName, cmdBytes, 0, cmdBytes.length);
                Assertions.assertThat(injected).isTrue();

                long deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(4_000L);
                String fileContent = "";
                while (deadlineNs - System.nanoTime() > 0L) {
                    if (Files.exists(outMarker)) {
                        fileContent = Files.readString(outMarker, StandardCharsets.UTF_8).trim();
                        if ("FALLBACK_OK_17".equals(fileContent)) {
                            break;
                        }
                    }
                    parkMsWithInterrupt(50L);
                }
                Assertions.assertThat(fileContent).isEqualTo("FALLBACK_OK_17");
            }
        } finally {
            BoundedProcessRunner.run(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server"), 1_500L, 4_096);
            Files.deleteIfExists(tmpCfg);
            Files.deleteIfExists(outMarker);
        }
    }

    private static final java.util.Set<String> TRACKED_TEST_TMUX_SOCKETS =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private static String newIsolatedTestTmuxSocket() {
        String s = "chaosterm-test-" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        TRACKED_TEST_TMUX_SOCKETS.add(s);
        return s;
    }

    @org.testng.annotations.AfterMethod(alwaysRun = true)
    public void cleanupIsolatedTestTmuxSocketsAfterMethod() {
        for (String sock : TRACKED_TEST_TMUX_SOCKETS) {
            if (sock != null && !sock.isBlank()) {
                try {
                    new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                            .redirectErrorStream(true)
                            .start()
                            .waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
                } catch (Exception ignored) {
                }
            }
        }
        TRACKED_TEST_TMUX_SOCKETS.clear();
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
