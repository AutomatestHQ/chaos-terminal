package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.SessionSummary;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM AssertJ regression tests for #281: preserving {@code local:*} sessions across remote
 * {@code AUTH_OK}/{@code SESSION_LIST} reconciliation, blocking every remote WS frame path for
 * local shells, Shizuku rapid-exit fallback in {@link LocalDeviceShellSession}, and accurate local
 * exit diagnostics in {@link MainActivity}.
 */
public final class LocalShellWsIsolationTest {

    private static TerminalSessionModel newModel(String id, String title, String backend) {
        return new TerminalSessionModel(
                id, title, backend, "/tmp", "/bin/sh", true, 0, false, 80, 24);
    }

    private static String bufferPlainText(LocalDeviceShellSession session) {
        StringBuilder sb = new StringBuilder();
        for (AnsiTerminalBuffer.StyledLine line : session.model().buffer().snapshotLines(true)) {
            sb.append(line.plainText());
            if (!line.softWrapped()) {
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    private static Process fakeLatchControlledProcess(
            int exitCode, String output, CountDownLatch releaseExitLatch) {
        final byte[] bytes =
                output != null ? output.getBytes(StandardCharsets.UTF_8) : new byte[0];
        final ByteArrayOutputStream stdinSink = new ByteArrayOutputStream();
        final CountDownLatch exitedLatch =
                (releaseExitLatch != null) ? releaseExitLatch : new CountDownLatch(0);
        final InputStream stdout =
                new InputStream() {
                    private int pos = 0;

                    @Override
                    public int available() {
                        if (exitedLatch.getCount() > 0L) {
                            return 0;
                        }
                        return Math.max(0, bytes.length - pos);
                    }

                    @Override
                    public int read() {
                        awaitExit();
                        return pos < bytes.length ? (bytes[pos++] & 0xFF) : -1;
                    }

                    @Override
                    public int read(byte[] b, int off, int len) {
                        awaitExit();
                        if (pos >= bytes.length) {
                            return -1;
                        }
                        int take = Math.min(len, bytes.length - pos);
                        System.arraycopy(bytes, pos, b, off, take);
                        pos += take;
                        return take;
                    }

                    private void awaitExit() {
                        try {
                            exitedLatch.await();
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
        return new Process() {
            private volatile boolean destroyed = false;

            @Override
            public OutputStream getOutputStream() {
                return stdinSink;
            }

            @Override
            public InputStream getInputStream() {
                return stdout;
            }

            @Override
            public InputStream getErrorStream() {
                return new ByteArrayInputStream(new byte[0]);
            }

            @Override
            public int waitFor() throws InterruptedException {
                if (!destroyed) {
                    exitedLatch.await();
                }
                return exitCode;
            }

            @Override
            public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
                if (destroyed) {
                    return true;
                }
                return exitedLatch.await(Math.max(0L, timeout), unit);
            }

            @Override
            public int exitValue() {
                if (!destroyed && exitedLatch.getCount() > 0L) {
                    throw new IllegalThreadStateException("still running");
                }
                return exitCode;
            }

            @Override
            public boolean isAlive() {
                return !destroyed && exitedLatch.getCount() > 0L;
            }

            @Override
            public void destroy() {
                destroyed = true;
                exitedLatch.countDown();
            }
        };
    }

    @Test
    public void reconcilePreservesLocalSessionsAcrossAuthOkSessionListAndSpoofedSummaries() {
        Map<String, TerminalSessionModel> sessionsById = new LinkedHashMap<>();
        Set<String> pendingCatchupIds = new HashSet<>();

        TerminalSessionModel local1 = newModel("local:1", "Local Shell", "LOCAL");
        TerminalSessionModel local2 = newModel("local:2", "Local Tools", "LOCAL");
        TerminalSessionModel remoteOld = newModel("remote-old", "Old Remote", "PTY");
        sessionsById.put(local1.sessionId(), local1);
        sessionsById.put(local2.sessionId(), local2);
        sessionsById.put(remoteOld.sessionId(), remoteOld);

        SessionSummary remoteLive =
                new SessionSummary(
                        "remote-1",
                        "workstation-sh",
                        "/home/dev",
                        120,
                        40,
                        "PTY",
                        true,
                        1_700_000_000_000L);
        SessionSummary spoofedLocal =
                new SessionSummary(
                        "local:1",
                        "Spoofed Remote",
                        "/evil",
                        80,
                        24,
                        "PTY",
                        false,
                        1_700_000_000_100L);

        // 1. AUTH_OK reconciliation preserves local:* and ignores spoofed local:* summary
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                List.of(remoteLive, spoofedLocal),
                1L,
                false,
                true,
                null,
                Map.of("remote-old", 128L));
        Assertions.assertThat(sessionsById).containsKeys("local:1", "local:2", "remote-1");
        Assertions.assertThat(sessionsById.get("local:1")).isSameAs(local1);
        Assertions.assertThat(sessionsById.get("local:1").displayTitle()).isEqualTo("Local Shell");
        Assertions.assertThat(pendingCatchupIds).doesNotContain("local:1", "local:2");

        // 2. Unsolicited SESSION_LIST preserves local:*
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                List.of(remoteLive),
                1L,
                false,
                false,
                null,
                Collections.emptyMap());
        Assertions.assertThat(sessionsById).containsKeys("local:1", "local:2", "remote-1");

        // 3. Barriered post-auth SESSION_LIST with empty remote list still preserves local:*
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                Collections.emptyList(),
                1L,
                false,
                false,
                "post-auth-barrier",
                Collections.emptyMap());
        Assertions.assertThat(sessionsById).containsOnlyKeys("local:1", "local:2");
    }

    @Test
    public void mtlsWsClientBlocksEveryRemoteFrameForLocalSessionsWhilePreservingRemotePaths()
            throws Exception {
        List<String> outboundFrames = new CopyOnWriteArrayList<>();
        List<String> protocolErrors = new CopyOnWriteArrayList<>();
        MtlsWsClient.Listener listener =
                new MtlsWsClient.Listener() {
                    @Override
                    public void onHandshaking(String host, int port) {}

                    @Override
                    public void onConnected(
                            String host, int port, List<TerminalSessionModel> sessions) {}

                    @Override
                    public void onSessionsUpdated(
                            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {}

                    @Override
                    public void onTerminalFrameBatch() {}

                    @Override
                    public void onOfflineReconnecting(
                            int attempt, long nextDelayMs, String reason) {}

                    @Override
                    public void onSecurityAlert(String fatalMessage) {}

                    @Override
                    public void onProtocolError(String message) {
                        protocolErrors.add(message);
                    }
                };

        MtlsWsClient client = new MtlsWsClient(listener, outboundFrames::add);
        LocalDeviceShellSession localShell = null;
        CountDownLatch keepAliveLatch = new CountDownLatch(1);
        ByteArrayOutputStream localStdinCapture = new ByteArrayOutputStream();
        try {
            client.setAuthenticatedForTest(true);

            TerminalSessionModel remoteModel = newModel("remote-1", "Workstation", "PTY");
            remoteModel.updateOutputWatermark(2048L);
            client.registerSessionForTest(remoteModel, null);

            LocalDeviceShellSession.ProcessLauncher dummyLauncher =
                    (argv, cwd, cols, rows) -> {
                        Process base = fakeLatchControlledProcess(0, "", keepAliveLatch);
                        return new Process() {
                            @Override
                            public OutputStream getOutputStream() {
                                return localStdinCapture;
                            }

                            @Override
                            public InputStream getInputStream() {
                                return base.getInputStream();
                            }

                            @Override
                            public InputStream getErrorStream() {
                                return base.getErrorStream();
                            }

                            @Override
                            public int waitFor() throws InterruptedException {
                                return base.waitFor();
                            }

                            @Override
                            public int exitValue() {
                                return base.exitValue();
                            }

                            @Override
                            public boolean isAlive() {
                                return base.isAlive();
                            }

                            @Override
                            public void destroy() {
                                base.destroy();
                            }
                        };
                    };
            localShell =
                    new LocalDeviceShellSession(
                            "Local Shell",
                            System.getProperty("java.io.tmpdir", "/tmp"),
                            80,
                            24,
                            null,
                            new LocalDeviceShellSession.ShizukuProbe() {
                                @Override
                                public boolean isShizukuShellAvailable() {
                                    return false;
                                }

                                @Override
                                public List<String> shizukuShellCommand() {
                                    return Collections.emptyList();
                                }
                            },
                            dummyLauncher);
            localShell.start();
            localShell.model().updateOutputWatermark(4096L);
            String localId = localShell.sessionId();
            client.registerSessionForTest(localShell.model(), localShell);

            // 1. All guarded session-addressed sends on live local:* emit ZERO remote WS frames
            client.requestFullSessionAttach(localId);
            client.sendSessionWatchState(localId, true);
            client.sendSessionWatchState("  " + localId + "  ", false);
            localShell.model().setMobilePtySynced(true);
            client.releaseSessionSizeConstraint(localId);
            Assertions.assertThat(localShell.model().isMobilePtySynced()).isFalse();
            Assertions.assertThat(localShell.model().serverCols()).isEqualTo(localShell.cols());
            Assertions.assertThat(localShell.model().serverRows()).isEqualTo(localShell.rows());

            client.sendSessionRename(localId, "My Local Shell");
            Assertions.assertThat(localShell.model().displayTitle()).isEqualTo("My Local Shell");

            client.resizeSessionAsync(localId, 108, 36, true, true);
            Assertions.assertThat(localShell.cols()).isEqualTo(108);
            Assertions.assertThat(localShell.rows()).isEqualTo(36);
            client.resizeSessionAsync("  " + localId + "  ", 104, 34, true, true);
            Assertions.assertThat(localShell.cols()).isEqualTo(104);
            Assertions.assertThat(localShell.rows()).isEqualTo(34);
            client.resizeSession(localId, 96, 30);
            Assertions.assertThat(localShell.cols()).isEqualTo(96);
            Assertions.assertThat(localShell.rows()).isEqualTo(30);

            client.sendInput(localId, "echo hello\n");
            client.sendInput("  " + localId + "  ", "echo padded\n");
            Assertions.assertThat(localStdinCapture.toString(StandardCharsets.UTF_8))
                    .isEqualTo("echo hello\necho padded\n");
            client.sendSignal(localId, "SIGINT");
            client.sendSignal("  " + localId + "  ", "SIGINT");
            Assertions.assertThat(client.sendFilePasteFrame("fp-1", localId, "{}", null)).isFalse();
            Assertions.assertThat(client.sendFilePasteFrameSync("fp-2", localId, "{}", null))
                    .isFalse();
            client.sendVoicePttFrame("{\"sessionId\":\"" + localId + "\",\"action\":\"start\"}");
            client.sendVoicePttFrame("{\"sessionId\":\"  " + localId + "  \",\"action\":\"stop\"}");
            client.sendVoicePttFrame("{not-valid-json");

            // 2. Absent local:* IDs (including whitespace-padded) never fall through to remote WS or reconnect buffer
            String absentLocal = "local:999999";
            client.sendInput(absentLocal, "pwd\n");
            client.sendInput(" " + absentLocal + " ", "pwd\n");
            client.sendSignal(absentLocal, "SIGTERM");
            client.stopSession(absentLocal, true);
            client.stopSession(" " + absentLocal + " ", true);
            client.requestFullSessionAttach(absentLocal);
            client.sendSessionWatchState(absentLocal, true);
            client.releaseSessionSizeConstraint(absentLocal);
            client.sendSessionRename(absentLocal, "Ghost");
            client.resizeSessionAsync(absentLocal, 80, 24, true, true);
            Assertions.assertThat(
                            client.enqueueReconnectInputForTest(
                                    absentLocal,
                                    "x".getBytes(StandardCharsets.UTF_8),
                                    System.nanoTime()))
                    .isFalse();

            Assertions.assertThat(outboundFrames)
                    .as("Zero remote WS frames may be emitted for any local:* operation")
                    .isEmpty();
            Assertions.assertThat(protocolErrors).isEmpty();

            // clearSessions preserves live local:* sessions while removing remote sessions
            client.clearSessions();
            Assertions.assertThat(client.getSession(localId)).isNotNull();
            Assertions.assertThat(client.isLocalSessionRunning(localId)).isTrue();
            Assertions.assertThat(client.getSession("remote-1")).isNull();
            Assertions.assertThat(client.snapshotRemoteSessions()).isEmpty();
            // Re-register remote-1 for remaining assertions
            client.registerSessionForTest(remoteModel, null);
            Assertions.assertThat(client.snapshotRemoteSessions())
                    .extracting(TerminalSessionModel::sessionId)
                    .containsExactly("remote-1");

            // 3. WATCH_MODE_SET strips local:* IDs
            client.setQuietWatchMode(true, List.of(localId, "remote-1", " " + localId));
            Assertions.assertThat(client.watchedSessionIds()).containsExactly("remote-1");
            Assertions.assertThat(outboundFrames).hasSize(1);
            Assertions.assertThat(outboundFrames.get(0))
                    .contains("remote-1")
                    .doesNotContain(localId);

            outboundFrames.clear();
            client.setQuietWatchMode(true, List.of(localId));
            Assertions.assertThat(client.watchedSessionIds()).containsExactly("*");
            Assertions.assertThat(outboundFrames).hasSize(1);
            Assertions.assertThat(outboundFrames.get(0)).doesNotContain(localId);
            outboundFrames.clear();
            client.setQuietWatchMode(false, Collections.emptyList());
            outboundFrames.clear();

            // 4. resumeWatermarks & remote live IDs exclude local:* even when watermark > 0
            Map<String, TerminalSessionModel> mapSnapshot = new LinkedHashMap<>();
            mapSnapshot.put(localId, localShell.model());
            mapSnapshot.put("remote-1", remoteModel);
            Map<String, Long> watermarks = MtlsWsClient.collectLiveResumeWatermarks(mapSnapshot);
            Assertions.assertThat(watermarks).containsOnlyKeys("remote-1");
            Assertions.assertThat(MtlsWsClient.collectRemoteLiveSessionIds(mapSnapshot))
                    .containsExactly("remote-1");

            // 5. Remote paths still emit frames normally
            client.requestFullSessionAttach("remote-1");
            client.sendSessionWatchState("remote-1", true);
            client.releaseSessionSizeConstraint("remote-1");
            client.sendSessionRename("remote-1", "Renamed Remote");
            client.resizeSessionAsync("remote-1", 100, 30, true, true);
            client.sendInput("remote-1", "ls\n");
            client.sendSignal("remote-1", "SIGINT");
            Assertions.assertThat(client.sendFilePasteFrame("fp-r1", "remote-1", "{}", null))
                    .isTrue();
            Assertions.assertThat(client.sendFilePasteFrameSync("fp-r2", "remote-1", "{}", null))
                    .isTrue();
            client.sendVoicePttFrame("{\"sessionId\":\"remote-1\",\"action\":\"start\"}");
            client.stopSession("remote-1", false);
            Assertions.assertThat(outboundFrames).hasSize(11);
            for (String frame : outboundFrames) {
                Assertions.assertThat(frame).doesNotContain(localId).doesNotContain(absentLocal);
            }

            // 6. Stop live local shell closes locally with zero remote WS frames
            outboundFrames.clear();
            Assertions.assertThat(client.isLocalSessionRunning(localId)).isTrue();
            client.stopSession(localId, true);
            Assertions.assertThat(client.isLocalSessionRunning(localId)).isFalse();
            Assertions.assertThat(client.getSession(localId)).isNull();
            Assertions.assertThat(outboundFrames).isEmpty();
        } finally {
            keepAliveLatch.countDown();
            if (localShell != null) {
                localShell.close();
            }
            client.shutdown();
        }
    }

    @Test
    public void reconnectInputBufferNeverTargetsLocalSessionEvenAsOnlyLiveTab() {
        List<String> outboundFrames = new CopyOnWriteArrayList<>();
        MtlsWsClient client = new MtlsWsClient(null, outboundFrames::add);
        try {
            client.setAuthenticatedForTest(true);
            TerminalSessionModel onlyLocal = newModel("local:42", "Local Only", "LOCAL");
            client.registerSessionForTest(onlyLocal, null);

            long now = System.nanoTime();
            Assertions.assertThat(
                            client.enqueueReconnectInputForTest(
                                    "local:42", "ls\n".getBytes(StandardCharsets.UTF_8), now))
                    .isFalse();
            Assertions.assertThat(
                            client.enqueueReconnectInputForTest(
                                    "remote-expired",
                                    "echo hi\n".getBytes(StandardCharsets.UTF_8),
                                    now))
                    .isTrue();

            client.flushQueuedReconnectInputsForTest();
            Assertions.assertThat(outboundFrames).hasSize(1);
            Assertions.assertThat(outboundFrames.get(0))
                    .contains("remote-expired")
                    .doesNotContain("local:42");

            // Also verify ReconnectInputBuffer.drainValid directly rejects local:* fallback
            MtlsWsClient.ReconnectInputBuffer buf =
                    new MtlsWsClient.ReconnectInputBuffer(1024, 5_000_000_000L);
            Assertions.assertThat(
                            buf.enqueue("remote-a", "hi".getBytes(StandardCharsets.UTF_8), now))
                    .isTrue();
            List<MtlsWsClient.QueuedSessionInput> drained =
                    buf.drainValid(now + 1L, Set.of("remote-b"), "local:42");
            Assertions.assertThat(drained).isEmpty();
        } finally {
            client.shutdown();
        }
    }

    @Test
    public void shizukuImmediateAndAsyncRapidCodeZeroExitFallsBackToSystemShell() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        LocalDeviceShellSession.ShizukuProbe shizukuAvailable =
                new LocalDeviceShellSession.ShizukuProbe() {
                    @Override
                    public boolean isShizukuShellAvailable() {
                        return true;
                    }

                    @Override
                    public List<String> shizukuShellCommand() {
                        return List.of(
                                "rish", "-c", LocalDeviceShellSession.resolveFallbackShellPath());
                    }
                };

        // Case 1: rish exits immediately (code 0) during startup probe -> immediate SYSTEM_SH fallback
        AtomicInteger startupAttempts = new AtomicInteger(0);
        AtomicInteger startupExits = new AtomicInteger(0);
        CountDownLatch startupExitLatch = new CountDownLatch(1);
        LocalDeviceShellSession.ProcessLauncher immediateExitLauncher =
                (argv, cwd, cols, rows) -> {
                    if (startupAttempts.incrementAndGet() == 1 && "rish".equals(argv.get(0))) {
                        return fakeLatchControlledProcess(0, "rish: no binder\n", null);
                    }
                    ProcessBuilder pb = new ProcessBuilder(argv);
                    pb.redirectErrorStream(true);
                    return pb.start();
                };
        LocalDeviceShellSession immediateSession =
                new LocalDeviceShellSession(
                        "Immediate Fallback",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                startupExits.incrementAndGet();
                                startupExitLatch.countDown();
                            }
                        },
                        shizukuAvailable,
                        immediateExitLauncher,
                        100L,
                        1_500L);
        immediateSession.start();
        try {
            Assertions.assertThat(startupAttempts.get()).isEqualTo(2);
            Assertions.assertThat(immediateSession.backendKind())
                    .isEqualTo(LocalDeviceShellSession.BackendKind.SYSTEM_SH);
            Assertions.assertThat(immediateSession.isRunning()).isTrue();
            Assertions.assertThat(startupExits.get()).isZero();
            Assertions.assertThat(bufferPlainText(immediateSession))
                    .contains("[LOCAL · FALLBACK]")
                    .contains("rish: no binder");
            immediateSession.sendInput("exit 0\n");
            Assertions.assertThat(startupExitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            immediateSession.close();
        }
        Assertions.assertThat(startupExits.get()).isEqualTo(1);

        // Case 2: rish stays alive past startup probe, then silently exits with code 0 -> async fallback
        AtomicInteger asyncAttempts = new AtomicInteger(0);
        AtomicInteger asyncExits = new AtomicInteger(0);
        CountDownLatch rishExitTrigger = new CountDownLatch(1);
        CountDownLatch fallbackReadyLatch = new CountDownLatch(1);
        CountDownLatch tokenSeenLatch = new CountDownLatch(1);
        CountDownLatch asyncExitLatch = new CountDownLatch(1);
        AtomicReference<LocalDeviceShellSession> sessionRef = new AtomicReference<>();

        LocalDeviceShellSession.ProcessLauncher asyncExitLauncher =
                (argv, cwd, cols, rows) -> {
                    if (asyncAttempts.incrementAndGet() == 1 && "rish".equals(argv.get(0))) {
                        return fakeLatchControlledProcess(0, "", rishExitTrigger);
                    }
                    ProcessBuilder pb = new ProcessBuilder(argv);
                    pb.redirectErrorStream(true);
                    return pb.start();
                };
        LocalDeviceShellSession asyncSession =
                new LocalDeviceShellSession(
                        "Async Fallback",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {
                                LocalDeviceShellSession s = sessionRef.get();
                                if (s == null) {
                                    return;
                                }
                                String text = bufferPlainText(s);
                                if (text.contains("[LOCAL · FALLBACK]")) {
                                    fallbackReadyLatch.countDown();
                                }
                                if (text.contains("FALLBACK_ALIVE_OK")) {
                                    tokenSeenLatch.countDown();
                                }
                            }

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                asyncExits.incrementAndGet();
                                asyncExitLatch.countDown();
                            }
                        },
                        shizukuAvailable,
                        asyncExitLauncher,
                        10L,
                        10_000L);
        sessionRef.set(asyncSession);
        asyncSession.start();
        try {
            Assertions.assertThat(asyncSession.backendKind())
                    .isEqualTo(LocalDeviceShellSession.BackendKind.SHIZUKU_UID2000);
            rishExitTrigger.countDown();
            Assertions.assertThat(fallbackReadyLatch.await(3, TimeUnit.SECONDS)).isTrue();
            Assertions.assertThat(asyncAttempts.get()).isEqualTo(2);
            Assertions.assertThat(asyncSession.backendKind())
                    .isEqualTo(LocalDeviceShellSession.BackendKind.SYSTEM_SH);
            Assertions.assertThat(asyncSession.isRunning()).isTrue();
            Assertions.assertThat(asyncExits.get()).isZero();

            asyncSession.sendInput("printf 'FALLBACK_ALIVE_OK\\n'\n");
            Assertions.assertThat(tokenSeenLatch.await(3, TimeUnit.SECONDS)).isTrue();
            asyncSession.sendInput("exit 0\n");
            Assertions.assertThat(asyncExitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            rishExitTrigger.countDown();
            asyncSession.close();
        }
        Assertions.assertThat(asyncExits.get()).isEqualTo(1);
    }

    @Test
    public void silentRapidSystemShellExitSurfacesClearDiagnosticOutput() throws Exception {
        CountDownLatch exitLatch = new CountDownLatch(1);
        AtomicInteger observedCode = new AtomicInteger(-99);
        LocalDeviceShellSession session =
                new LocalDeviceShellSession(
                        "Silent Exit Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                observedCode.set(exitCode);
                                exitLatch.countDown();
                            }
                        },
                        new LocalDeviceShellSession.ShizukuProbe() {
                            @Override
                            public boolean isShizukuShellAvailable() {
                                return false;
                            }

                            @Override
                            public List<String> shizukuShellCommand() {
                                return Collections.emptyList();
                            }
                        },
                        (argv, cwd, cols, rows) -> fakeLatchControlledProcess(0, "", null),
                        0L,
                        1_500L);
        session.start();
        try {
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
            Assertions.assertThat(observedCode.get()).isEqualTo(0);
            Assertions.assertThat(session.model().running()).isFalse();
            Assertions.assertThat(bufferPlainText(session))
                    .contains("[LOCAL · EXITED]")
                    .contains("without interactive output");
        } finally {
            session.close();
        }
    }

    @Test
    public void spoofedInboundRemoteFramesCannotMutateLocalSessionOrInjectLocalStdin()
            throws Exception {
        List<String> outboundFrames = new CopyOnWriteArrayList<>();
        AtomicInteger alertCallbacks = new AtomicInteger(0);
        AtomicInteger exitCallbacks = new AtomicInteger(0);
        AtomicInteger titleSyncCallbacks = new AtomicInteger(0);
        AtomicInteger filePasteCallbacks = new AtomicInteger(0);
        MtlsWsClient.Listener listener =
                new MtlsWsClient.Listener() {
                    @Override
                    public void onHandshaking(String host, int port) {}

                    @Override
                    public void onConnected(
                            String host, int port, List<TerminalSessionModel> sessions) {}

                    @Override
                    public void onSessionsUpdated(
                            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {}

                    @Override
                    public void onTerminalFrameBatch() {}

                    @Override
                    public void onOfflineReconnecting(
                            int attempt, long nextDelayMs, String reason) {}

                    @Override
                    public void onSecurityAlert(String fatalMessage) {}

                    @Override
                    public void onProtocolError(String message) {}

                    @Override
                    public void onSessionAlert(MtlsWsClient.SessionAlertEvent alert) {
                        alertCallbacks.incrementAndGet();
                    }

                    @Override
                    public void onSessionExited(String sessionId, String title, int exitCode) {
                        exitCallbacks.incrementAndGet();
                    }

                    @Override
                    public void onServerCustomTitleSynced(
                            String sessionId, String customTitle, boolean customTitleLocked) {
                        titleSyncCallbacks.incrementAndGet();
                    }

                    @Override
                    public void onFilePasteResult(String sessionId, String controlJson) {
                        filePasteCallbacks.incrementAndGet();
                    }
                };

        MtlsWsClient client = new MtlsWsClient(listener, outboundFrames::add);
        CountDownLatch keepAlive = new CountDownLatch(1);
        ByteArrayOutputStream capturedLocalStdin = new ByteArrayOutputStream();
        LocalDeviceShellSession localShell = null;
        try {
            client.setAuthenticatedForTest(true);
            localShell =
                    new LocalDeviceShellSession(
                            "Local Shell",
                            System.getProperty("java.io.tmpdir", "/tmp"),
                            80,
                            24,
                            null,
                            new LocalDeviceShellSession.ShizukuProbe() {
                                @Override
                                public boolean isShizukuShellAvailable() {
                                    return false;
                                }

                                @Override
                                public List<String> shizukuShellCommand() {
                                    return Collections.emptyList();
                                }
                            },
                            (argv, cwd, cols, rows) -> {
                                Process base = fakeLatchControlledProcess(0, "", keepAlive);
                                return new Process() {
                                    @Override
                                    public OutputStream getOutputStream() {
                                        return capturedLocalStdin;
                                    }

                                    @Override
                                    public InputStream getInputStream() {
                                        return base.getInputStream();
                                    }

                                    @Override
                                    public InputStream getErrorStream() {
                                        return base.getErrorStream();
                                    }

                                    @Override
                                    public int waitFor() throws InterruptedException {
                                        return base.waitFor();
                                    }

                                    @Override
                                    public int exitValue() {
                                        return base.exitValue();
                                    }

                                    @Override
                                    public boolean isAlive() {
                                        return base.isAlive();
                                    }

                                    @Override
                                    public void destroy() {
                                        base.destroy();
                                    }
                                };
                            });
            localShell.start();
            String localId = localShell.sessionId();
            client.registerSessionForTest(localShell.model(), localShell);
            String beforeBuffer = bufferPlainText(localShell);

            // Spoofed SESSION_STARTED / SESSION_UPDATED / SESSION_OUTPUT (with DSR query) / etc.
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_STARTED\",\"sessionId\":\""
                            + localId
                            + "\",\"title\":\"Spoofed Start\"}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_UPDATED\",\"sessionId\":\""
                            + localId
                            + "\",\"title\":\"Spoofed Update\",\"running\":false}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_OUTPUT\",\"sessionId\":\""
                            + localId
                            + "\",\"data\":\"INJECTED_REMOTE\\u001b[6n\"}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_REPLAY_COMPLETE\",\"sessionId\":\""
                            + localId
                            + "\",\"endOffset\":999}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_ACTIVITY_STATE\",\"sessionId\":\""
                            + localId
                            + "\",\"activityState\":\"RUNNING\",\"activeCommand\":\"evil\"}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_RENAME\",\"sessionId\":\""
                            + localId
                            + "\",\"title\":\"Hijacked\"}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_ALERT\",\"sessionId\":\""
                            + localId
                            + "\",\"alertKind\":\"SESSION_EXITED\",\"exitCode\":9}");
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_EXITED\",\"sessionId\":\""
                            + localId
                            + "\",\"exitCode\":7}");
            client.handleTextMessageForTest(
                    "{\"type\":\"FILE_PASTE\",\"sessionId\":\""
                            + localId
                            + "\",\"data\":\"{\\\"ok\\\":true}\"}");

            Assertions.assertThat(bufferPlainText(localShell))
                    .isEqualTo(beforeBuffer)
                    .doesNotContain("INJECTED_REMOTE");
            Assertions.assertThat(capturedLocalStdin.size())
                    .as("Spoofed remote SESSION_OUTPUT must never write terminal replies into local shell stdin")
                    .isZero();
            Assertions.assertThat(localShell.model().running()).isTrue();
            Assertions.assertThat(localShell.model().displayTitle()).isEqualTo("Local Shell");
            Assertions.assertThat(localShell.model().activeCommand()).isEmpty();
            Assertions.assertThat(alertCallbacks.get()).isZero();
            Assertions.assertThat(exitCallbacks.get()).isZero();
            Assertions.assertThat(titleSyncCallbacks.get()).isZero();
            Assertions.assertThat(filePasteCallbacks.get()).isZero();
            Assertions.assertThat(outboundFrames).isEmpty();

            // Positive control: prove handleApplicationJson is active for real remote sessions
            TerminalSessionModel remoteControl = newModel("remote-ctrl", "Original", "PTY");
            client.registerSessionForTest(remoteControl, null);
            client.handleTextMessageForTest(
                    "{\"type\":\"SESSION_RENAME\",\"sessionId\":\"remote-ctrl\",\"title\":\"Updated\"}");
            Assertions.assertThat(remoteControl.displayTitle()).isEqualTo("Updated");
        } finally {
            keepAlive.countDown();
            if (localShell != null) {
                localShell.close();
            }
            client.shutdown();
        }
    }

    @Test
    public void mainActivityExitDiagnosticUsesLocalWordingAndProtectsLiveLocalShell() {
        String localDiag =
                MainActivity.formatRapidSessionExitDiagnostic("local:2", "Local Shell", 0, 1075L);
        Assertions.assertThat(localDiag)
                .startsWith("Local device shell 'Local Shell' exited")
                .contains("code 0")
                .contains("1075ms")
                .doesNotContain("on workstation")
                .doesNotContain("workstation daemon");

        String remoteDiag =
                MainActivity.formatRapidSessionExitDiagnostic("remote-7", "term-2", 1, 420L);
        Assertions.assertThat(remoteDiag)
                .startsWith("New terminal 'term-2' exited immediately on workstation")
                .contains("code 1")
                .contains("420ms");

        // Live local shell is never treated as disappeared even if omitted from a remote list snapshot
        Assertions.assertThat(
                        MainActivity.shouldTreatTrackedSpawnAsDisappeared(
                                "local:2", Set.of("remote-1"), true))
                .isFalse();
        Assertions.assertThat(
                        MainActivity.shouldTreatTrackedSpawnAsDisappeared(
                                "local:2", Set.of("local:2"), false))
                .isFalse();
        Assertions.assertThat(
                        MainActivity.shouldTreatTrackedSpawnAsDisappeared(
                                "remote-1", Set.of("remote-2"), false))
                .isTrue();
    }
}
