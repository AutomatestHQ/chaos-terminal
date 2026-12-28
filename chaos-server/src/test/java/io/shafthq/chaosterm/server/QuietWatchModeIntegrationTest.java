package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/**
 * End-to-end mTLS 1.3 WebSocket integration tests (T12..T15) verifying Quiet Watch Mode
 * output suppression, {@code SESSION_ALERT} delivery, exact {@code [W, C)} delta catch-up,
 * {@code > 256 KiB} UTF-8-aligned partial tail replay, unsent queue watermark rollback,
 * and {@code SESSION_LIST} title-spinner churn suppression.
 */
public final class QuietWatchModeIntegrationTest {

    private static final String SYNTHETIC_SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String SYNTHETIC_HOST_MAC = "02:11:22:33:44:55";
    private static final String SYNTHETIC_MACHINE_ID = "0123456789abcdef0123456789abcdef";
    private static final String SYNTHETIC_PRODUCT = "CHAOS-Synthetic-Test-Bench";
    private static final String SYNTHETIC_PHONE_MAC = "02:aa:bb:cc:dd:ee";
    private static final String SYNTHETIC_DEVICE_SEAL = "synthetic-android-seal-0001";
    private static final String SYNTHETIC_SUB = "100000000000000000001";
    private static final String SYNTHETIC_EMAIL = "user@example.com";
    private static final String SYNTHETIC_CLIENT_ID = "0000000000-test.apps.example.invalid";

    private Path tempDir;
    private SSLContext clientSslCtx;
    private String validIdToken;
    private PtySessionManager ptyManager;
    private MtlsWebSocketServer wsServer;
    private int serverPort;

    @BeforeClass(groups = "posix-pty")
    public void setUpMtlsServer() throws Exception {
        tempDir = Files.createTempDirectory("chaosterm-quiet-watch-it-");
        Path serverKsPath = tempDir.resolve("server.p12");
        Path clientKsPath = tempDir.resolve("client.p12");
        Path arpTablePath = tempDir.resolve("proc_net_arp");
        char[] ksPass = "synthetic-test-pass".toCharArray();

        generatePkcs12(serverKsPath, "chaos-server", "CN=host-test.example.internal", ksPass);
        generatePkcs12(clientKsPath, "phone-client", "CN=phone-test.example.internal", ksPass);

        KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
        KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);

        String serverSpki = PinnedMtlsFactory.spkiSha256Hex(
                (X509Certificate) serverKs.getCertificate("chaos-server"));
        String clientSpki = PinnedMtlsFactory.spkiSha256Hex(
                (X509Certificate) clientKs.getCertificate("phone-client"));

        Files.writeString(arpTablePath,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + SYNTHETIC_PHONE_MAC + "     *        lo\n",
                StandardCharsets.UTF_8);

        String hostHash = LockHashEngine.computeSaltedHashHex(
                SYNTHETIC_SALT_HEX, SYNTHETIC_HOST_MAC + "|" + SYNTHETIC_MACHINE_ID + "|" + SYNTHETIC_PRODUCT);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_PHONE_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_DEVICE_SEAL);
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(
                SYNTHETIC_SALT_HEX, SYNTHETIC_SUB + "|" + SYNTHETIC_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SYNTHETIC_SALT_HEX, hostHash, phoneMacHash, phoneDeviceHash, oidcIdHash,
                SYNTHETIC_CLIENT_ID, clientSpki, serverKsPath.toString(), ksPass, false, true);

        SSLContext serverSslCtx = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpki);
        clientSslCtx = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpki);

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair oidcKp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-q1", (RSAPublicKey) oidcKp.getPublic());
        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"), () -> new OidcTokenVerifier.JwksResponse(jwks, Optional.of("max-age=600")), Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                cfg, arpTablePath, (argv, t) -> Optional.empty(), false);

        validIdToken = signJwt("kid-q1", oidcKp, Instant.now().getEpochSecond() + 1800);

        ptyManager = new PtySessionManager(false, newIsolatedTestTmuxSocket());
        wsServer = new MtlsWebSocketServer(
                cfg, serverSslCtx, 0, InetAddress.getByName("127.0.0.1"), arpGate, oidcVerifier, ptyManager);
        wsServer.start();
        serverPort = wsServer.boundPort();
    }

    @AfterClass(groups = "posix-pty", alwaysRun = true)
    public void tearDownMtlsServer() throws Exception {
        if (wsServer != null) {
            wsServer.close();
        }
        if (ptyManager != null) {
            ptyManager.close();
        }
        if (tempDir != null && Files.exists(tempDir)) {
            try (var walk = Files.walk(tempDir)) {
                for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    // T12: Quiet Watch suppresses SESSION_OUTPUT, delivers SESSION_ALERT(NEEDS_INPUT),
    // and replays exact 40 KiB delta [W, C) with isReplay=false, partialReplay=false, 0 missing/duplicate lines.
    @Test(groups = "posix-pty")
    public void quietWatchSuppressesOutputDeliversAlertAndReplaysExactDelta() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-delta");
            try {
                sendLineAndAwaitMarker(client, sid, "printf 'PRE_QUIET_MARKER_%s\\n' 100", "PRE_QUIET_MARKER_100");

                client.send(WsEnvelope.watchModeSet("watch-on-12", true, List.of("*")));
                WsEnvelope armedList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-12".equals(f.requestId()),
                        4_000L);
                Assertions.assertThat(armedList).isNotNull();

                Path promptScript = tempDir.resolve("emit_40k_prompt.py");
                Files.writeString(promptScript,
                        "import sys\n"
                                + "for i in range(800):\n"
                                + "    sys.stdout.write(f'DELTA_LINE_{i:04d}_' + ('X' * 34) + '\\n')\n"
                                + "sys.stdout.write('Deploy release v3.1.0 now? [Y/n] ')\n"
                                + "sys.stdout.flush()\n"
                                + "sys.stdin.readline()\n",
                        StandardCharsets.UTF_8);

                String runCmd = "python3 " + promptScript + "\r";
                client.send(WsEnvelope.sessionInput("in-12", sid, runCmd.getBytes(StandardCharsets.UTF_8)));

                List<WsEnvelope> leakedOutputs = new ArrayList<>();
                WsEnvelope alert = client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_SESSION_ALERT.equals(f.type()) && sid.equals(f.sessionId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                                leakedOutputs.add(f);
                            }
                        },
                        8_000L);

                Assertions.assertThat(leakedOutputs.isEmpty()).as("%s", "ZERO SESSION_OUTPUT frames may be sent while quiet=true, got " + leakedOutputs.size()).isTrue();
                Assertions.assertThat(alert.alertKind()).isEqualTo(WsEnvelope.ALERT_NEEDS_INPUT);
                Assertions.assertThat(alert.alertSeq() != null && alert.alertSeq() >= 1L).isTrue();
                Assertions.assertThat(alert.message().contains("[Y/n]")).as("%s", "Unexpected alert preview: " + alert.message()).isTrue();

                client.send(WsEnvelope.watchModeSet("watch-off-12", false, List.of("*")));
                ByteArrayOutputStream deltaBytes = new ByteArrayOutputStream();
                boolean sawReplayComplete = false;
                long deadline = System.currentTimeMillis() + 6_000L;
                while (System.currentTimeMillis() < deadline && !sawReplayComplete) {
                    WsEnvelope f = client.readNext(3_000L);
                    Assertions.assertThat(f).isNotNull();
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            Assertions.assertThat(f.isPartialReplay()).as("%s", "40 KiB delta <= 256 KiB must have partialReplay=false").isFalse();
                            sawReplayComplete = true;
                        } else {
                            Assertions.assertThat(Boolean.TRUE.equals(f.isReplay())).as("%s", "Contiguous <= 256 KiB delta catch-up MUST use isReplay=false").isFalse();
                            Assertions.assertThat(f.isPartialReplay()).as("%s", "Contiguous <= 256 KiB delta catch-up MUST use partialReplay=false").isFalse();
                            deltaBytes.write(f.decodeDataBytes());
                        }
                    }
                }
                Assertions.assertThat(sawReplayComplete).as("%s", "Expected replayComplete marker on quiet=false resume").isTrue();

                String deltaText = deltaBytes.toString(StandardCharsets.UTF_8);
                Assertions.assertThat(deltaText.contains("PRE_QUIET_MARKER_100")).as("%s", "Pre-quiet output MUST NOT be duplicated in [W, C) delta!").isFalse();
                for (int i = 0; i < 800; i++) {
                    String expectedToken = String.format("DELTA_LINE_%04d_", i);
                    int firstIdx = deltaText.indexOf(expectedToken);
                    Assertions.assertThat(firstIdx >= 0).as("%s", "Missing delta line: " + expectedToken).isTrue();
                    Assertions.assertThat(deltaText.indexOf(expectedToken, firstIdx + 1)).as("%s", "Duplicate delta line detected: " + expectedToken).isEqualTo(-1);
                }
                Assertions.assertThat(deltaText.contains("Deploy release v3.1.0 now? [Y/n]")).isTrue();
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T13: Quiet Watch > 256 KiB overflow (600 KiB with multibyte Arabic & box-drawing UTF-8)
    // triggers clean 256 KiB UTF-8-aligned partial tail replay (isReplay=true, partialReplay=true, 0 U+FFFD).
    @Test(groups = "posix-pty")
    public void quietWatchRingOverflowAbove256KiB_triggersCleanTailPartialReplay() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-overflow");
            try {
                sendLineAndAwaitMarker(client, sid, "echo READY_13", "READY_13");

                client.send(WsEnvelope.watchModeSet("watch-on-13", true, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-13".equals(f.requestId()),
                        4_000L);

                Path script = tempDir.resolve("emit_utf8_600k.py");
                Files.writeString(script,
                        "import sys\n"
                                + "line = '═══ اختبار UTF-8 متعدد البايتات ─── صندوق ═══\\n'.encode('utf-8')\n"
                                + "count = (600 * 1024) // len(line)\n"
                                + "buf = line * count + b'OVERFLOW_DONE_MARKER_600K\\n'\n"
                                + "sys.stdout.buffer.write(buf)\n"
                                + "sys.stdout.buffer.flush()\n",
                        StandardCharsets.UTF_8);

                String runCmd = "python3 " + script + "\r";
                client.send(WsEnvelope.sessionInput("in-13", sid, runCmd.getBytes(StandardCharsets.UTF_8)));

                TestWaitHelper.awaitConditionOrFail(
                        () -> new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                .contains("OVERFLOW_DONE_MARKER_600K"),
                        8_000L,
                        40L,
                        "600 KiB payload did not complete in PTY");

                client.send(WsEnvelope.watchModeSet("watch-off-13", false, List.of("*")));

                ByteArrayOutputStream replayPayload = new ByteArrayOutputStream();
                AnsiTerminalBuffer verifyTerminal = new AnsiTerminalBuffer(100, 32, 5_000);
                boolean sawPartialComplete = false;
                int replayChunkCount = 0;

                long deadline = System.currentTimeMillis() + 8_000L;
                while (System.currentTimeMillis() < deadline && !sawPartialComplete) {
                    WsEnvelope f = client.readNext(3_000L);
                    Assertions.assertThat(f).isNotNull();
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            Assertions.assertThat(f.isPartialReplay()).as("%s", "> 256 KiB catch-up replayComplete MUST carry partialReplay=true").isTrue();
                            sawPartialComplete = true;
                        } else if (Boolean.TRUE.equals(f.isReplay())) {
                            Assertions.assertThat(f.isPartialReplay()).as("%s", "> 256 KiB catch-up chunk MUST carry partialReplay=true").isTrue();
                            byte[] raw = f.decodeDataBytes();
                            replayPayload.write(raw);
                            verifyTerminal.feedBytes(raw);
                            replayChunkCount++;
                        }
                    }
                }

                Assertions.assertThat(sawPartialComplete && replayChunkCount > 0).isTrue();
                Assertions.assertThat(replayPayload.size() <= PtySessionManager.INITIAL_TAIL_REPLAY_BYTES).as("%s", "Tail replay exceeded 256 KiB cap: " + replayPayload.size()).isTrue();
                String decodedTail = replayPayload.toString(StandardCharsets.UTF_8);
                Assertions.assertThat(decodedTail.contains("OVERFLOW_DONE_MARKER_600K")).isTrue();
                Assertions.assertThat(decodedTail.indexOf('\uFFFD')).as("%s", "UTF-8 continuation-byte alignment failed: found U+FFFD replacement character at boundary!").isEqualTo(-1);
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T14: Unsent outputQueue bytes right before WATCH_MODE_SET(quiet=true) roll back watermark seamlessly
    @Test(groups = "posix-pty")
    public void quietWatchUnsentQueueRollback_zeroDroppedBytesOnTransition() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-rollback");
            try {
                sendLineAndAwaitMarker(client, sid, "echo BASELINE_14", "BASELINE_14");

                wsServer.setPauseOutputWriterForTesting(true);
                try {
                    client.send(WsEnvelope.sessionInput(
                            "in-14a",
                            sid,
                            // Split marker so PTY input echo cannot satisfy scrollback polling before bash executes.
                            "echo UNSENT_PRE_QUIET_\"\"ALPHA_777\r".getBytes(StandardCharsets.UTF_8)));

                    TestWaitHelper.awaitConditionOrFail(
                            () -> new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                    .contains("UNSENT_PRE_QUIET_ALPHA_777"),
                            4_000L,
                            20L,
                            "Timed out waiting for UNSENT_PRE_QUIET_ALPHA_777 in scrollback");

                    client.send(WsEnvelope.watchModeSet("watch-on-14", true, List.of("*")));
                    client.awaitMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-14".equals(f.requestId()),
                            4_000L);
                } finally {
                    wsServer.setPauseOutputWriterForTesting(false);
                }

                client.send(WsEnvelope.sessionInput(
                        "in-14b",
                        sid,
                        // Split marker so PTY input echo cannot satisfy scrollback polling before bash executes.
                        "echo DURING_QUIET_\"\"BETA_888\r".getBytes(StandardCharsets.UTF_8)));
                TestWaitHelper.awaitConditionOrFail(
                        () -> new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                .contains("DURING_QUIET_BETA_888"),
                        4_000L,
                        20L,
                        "Timed out waiting for DURING_QUIET_BETA_888 in scrollback");

                client.send(WsEnvelope.watchModeSet("watch-off-14", false, List.of("*")));
                ByteArrayOutputStream resumed = new ByteArrayOutputStream();
                long deadline = System.currentTimeMillis() + 5_000L;
                while (System.currentTimeMillis() < deadline) {
                    WsEnvelope f = client.readNext(2_500L);
                    Assertions.assertThat(f).isNotNull();
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            break;
                        }
                        resumed.write(f.decodeDataBytes());
                    }
                }
                String text = resumed.toString(StandardCharsets.UTF_8);
                Assertions.assertThat(text.contains("UNSENT_PRE_QUIET_ALPHA_777")).as("%s", "Unsent pre-quiet bytes were dropped during queue clear! Got:\n" + text).isTrue();
                Assertions.assertThat(text.contains("DURING_QUIET_BETA_888")).as("%s", "Quiet-window bytes missing! Got:\n" + text).isTrue();
            } finally {
                wsServer.setPauseOutputWriterForTesting(false);
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T15: Quiet Watch suppresses OSC/tmux title-spinner SESSION_LIST churn, delivers state-transition
    // SESSION_LIST updates, and validates 45s PING vs 120,000ms POST_AUTH_READ_TIMEOUT_MS invariant.
    @Test(groups = "posix-pty")
    public void quietWatchSuppressesTitleSpinnerSessionListChurnAndSurvives45sKeepalive() throws Exception {
        Assertions.assertThat(MtlsWebSocketServer.POST_AUTH_READ_TIMEOUT_MS).isEqualTo(120_000);
        Assertions.assertThat(2 * 45_000 < MtlsWebSocketServer.POST_AUTH_READ_TIMEOUT_MS).as("%s", "2 * 45s Quiet Watch PING must fit strictly inside 120s server read timeout").isTrue();

        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-churn");
            try {
                sendLineAndAwaitMarker(client, sid, "echo CHURN_READY", "CHURN_READY");
                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_IDLE, "");

                client.send(WsEnvelope.watchModeSet("watch-on-15", true, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-15".equals(f.requestId()),
                        4_000L);
                client.stash.clear();

                for (int i = 0; i < 20; i++) {
                    ptyManager.updateSessionTitleForTesting(sid, "⠋ claude · frame-" + i);
                }

                client.send(WsEnvelope.ping("keepalive-45s"));
                List<WsEnvelope> intermediateBroadcastLists = new ArrayList<>();
                WsEnvelope pong = client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "keepalive-45s".equals(f.requestId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && f.requestId() == null) {
                                intermediateBroadcastLists.add(f);
                            }
                        },
                        4_000L);
                Assertions.assertThat(pong).isNotNull();
                Assertions.assertThat(intermediateBroadcastLists.size()).as("%s", "Title-only mutations MUST NOT wake backgrounded Quiet Watch client with SESSION_LIST churn").isEqualTo(0);

                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_WORKING, "claude");
                WsEnvelope workingList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                && f.requestId() == null
                                && f.sessions() != null
                                && f.sessions().stream().anyMatch(s -> sid.equals(s.sessionId())
                                        && SessionSummary.STATE_WORKING.equals(s.activityState())),
                        6_000L);
                SessionSummary workingSummary = workingList.sessions().stream()
                        .filter(s -> sid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assertions.assertThat(workingSummary.activityState()).isEqualTo(SessionSummary.STATE_WORKING);

                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_TASK_FINISHED, "claude");
                WsEnvelope finishedList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                && f.requestId() == null
                                && f.sessions() != null
                                && f.sessions().stream().anyMatch(s -> sid.equals(s.sessionId())
                                        && SessionSummary.STATE_TASK_FINISHED.equals(s.activityState())),
                        6_000L);
                SessionSummary finishedSummary = finishedList.sessions().stream()
                        .filter(s -> sid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assertions.assertThat(finishedSummary.activityState()).isEqualTo(SessionSummary.STATE_TASK_FINISHED);
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    private void assertPreAuthDeepJsonRejectedWithoutWorkerCrash() throws Exception {
        try (SSLSocket sock = (SSLSocket) clientSslCtx.getSocketFactory().createSocket("127.0.0.1", serverPort)) {
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setSoTimeout(3_000);
            sock.startHandshake();
            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            String req = "GET / HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + serverPort + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) break;
                if ((state == 0 || state == 2) && b == '\r') state++;
                else if ((state == 1 || state == 3) && b == '\n') state++;
                else state = 0;
            }
            byte[] deep = ("{\"type\":\"AUTH_HELLO\",\"watchedSessionIds\":"
                    + "[".repeat(5_000) + "]".repeat(5_000) + "}").getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
            out.write(0x81);
            out.write(0x80 | 126);
            out.write((deep.length >>> 8) & 0xFF);
            out.write(deep.length & 0xFF);
            out.write(mask);
            byte[] masked = new byte[deep.length];
            for (int i = 0; i < deep.length; i++) {
                masked[i] = (byte) (deep[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
            int firstRespByte = in.read();
            Assertions.assertThat(firstRespByte == -1 || (firstRespByte & 0x0F) == 0x08).as("%s", "Expected WS CLOSE (0x8) or EOF on pre-auth deep JSON DoS, got byte=" + firstRespByte).isTrue();
        }
    }

    @Test(groups = "posix-pty")
    public void pdca2QuietWatchDeadlockFreeLosslessTransitionsExitAlertsAndTmuxBootstrap() throws Exception {
        assertPreAuthDeepJsonRejectedWithoutWorkerCrash();

        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String s1 = startBashSession(client, "pdca2-q1");
            String s2 = startBashSession(client, "pdca2-q2");
            try {
                sendLineAndAwaitMarker(client, s1, "echo READY_PDCA2_Q1", "READY_PDCA2_Q1");
                sendLineAndAwaitMarker(client, s2, "echo READY_PDCA2_Q2", "READY_PDCA2_Q2");

                client.send(WsEnvelope.watchModeSet("wq-1", true, List.of(s1)));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "wq-1".equals(f.requestId()),
                        4_000L);

                // Split marker so PTY input echo cannot prematurely satisfy scrollback wait before bash executes.
                client.send(WsEnvelope.sessionInput(
                        "in-reent", s1, "echo REENTRANT_SECRET_\"\"ALPHA_999\r".getBytes(StandardCharsets.UTF_8)));
                TestWaitHelper.awaitConditionOrFail(
                        () -> new String(ptyManager.snapshotScrollback(s1), StandardCharsets.UTF_8)
                                .contains("REENTRANT_SECRET_ALPHA_999"),
                        8_000L,
                        20L,
                        "Timed out waiting for REENTRANT_SECRET_ALPHA_999 in s1 scrollback");

                // Re-entrant WATCH_MODE_SET(quiet=true, watchedSessionIds=[]) preserves watermark & mutes alerts
                client.send(WsEnvelope.watchModeSet("wq-2-mute", true, List.of()));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "wq-2-mute".equals(f.requestId()),
                        4_000L);

                client.send(WsEnvelope.sessionInput(
                        "in-muted-osc",
                        s1,
                        "printf '\\033]9;Action required: muted check\\007'\r".getBytes(StandardCharsets.UTF_8)));
                client.send(WsEnvelope.ping("after-muted-osc"));
                List<WsEnvelope> mutedAlerts = new ArrayList<>();
                client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "after-muted-osc".equals(f.requestId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type())) {
                                mutedAlerts.add(f);
                            }
                        },
                        4_000L);
                Assertions.assertThat(mutedAlerts.isEmpty()).as("%s", "Explicit empty watchedSessionIds=[] MUST mute all SESSION_ALERT frames, got: " + mutedAlerts).isTrue();

                // Emit >500 KiB with ?1049h on s2 so truncated catch-up prepends self-heal + ?1049h.
                // Split S2_ALT_END so PTY echo never matches before python3 actually writes >256 KiB.
                client.send(WsEnvelope.sessionInput(
                        "in-s2-500k",
                        s2,
                        "python3 -c 'import sys; sys.stdout.write(\"\\x1b[?1049h\" + \"B\"*512000 + \"S2_ALT_\" + \"END\\n\"); sys.stdout.flush()'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                TestWaitHelper.awaitConditionOrFail(
                        () -> {
                            byte[] snapBytes = ptyManager.snapshotScrollback(s2);
                            return snapBytes.length > PtySessionManager.INITIAL_TAIL_REPLAY_BYTES
                                    && new String(snapBytes, StandardCharsets.UTF_8).contains("BBBBBBBBS2_ALT_END");
                        },
                        15_000L,
                        30L,
                        "Timed out waiting for s2 scrollback to exceed 256 KiB with S2_ALT_END");

                // Stream 200 numbered tokens across quiet=false transition on s1 while s2 replays 256 KiB
                client.send(WsEnvelope.sessionInput(
                        "in-stream",
                        s1,
                        "python3 -c 'import time\nfor i in range(1, 201):\n print(f\"P2TOK_{i:04d}\", flush=True)\n time.sleep(0.002)'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                TestWaitHelper.awaitConditionOrFail(
                        () -> new String(ptyManager.snapshotScrollback(s1), StandardCharsets.UTF_8)
                                .contains("P2TOK_0001"),
                        5_000L,
                        20L,
                        "Timed out waiting for P2TOK_0001 streaming start on s1");
                client.send(WsEnvelope.watchModeSet("wq-off", false, List.of("*")));

                ByteArrayOutputStream s1Stream = new ByteArrayOutputStream();
                ByteArrayOutputStream s2Stream = new ByteArrayOutputStream();
                boolean s2ReplayDone = false;
                long collectDeadline = System.currentTimeMillis() + 12_000L;
                while (System.currentTimeMillis() < collectDeadline) {
                    try {
                        WsEnvelope f = client.readNext(650L);
                        if (f == null) break;
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type())) {
                            if (Boolean.TRUE.equals(f.replayComplete())) {
                                if (s2.equals(f.sessionId())) {
                                    s2ReplayDone = true;
                                }
                            } else if (s1.equals(f.sessionId())) {
                                s1Stream.write(f.decodeDataBytes());
                            } else if (s2.equals(f.sessionId())) {
                                s2Stream.write(f.decodeDataBytes());
                            }
                        }
                    } catch (SocketTimeoutException ste) {
                        if (s2ReplayDone && s1Stream.toString(StandardCharsets.UTF_8).contains("P2TOK_0200")) {
                            break;
                        }
                    }
                }

                String s1All = s1Stream.toString(StandardCharsets.UTF_8);
                Assertions.assertThat(s1All.contains("REENTRANT_SECRET_ALPHA_999")).as("%s", "Re-entrant quiet=true clobbered watermark!").isTrue();
                for (int i = 1; i <= 200; i++) {
                    String tok = String.format("P2TOK_%04d", i);
                    Assertions.assertThat(s1All.contains(tok + "\r\n") || s1All.contains(tok + "\n")).as("%s", "Dropped token across quiet=false transition: " + tok).isTrue();
                }

                String s2All = s2Stream.toString(StandardCharsets.UTF_8);
                Assertions.assertThat(s2All.startsWith("\u001B\\\u001B[0m")).as("%s", "Truncated >256KiB catch-up must start with PARSER_SELF_HEAL_SYNC").isTrue();
                Assertions.assertThat(s2All.contains("\u001B[?1049h")).as("%s", "Truncated >256KiB catch-up must preserve active ?1049h alt-screen mode").isTrue();

                // Concurrent flood + rapid WATCH_MODE_SET toggling must NEVER trigger ThreadMXBean deadlock
                java.lang.management.ThreadMXBean mx = java.lang.management.ManagementFactory.getThreadMXBean();
                client.send(WsEnvelope.sessionInput(
                        "in-flood",
                        s1,
                        "python3 -c 'import sys\nfor _ in range(600): sys.stdout.write(\"X\"*80 + \"\\n\")\nsys.stdout.flush()'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                for (int iter = 0; iter < 24; iter++) {
                    client.send(WsEnvelope.watchModeSet("dl-" + iter, (iter % 2 == 0), List.of("*")));
                    Assertions.assertThat(mx.findDeadlockedThreads()).as("%s", "AB-BA deadlock detected at iter=" + iter).isNull();
                }
                client.send(WsEnvelope.watchModeSet("dl-end", false, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "dl-end".equals(f.requestId()),
                        5_000L);

                // Clean shell `exit 0` on s2 must deliver BOTH SESSION_ALERT(SESSION_EXITED) and TYPE_SESSION_EXITED
                client.send(WsEnvelope.sessionInput("in-exit0", s2, "exit 0\r".getBytes(StandardCharsets.UTF_8)));
                boolean sawExitAlert0 = false;
                boolean sawExitedFrame0 = false;
                long exit0Deadline = System.currentTimeMillis() + 5_000L;
                while (System.currentTimeMillis() < exit0Deadline && (!sawExitAlert0 || !sawExitedFrame0)) {
                    WsEnvelope f = client.readNext(2_000L);
                    if (f == null) break;
                    if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type())
                            && s2.equals(f.sessionId())
                            && WsEnvelope.ALERT_SESSION_EXITED.equals(f.alertKind())) {
                        sawExitAlert0 = true;
                    } else if (WsEnvelope.TYPE_SESSION_EXITED.equals(f.type()) && s2.equals(f.sessionId())) {
                        sawExitedFrame0 = true;
                    }
                }
                Assertions.assertThat(sawExitAlert0 && sawExitedFrame0).as("%s", "Clean exit 0 must emit both SESSION_ALERT and SESSION_EXITED").isTrue();
            } finally {
                ptyManager.stopSession(s1, true);
                ptyManager.stopSession(s2, true);
            }
        }

        // Real tmux discovery bootstrap, live tmux shadowBuffer resize sync, and real tmux `exit 42` status
        String sock = "pdca2_it_tmux_" + ProcessHandle.current().pid();
        try {
            Process pre = new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "new-session", "-d", "-s", "hist-yn",
                    "-x", "80", "-y", "24", "/bin/bash", "--norc", "--noprofile", "-c",
                    "printf 'Historical log\\nContinue installation? [Y/n] '; exec sleep 25")
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
            boolean preDone = pre.waitFor(3, TimeUnit.SECONDS);
            if (!preDone) {
                pre.destroyForcibly();
            }
            if (preDone && pre.exitValue() == 0) {
                TestWaitHelper.awaitConditionOrFail(
                        () -> {
                            Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(
                                    List.of(
                                            PtySessionManager.resolveTmuxBinaryPath(),
                                            "-L",
                                            sock,
                                            "capture-pane",
                                            "-p",
                                            "-t",
                                            "hist-yn"),
                                    2_000L,
                                    64 * 1024);
                            return res.isPresent()
                                    && res.get().isSuccess()
                                    && res.get().stdout().contains("Continue installation? [Y/n]");
                        },
                        5_000L,
                        25L,
                        "Pre-existing tmux pane must render historical prompt before attach");
                List<WsEnvelope> tmuxAlerts = new java.util.concurrent.CopyOnWriteArrayList<>();
                List<String> tmuxExits = new java.util.concurrent.CopyOnWriteArrayList<>();
                try (PtySessionManager tmuxPty = new PtySessionManager(true, sock, new LinuxProcTreeInspector(), "headless")) {
                    tmuxPty.addSessionAlertListener(tmuxAlerts::add);
                    tmuxPty.addSessionExitListener((id, code) -> tmuxExits.add(id + ":" + code));

                    List<SessionSummary> disc = tmuxPty.listSessions(true);
                    Assertions.assertThat(disc.size()).isEqualTo(1);
                    // Measured negative non-occurrence window verifying idle tmux scrollback emits no startup alert.
                    TestWaitHelper.holdWhile(
                            () -> {
                                tmuxPty.evaluateAllSessionsDetectorsSafe();
                                return tmuxAlerts.isEmpty();
                            },
                            800L,
                            50L,
                            () -> "Pre-existing idle tmux scrollback must not fire startup alert: "
                                    + tmuxAlerts);
                    tmuxPty.evaluateAllSessionsDetectorsSafe();
                    Assertions.assertThat(tmuxAlerts.isEmpty()).as("%s", "Pre-existing idle tmux scrollback must not fire startup alert: " + tmuxAlerts).isTrue();

                    Process resizeProc = new ProcessBuilder(
                            PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "resize-window", "-t", "hist-yn", "-x", "110", "-y", "18")
                            .redirectErrorStream(true)
                            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                            .start();
                    if (!resizeProc.waitFor(2, TimeUnit.SECONDS)) {
                        resizeProc.destroyForcibly();
                        Assertions.fail("tmux resize-window timed out");
                    }
                    Assertions.assertThat(resizeProc.exitValue()).as("%s", "tmux resize-window must succeed").isEqualTo(0);
                    java.util.concurrent.atomic.AtomicReference<List<SessionSummary>> afterResizeRef =
                            new java.util.concurrent.atomic.AtomicReference<>(tmuxPty.listSessions(true));
                    TestWaitHelper.awaitConditionOrFail(
                            () -> {
                                List<SessionSummary> cur = tmuxPty.listSessions(true);
                                afterResizeRef.set(cur);
                                return !cur.isEmpty() && cur.get(0).rows() == 18;
                            },
                            3_000L,
                            50L,
                            "Expected active tmux session resized to 18 rows");
                    List<SessionSummary> afterResize = afterResizeRef.get();
                    Assertions.assertThat(afterResize.isEmpty()).as("%s", "Expected active tmux session after resize-window").isFalse();
                    Assertions.assertThat(afterResize.get(0).rows()).isEqualTo(18);

                    SessionSummary failSess = tmuxPty.startSession("tmux-42", tempDir.toString(), 80, 24, "/bin/bash", "tmux", false);
                    tmuxPty.sendInput(failSess.sessionId(), "echo READY_TMUX_\"\"42\n".getBytes(StandardCharsets.UTF_8));
                    TestWaitHelper.awaitConditionOrFail(
                            () -> new String(tmuxPty.snapshotScrollback(failSess.sessionId()), StandardCharsets.UTF_8)
                                    .contains("READY_TMUX_42"),
                            5_000L,
                            30L,
                            "Timed out waiting for READY_TMUX_42 in tmux scrollback");
                    tmuxPty.sendInput(failSess.sessionId(), "exit 42\n".getBytes(StandardCharsets.UTF_8));
                    TestWaitHelper.awaitConditionOrFail(
                            () -> tmuxExits.stream().anyMatch(e -> e.startsWith(failSess.sessionId() + ":")),
                            4_000L,
                            50L,
                            "Timed out waiting for tmux exit event for " + failSess.sessionId());
                    Assertions.assertThat(tmuxExits.contains(failSess.sessionId() + ":42")).as("%s", "Expected tmux exitCode 42, got: " + tmuxExits).isTrue();
                    Assertions.assertThat(tmuxAlerts.stream().anyMatch(a ->
                                    failSess.sessionId().equals(a.sessionId())
                                            && WsEnvelope.ALERT_SESSION_EXITED.equals(a.alertKind())
                                            && Integer.valueOf(42).equals(a.exitCode()))).as("%s", "Expected SESSION_ALERT(SESSION_EXITED, exitCode=42), got: " + tmuxAlerts).isTrue();
                }
            }
        } finally {
            try {
                Process killProc = new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                        .redirectErrorStream(true)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .start();
                if (!killProc.waitFor(2, TimeUnit.SECONDS)) {
                    killProc.destroyForcibly();
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
            }
        }
    }

    @Test(groups = "posix-pty")
    public void watchModeSetOmittingWatchedSessionIdsPreservesClientMute() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-mute-preserve");
            try {
                sendLineAndAwaitMarker(client, sid, "echo MUTE_READY", "MUTE_READY");

                // Client explicitly mutes all session alerts with watchedSessionIds=[]
                client.send(WsEnvelope.watchModeSet("mute-on", true, List.of()));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "mute-on".equals(f.requestId()),
                        4_000L);

                // Client later toggles quiet=false WITHOUT resending watchedSessionIds (null -> omitted)
                client.send(WsEnvelope.watchModeSet("mute-resume", false, null));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "mute-resume".equals(f.requestId()),
                        4_000L);

                // Trigger a genuine NEEDS_INPUT prompt in the session
                Path promptScript = tempDir.resolve("emit_muted_prompt.py");
                Files.writeString(promptScript,
                        "import sys, time\n"
                                + "sys.stdout.write('Approve production change? [Y/n] ')\n"
                                + "sys.stdout.flush()\n"
                                + "time.sleep(3)\n",
                        StandardCharsets.UTF_8);
                client.send(WsEnvelope.sessionInput(
                        "in-mute", sid, ("python3 " + promptScript + "\r").getBytes(StandardCharsets.UTF_8)));

                TestWaitHelper.awaitConditionOrFail(
                        () -> new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                .contains("Approve production change? [Y/n]"),
                        5_000L,
                        25L,
                        "Muted prompt script did not emit prompt text");
                // Measured negative non-occurrence window (> NEEDS_INPUT_QUIESCENCE_MS) verifying muted session leaks no alert.
                List<WsEnvelope> leakedAlerts = new ArrayList<>();
                java.util.concurrent.atomic.AtomicInteger probeSeq =
                        new java.util.concurrent.atomic.AtomicInteger();
                TestWaitHelper.holdWhile(
                        () -> {
                            ptyManager.evaluateAllSessionsDetectorsSafe();
                            String probeId = "mute-probe-" + probeSeq.incrementAndGet();
                            try {
                                client.send(WsEnvelope.ping(probeId));
                                WsEnvelope pong = client.awaitMatchingCollecting(
                                        f -> WsEnvelope.TYPE_PONG.equals(f.type())
                                                && probeId.equals(f.requestId()),
                                        f -> {
                                            if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type())
                                                    && sid.equals(f.sessionId())) {
                                                leakedAlerts.add(f);
                                            }
                                        },
                                        4_000L);
                                Assertions.assertThat(pong).isNotNull();
                            } catch (IOException ioe) {
                                throw new java.io.UncheckedIOException(ioe);
                            }
                            return leakedAlerts.isEmpty();
                        },
                        650L,
                        50L,
                        () -> "Omitting watchedSessionIds in WATCH_MODE_SET must preserve client mute, got: "
                                + leakedAlerts);
                Assertions.assertThat(leakedAlerts.isEmpty()).as("%s", "Omitting watchedSessionIds in WATCH_MODE_SET must preserve client mute, got: " + leakedAlerts).isTrue();
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    private MaskedMtlsWsClient connectAndAuthenticate() throws Exception {
        MaskedMtlsWsClient client = MaskedMtlsWsClient.connect(clientSslCtx, "127.0.0.1", serverPort);
        client.send(WsEnvelope.authHello("auth-q", validIdToken, SYNTHETIC_DEVICE_SEAL));
        WsEnvelope ok = client.awaitMatching(f -> WsEnvelope.TYPE_AUTH_OK.equals(f.type()), 5_000L);
        Assertions.assertThat(ok.code()).isEqualTo("OK");
        return client;
    }

    private String startBashSession(MaskedMtlsWsClient client, String title) throws Exception {
        client.send(WsEnvelope.sessionStart("start-" + title, title, tempDir.toString(), 96, 28, "/bin/bash"));
        WsEnvelope list = client.awaitMatching(
                f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                        && ("start-" + title).equals(f.requestId())
                        && f.createdSessionId() != null,
                5_000L);
        String sid = list.createdSessionId();
        client.awaitMatching(
                f -> WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type())
                        && sid.equals(f.sessionId())
                        && Boolean.TRUE.equals(f.replayComplete()),
                5_000L);
        return sid;
    }

    private static void sendLineAndAwaitMarker(
            MaskedMtlsWsClient client, String sid, String cmd, String marker) throws Exception {
        client.send(WsEnvelope.sessionInput("in-m", sid, (cmd + "\r").getBytes(StandardCharsets.UTF_8)));
        StringBuilder acc = new StringBuilder();
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            WsEnvelope f = client.readNext(2_000L);
            if (f != null && WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                acc.append(new String(f.decodeDataBytes(), StandardCharsets.UTF_8));
                if (acc.indexOf(marker) >= 0) {
                    try {
                        while (client.readNext(120L) != null) {
                            // drain prompt echo
                        }
                    } catch (SocketTimeoutException ignored) {
                    }
                    return;
                }
            }
        }
        throw new AssertionError("Timed out waiting for marker " + marker + "; got: " + acc);
    }

    private static void generatePkcs12(Path ksPath, String alias, String dname, char[] pass) throws Exception {
        Process proc = new ProcessBuilder(
                TestBinaryPaths.resolveKeytoolBinaryPath(), "-genkeypair",
                "-keystore", ksPath.toString(),
                "-storetype", "PKCS12",
                "-storepass", new String(pass),
                "-keypass", new String(pass),
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "7",
                "-dname", dname)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
        if (!proc.waitFor(10, TimeUnit.SECONDS)) {
            proc.destroyForcibly();
            Assertions.fail("keytool timed out generating " + ksPath);
        }
        Assertions.assertThat(proc.exitValue()).as("%s", "keytool failed generating " + ksPath).isEqualTo(0);
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static String buildJwks(String kid, RSAPublicKey pub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        return "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + kid + "\","
                + "\"n\":\"" + b64u.encodeToString(unsignedBytes(pub.getModulus())) + "\","
                + "\"e\":\"" + b64u.encodeToString(unsignedBytes(pub.getPublicExponent())) + "\"}]}";
    }

    private static byte[] unsignedBytes(BigInteger bi) {
        byte[] raw = bi.toByteArray();
        return (raw.length > 1 && raw[0] == 0) ? Arrays.copyOfRange(raw, 1, raw.length) : raw;
    }

    private static String signJwt(String kid, KeyPair kp, long expSec) throws Exception {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String hdr = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String body = "{\"iss\":\"https://idp.example.invalid\","
                + "\"aud\":\"" + SYNTHETIC_CLIENT_ID + "\","
                + "\"sub\":\"" + SYNTHETIC_SUB + "\","
                + "\"email\":\"" + SYNTHETIC_EMAIL + "\","
                + "\"email_verified\":true,"
                + "\"iat\":" + (expSec - 60) + ","
                + "\"exp\":" + expSec + "}";
        String input = b64u.encodeToString(hdr.getBytes(StandardCharsets.UTF_8))
                + "." + b64u.encodeToString(body.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64u.encodeToString(sig.sign());
    }

    private static final class MaskedMtlsWsClient implements AutoCloseable {
        private final SSLSocket socket;
        private final InputStream in;
        private final OutputStream out;
        private final SecureRandom rng = new SecureRandom();
        private final List<WsEnvelope> stash = new ArrayList<>();

        private MaskedMtlsWsClient(SSLSocket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        static MaskedMtlsWsClient connect(SSLContext ctx, String host, int port) throws IOException {
            SSLSocket sock = (SSLSocket) ctx.getSocketFactory().createSocket(host, port);
            sock.setSoTimeout(8_000);
            sock.setEnabledProtocols(new String[]{"TLSv1.3"});
            sock.startHandshake();
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            String key = Base64.getEncoder().encodeToString(nonce);
            String req = "GET /chaosterm HTTP/1.1\r\n"
                    + "Host: " + host + ":" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + key + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b == -1) throw new EOFException("EOF during WS upgrade");
                hdr.write(b);
                state = switch (state) {
                    case 0 -> b == '\r' ? 1 : 0;
                    case 1 -> b == '\n' ? 2 : 0;
                    case 2 -> b == '\r' ? 3 : 0;
                    case 3 -> b == '\n' ? 4 : 0;
                    default -> 0;
                };
            }
            String resp = hdr.toString(StandardCharsets.US_ASCII);
            if (!resp.startsWith("HTTP/1.1 101")) {
                sock.close();
                throw new IOException("WS Upgrade failed: " + resp);
            }
            return new MaskedMtlsWsClient(sock, in, out);
        }

        void send(WsEnvelope env) throws IOException {
            byte[] payload = WsEnvelopeCodec.encode(env).getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[4];
            rng.nextBytes(mask);
            ByteArrayOutputStream buf = new ByteArrayOutputStream(payload.length + 14);
            buf.write(0x81);
            if (payload.length <= 125) {
                buf.write(0x80 | payload.length);
            } else if (payload.length <= 0xFFFF) {
                buf.write(0x80 | 126);
                buf.write((payload.length >>> 8) & 0xFF);
                buf.write(payload.length & 0xFF);
            } else {
                buf.write(0x80 | 127);
                long l = payload.length;
                for (int sh = 56; sh >= 0; sh -= 8) {
                    buf.write((int) ((l >>> sh) & 0xFF));
                }
            }
            buf.write(mask);
            for (int i = 0; i < payload.length; i++) {
                buf.write(payload[i] ^ mask[i & 3]);
            }
            out.write(buf.toByteArray());
            out.flush();
        }

        WsEnvelope awaitMatching(Predicate<WsEnvelope> pred, long timeoutMs) throws IOException {
            return awaitMatchingCollecting(pred, f -> {}, timeoutMs);
        }

        WsEnvelope awaitMatchingCollecting(
                Predicate<WsEnvelope> pred,
                java.util.function.Consumer<WsEnvelope> collector,
                long timeoutMs) throws IOException {
            for (int i = 0; i < stash.size(); i++) {
                WsEnvelope c = stash.get(i);
                if (pred.test(c)) {
                    stash.remove(i);
                    return c;
                }
                collector.accept(c);
            }
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                long rem = Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope f = readRawFrame((int) rem);
                if (f == null) {
                    throw new EOFException("WebSocket closed while awaiting frame");
                }
                if (pred.test(f)) {
                    return f;
                }
                collector.accept(f);
                stash.add(f);
            }
            throw new AssertionError("Timed out awaiting matching WsEnvelope");
        }

        WsEnvelope readNext(long timeoutMs) throws IOException {
            if (!stash.isEmpty()) {
                return stash.remove(0);
            }
            return readRawFrame((int) Math.max(1L, timeoutMs));
        }

        private WsEnvelope readRawFrame(int soTimeoutMs) throws IOException {
            socket.setSoTimeout(soTimeoutMs);
            while (true) {
                int b0 = in.read();
                if (b0 == -1) return null;
                int b1 = in.read();
                if (b1 == -1) throw new EOFException();
                int opcode = b0 & 0x0F;
                long len = b1 & 0x7F;
                if (len == 126) {
                    len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (in.read() & 0xFFL);
                    }
                }
                boolean masked = (b1 & 0x80) != 0;
                byte[] mask = masked ? in.readNBytes(4) : null;
                byte[] payload = in.readNBytes((int) len);
                if (masked && mask != null) {
                    for (int i = 0; i < payload.length; i++) {
                        payload[i] ^= mask[i & 3];
                    }
                }
                if (opcode == 0x8) {
                    return null;
                }
                if (opcode == 0x9 || opcode == 0xA) {
                    continue;
                }
                return WsEnvelopeCodec.decode(new String(payload, StandardCharsets.UTF_8));
            }
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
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
                    Process killProc = new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                            .redirectErrorStream(true)
                            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                            .start();
                    if (!killProc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                        killProc.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                } catch (Exception ignored) {
                }
            }
        }
        TRACKED_TEST_TMUX_SOCKETS.clear();
    }
}
