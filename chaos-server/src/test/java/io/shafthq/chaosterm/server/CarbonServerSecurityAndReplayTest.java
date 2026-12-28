package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Comprehensive Carbon hardening &amp; causal wire-replay verification suite for {@code chaos-server}
 * covering RETRO-CARBON-07 through RETRO-CARBON-12.
 */
public final class CarbonServerSecurityAndReplayTest {

    private static final String SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String OAUTH_CLIENT_ID = "987654321-carbon.apps.example.invalid";
    private static final String OWNER_SUB = "200300400500600700";
    private static final String OWNER_EMAIL = "owner@example.com";
    private static final String DEVICE_SEAL = "mobile-seal-carbon-01";
    private static final String HOST_MAC = "aa:bb:cc:44:55:66";
    private static final String CLIENT_MAC = "11:22:33:aa:bb:cc";
    private static final String HOST_MACHINE_ID = "0123456789abcdef0123456789abcdef";
    private static final String HOST_PRODUCT_NAME = "workstation-linux-host";

    @Test
    public void lockedBuildAuthHelloEnforcesTranscriptHmacNonceLengthSkewAndReplay() throws Exception {
        // RETRO-CARBON-07: Mandatory locked-build transcriptHmacHex + >=32-hex nonceHex + overflow-safe skew
        Path tempDir = Files.createTempDirectory("chaosterm-carbon-auth");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            ptyManager = new PtySessionManager(false, newIsolatedTestTmuxSocket());
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager);
            server.start();
            int port = server.boundPort();

            long nowSec = Instant.now().getEpochSecond();
            String validJwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // 1. Locked build MUST reject unsigned legacy AUTH_HELLO missing transcriptHmacHex
            String unsignedHello = WsEnvelopeCodec.encode(
                    WsEnvelope.authHello("req-unsigned", validJwt, DEVICE_SEAL));
            WsEnvelope unsignedResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, unsignedHello);
            Assertions.assertThat(unsignedResp.type()).isEqualTo(WsEnvelope.TYPE_AUTH_ERROR);
            Assertions.assertThat(unsignedResp.code()).isEqualTo("MISSING_TRANSCRIPT_HMAC");

            // 2. Locked build MUST reject short < 32-hex nonceHex even with valid HMAC
            long nowMs = System.currentTimeMillis();
            String shortNonce = "0011223344556677"; // 16 hex chars (< 32 minimum)
            String shortHello = buildSignedAuthHelloJson(
                    "req-short-nonce",
                    validJwt,
                    fx.phoneDevHash,
                    nowMs,
                    shortNonce,
                    fx.serverSpki,
                    null);
            WsEnvelope shortNonceResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, shortHello);
            Assertions.assertThat(shortNonceResp.type()).isEqualTo(WsEnvelope.TYPE_AUTH_ERROR);
            Assertions.assertThat(shortNonceResp.code()).isEqualTo("INVALID_NONCE");

            // 3. Overflow-safe ClockSkewValidator MUST reject timestampMs = Long.MIN_VALUE
            String validNonce1 = "aabbccddeeff00112233445566778899";
            String minTsHello = buildSignedAuthHelloJson(
                    "req-min-ts",
                    validJwt,
                    fx.phoneDevHash,
                    Long.MIN_VALUE,
                    validNonce1,
                    fx.serverSpki,
                    null);
            WsEnvelope minTsResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, minTsHello);
            Assertions.assertThat(minTsResp.type()).isEqualTo(WsEnvelope.TYPE_AUTH_ERROR);
            Assertions.assertThat(minTsResp.code()).isEqualTo("CLOCK_SKEW");

            // 4. Valid signed AUTH_HELLO succeeds, stamps serverTimestampMs on AUTH_OK & PONG, and blocks replay
            long validTs = System.currentTimeMillis();
            String validNonce2 = "0123456789abcdef0123456789abcdef";
            String validHello = buildSignedAuthHelloJson(
                    "req-valid-1",
                    validJwt,
                    fx.phoneDevHash,
                    validTs,
                    validNonce2,
                    fx.serverSpki,
                    null);

            try (TestWsClient client = TestWsClient.connect(fx.clientSsl, port)) {
                client.sendText(validHello);
                WsEnvelope authOk = client.readNextEnvelope(3_000);
                Assertions.assertThat(authOk.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(authOk.serverTimestampMs()).as("%s", "AUTH_OK must stamp serverTimestampMs").isNotNull();
                Assertions.assertThat(authOk.serverTimestampMs() > 0L).isTrue();

                WsEnvelope initialList = client.readNextEnvelope(3_000);
                Assertions.assertThat(initialList.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.ping("ping-1")));
                WsEnvelope pong = client.readUntilType(WsEnvelope.TYPE_PONG, 3_000);
                Assertions.assertThat(pong.requestId()).isEqualTo("ping-1");
                Assertions.assertThat(pong.serverTimestampMs()).as("%s", "PONG must stamp serverTimestampMs").isNotNull();
                Assertions.assertThat(pong.serverTimestampMs() > 0L).isTrue();
            }

            // 5. Replaying exact same valid AUTH_HELLO MUST return NONCE_REPLAY
            WsEnvelope replayResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, validHello);
            Assertions.assertThat(replayResp.type()).isEqualTo(WsEnvelope.TYPE_AUTH_ERROR);
            Assertions.assertThat(replayResp.code()).isEqualTo("NONCE_REPLAY");
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    @Test(groups = "posix-pty")
    public void causalOutputBeforeExitResumeWatermarksRenameHealthAndHeartbeatTest() throws Exception {
        // RETRO-CARBON-08 & ADV1-09: Causal output-before-exit ordering, single SESSION_LIST on start,
        // resumeWatermarks 0-frame & delta & offline-exited catchup, SESSION_RENAME lock, SERVER_HEALTH,
        // and proactive PING dead-peer eviction.
        Path tempDir = Files.createTempDirectory("chaosterm-carbon-causal");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            Path stateDir = tempDir.resolve("state");
            ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(stateDir, 64 * 1024L, 32);
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            RuntimeDaemonConfig rtCfg = new RuntimeDaemonConfig.Builder(Map.of())
                    .stateDir(stateDir)
                    .hooksDir(tempDir.resolve("hooks"))
                    .tmuxDiscovery(false).tmuxSocket(newIsolatedTestTmuxSocket())
                    .build();
            ptyManager = new PtySessionManager(rtCfg);
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager,
                    null,
                    rtCfg,
                    retroStore,
                    () -> new MtlsWebSocketServer.ExternalTunnelHealth(true, 123456L, "OK"));
            server.start();
            int port = server.boundPort();

            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // Prepare a rapid sub-millisecond Python script printing FINAL_LINE and exiting with code 42
            Path rapidScript = tempDir.resolve("rapid_exit_42.py");
            Files.writeString(
                    rapidScript,
                    "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('FINAL_LINE\\n')\nsys.stdout.flush()\nraise SystemExit(42)\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(rapidScript, PosixFilePermissions.fromString("rwx------"));

            try (TestWsClient client = connectAuthenticated(
                    fx, port, jwt, "00010002000300040005000600070008", null)) {
                // Pause output writer briefly while rapid script launches & exits so both outputQueue
                // and controlQueue contain pending frames simultaneously, proving causal barrier ordering
                // AND proving PING -> PONG still bypasses session output backpressure (ADV1-09)!
                server.setPauseOutputWriterForTesting(true);
                client.sendText(WsEnvelopeCodec.encode(
                        WsEnvelope.sessionStart("start-rapid", "rapid-job", tempDir.toString(), 80, 24, rapidScript.toString())));

                // High-priority PING while output writer is paused MUST still receive PONG immediately!
                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.ping("priority-ping")));
                List<WsEnvelope> bufferedBeforeUnpause = new ArrayList<>();
                WsEnvelope fastPong = null;
                long pongDeadline = System.currentTimeMillis() + 3_000L;
                while (System.currentTimeMillis() < pongDeadline) {
                    WsEnvelope env = client.readNextEnvelope(1_500);
                    if (WsEnvelope.TYPE_PONG.equals(env.type())) {
                        fastPong = env;
                        break;
                    }
                    bufferedBeforeUnpause.add(env);
                }
                Assertions.assertThat(fastPong).as("%s", "ADV1-09: PONG must not block behind paused session output queue").isNotNull();
                Assertions.assertThat(fastPong.requestId()).isEqualTo("priority-ping");

                // Unpause output writer and verify FINAL_LINE arrives strictly BEFORE SESSION_EXITED(42)
                server.setPauseOutputWriterForTesting(false);

                List<WsEnvelope> stream = new ArrayList<>(bufferedBeforeUnpause);
                boolean sawExited = false;
                long drainDeadline = System.currentTimeMillis() + 6_000L;
                while (!sawExited && System.currentTimeMillis() < drainDeadline) {
                    WsEnvelope env = client.readNextEnvelope(2_000);
                    stream.add(env);
                    if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type())) {
                        sawExited = true;
                    }
                }
                Assertions.assertThat(sawExited).as("%s", "Must receive SESSION_EXITED for rapid script").isTrue();

                int startListCount = 0;
                int finalLineIndex = -1;
                int exitedIndex = -1;
                int exitedCode = -1;
                StringBuilder outputAccum = new StringBuilder();
                for (int i = 0; i < stream.size(); i++) {
                    WsEnvelope env = stream.get(i);
                    if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type()) && "start-rapid".equals(env.requestId())) {
                        startListCount++;
                    }
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type()) && env.dataBase64() != null) {
                        String chunkText = new String(Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8);
                        outputAccum.append(chunkText);
                        if (finalLineIndex < 0 && outputAccum.indexOf("FINAL_LINE") >= 0) {
                            finalLineIndex = i;
                        }
                    }
                    if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type())) {
                        exitedIndex = i;
                        exitedCode = env.exitCode() == null ? -1 : env.exitCode();
                    }
                }
                Assertions.assertThat(startListCount).as("%s", "SESSION_START must emit exactly 1 request-tagged SESSION_LIST").isEqualTo(1);
                Assertions.assertThat(finalLineIndex >= 0).as("%s", "SESSION_OUTPUT must deliver FINAL_LINE before exit, got: " + outputAccum).isTrue();
                Assertions.assertThat(exitedCode).isEqualTo(42);
                Assertions.assertThat(finalLineIndex < exitedIndex).as("%s", "Causal ordering violated: FINAL_LINE arrived at frame #" + finalLineIndex
                                + " vs SESSION_EXITED at frame #" + exitedIndex).isTrue();

                // Verify SERVER_HEALTH_REQUEST -> SERVER_HEALTH telemetry snapshot
                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.serverHealthRequest("health-1")));
                WsEnvelope healthEnv = client.readUntilType(WsEnvelope.TYPE_SERVER_HEALTH, 3_000);
                Assertions.assertThat(healthEnv.requestId()).isEqualTo("health-1");
                Assertions.assertThat(healthEnv.serverHealth()).isNotNull();
                Assertions.assertThat(healthEnv.serverHealth().daemonVersion()).isEqualTo(ChaosDaemonMain.runtimeVersion());
                Assertions.assertThat(healthEnv.serverHealth().cloudflaredAlive()).isTrue();
                Assertions.assertThat(healthEnv.serverHealth().lastBeaconStatus()).isEqualTo("OK");
                Assertions.assertThat(healthEnv.serverHealth().retainedExitedSessionsCount() >= 1).isTrue();
            }

            // Start a persistent interactive shell session to test SESSION_RENAME & resumeWatermarks catch-up
            Path holdScript = tempDir.resolve("interactive_echo.py");
            Files.writeString(
                    holdScript,
                    "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('BOOT_MARK\\n')\nsys.stdout.flush()\n"
                            + "for line in sys.stdin:\n"
                            + "    cmd = line.strip()\n"
                            + "    if cmd.startswith('EXIT:'):\n"
                            + "        sys.stdout.write('OFFLINE_GOODBYE\\n')\n"
                            + "        sys.stdout.flush()\n"
                            + "        raise SystemExit(int(cmd.split(':', 1)[1]))\n"
                            + "    sys.stdout.write('ECHO:' + cmd + '\\n')\n"
                            + "    sys.stdout.flush()\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(holdScript, PosixFilePermissions.fromString("rwx------"));

            SessionSummary liveSummary = ptyManager.startSession(
                    "initial-tab", tempDir.toString(), 80, 24, holdScript.toString());
            String liveSid = liveSummary.sessionId();

            // Wait until BOOT_MARK is written into scrollback
            long bootWatermark = awaitScrollbackContains(ptyManager, liveSid, "BOOT_MARK", 4_000L);
            Assertions.assertThat(bootWatermark > 0L).isTrue();

            // Reconnect #1 with exact watermark == currentTotal -> 0 SESSION_OUTPUT frames + SESSION_REPLAY_COMPLETE
            try (TestWsClient c1 = connectAuthenticated(
                    fx, port, jwt, "10010002000300040005000600070008", Map.of(liveSid, bootWatermark))) {
                List<WsEnvelope> untilComplete = c1.readFramesUntilReplayComplete(liveSid, 3_000L);
                long dataFrames = untilComplete.stream()
                        .filter(e -> WsEnvelope.TYPE_SESSION_OUTPUT.equals(e.type())
                                && liveSid.equals(e.sessionId())
                                && !Boolean.TRUE.equals(e.replayComplete()))
                        .count();
                Assertions.assertThat(dataFrames).as("%s", "Unchanged watermark reconnect must emit 0 SESSION_OUTPUT frames").isEqualTo(0L);
                WsEnvelope complete = untilComplete.get(untilComplete.size() - 1);
                Assertions.assertThat(complete.endOffset()).isEqualTo(Long.valueOf(bootWatermark));
                Assertions.assertThat(Boolean.TRUE.equals(complete.partialReplay())).isFalse();

                // Test SESSION_RENAME customTitleLocked persistence
                c1.sendText(WsEnvelopeCodec.encode(WsEnvelope.sessionRename("ren-1", liveSid, "Custom Build Tab")));
                WsEnvelope renamedList = c1.readUntilSessionTitle(liveSid, "Custom Build Tab", 3_000L);
                SessionSummary matched = renamedList.sessions().stream()
                        .filter(s -> liveSid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assertions.assertThat(matched.customTitleLocked()).as("%s", "Renamed tab must set customTitleLocked=true").isTrue();
            }

            // Produce delta output while client is offline, then reconnect #2 with bootWatermark -> exact delta only
            ptyManager.sendInput(liveSid, "DELTA_PAYLOAD_123\n".getBytes(StandardCharsets.UTF_8));
            long postDeltaWatermark = awaitScrollbackContains(ptyManager, liveSid, "ECHO:DELTA_PAYLOAD_123", 4_000L);
            Assertions.assertThat(postDeltaWatermark > bootWatermark).isTrue();

            try (TestWsClient c2 = connectAuthenticated(
                    fx, port, jwt, "20010002000300040005000600070008", Map.of(liveSid, bootWatermark))) {
                List<WsEnvelope> deltaFrames = c2.readFramesUntilReplayComplete(liveSid, 3_000L);
                StringBuilder deltaText = new StringBuilder();
                for (WsEnvelope env : deltaFrames) {
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type())
                            && liveSid.equals(env.sessionId())
                            && !Boolean.TRUE.equals(env.replayComplete())) {
                        Assertions.assertThat(env.startOffset()).isNotNull();
                        Assertions.assertThat(env.startOffset() >= bootWatermark).isTrue();
                        deltaText.append(new String(
                                Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8));
                    }
                }
                Assertions.assertThat(deltaText.toString().contains("ECHO:DELTA_PAYLOAD_123")).isTrue();
                Assertions.assertThat(deltaText.toString().contains("BOOT_MARK")).as("%s", "Delta catch-up must not re-stream bytes prior to bootWatermark").isFalse();
            }

            // Now exit session while client is offline; reconnect #3 with postDeltaWatermark must deliver
            // OFFLINE_GOODBYE + SESSION_EXITED(7) from recentlyExitedScrollbacks!
            ptyManager.sendInput(liveSid, "EXIT:7\n".getBytes(StandardCharsets.UTF_8));
            long exitWaitDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(4_000L);
            while (ptyManager.getRecentExitedScrollback(liveSid, System.currentTimeMillis()) == null
                    && exitWaitDeadlineNs - System.nanoTime() > 0L) {
                parkMsWithInterrupt(25L);
            }
            Assertions.assertThat(ptyManager.getRecentExitedScrollback(liveSid, System.currentTimeMillis())).isNotNull();

            try (TestWsClient c3 = TestWsClient.connect(fx.clientSsl, port)) {
                String hello3 = buildSignedAuthHelloJson(
                        "auth-300100",
                        jwt,
                        fx.phoneDevHash,
                        System.currentTimeMillis(),
                        "30010002000300040005000600070008",
                        fx.serverSpki,
                        Map.of(liveSid, postDeltaWatermark));
                c3.sendText(hello3);
                WsEnvelope authOk3 = c3.readNextEnvelope(4_000);
                Assertions.assertThat(authOk3.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);

                // Stage5-A01: SESSION_OUTPUT + SESSION_REPLAY_COMPLETE + SESSION_EXITED(7) MUST arrive
                // strictly BEFORE the initial SESSION_LIST so the client never evicts liveSid prematurely!
                StringBuilder offlineTail = new StringBuilder();
                WsEnvelope offlineExited = null;
                WsEnvelope deferredInitList = null;
                int outputIdx = -1;
                int exitedIdx = -1;
                int listIdx = -1;
                int seqIdx = 0;
                long catchupDeadline = System.currentTimeMillis() + 4_000L;
                while ((offlineExited == null || deferredInitList == null)
                        && System.currentTimeMillis() < catchupDeadline) {
                    WsEnvelope env = c3.readNextEnvelope(1_500);
                    seqIdx++;
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type()) && liveSid.equals(env.sessionId())) {
                        if (outputIdx < 0) outputIdx = seqIdx;
                        offlineTail.append(new String(
                                Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8));
                    } else if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type()) && liveSid.equals(env.sessionId())) {
                        offlineExited = env;
                        exitedIdx = seqIdx;
                    } else if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type())) {
                        deferredInitList = env;
                        listIdx = seqIdx;
                    }
                }
                Assertions.assertThat(offlineExited).as("%s", "Offline-exited session in resumeWatermarks must emit SESSION_EXITED").isNotNull();
                Assertions.assertThat(deferredInitList).as("%s", "Deferred initial SESSION_LIST must arrive after offline catch-up").isNotNull();
                Assertions.assertThat(offlineExited.exitCode()).isEqualTo(Integer.valueOf(7));
                Assertions.assertThat(offlineTail.toString().contains("OFFLINE_GOODBYE")).isTrue();
                Assertions.assertThat(outputIdx > 0 && exitedIdx > outputIdx && listIdx > exitedIdx).as("%s", "Stage5-A01 ordering violation: expected SESSION_OUTPUT(" + outputIdx
                                + ") < SESSION_EXITED(" + exitedIdx + ") < SESSION_LIST(" + listIdx + ")").isTrue();
            }

            // Proactive server PING + dead-peer eviction test (50ms ping, 80ms pong timeout)
            server.setHeartbeatIntervalsForTesting(60L, 80L);
            TestWsClient silentPeer = connectAuthenticated(
                    fx, port, jwt, "40010002000300040005000600070008", null);
            try {
                boolean sawServerPing = silentPeer.awaitRawPingOpcode(1_500L);
                Assertions.assertThat(sawServerPing).as("%s", "Server must emit proactive RFC 6455 PING frame on idle socket").isTrue();
                // Do NOT reply with PONG; verify server evicts dead peer cleanly
                long evictDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2_500L);
                while (server.activeClientCount() > 0 && evictDeadlineNs - System.nanoTime() > 0L) {
                    parkMsWithInterrupt(40L);
                }
                Assertions.assertThat(server.activeClientCount()).as("%s", "Unresponsive peer must be evicted after pong timeout").isEqualTo(0);
            } finally {
                silentPeer.close();
            }
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void linuxProcTreeMultiThreadTaskChildrenAndPidReuseTest() throws Exception {
        // RETRO-CARBON-09: Traverse all /proc/<pid>/task/<tid>/children and reset CPU state on startTimeTicks change
        Path fakeProc = Files.createTempDirectory("chaosterm-carbon-proc");
        try {
            // Root shell PID 100 -> multi-threaded agent PID 200 (main tid 200 has empty children, worker tid 205 forked tool PID 300!)
            writeFakeProcProcess(fakeProc, 100, 1, 100, 100, "S", 10L, 5L, 1_000L, "bash", List.of("bash"), Map.of(100, "200"));
            writeFakeProcProcess(
                    fakeProc,
                    200,
                    100,
                    200,
                    200,
                    "S",
                    40L,
                    10L,
                    2_000L,
                    "node",
                    List.of("node", "/usr/local/bin/codex"),
                    Map.of(200, "", 205, "300"));
            writeFakeProcProcess(
                    fakeProc,
                    300,
                    200,
                    200,
                    200,
                    "S",
                    20L,
                    5L,
                    3_000L,
                    "git",
                    List.of("git", "status"),
                    Map.of(300, ""));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            long t0 = 50_000L;
            ProcSnapshot snap1 = inspector.inspectSessionTree("sid-mt", 100L, t0);
            Assertions.assertThat(snap1.agentKind()).isEqualTo(AgentKind.CODEX);
            Assertions.assertThat(snap1.activeToolChildCount() >= 1).as("%s", "Worker-thread child /proc/200/task/205/children -> PID 300 MUST be discovered").isTrue();

            // Advance beyond TOOL_CHILD_IDLE_GRADUATION_MS (120s) with zero CPU change -> PID 300 graduates to idle (0 active)
            long tGraduated = t0 + LinuxProcTreeInspector.TOOL_CHILD_IDLE_GRADUATION_MS + 5_000L;
            ProcSnapshot snapIdle = inspector.inspectSessionTree("sid-mt", 100L, tGraduated);
            Assertions.assertThat(snapIdle.activeToolChildCount()).as("%s", "Stalled child with 0 jiffies should graduate idle").isEqualTo(0);

            // Now simulate OS PID reuse of PID 300 with IDENTICAL 25 total CPU ticks (20+5) but NEW startTimeTicks (9_500L)!
            writeFakeProcProcess(
                    fakeProc,
                    300,
                    200,
                    200,
                    200,
                    "S",
                    20L,
                    5L,
                    9_500L,
                    "cargo",
                    List.of("cargo", "test"),
                    Map.of(300, ""));
            ProcSnapshot snapReused = inspector.inspectSessionTree("sid-mt", 100L, tGraduated + 500L);
            Assertions.assertThat(snapReused.activeToolChildCount()).as("%s", "Reused PID with new startTimeTicks MUST reset ChildCpuState and count as active!").isEqualTo(1);

            // Overflow guard on parsePositiveLong
            Assertions.assertThat(LinuxProcTreeInspector.parsePositiveLong("9223372036854775807")).isEqualTo(Long.MAX_VALUE);
            Assertions.assertThat(LinuxProcTreeInspector.parsePositiveLong("9223372036854775808")).as("%s", "Overflowing 64-bit integer in /proc stat must return -1 rather than wrapping negative").isEqualTo(-1L);
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void hookSignalReaderNoFollowCacheKeyAndEpochSecondsNormalizationTest() throws Exception {
        // RETRO-CARBON-10: Atomic O_NOFOLLOW, (fileKey, mtime, size) cache key, and 10-digit epoch-second normalization
        Path tempDir = Files.createTempDirectory("chaosterm-carbon-hooks");
        try {
            Path realDir = tempDir.resolve("signals");
            Files.createDirectories(realDir);
            HookSignalReader reader = new HookSignalReader(realDir);

            long fixedNowSec = 1_765_000_100L;
            long fixedNowMs = fixedNowSec * 1000L;

            // 1. 10-digit Unix epoch-seconds timestamp MUST normalize cleanly to milliseconds
            Path sigFile = reader.resolveSignalFile("sess-1");
            String payloadShort = "{\"state\":\"finished\",\"preview\":\"done\",\"timestamp\":" + (fixedNowSec - 2) + "}";
            Files.writeString(sigFile, payloadShort, StandardCharsets.UTF_8);
            FileTime frozenMtime = FileTime.fromMillis(fixedNowMs - 2_000L);
            Files.setLastModifiedTime(sigFile, frozenMtime);

            HookSignal firstRead = reader.readSignal("sess-1", fixedNowMs);
            Assertions.assertThat(firstRead.isPresent()).as("%s", "10-digit epoch-second hook timestamp must be normalized and accepted").isTrue();
            Assertions.assertThat(firstRead.state()).isEqualTo("finished");
            Assertions.assertThat(firstRead.timestampMs()).isEqualTo((fixedNowSec - 2) * 1000L);

            // 2. Same-millisecond mtime write with different byte size MUST invalidate (fileKey, mtime, size) cache!
            String payloadLonger =
                    "{\"state\":\"waiting_input\",\"preview\":\"updated-same-ms-longer-payload\",\"timestamp\":"
                            + (fixedNowSec - 1) + "}";
            Files.writeString(sigFile, payloadLonger, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, frozenMtime);

            HookSignal secondRead = reader.readSignal("sess-1", fixedNowMs);
            Assertions.assertThat(secondRead.isPresent()).isTrue();
            Assertions.assertThat(secondRead.state()).as("%s", "Same-mtime hook update with changed byte length must bust cache and return fresh signal").isEqualTo("waiting_input");

            // 3. Symlink signal file MUST be rejected via O_NOFOLLOW
            Path targetOutside = tempDir.resolve("outside.json");
            Files.writeString(targetOutside, payloadShort, StandardCharsets.UTF_8);
            Path symlinkSignal = reader.resolveSignalFile("sess-symlink");
            Files.createSymbolicLink(symlinkSignal, targetOutside);
            Assertions.assertThat(reader.readSignal("sess-symlink", fixedNowMs).isPresent()).as("%s", "Symlink signal file must be rejected").isFalse();

            // 4. Symlink signals directory MUST be rejected
            Path symlinkDir = tempDir.resolve("signals-link");
            Files.createSymbolicLink(symlinkDir, realDir);
            HookSignalReader symlinkDirReader = new HookSignalReader(symlinkDir);
            Assertions.assertThat(symlinkDirReader.readSignal("sess-1", fixedNowMs).isPresent()).as("%s", "Symlink signalsDir must be rejected").isFalse();
        } finally {
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void oidcTokenVerifierJwtCapAzpIatAndLockFreeSingleFlightJwksTest() throws Exception {
        // RETRO-CARBON-11: 16 KiB JWT cap, StrictJson depth cap, azp & iat checks, lock-free JWKS refresh + stale-if-error
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair kp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-oidc-carbon", (RSAPublicKey) kp.getPublic());

        String oidcHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);
        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, "aa".repeat(32), "bb".repeat(32), "cc".repeat(32), oidcHash,
                OAUTH_CLIENT_ID, "dd".repeat(32), "/tmp/unused.p12", "pass".toCharArray(), true, false);

        AtomicLong epochSec = new AtomicLong(1_800_000_000L);
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(epochSec.get());
            }
        };

        AtomicInteger fetchCalls = new AtomicInteger(0);
        AtomicInteger shouldFailFetch = new AtomicInteger(0);
        CountDownLatch fetchEntered = new CountDownLatch(1);
        CountDownLatch allowFetchReturn = new CountDownLatch(1);

        OidcTokenVerifier verifier = new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                () -> {
                    int callNum = fetchCalls.incrementAndGet();
                    if (callNum == 2) {
                        fetchEntered.countDown();
                        try {
                            allowFetchReturn.await(10, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    if (shouldFailFetch.get() > 0) {
                        throw new IOException("Simulated upstream JWKS outage");
                    }
                    return new OidcTokenVerifier.JwksResponse(jwks, Optional.of("public, max-age=60"));
                },
                mutableClock);

        // 1. > 16 KiB oversized JWT rejected immediately before JSON/JCA parsing
        String oversizedJwt = "a".repeat(OidcTokenVerifier.MAX_JWT_CHARS + 1);
        Assertions.assertThat(verifier.verify(oversizedJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected).isTrue();
        Assertions.assertThat(fetchCalls.get()).as("%s", "Oversized JWT must be rejected before fetching JWKS").isEqualTo(0);

        // 2. Valid JWT populates JWKS cache
        long now = epochSec.get();
        String validJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now - 10,
                now + 3600);
        Assertions.assertThat(verifier.verify(validJwt) instanceof OidcTokenVerifier.VerificationResult.Verified).isTrue();
        Assertions.assertThat(fetchCalls.get()).isEqualTo(1);

        // 3. Mismatched azp claim MUST be rejected even when aud matches!
        String wrongAzpJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                "evil-other-client.apps.example.invalid",
                OWNER_SUB,
                OWNER_EMAIL,
                now - 10,
                now + 3600);
        OidcTokenVerifier.VerificationResult azpRes = verifier.verify(wrongAzpJwt);
        Assertions.assertThat(azpRes instanceof OidcTokenVerifier.VerificationResult.Rejected).isTrue();

        // 4. Future iat beyond clock skew tolerance MUST be rejected
        String futureIatJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now + OidcTokenVerifier.CLOCK_SKEW_SECONDS + 45L,
                now + 3600);
        Assertions.assertThat(verifier.verify(futureIatJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected).isTrue();

        // 5. Lock-free single-flight refresh + stale-if-error: expire max-age (60s -> +120s), stall refresh #2,
        // and verify concurrent threads neither stampede nor fail while pinned kid is within 24h stale-if-error!
        epochSec.addAndGet(120L);
        long now2 = epochSec.get();
        String validJwt2 = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now2 - 5,
                now2 + 3600);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<OidcTokenVerifier.VerificationResult> slowRefresh = pool.submit(() -> verifier.verify(validJwt2));
            Assertions.assertThat(fetchEntered.await(5, TimeUnit.SECONDS)).isTrue();

            // Concurrent thread verifying cached kid while refreshFetchLock is busy returns immediately via stale-if-error!
            Future<OidcTokenVerifier.VerificationResult> fastConcurrent = pool.submit(() -> verifier.verify(validJwt2));
            OidcTokenVerifier.VerificationResult fastRes = fastConcurrent.get(5, TimeUnit.SECONDS);
            Assertions.assertThat(fastRes instanceof OidcTokenVerifier.VerificationResult.Verified).as("%s", "Concurrent verify must succeed lock-free using pinned kid while background fetch is in flight").isTrue();

            Assertions.assertThat(slowRefresh.isDone()).as("%s", "fastConcurrent must finish while slowRefresh is still blocked in JWKS fetch").isFalse();
            allowFetchReturn.countDown();
            Assertions.assertThat(slowRefresh.get(5, TimeUnit.SECONDS) instanceof OidcTokenVerifier.VerificationResult.Verified).isTrue();
            Assertions.assertThat(fetchCalls.get()).as("%s", "Single-flight lock must prevent duplicate JWKS fetches").isEqualTo(2);
        } finally {
            // assert-justified: remove accidental duplicate assertion from finally cleanup (kept before countDown above)
            allowFetchReturn.countDown();
            pool.shutdownNow();
        }

        // 6. Upstream outage honors 15s failure backoff and 24h stale-if-error
        shouldFailFetch.set(1);
        epochSec.addAndGet(120L);
        long now3 = epochSec.get();
        String validJwt3 = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now3 - 5,
                now3 + 3600);
        Assertions.assertThat(verifier.verify(validJwt3) instanceof OidcTokenVerifier.VerificationResult.Verified).isTrue();
        int callsAfterFirstFailure = fetchCalls.get();
        epochSec.addAndGet(5L); // Within 15s failure backoff window -> zero extra network call
        Assertions.assertThat(verifier.verify(validJwt3) instanceof OidcTokenVerifier.VerificationResult.Verified).isTrue();
        Assertions.assertThat(fetchCalls.get()).as("%s", "15s failure backoff must suppress retry storm").isEqualTo(callsAfterFirstFailure);

        // 7. Bounded JWKS stream rejects > 256 KiB payload
        byte[] oversizedJwks = new byte[OidcTokenVerifier.MAX_JWKS_BYTES + 16];
        Arrays.fill(oversizedJwks, (byte) ' ');
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> OidcTokenVerifier.HttpOidcJwksProvider.readBoundedUtf8(
                        new ByteArrayInputStream(oversizedJwks), OidcTokenVerifier.MAX_JWKS_BYTES)).actual();
    }

    @Test
    public void boundedProcessRunnerArpMacGateAndHardwareGuardCrossOsParityTest() throws Exception {
        // RETRO-CARBON-11 & RETRO-CARBON-12: >64 KiB pipe drain without deadlock, metric-sorted routes,
        // CHAOS_NIC_INTERFACE enforcement, IPv6 link-local/ULA neighbor check, 18 virtual NIC prefixes,
        // Windows reg/CIM + Darwin ioreg/ifconfig parsers, redacted --probe, and 0600 host-dock-seal.hmac.
        Path tempDir = Files.createTempDirectory("chaosterm-carbon-sys");
        try {
            // 1. BoundedProcessRunner drains 160 KiB (> 64 KiB OS pipe capacity) without deadlock and enforces cap
            Optional<BoundedProcessRunner.ProcessResult> bigOut = BoundedProcessRunner.run(
                    List.of(PtySessionManager.resolvePython3BinaryPath(), "-c", "import sys; sys.stdout.write('X' * 163840)"),
                    10_000L,
                    65_536);
            Assertions.assertThat(bigOut.isPresent()).isTrue();
            Assertions.assertThat(bigOut.get().isSuccess()).as("%s", "bigOut failed: exitCode=" + bigOut.get().exitCode()
                            + ", timedOut=" + bigOut.get().timedOut()
                            + ", truncated=" + bigOut.get().truncated()
                            + ", stdoutLen=" + bigOut.get().stdout().length()).isTrue();
            Assertions.assertThat(bigOut.get().truncated()).isTrue();
            Assertions.assertThat(bigOut.get().stdout().length()).isEqualTo(65_536);

            // Timeout destruction test
            Optional<BoundedProcessRunner.ProcessResult> timedOut = BoundedProcessRunner.run(
                    List.of(PtySessionManager.resolvePython3BinaryPath(), "-c", "import time; time.sleep(10)"),
                    150L,
                    4096);
            Assertions.assertThat(timedOut.isPresent()).isTrue();
            Assertions.assertThat(timedOut.get().timedOut()).isTrue();

            // 2. Metric-sorted /proc/net/route default gateway parser
            List<String> routeLines = List.of(
                    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
                    "eth0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0",
                    "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0");
            // FE01A8C0 little-endian hex = 192.168.1.254 (metric 100 beats metric 600!)
            Assertions.assertThat(KernelArpMacGate.parseLinuxDefaultGatewayFromRouteLines(routeLines, "")).isEqualTo(Optional.of("192.168.1.254"));
            Assertions.assertThat(KernelArpMacGate.parseLinuxDefaultGatewayFromRouteLines(routeLines, "eth0")).isEqualTo(Optional.of("192.168.2.1"));

            // 3. KernelArpMacGate: CHAOS_NIC_INTERFACE enforcement + IPv6 link-local & ULA neighbor verification
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CLIENT_MAC);
            BuildLockConfig nicLockedCfg = new BuildLockConfig(
                    SALT_HEX,
                    "aa".repeat(32),
                    "ff".repeat(32),
                    phoneMacHash,
                    "cc".repeat(32),
                    "dd".repeat(32),
                    OAUTH_CLIENT_ID,
                    "ee".repeat(32),
                    "/tmp/unused.p12",
                    "pass".toCharArray(),
                    true,
                    false,
                    LockHashEngine.PBKDF2_ITERATIONS,
                    "wlan0",
                    null);

            Path arpTable = tempDir.resolve("proc_arp");
            Files.writeString(
                    arpTable,
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "10.0.0.50        0x1         0x2         " + CLIENT_MAC + "     *        eth0\n"
                            + "10.0.0.51        0x1         0x2         " + CLIENT_MAC + "     *        wlan0\n",
                    StandardCharsets.UTF_8);

            List<List<String>> capturedCommands = new ArrayList<>();
            KernelArpMacGate hybridGate = new KernelArpMacGate(
                    nicLockedCfg,
                    arpTable,
                    (argv, timeoutMs) -> {
                        capturedCommands.add(argv);
                        if (argv.contains("-6") && argv.stream().anyMatch(a -> a.startsWith("fe80:"))) {
                            return Optional.of("fe80::1234 dev wlan0 lladdr " + CLIENT_MAC + " REACHABLE\n");
                        }
                        if (argv.contains("-6") && argv.stream().anyMatch(a -> a.startsWith("fd12:3456:"))) {
                            return Optional.of("fd12:3456::9 dev eth0 lladdr " + CLIENT_MAC + " STALE\n");
                        }
                        return Optional.empty();
                    },
                    false,
                    false);

            // Wrong interface (eth0 != wlan0) rejected even with matching MAC
            Assertions.assertThat(hybridGate.evaluate(InetAddress.getByName("10.0.0.50")) instanceof KernelArpMacGate.GateDecision.Rejected).isTrue();
            // Matching interface (wlan0) allowed
            Assertions.assertThat(hybridGate.evaluate(InetAddress.getByName("10.0.0.51")) instanceof KernelArpMacGate.GateDecision.Allowed).isTrue();
            // IPv6 link-local fe80::1234 checked via ip -6 neigh on wlan0 (NOT bypassed as IPv6-WAN!)
            Inet6Address linkLocalV6 = (Inet6Address) InetAddress.getByName("fe80::1234");
            Assertions.assertThat(KernelArpMacGate.isLocalLanIpv6(linkLocalV6)).isTrue();
            Assertions.assertThat(hybridGate.evaluate(linkLocalV6) instanceof KernelArpMacGate.GateDecision.Allowed).isTrue();
            // IPv6 ULA fd12:3456::9 on wrong interface eth0 rejected (proving ULA is treated as local LAN, not WAN!)
            Inet6Address ulaV6 = (Inet6Address) InetAddress.getByName("fd12:3456::9");
            Assertions.assertThat(KernelArpMacGate.isLocalLanIpv6(ulaV6)).isTrue();
            Assertions.assertThat(hybridGate.evaluate(ulaV6) instanceof KernelArpMacGate.GateDecision.Rejected).isTrue();
            // Global unicast IPv6 (2001:4860:4860::8888) in hybrid mode -> AllowedInternetCryptoBound
            Assertions.assertThat(hybridGate.evaluate(InetAddress.getByName("2001:4860:4860::8888"))
                            instanceof KernelArpMacGate.GateDecision.AllowedInternetCryptoBound).isTrue();

            // 4. HostHardwareGuard: 18 virtual prefixes, Windows reg/Darwin parsers, redacted diagnostics, 0600 dock seal
            Assertions.assertThat(HostHardwareGuard.IGNORED_IFACE_PREFIXES.size()).isEqualTo(18);
            for (String sampleIface : List.of("lo", "docker0", "veth9a", "tailscale0", "utun3", "awdl0", "llw0", "bridge0")) {
                Assertions.assertThat(HostHardwareGuard.isIgnoredInterfaceName(sampleIface)).as("%s", "Must ignore " + sampleIface).isTrue();
            }
            Assertions.assertThat(HostHardwareGuard.isIgnoredInterfaceName("en0")).isFalse();
            Assertions.assertThat(HostHardwareGuard.isIgnoredInterfaceName("wlp2s0")).isFalse();

            String winRegSample = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n"
                    + "    SystemProductName    REG_SZ    Workstation-Pro-X1\r\n";
            Assertions.assertThat(HostHardwareGuard.parseWindowsRegQueryValue(winRegSample, "SystemProductName")).isEqualTo("Workstation-Pro-X1");

            String darwinIoregSample = "+-o Root  <class IORegistryEntry>\n"
                    + "    \"IOPlatformUUID\" = \"550E8400-E29B-41D4-A716-446655440000\"\n"
                    + "    \"model\" = <\"WorkstationMac15,6\">\n";
            Assertions.assertThat(HostHardwareGuard.parseDarwinIoregField(darwinIoregSample, "IOPlatformUUID")).isEqualTo("550E8400-E29B-41D4-A716-446655440000");
            Assertions.assertThat(HostHardwareGuard.parseDarwinIoregField(darwinIoregSample, "model")).isEqualTo("WorkstationMac15,6");

            String darwinIfconfigSample =
                    "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
                            + "\tinet 127.0.0.1 netmask 0xff000000\n"
                            + "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                            + "\tether aa:bb:cc:44:55:66\n"
                            + "awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1484\n"
                            + "\tether de:ad:be:ef:00:11\n";
            List<HostHardwareGuard.NicEntry> macNics =
                    HostHardwareGuard.parseMacOsIfconfigNics(darwinIfconfigSample);
            Assertions.assertThat(macNics.size()).isEqualTo(1);
            Assertions.assertThat(macNics.get(0).interfaceName()).isEqualTo("en0");
            Assertions.assertThat(macNics.get(0).normalizedMac()).isEqualTo(HOST_MAC);

            // Redacted diagnostics must NOT contain raw MAC or raw machine-id
            String hostLockHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
            BuildLockConfig hwCfg = new BuildLockConfig(
                    SALT_HEX, hostLockHash, phoneMacHash, "cc".repeat(32), "dd".repeat(32),
                    OAUTH_CLIENT_ID, "ee".repeat(32), "/tmp/unused.p12", "pass".toCharArray(), true, false);
            Path fakeHome = tempDir.resolve("fake-home");
            Files.createDirectories(fakeHome);
            String prevHome = System.getProperty("user.home");
            try {
                System.setProperty("user.home", fakeHome.toString());
                HostHardwareGuard guard = new HostHardwareGuard(hwCfg, new HostHardwareGuard.HardwareProbe() {
                    @Override public String osName() { return "Linux"; }
                    @Override public List<HostHardwareGuard.NicEntry> readPhysicalNics() {
                        return List.of(new HostHardwareGuard.NicEntry("enp3s0", HOST_MAC));
                    }
                    @Override public String readMachineId() { return HOST_MACHINE_ID; }
                    @Override public String readProductName() { return HOST_PRODUCT_NAME; }
                    @Override public String readBoardName() { return "board-generic-01"; }
                });
                HostHardwareGuard.FingerprintReport report = guard.verifyStrictOrAbort();
                String diag = report.formatDiagnostics(SALT_HEX);
                Assertions.assertThat(diag.contains(HOST_MAC)).as("%s", "--probe diagnostics must redact raw hardware MAC").isFalse();
                Assertions.assertThat(diag.contains(HOST_MACHINE_ID)).as("%s", "--probe diagnostics must redact raw machine-id").isFalse();
                Assertions.assertThat(diag.contains("enp3s0")).isTrue();

                Path dockSeal = fakeHome.resolve(".config").resolve("chaos-terminal").resolve("host-dock-seal.hmac");
                Assertions.assertThat(Files.exists(dockSeal, LinkOption.NOFOLLOW_LINKS)).isTrue();
                if (dockSeal.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dockSeal, LinkOption.NOFOLLOW_LINKS);
                    Assertions.assertThat(perms).isEqualTo(PosixFilePermissions.fromString("rw-------"));
                }
            } finally {
                if (prevHome != null) {
                    System.setProperty("user.home", prevHome);
                }
            }
        } finally {
            deleteRecursively(tempDir);
        }
    }

    @Test(groups = "posix-pty")
    public void configPrecedenceExtractedBridgesRetrospectiveStoreAndDoctorCliTest() throws Exception {
        // RETRO-CARBON-12: External 0600 config & daemon.properties precedence, extracted 0500 Python bridges,
        // 0600 rolling ServerRetrospectiveStore with PII redaction, zero-argv cloudflared command, --version & --doctor.
        Path tempDir = Files.createTempDirectory("chaosterm-carbon-cli");
        try {
            // 1. BuildLockConfig rejects 0644 world-readable external config and accepts 0600 external config
            Path insecureProps = tempDir.resolve("insecure-lock.properties");
            String sealedHostHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX,
                    HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME,
                    250_000);

            writeSampleLockProperties(insecureProps, tempDir.resolve("missing.p12"), sealedHostHash);
            Files.setPosixFilePermissions(insecureProps, PosixFilePermissions.fromString("rw-r--r--"));
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> BuildLockConfig.loadWithPrecedence(insecureProps, Map.of())).actual();

            char[] ksPass = "doctor-test-pass".toCharArray();
            Path serverKsPath = tempDir.resolve("sealed-server.p12");
            generatePkcs12(serverKsPath, "server", "CN=workstation.local", ksPass);
            Files.setPosixFilePermissions(serverKsPath, PosixFilePermissions.fromString("rw-------"));

            Path secureProps = tempDir.resolve("chaosterm-lock.properties");
            writeSampleLockProperties(secureProps, serverKsPath, sealedHostHash);
            Files.setPosixFilePermissions(secureProps, PosixFilePermissions.fromString("rw-------"));

            BuildLockConfig loadedCfg = BuildLockConfig.loadWithPrecedence(null, Map.of("CHAOSTERM_CONFIG", secureProps.toString()));
            Assertions.assertThat(loadedCfg.pbkdf2Iterations()).isEqualTo(250_000);
            Assertions.assertThat(loadedCfg.hostNicInterface()).isEqualTo("enp4s0");
            Assertions.assertThat(loadedCfg.serverKeystorePath()).isEqualTo(Optional.of(serverKsPath.toAbsolutePath().normalize()));

            // 2. RuntimeDaemonConfig precedence: defaults < 0600 daemon.properties < CHAOSTERM_* env < CLI flags
            Path daemonProps = tempDir.resolve("daemon.properties");
            Files.writeString(
                    daemonProps,
                    "port=9550\nmaxSessions=16\nbeaconEnabled=true\nscrollbackBytes=1048576\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(daemonProps, PosixFilePermissions.fromString("rw-------"));

            Map<String, String> env = new HashMap<>();
            env.put("CHAOSTERM_MAX_SESSIONS", "48");
            env.put("CHAOSTERM_BEACON_ENABLED", "false");
            RuntimeDaemonConfig.Builder rtBuilder = RuntimeDaemonConfig.builderWithFileAndEnv(daemonProps, env);
            ChaosDaemonMain.CliOptions cliOpts = ChaosDaemonMain.parseArgs(new String[]{
                    "--port", "9660", "--max-sessions", "999" // 999 clamps to MAX_MAX_SESSIONS = 128
            });
            cliOpts.runtimeOverrides().applyTo(rtBuilder);
            RuntimeDaemonConfig merged = rtBuilder.build();
            Assertions.assertThat(merged.port()).as("%s", "CLI flag must override daemon.properties").isEqualTo(9660);
            Assertions.assertThat(merged.beaconEnabled()).as("%s", "CHAOSTERM_* env must override daemon.properties").isFalse();
            Assertions.assertThat(merged.maxSessions()).as("%s", "Clamped CLI override must win").isEqualTo(RuntimeDaemonConfig.MAX_MAX_SESSIONS);
            Assertions.assertThat(merged.scrollbackBytes()).as("%s", "daemon.properties must override default").isEqualTo(1_048_576);

            // 3. Extracted 0500 SHA-256 verified Python PTY bridges
            try (PtySessionManager mgr = new PtySessionManager(
                    new RuntimeDaemonConfig.Builder(Map.of()).stateDir(tempDir.resolve("rt-state")).tmuxDiscovery(false).tmuxSocket(newIsolatedTestTmuxSocket()).build())) {
                Path posixBridge = mgr.materializedPosixBridgePath();
                Path tmuxBridge = mgr.materializedTmuxBridgePath();
                Assertions.assertThat(Files.isRegularFile(posixBridge, LinkOption.NOFOLLOW_LINKS)).isTrue();
                Assertions.assertThat(Files.isRegularFile(tmuxBridge, LinkOption.NOFOLLOW_LINKS)).isTrue();
                Assertions.assertThat(Files.getPosixFilePermissions(posixBridge, LinkOption.NOFOLLOW_LINKS)).isEqualTo(PosixFilePermissions.fromString("r-x------"));
                Assertions.assertThat(PtySessionManager.posixBridgeResourceSha256().length()).isEqualTo(64);
                Assertions.assertThat(PtySessionManager.tmuxBridgeResourceSha256().length()).isEqualTo(64);
                Assertions.assertThat(PtySessionManager.parseUidFromProcSelfStatus("Name:\tjava\nUid:\t1000\t1000\t1000\t1000\n")).isEqualTo("1000");
            }

            // 4. ServerRetrospectiveStore: 0600 permissions, PII redaction, and 1-file rolling rotation
            Path retroDir = tempDir.resolve("retro");
            ServerRetrospectiveStore store = new ServerRetrospectiveStore(retroDir, 600L, 8);
            String fakeJwt = String.join(".", "eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlMTIzNDU2");
            for (int i = 0; i < 10; i++) {
                store.recordSecurity(
                        "AUTH",
                        "TEST_ROTATE_" + i,
                        "Blocked user@example.org mac aa:bb:cc:11:22:33 path /home/alice/secret jwt " + fakeJwt);
            }
            Assertions.assertThat(Files.exists(store.activeLogPath(), LinkOption.NOFOLLOW_LINKS)).isTrue();
            Assertions.assertThat(Files.exists(store.rotatedLogPath(), LinkOption.NOFOLLOW_LINKS)).isTrue();
            Assertions.assertThat(Files.getPosixFilePermissions(store.activeLogPath(), LinkOption.NOFOLLOW_LINKS)).isEqualTo(PosixFilePermissions.fromString("rw-------"));
            String ndjsonSample = Files.readString(store.activeLogPath(), StandardCharsets.UTF_8);
            Assertions.assertThat(ndjsonSample.contains("user@example.org")).isFalse();
            Assertions.assertThat(ndjsonSample.contains("aa:bb:cc:11:22:33")).isFalse();
            Assertions.assertThat(ndjsonSample.contains("/home/alice")).isFalse();
            Assertions.assertThat(ndjsonSample.contains("eyJhbGciOiJSUzI1NiJ9")).isFalse();

            // 5. Zero-argv cloudflared command (token passed strictly via TUNNEL_TOKEN env, never in argv!)
            List<String> cfCmd = ChaosDaemonMain.buildCloudflaredCommand(9444, 45123, true);
            Assertions.assertThat(cfCmd.contains("--token")).as("%s", "Cloudflare token flag MUST NOT appear in process argv").isFalse();
            Assertions.assertThat(cfCmd.contains("--metrics")).isTrue();

            // 6. CLI --version banner & --doctor --json --offline exit codes (78 unsealed vs 0 valid test config)
            ByteArrayOutputStream verOut = new ByteArrayOutputStream();
            int verCode = ChaosDaemonMain.executeCli(
                    new String[]{"--version"},
                    Map.of(),
                    new PrintStream(verOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assertions.assertThat(verCode).isEqualTo(ChaosDaemonMain.EX_OK);
            Assertions.assertThat(verOut.toString(StandardCharsets.UTF_8).trim().startsWith("ChaosTerminal server v" + ChaosDaemonMain.VERSION)).as("%s", "Unexpected --version output: " + verOut.toString(StandardCharsets.UTF_8)).isTrue();

            // Unsealed template config -> exit 78 (EX_CONFIG)
            Path unsealedProps = tempDir.resolve("unsealed-lock.properties");
            Files.writeString(
                    unsealedProps,
                    "LOCKED_PRODUCTION_BUILD=true\n"
                            + "INSTALLATION_SALT_HEX=" + SALT_HEX + "\n"
                            + "CHAOS_HARDWARE_LOCK_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_PHONE_MAC_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_PHONE_DEVICE_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_OIDC_IDENTITY_HASH=" + "00".repeat(32) + "\n"
                            + "OIDC_CLIENT_ID=unsealed-build.apps.example.invalid\n"
                            + "CLIENT_SPKI_SHA256_HEX=" + "00".repeat(32) + "\n"
                            + "SERVER_KEYSTORE_PASSWORD=unsealed\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(unsealedProps, PosixFilePermissions.fromString("rw-------"));

            ByteArrayOutputStream docUnsealedOut = new ByteArrayOutputStream();
            int docUnsealedExit = ChaosDaemonMain.executeCli(
                    new String[]{"--config", unsealedProps.toString(), "--doctor", "--json", "--offline", "--port", "0"},
                    // Note: --port must be 1..65535; pick an unused high port
                    Map.of(),
                    new PrintStream(docUnsealedOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            // Verify invalid port 0 returned EX_USAGE, then run with valid unused port 59443
            Assertions.assertThat(docUnsealedExit).isEqualTo(ChaosDaemonMain.EX_USAGE);

            docUnsealedOut.reset();
            int docUnsealedValidPortExit = ChaosDaemonMain.executeCli(
                    new String[]{"--config", unsealedProps.toString(), "--doctor", "--json", "--offline", "--port", "59443"},
                    Map.of(),
                    new PrintStream(docUnsealedOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assertions.assertThat(docUnsealedValidPortExit).isEqualTo(ChaosDaemonMain.EX_CONFIG);
            Map<String, Object> unsealedJson = StrictJson.parseObject(
                    docUnsealedOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assertions.assertThat(StrictJson.optBool(unsealedJson, "healthy")).isEqualTo(Boolean.FALSE);
            Assertions.assertThat(StrictJson.optIntOrDefault(unsealedJson, "exitCode", -1)).isEqualTo(ChaosDaemonMain.EX_CONFIG);

            // Sealed config with valid 0600 PKCS#12 leaf cert -> exit 0 (EX_OK, 7/7 gates green)
            HostHardwareGuard.HardwareProbe doctorProbe = new HostHardwareGuard.HardwareProbe() {
                @Override public String osName() { return "Linux"; }
                @Override public List<HostHardwareGuard.NicEntry> readPhysicalNics() {
                    return List.of(new HostHardwareGuard.NicEntry("enp4s0", HOST_MAC));
                }
                @Override public String readMachineId() { return HOST_MACHINE_ID; }
                @Override public String readProductName() { return HOST_PRODUCT_NAME; }
                @Override public String readBoardName() { return "board-generic-01"; }
            };
            String prevHome = System.getProperty("user.home");
            ByteArrayOutputStream docOkOut = new ByteArrayOutputStream();
            int docOkExit;
            try {
                System.setProperty("user.home", tempDir.resolve("doc-home").toString());
                docOkExit = ChaosDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks").toString(),
                                "--doctor", "--json", "--offline", "--port", "59444"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(docOkOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            } finally {
                if (prevHome != null) {
                    System.setProperty("user.home", prevHome);
                }
            }
            Assertions.assertThat(docOkExit).as("%s", "Expected doctor EX_OK on valid test config, got JSON: " + docOkOut.toString(StandardCharsets.UTF_8)).isEqualTo(ChaosDaemonMain.EX_OK);
            Map<String, Object> okJson = StrictJson.parseObject(
                    docOkOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assertions.assertThat(StrictJson.optBool(okJson, "healthy")).isEqualTo(Boolean.TRUE);
            Assertions.assertThat(StrictJson.reqString(okJson, "version")).isEqualTo(ChaosDaemonMain.VERSION);
            String okGuiMode = StrictJson.reqString(okJson, "desktopGuiMode");
            Assertions.assertThat(Set.of(
                            DesktopTerminalLauncher.MODE_LINUX_X11_WAYLAND,
                            DesktopTerminalLauncher.MODE_WINDOWS_WT,
                            DesktopTerminalLauncher.MODE_WINDOWS_CONHOST,
                            DesktopTerminalLauncher.MODE_MACOS_OSASCRIPT,
                            DesktopTerminalLauncher.MODE_HEADLESS_ONLY).contains(okGuiMode)).as("%s", "Unexpected --doctor --json desktopGuiMode: " + okGuiMode).isTrue();
            Assertions.assertThat(docOkOut.toString(StandardCharsets.UTF_8).contains("desktopGui=" + okGuiMode)).as("%s", "pty_and_tmux gate detail must report desktopGui=" + okGuiMode).isTrue();

            // 7. RETRO-CARBON-17: CHAOS_DESKTOP_TERMINAL / desktop.terminal precedence & headless --doctor probe
            Assertions.assertThat(RuntimeDaemonConfig.defaults().desktopTerminal()).isEqualTo("");
            Assertions.assertThat(RuntimeDaemonConfig.defaults().desktopTerminalOverride()).isEqualTo("");
            RuntimeDaemonConfig legacy23 = new RuntimeDaemonConfig(
                    9443, "0.0.0.0", false, false, false, 9444, "",
                    true, "https://relay.example.com", 90, 32, 2_097_152, 262_144,
                    900, 24, 120_000, 8_000L, 25_000L, true, "", 1_200L,
                    tempDir.resolve("legacy-hooks"), tempDir.resolve("legacy-state"));
            Assertions.assertThat(legacy23.desktopTerminal()).isEqualTo("");

            Path dtProps = tempDir.resolve("desktop-daemon.properties");
            Files.writeString(dtProps, "desktop.terminal=conhost\n", StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(dtProps, PosixFilePermissions.fromString("rw-------"));

            RuntimeDaemonConfig fromPropOnly =
                    RuntimeDaemonConfig.builderWithFileAndEnv(dtProps, Map.of()).build();
            Assertions.assertThat(fromPropOnly.desktopTerminal()).isEqualTo("conhost");
            Assertions.assertThat(fromPropOnly.desktopTerminalOverride()).isEqualTo("conhost");

            RuntimeDaemonConfig fromHostEnv = RuntimeDaemonConfig.builderWithFileAndEnv(
                    dtProps, Map.of("CHAOS_DESKTOP_TERMINAL", "wt")).build();
            Assertions.assertThat(fromHostEnv.desktopTerminal()).isEqualTo("wt");

            RuntimeDaemonConfig.Builder cliOverrideBuilder = RuntimeDaemonConfig.builderWithFileAndEnv(
                    dtProps, Map.of("CHAOS_DESKTOP_TERMINAL", "wt"));
            ChaosDaemonMain.parseArgs(new String[]{"--desktop-terminal", "headless"})
                    .runtimeOverrides()
                    .applyTo(cliOverrideBuilder);
            Assertions.assertThat(cliOverrideBuilder.build().desktopTerminal()).isEqualTo("headless");

            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new RuntimeDaemonConfig.Builder(Map.of()).desktopTerminal("wt; echo unsafe")).actual();
            int badDesktopCliExit = ChaosDaemonMain.executeCli(
                    new String[]{"--desktop-terminal", "wt;bad", "--version"},
                    Map.of(),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assertions.assertThat(badDesktopCliExit).isEqualTo(ChaosDaemonMain.EX_USAGE);

            ByteArrayOutputStream headlessJsonOut = new ByteArrayOutputStream();
            ByteArrayOutputStream headlessHumanOut = new ByteArrayOutputStream();
            String prevHome2 = System.getProperty("user.home");
            try {
                System.setProperty("user.home", tempDir.resolve("doc-home-2").toString());
                int hlJsonExit = ChaosDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state-hl").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks-hl").toString(),
                                "--desktop-terminal", "headless",
                                "--doctor", "--json", "--offline", "--port", "59445"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(headlessJsonOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
                Assertions.assertThat(hlJsonExit).isEqualTo(ChaosDaemonMain.EX_OK);

                int hlTextExit = ChaosDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state-hl2").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks-hl2").toString(),
                                "--desktop-terminal", "headless",
                                "--doctor", "--offline", "--port", "59446"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(headlessHumanOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
                Assertions.assertThat(hlTextExit).isEqualTo(ChaosDaemonMain.EX_OK);
            } finally {
                if (prevHome2 != null) {
                    System.setProperty("user.home", prevHome2);
                }
            }
            Map<String, Object> hlJson = StrictJson.parseObject(
                    headlessJsonOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assertions.assertThat(StrictJson.reqString(hlJson, "desktopGuiMode")).isEqualTo(DesktopTerminalLauncher.MODE_HEADLESS_ONLY);
            Assertions.assertThat(headlessHumanOut.toString(StandardCharsets.UTF_8).contains("desktopGuiMode=headless-only")).isTrue();
            Assertions.assertThat(headlessHumanOut.toString(StandardCharsets.UTF_8).contains("desktopGui=headless-only")).isTrue();
        } finally {
            deleteRecursively(tempDir);
        }
    }

    // =========================================================================
    // Test Fixtures & Pure-Java RFC 6455 TLS 1.3 Client Helpers
    // =========================================================================

    private record MtlsFixture(
            BuildLockConfig config,
            SSLContext serverSsl,
            SSLContext clientSsl,
            String serverSpki,
            String phoneDevHash,
            KeyPair oidcKeyPair,
            OidcTokenVerifier oidcVerifier,
            KernelArpMacGate arpGate) {}

    private static MtlsFixture createMtlsFixture(
            Path tempDir,
            boolean lockedBuild,
            boolean devLoopbackMode) throws Exception {
        char[] ksPass = "carbon-pass".toCharArray();
        Path serverKsPath = tempDir.resolve("srv.p12");
        Path clientKsPath = tempDir.resolve("cli.p12");
        generatePkcs12(serverKsPath, "server", "CN=workstation.local", ksPass);
        generatePkcs12(clientKsPath, "client", "CN=mobile.local", ksPass);

        KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
        KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);

        String serverSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) serverKs.getCertificate("server"));
        String clientSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) clientKs.getCertificate("client"));

        String hostHash = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CLIENT_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, DEVICE_SEAL);
        String oidcHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX,
                hostHash,
                phoneMacHash,
                phoneDevHash,
                oidcHash,
                OAUTH_CLIENT_ID,
                clientSpki,
                serverKsPath.toString(),
                ksPass,
                lockedBuild,
                devLoopbackMode);

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair oidcKp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-carbon-1", (RSAPublicKey) oidcKp.getPublic());
        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                () -> new OidcTokenVerifier.JwksResponse(jwks, Optional.of("max-age=600")),
                Clock.systemUTC());

        Path arpFile = tempDir.resolve("arp_loopback");
        Files.writeString(
                arpFile,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + CLIENT_MAC + "     *        lo\n",
                StandardCharsets.UTF_8);
        KernelArpMacGate arpGate = new KernelArpMacGate(cfg, arpFile, (argv, t) -> Optional.empty(), false, false);

        SSLContext serverSsl = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpki);
        SSLContext clientSsl = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpki);
        return new MtlsFixture(cfg, serverSsl, clientSsl, serverSpki, phoneDevHash, oidcKp, oidcVerifier, arpGate);
    }

    private static TestWsClient connectAuthenticated(
            MtlsFixture fx,
            int port,
            String jwt,
            String nonceHex,
            Map<String, Long> resumeWatermarks) throws Exception {
        TestWsClient client = TestWsClient.connect(fx.clientSsl, port);
        long nowMs = System.currentTimeMillis();
        String helloJson = buildSignedAuthHelloJson(
                "auth-" + nonceHex.substring(0, 6),
                jwt,
                fx.phoneDevHash,
                nowMs,
                nonceHex,
                fx.serverSpki,
                resumeWatermarks);
        client.sendText(helloJson);
        WsEnvelope authOk = client.readNextEnvelope(4_000);
        Assertions.assertThat(authOk.type()).as("%s", "Expected AUTH_OK but got: " + authOk).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
        WsEnvelope initList = client.readNextEnvelope(4_000);
        Assertions.assertThat(initList.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);
        return client;
    }

    private static String buildSignedAuthHelloJson(
            String requestId,
            String idToken,
            String deviceSealHash,
            long timestampMs,
            String nonceHex,
            String serverSpkiHex,
            Map<String, Long> resumeWatermarks) {
        String transcript = "AUTH_HELLO|" + idToken + "||" + deviceSealHash + "|"
                + timestampMs + "|" + nonceHex + "|" + serverSpkiHex;
        String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
        WsEnvelope hello = WsEnvelope.authHelloWithResume(
                requestId,
                idToken,
                null,
                deviceSealHash,
                timestampMs,
                nonceHex,
                hmac,
                resumeWatermarks,
                null);
        return WsEnvelopeCodec.encode(hello);
    }

    private static void parkMsWithInterrupt(long ms) throws InterruptedException {
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
        java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(Math.max(1L, ms)));
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
    }

    private static long awaitScrollbackContains(
            PtySessionManager ptyManager,
            String sessionId,
            String needle,
            long timeoutMs) throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (deadlineNs - System.nanoTime() > 0L) {
            byte[] snap = ptyManager.snapshotScrollback(sessionId);
            String text = new String(snap, StandardCharsets.UTF_8);
            if (text.contains(needle)) {
                return ptyManager.currentOutputWatermark(sessionId);
            }
            parkMsWithInterrupt(25L);
        }
        Assertions.fail("Timed out waiting for scrollback of " + sessionId + " to contain: " + needle);
        return 0L;
    }

    private static void writeSampleLockProperties(Path target, Path serverKsPath, String hostLockHashHex)
            throws IOException {
        Files.writeString(
                target,
                "LOCKED_PRODUCTION_BUILD=true\n"
                        + "INSTALLATION_SALT_HEX=" + SALT_HEX + "\n"
                        + "CHAOS_HARDWARE_LOCK_HASH=" + hostLockHashHex + "\n"
                        + "ALLOWED_PHONE_MAC_HASH=" + "22".repeat(32) + "\n"
                        + "ALLOWED_PHONE_DEVICE_HASH=" + "33".repeat(32) + "\n"
                        + "ALLOWED_OIDC_IDENTITY_HASH=" + "44".repeat(32) + "\n"
                        + "OIDC_CLIENT_ID=" + OAUTH_CLIENT_ID + "\n"
                        + "CLIENT_SPKI_SHA256_HEX=" + "55".repeat(32) + "\n"
                        + "SERVER_KEYSTORE_RESOURCE=/certs/chaos-server-mtls.p12\n"
                        + "SERVER_KEYSTORE_PATH=" + serverKsPath.toAbsolutePath() + "\n"
                        + "SERVER_KEYSTORE_PASSWORD=doctor-test-pass\n"
                        + "PBKDF2_ITERATIONS=250000\n"
                        + "CHAOS_NIC_INTERFACE=enp4s0\n",
                StandardCharsets.UTF_8);
    }

    private static void writeFakeProcProcess(
            Path procRoot,
            int pid,
            int ppid,
            int pgrp,
            int tpgid,
            String state,
            long utime,
            long stime,
            long startTimeTicks,
            String comm,
            List<String> argv,
            Map<Integer, String> taskChildrenByTid) throws IOException {
        Path procDir = procRoot.resolve(Integer.toString(pid));
        Files.createDirectories(procDir);

        // /proc/<pid>/stat has pid (comm) followed by fields f[0]..f[19], where f[19] is field 22 (starttime)
        StringBuilder stat = new StringBuilder();
        stat.append(pid).append(" (").append(comm).append(") ")
                .append(state).append(' ')      // f[0] state
                .append(ppid).append(' ')       // f[1] ppid
                .append(pgrp).append(' ')       // f[2] pgrp
                .append(pgrp).append(' ')       // f[3] session
                .append(0).append(' ')          // f[4] tty_nr
                .append(tpgid).append(' ')      // f[5] tpgid
                .append(0).append(' ')          // f[6] flags
                .append(0).append(' ')          // f[7] minflt
                .append(0).append(' ')          // f[8] cminflt
                .append(0).append(' ')          // f[9] majflt
                .append(0).append(' ')          // f[10] cmajflt
                .append(utime).append(' ')      // f[11] utime
                .append(stime).append(' ')      // f[12] stime
                .append(0).append(' ')          // f[13] cutime
                .append(0).append(' ')          // f[14] cstime
                .append(20).append(' ')         // f[15] priority
                .append(0).append(' ')          // f[16] nice
                .append(Math.max(1, taskChildrenByTid.size())).append(' ') // f[17] num_threads
                .append(0).append(' ')          // f[18] itrealvalue
                .append(startTimeTicks)         // f[19] starttime (field 22)
                .append(" 0 0\n");
        Files.writeString(procDir.resolve("stat"), stat.toString(), StandardCharsets.UTF_8);

        ByteArrayOutputStream cmdOut = new ByteArrayOutputStream();
        for (String arg : argv) {
            cmdOut.write(arg.getBytes(StandardCharsets.UTF_8));
            cmdOut.write(0);
        }
        Files.write(procDir.resolve("cmdline"), cmdOut.toByteArray());

        for (Map.Entry<Integer, String> entry : taskChildrenByTid.entrySet()) {
            Path tidDir = procDir.resolve("task").resolve(Integer.toString(entry.getKey()));
            Files.createDirectories(tidDir);
            Files.writeString(tidDir.resolve("children"), entry.getValue(), StandardCharsets.UTF_8);
        }
    }

    private static WsEnvelope sendSingleFrameAndReadFirstResponse(
            SSLContext clientSslCtx,
            int port,
            String jsonFrame) throws IOException {
        try (TestWsClient client = TestWsClient.connect(clientSslCtx, port)) {
            client.sendText(jsonFrame);
            return client.readNextEnvelope(3_000);
        }
    }

    private static final class TestWsClient implements AutoCloseable {
        private final SSLSocket sock;
        private final InputStream in;
        private final OutputStream out;

        private TestWsClient(SSLSocket sock, InputStream in, OutputStream out) {
            this.sock = sock;
            this.in = in;
            this.out = out;
        }

        static TestWsClient connect(SSLContext clientSslCtx, int port) throws IOException {
            SSLSocket sock = (SSLSocket) clientSslCtx.getSocketFactory().createSocket("127.0.0.1", port);
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setSoTimeout(4_000);
            sock.startHandshake();

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            String upgrade = "GET / HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(upgrade.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) throw new EOFException("EOF during WebSocket HTTP upgrade");
                hdr.write(b);
                if ((state == 0 || state == 2) && b == '\r') state++;
                else if ((state == 1 || state == 3) && b == '\n') state++;
                else state = (b == '\r') ? 1 : 0;
            }
            String respHdr = hdr.toString(StandardCharsets.US_ASCII);
            Assertions.assertThat(respHdr.startsWith("HTTP/1.1 101")).as("%s", "Expected HTTP 101 upgrade, got: " + respHdr).isTrue();
            return new TestWsClient(sock, in, out);
        }

        void sendText(String utf8) throws IOException {
            byte[] payload = utf8.getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
            out.write(0x81);
            if (payload.length <= 125) {
                out.write(0x80 | payload.length);
            } else if (payload.length <= 65_535) {
                out.write(0x80 | 126);
                out.write((payload.length >>> 8) & 0xFF);
                out.write(payload.length & 0xFF);
            } else {
                out.write(0x80 | 127);
                long len = payload.length;
                for (int shift = 56; shift >= 0; shift -= 8) {
                    out.write((int) ((len >>> shift) & 0xFF));
                }
            }
            out.write(mask);
            byte[] masked = new byte[payload.length];
            for (int i = 0; i < payload.length; i++) {
                masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
        }

        WsEnvelope readNextEnvelope(int timeoutMs) throws IOException {
            sock.setSoTimeout(timeoutMs);
            while (true) {
                RawFrame f = readRawFrame();
                if (f.opcode == 0x1) {
                    return WsEnvelopeCodec.decode(new String(f.payload, StandardCharsets.UTF_8));
                }
                if (f.opcode == 0x8) {
                    throw new EOFException("WebSocket closed by server");
                }
                // Ignore WS control PING/PONG while waiting for text envelope
            }
        }

        boolean awaitRawPingOpcode(long timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                sock.setSoTimeout(rem);
                RawFrame f = readRawFrame();
                if (f.opcode == 0x9) {
                    return true;
                }
            }
            return false;
        }

        WsEnvelope readUntilType(String expectedType, int timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                if (expectedType.equals(env.type())) {
                    return env;
                }
            }
            throw new EOFException("Timed out waiting for frame type " + expectedType);
        }

        List<WsEnvelope> readFramesUntilReplayComplete(String sessionId, long timeoutMs) throws IOException {
            List<WsEnvelope> collected = new ArrayList<>();
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                collected.add(env);
                if ((WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(env.type())
                        || (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type())
                                && Boolean.TRUE.equals(env.replayComplete())))
                        && sessionId.equals(env.sessionId())) {
                    return collected;
                }
            }
            throw new EOFException("Timed out waiting for SESSION_REPLAY_COMPLETE for " + sessionId);
        }

        WsEnvelope readUntilSessionTitle(String sessionId, String expectedTitle, long timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type()) && env.sessions() != null) {
                    for (SessionSummary s : env.sessions()) {
                        if (sessionId.equals(s.sessionId()) && expectedTitle.equals(s.title())) {
                            return env;
                        }
                    }
                }
            }
            throw new EOFException("Timed out waiting for SESSION_LIST with renamed title " + expectedTitle);
        }

        private RawFrame readRawFrame() throws IOException {
            int b0 = in.read();
            int b1 = in.read();
            if (b0 < 0 || b1 < 0) {
                throw new EOFException("EOF reading WebSocket frame header");
            }
            int opcode = b0 & 0x0F;
            long len = b1 & 0x7F;
            if (len == 126) {
                len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
            } else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; i++) {
                    len = (len << 8) | (in.read() & 0xFF);
                }
            }
            byte[] payload = in.readNBytes((int) len);
            if (payload.length < len) {
                throw new EOFException("Truncated WebSocket frame payload");
            }
            return new RawFrame(opcode, payload);
        }

        @Override
        public void close() {
            try {
                sock.close();
            } catch (IOException ignored) {
            }
        }

        private record RawFrame(int opcode, byte[] payload) {}
    }

    @Test(groups = "posix-pty")
    public void zeroByteEndOffsetPreservedOnWireDuplicateAutoAttachGuardAndRetroRedactionTest() throws Exception {
        // Stage5-A02: Zero-byte session MUST serialize endOffset == 0L (not null) on SESSION_REPLAY_COMPLETE
        // when reconnecting with a stale watermark > 0L, enabling client watermark-regression healing.
        Path tempDir = Files.createTempDirectory("chaosterm-adv-stage5");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            Path stateDir = tempDir.resolve("state");
            ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(stateDir, 64 * 1024L, 32);
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            RuntimeDaemonConfig rtCfg = new RuntimeDaemonConfig.Builder(Map.of())
                    .stateDir(stateDir)
                    .hooksDir(tempDir.resolve("hooks"))
                    .tmuxDiscovery(false).tmuxSocket(newIsolatedTestTmuxSocket())
                    .build();
            ptyManager = new PtySessionManager(rtCfg);
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager,
                    null,
                    rtCfg,
                    retroStore,
                    () -> new MtlsWebSocketServer.ExternalTunnelHealth(true, 100L, "OK"));
            server.start();
            int port = server.boundPort();

            // Spawn a silent zero-byte sleep script so scrollback totalBytesWritten == 0L
            Path silentScript = tempDir.resolve("silent_zero_byte.py");
            Files.writeString(
                    silentScript,
                    "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(silentScript, PosixFilePermissions.fromString("rwx------"));

            SessionSummary silentSummary = ptyManager.startSession(
                    "zero-byte-tab", tempDir.toString(), 80, 24, silentScript.toString());
            String silentSid = silentSummary.sessionId();
            Assertions.assertThat(ptyManager.currentOutputWatermark(silentSid)).isEqualTo(0L);

            // Stage5-A05: subscribeIfAbsentWithTailReplayOutcome must subscribe once and return subscribed=false on duplicate call
            AtomicInteger replayCallbacks = new AtomicInteger(0);
            PtySessionManager.SessionOutputListener probeListener =
                    (sid, chunk, isReplay) -> replayCallbacks.incrementAndGet();
            PtySessionManager.SubscribeReplayOutcome firstSub =
                    ptyManager.subscribeIfAbsentWithTailReplayOutcome(silentSid, 65536, probeListener);
            PtySessionManager.SubscribeReplayOutcome duplicateSub =
                    ptyManager.subscribeIfAbsentWithTailReplayOutcome(silentSid, 65536, probeListener);
            Assertions.assertThat(firstSub.subscribed()).as("%s", "First subscribeIfAbsent must subscribe").isTrue();
            Assertions.assertThat(firstSub.endOffset()).isEqualTo(0L);
            Assertions.assertThat(duplicateSub.subscribed()).as("%s", "Stage5-A05: Duplicate subscribeIfAbsent must be a no-op").isFalse();

            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // Connect carrying a stale watermark (512L) for the 0-byte session
            try (TestWsClient client = connectAuthenticated(
                    fx, port, jwt, "99010002000300040005000600070008", Map.of(silentSid, 512L))) {
                List<WsEnvelope> replayFrames = client.readFramesUntilReplayComplete(silentSid, 3_000L);
                WsEnvelope completeEnv = replayFrames.get(replayFrames.size() - 1);
                Assertions.assertThat(WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(completeEnv.type())
                                || (WsEnvelope.TYPE_SESSION_OUTPUT.equals(completeEnv.type())
                                        && Boolean.TRUE.equals(completeEnv.replayComplete()))).as("%s", "Expected replay-complete envelope, got: " + completeEnv).isTrue();
                Assertions.assertThat(completeEnv.endOffset()).as("%s", "Stage5-A02: Zero-byte session replay-complete marker must preserve endOffset=0L on wire").isNotNull();
                Assertions.assertThat(completeEnv.endOffset().longValue()).isEqualTo(0L);
            }

            // Stage5-A06: ServerRetrospectiveStore redaction parity (Windows paths, URLs, IPv4, short JWT, >=32-hex)
            String winPath = "C:\\Users\\alice\\secrets";
            String shortJwt = String.join(".", "eyJhbGci", "eyJzdWIi", "sig");
            String url = "wss://relay.domain.invalid:9443/ws";
            String ipv4 = "10.24.38.99";
            String hex32 = "0123456789abcdef0123456789abcdef";
            String redacted = ServerRetrospectiveStore.redactSensitiveTokens(
                    "path=" + winPath + " jwt=" + shortJwt + " url=" + url + " ip=" + ipv4 + " h=" + hex32);
            Assertions.assertThat(redacted.contains("alice")).as("%s", "Windows user path must be redacted: " + redacted).isFalse();
            Assertions.assertThat(redacted.contains("eyJhbGci")).as("%s", "Short-segment JWT must be redacted: " + redacted).isFalse();
            Assertions.assertThat(redacted.contains("relay.domain.invalid")).as("%s", "WSS URL must be redacted: " + redacted).isFalse();
            Assertions.assertThat(redacted.contains(ipv4)).as("%s", "IPv4 literal must be redacted: " + redacted).isFalse();
            Assertions.assertThat(redacted.contains(hex32)).as("%s", ">=32-char hex token must be redacted: " + redacted).isFalse();
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    private static KeyStore loadPkcs12(Path path, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static void generatePkcs12(Path target, String alias, String dname, char[] pass) throws Exception {
        Process p = new ProcessBuilder(
                TestBinaryPaths.resolveKeytoolBinaryPath(), "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "7",
                "-ext", "BasicConstraints:critical=ca:false",
                "-dname", dname,
                "-storetype", "PKCS12",
                "-keystore", target.toString(),
                "-storepass", new String(pass),
                "-keypass", new String(pass))
                .redirectErrorStream(true)
                .start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("keytool failed (" + code + "): " + out);
        }
    }

    private static String buildJwks(String kid, RSAPublicKey pub) {
        String n = base64UrlUnsigned(pub.getModulus());
        String e = base64UrlUnsigned(pub.getPublicExponent());
        return "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\""
                + kid + "\",\"n\":\"" + n + "\",\"e\":\"" + e + "\"}]}";
    }

    private static String signRsaJwt(
            PrivateKey priv,
            String kid,
            String aud,
            String azp,
            String sub,
            String email,
            long iatSec,
            long expSec) throws Exception {
        String header = base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}");
        StringBuilder body = new StringBuilder();
        body.append("{\"iss\":\"https://idp.example.invalid\"")
                .append(",\"aud\":\"").append(aud).append('"');
        if (azp != null) {
            body.append(",\"azp\":\"").append(azp).append('"');
        }
        body.append(",\"sub\":\"").append(sub).append('"')
                .append(",\"email\":\"").append(email).append('"')
                .append(",\"email_verified\":true")
                .append(",\"iat\":").append(iatSec)
                .append(",\"exp\":").append(expSec)
                .append('}');
        String payload = base64Url(body.toString());
        String signingInput = header + "." + payload;
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(priv);
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String sigB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
        return signingInput + "." + sigB64;
    }

    private static String base64Url(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String base64UrlUnsigned(BigInteger v) {
        byte[] raw = v.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            raw = Arrays.copyOfRange(raw, 1, raw.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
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

    @Test
    public void testIssue33And24TrackedSessionsStatusDoctorJsonAndIsolatedTmuxSocket() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-issue33-24-");
        String isoSock = newIsolatedTestTmuxSocket();
        try {
            RuntimeDaemonConfig rt = new RuntimeDaemonConfig.Builder(Map.of())
                    .stateDir(tempDir)
                    .hooksDir(tempDir.resolve("hooks"))
                    .tmuxDiscovery(false)
                    .tmuxSocket(isoSock)
                    .build();
            try (PtySessionManager mgr = new PtySessionManager(rt)) {
                Assertions.assertThat(mgr.configuredTmuxSocketName()).isEqualTo(isoSock);
                Assertions.assertThat(mgr.configuredTmuxSocketName().startsWith("chaosterm-test-")).isTrue();
            }

            List<io.shafthq.chaosterm.core.SessionSummary> sampleSessions = List.of(
                    new io.shafthq.chaosterm.core.SessionSummary(
                            "tmux:build", "build", "/work", 120, 36, "tmux", true, 0, "", 1700000000000L, "IDLE", "/bin/bash"));
            String startupBanner = PtySessionManager.formatStartupDiscoverySummary(sampleSessions);
            Assertions.assertThat(startupBanner.contains("count=1")).isTrue();
            Assertions.assertThat(startupBanner.contains("tmux:build (build)")).isTrue();

            ChaosDaemonMain.writeRuntimeStatusFileQuietly(
                    tempDir,
                    1_700_000_000_000L,
                    "127.0.0.1",
                    9443,
                    -1,
                    rt,
                    false,
                    0L,
                    "DISABLED",
                    sampleSessions);
            String statusJson = Files.readString(tempDir.resolve("runtime-status.json"), StandardCharsets.UTF_8);
            Map<String, Object> parsedStatus = io.shafthq.chaosterm.core.StrictJson.parseObject(statusJson);
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.optIntOrDefault(parsedStatus, "trackedSessionsCount", -1)).isEqualTo(1);
            List<?> trackedArr = io.shafthq.chaosterm.core.StrictJson.optList(parsedStatus, "trackedSessions");
            Assertions.assertThat(trackedArr.size()).isEqualTo(1);
            @SuppressWarnings("unchecked")
            Map<String, Object> firstEntry = (Map<String, Object>) trackedArr.get(0);
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.reqString(firstEntry, "sessionId")).isEqualTo("tmux:build");
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.reqString(firstEntry, "backend")).isEqualTo("tmux");
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.optIntOrDefault(firstEntry, "cols", 0)).isEqualTo(120);
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.optIntOrDefault(firstEntry, "rows", 0)).isEqualTo(36);

            ByteArrayOutputStream docOut = new ByteArrayOutputStream();
            ByteArrayOutputStream docErr = new ByteArrayOutputStream();
            ChaosDaemonMain.executeCli(
                    new String[]{"--doctor", "--json", "--offline", "--state-dir", tempDir.toString()},
                    Map.of(),
                    new PrintStream(docOut, true, StandardCharsets.UTF_8),
                    new PrintStream(docErr, true, StandardCharsets.UTF_8));
            Map<String, Object> parsedDoc =
                    io.shafthq.chaosterm.core.StrictJson.parseObject(docOut.toString(StandardCharsets.UTF_8));
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.reqString(parsedDoc, "version")).isEqualTo(ChaosDaemonMain.VERSION);
            Assertions.assertThat(parsedDoc.containsKey("trackedSessionsCount")).isTrue();
            Assertions.assertThat(io.shafthq.chaosterm.core.StrictJson.optList(parsedDoc, "trackedSessions")).isNotNull();
        } finally {
            Files.walk(tempDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    @Test
    public void round1RedactionMacCacheAndTrustedPythonHardening() throws Exception {
        String prefix = "x".repeat(500) + " ";
        String jwt = String.join(".", "eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJvd25lciJ9", "sigpart9876543210");
        String redactedJwt = ServerRetrospectiveStore.redactSensitiveTokens(prefix + jwt);
        Assertions.assertThat(redactedJwt.contains("eyJhbGciOi")).as("%s", "JWT crossing char 512 must be redacted: " + redactedJwt).isFalse();
        Assertions.assertThat(redactedJwt.length() <= 512).isTrue();

        String longHex = "ab".repeat(24);
        String redactedHex = ServerRetrospectiveStore.redactSensitiveTokens(prefix + longHex);
        Assertions.assertThat(redactedHex.contains("abababab")).as("%s", "Long hex crossing char 512 must be redacted: " + redactedHex).isFalse();

        // Unified SensitiveTokenRedactor parity: Bearer, secret-kv, IPv6, escaped Windows path, preserve timestamps
        String r3Raw = "Authorization: Bearer tok_srv_123 TUNNEL_TOKEN=cf_srv_456 client_secret=\"cs_srv\" "
                + "refresh_token=rt_srv id_token=id_srv CHAOSTERM_P12_PASSWORD=pw_srv "
                + "v6=fe80::1ff:fe23:4567:890a%eth0 win=\"C:\\\\Users\\\\eve\\\\k\" ts=12:34:56";
        String r3Redacted = ServerRetrospectiveStore.redactSensitiveTokens(r3Raw);
        for (String leak : new String[]{"tok_srv_123", "cf_srv_456", "cs_srv", "rt_srv", "id_srv", "pw_srv", "fe80::", "eve"}) {
            Assertions.assertThat(r3Redacted.contains(leak)).as("%s", "Server redaction leaked " + leak + ": " + r3Redacted).isFalse();
        }
        Assertions.assertThat(r3Redacted.contains("ts=12:34:56")).as("%s", "Timestamp must not be redacted: " + r3Redacted).isTrue();

        // Regression for secret spanning 8192-char pre-redaction cap after earlier URL replacement shrinks length
        String crossing8192 = "https://" + "a".repeat(8155) + " 0123456789abcdef0123456789abcdef";
        String redacted8192 = ServerRetrospectiveStore.redactSensitiveTokens(crossing8192);
        Assertions.assertThat(redacted8192.contains("0123456789abcdef")).as("%s", "Long hex crossing 8192-char cap must not leak partial secret: " + redacted8192).isFalse();
        Assertions.assertThat(redacted8192.contains("<truncated>")).isTrue();
        Assertions.assertThat(redacted8192.length() <= 512).isTrue();

        for (String redosProbe : new String[]{
            "a".repeat(8192),
            "a".repeat(8191) + "@",
            "a@" + "a.".repeat(4000) + "1"
        }) {
            long startNs = System.nanoTime();
            String redactedProbe = ServerRetrospectiveStore.redactSensitiveTokens(redosProbe);
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            Assertions.assertThat(elapsedMs < 500L).as("%s", "Redaction took too long: " + elapsedMs + " ms").isTrue();
            Assertions.assertThat(redactedProbe.length() <= 512).isTrue();
        }

        String trustedPy = HostSudoSupport.resolveTrustedPython3BinaryPath();
        if (trustedPy != null && !trustedPy.isEmpty()) {
            Assertions.assertThat(PtySessionManager.resolvePython3BinaryPath()).isEqualTo(trustedPy);
        }

        String macHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CLIENT_MAC);
        BuildLockConfig macCfg = new BuildLockConfig(
                SALT_HEX,
                "11".repeat(32),
                macHash,
                "33".repeat(32),
                "44".repeat(32),
                OAUTH_CLIENT_ID,
                "55".repeat(32),
                "/tmp/unused.p12",
                "unused".toCharArray(),
                true,
                false);
        Path tempDir = Files.createTempDirectory("chaosterm-r1-mac-cache-");
        try {
            Path arpFile = tempDir.resolve("arp");
            StringBuilder arp = new StringBuilder(
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "192.168.10.10    0x1         0x2         " + CLIENT_MAC + "     *        eth0\n");
            for (int i = 1; i <= 70; i++) {
                String spoofMac = String.format(java.util.Locale.ROOT, "02:00:aa:bb:00:%02x", i);
                arp.append("192.168.10.").append(100 + i)
                        .append("   0x1         0x2         ").append(spoofMac).append("     *        eth0\n");
            }
            Files.writeString(arpFile, arp.toString(), StandardCharsets.UTF_8);
            KernelArpMacGate gate = new KernelArpMacGate(macCfg, arpFile, (argv, t) -> Optional.empty(), false, true);
            Assertions.assertThat(gate.evaluate(java.net.InetAddress.getByName("192.168.10.10"))
                    instanceof KernelArpMacGate.GateDecision.Allowed).isTrue();
            Assertions.assertThat(gate.isVerifiedMacCachedForTest(CLIENT_MAC)).isTrue();
            for (int i = 1; i <= 70; i++) {
                Assertions.assertThat(gate.evaluate(java.net.InetAddress.getByName("192.168.10." + (100 + i)))
                        instanceof KernelArpMacGate.GateDecision.Rejected).isTrue();
            }
            Assertions.assertThat(gate.isVerifiedMacCachedForTest(CLIENT_MAC)).as("%s", "Spoofed MAC flood must not evict owner MAC from verified cache").isTrue();
        } finally {
            Files.deleteIfExists(tempDir.resolve("arp"));
            Files.deleteIfExists(tempDir);
        }
    }

    @Test
    public void round1MtlsRejectsUnboundDeviceSealAndNullSessionIdKeepsSocketAlive() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-r1-ws-");
        MtlsFixture fx = createMtlsFixture(tempDir, true, false);
        PtySessionManager pty = new PtySessionManager(false, newIsolatedTestTmuxSocket());
        MtlsWebSocketServer srv = new MtlsWebSocketServer(
                fx.config,
                fx.serverSsl,
                0,
                InetAddress.getByName("127.0.0.1"),
                fx.arpGate,
                fx.oidcVerifier,
                pty);
        try {
            srv.start();
            int port = srv.boundPort();
            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 600);

            // Locked build MUST reject plaintext deviceSeal fallback lacking clientDeviceSealHash / clientAndroidIdHash
            try (TestWsClient c = TestWsClient.connect(fx.clientSsl, port)) {
                long nowMs = System.currentTimeMillis();
                String nonce = "aa11bb22cc33dd44ee55ff6677889900";
                String transcript = "AUTH_HELLO|" + jwt + "|||" + nowMs + "|" + nonce + "|" + fx.serverSpki;
                String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
                WsEnvelope unboundHello = WsEnvelope.builder(WsEnvelope.TYPE_AUTH_HELLO)
                        .requestId("auth-unbound")
                        .idToken(jwt)
                        .deviceSeal(DEVICE_SEAL)
                        .timestampMs(nowMs)
                        .nonceHex(nonce)
                        .transcriptHmacHex(hmac)
                        .build();
                c.sendText(WsEnvelopeCodec.encode(unboundHello));
                WsEnvelope resp = c.readNextEnvelope(4_000);
                Assertions.assertThat(resp.type()).isEqualTo(WsEnvelope.TYPE_AUTH_ERROR);
                Assertions.assertThat(resp.code()).isEqualTo("DEVICE_LOCK_REJECTED");
            }

            // Null/blank sessionId on input/resize/signal/stop MUST return BAD_REQUEST and keep connection alive
            try (TestWsClient c = connectAuthenticated(fx, port, jwt, "bb11cc22dd33ee44ff55667788990011", null)) {
                String[] payloads = new String[]{
                    "{\"type\":\"SESSION_INPUT\",\"requestId\":\"r-in\",\"dataB64\":\"YQ==\"}",
                    "{\"type\":\"SESSION_RESIZE\",\"requestId\":\"r-rz\",\"cols\":80,\"rows\":24}",
                    "{\"type\":\"SESSION_SIGNAL\",\"requestId\":\"r-sg\",\"signal\":\"INT\"}",
                    "{\"type\":\"SESSION_STOP\",\"requestId\":\"r-st\",\"sessionId\":\"   \"}"
                };
                String[] expectedIds = new String[]{"r-in", "r-rz", "r-sg", "r-st"};
                for (int i = 0; i < payloads.length; i++) {
                    c.sendText(payloads[i]);
                    WsEnvelope err = c.readNextEnvelope(4_000);
                    Assertions.assertThat(err.type()).as("%s", "payload=" + payloads[i]).isEqualTo(WsEnvelope.TYPE_ERROR);
                    Assertions.assertThat(err.code()).as("%s", "payload=" + payloads[i]).isEqualTo("BAD_REQUEST");
                    Assertions.assertThat(err.requestId()).isEqualTo(expectedIds[i]);
                }
                c.sendText(WsEnvelopeCodec.encode(WsEnvelope.ping("ping-alive")));
                WsEnvelope pong = c.readNextEnvelope(4_000);
                Assertions.assertThat(pong.type()).isEqualTo(WsEnvelope.TYPE_PONG);
                Assertions.assertThat(pong.requestId()).isEqualTo("ping-alive");
            }
        } finally {
            srv.close();
            pty.close();
            Files.walk(tempDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    @Test
    public void replayCompleteMarkerSurvivesEvictionFallbackAndClientInjectionIgnored() throws Exception {
        // 1. Unit test fallback eviction preserves 0-byte replayComplete markers.
        java.util.ArrayDeque<MtlsWebSocketServer.PendingOutputChunk> q = new java.util.ArrayDeque<>();
        MtlsWebSocketServer.PendingOutputChunk marker =
                new MtlsWebSocketServer.PendingOutputChunk("s1", new byte[0], true, false, true, 10L, 10L);
        MtlsWebSocketServer.PendingOutputChunk data1 =
                new MtlsWebSocketServer.PendingOutputChunk("s1", new byte[]{1, 2, 3}, false, false, false, 10L, 13L);
        MtlsWebSocketServer.PendingOutputChunk data2 =
                new MtlsWebSocketServer.PendingOutputChunk("s2", new byte[]{4, 5}, false, false, false, 0L, 2L);
        q.addLast(marker);
        q.addLast(data1);
        q.addLast(data2);

        MtlsWebSocketServer.PendingOutputChunk evicted1 = MtlsWebSocketServer.pollOldestEvictable(q);
        Assertions.assertThat(evicted1).isSameAs(data1);
        Assertions.assertThat(q.contains(marker)).as("%s", "replayComplete marker must survive fallback eviction").isTrue();
        MtlsWebSocketServer.PendingOutputChunk evicted2 = MtlsWebSocketServer.pollOldestEvictable(q);
        Assertions.assertThat(evicted2).isSameAs(data2);
        Assertions.assertThat(MtlsWebSocketServer.pollOldestEvictable(q)).as("%s", "Only replayComplete marker left; must not evict").isNull();
        Assertions.assertThat(q.size()).isEqualTo(1);
        Assertions.assertThat(q.peekFirst()).isSameAs(marker);

        // 2. Client-sent frame carrying replayComplete:true must not echo fake replayComplete back.
        Path tempDir = Files.createTempDirectory("chaosterm-replay-inject-");
        MtlsFixture fx = createMtlsFixture(tempDir, true, false);
        PtySessionManager pty = new PtySessionManager(false, newIsolatedTestTmuxSocket());
        MtlsWebSocketServer srv = new MtlsWebSocketServer(
                fx.config,
                fx.serverSsl,
                0,
                InetAddress.getByName("127.0.0.1"),
                fx.arpGate,
                fx.oidcVerifier,
                pty);
        srv.start();
        try {
            int port = srv.boundPort();
            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 600);
            try (TestWsClient c = connectAuthenticated(fx, port, jwt, "cc11dd22ee33ff440011223344556677", null)) {
                c.sendText("{\"type\":\"PING\",\"requestId\":\"p-rc\",\"replayComplete\":true}");
                WsEnvelope resp = c.readNextEnvelope(4_000);
                Assertions.assertThat(resp.type()).isEqualTo(WsEnvelope.TYPE_PONG);
                Assertions.assertThat(resp.requestId()).isEqualTo("p-rc");
                Assertions.assertThat(resp.replayComplete()).isNotEqualTo(Boolean.TRUE);
            }
        } finally {
            srv.close();
            pty.close();
            Files.walk(tempDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }
}
