package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import io.shafthq.chaosterm.server.fleet.AndroidFleetHostBridge;
import io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * End-to-end tests for WS1 + WS2 Android fleet hosts discovery, live CTFM push fan-out,
 * zero-PII wire redaction, and fail-closed remote session routing.
 */
public final class FleetAndroidHostsE2ETest {

    private static final String SALT_HEX = "ca22b3d518b72079bc59b7bda5c7724c9120ffce2fc1e225b7a77d2a903679c1";
    private static final String HOST_PREIMAGE = "a8:5e:45:aa:bb:cc|0123456789abcdef0123456789abcdef|workstation-main";
    private static final String PHONE_MAC = "24:fc:e5:11:22:33";
    private static final String PHONE_SEAL = "A1B2-C3D4-E5F6-0718";
    private static final String OIDC_SUB = "100000000000000000001";
    private static final String OIDC_EMAIL = "owner@example.com";
    private static final String OAUTH_CLIENT_ID = "987654321-client.apps.example.invalid";
    private static final String TEST_ISSUER = "https://127.0.0.1";

    @Test
    public void verifyFleetHostsDiscoveryPushFanoutAndAdbSessionLifecycle() throws Exception {
        TestHarness h = createHarness(false);
        String rawUsbSerial = "LOCAL-USB-SYNTH-9988";
        String expectedAdbPeerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawUsbSerial);
        AtomicReference<List<String>> capturedAdbArgv = new AtomicReference<>();
        AtomicReference<String> capturedAdbTitle = new AtomicReference<>();

        AndroidFleetHostBridge bridge = new AndroidFleetHostBridge(
                () -> List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                        rawUsbSerial, "Mobile Lab USB", true, true)),
                req -> {
                    capturedAdbArgv.set(req.commandArgv());
                    capturedAdbTitle.set(req.title());
                    return new FakeRemoteSessionHandle(req, "adb-echo:");
                },
                null);

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-e2e"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.setAndroidFleetHostBridge(bridge);
            server.start();

            String livePeerId1 = "dev-mobile1-" + h.clientSpkiHex.substring(0, 12);
            FleetMeshPeerHandoffFrame handoff1 = new FleetMeshPeerHandoffFrame(
                    livePeerId1,
                    "mobile-primary",
                    h.clientSpkiHex,
                    FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                    60,
                    1L);
            server.ingestFleetMeshPeerHandoff(handoff1.encode(), h.clientSpkiHex);

            try (SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                InputStream in = sock.getInputStream();
                OutputStream out = sock.getOutputStream();
                performUpgradeAndAuth(h, in, out);

                // Drain initial AUTH_OK and SESSION_LIST in exact order (no unsolicited frame regression)
                WsEnvelope authOk = readEnvelope(in);
                Assertions.assertThat(authOk.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                WsEnvelope initList = readEnvelope(in);
                Assertions.assertThat(initList.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                // 1. Pull snapshot via TYPE_FLEET_HOSTS_REQUEST
                writeEnvelope(out, WsEnvelope.fleetHostsRequest("fh-1"));
                WsEnvelope snap1 = readEnvelope(in);
                Assertions.assertThat(snap1.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT);
                Assertions.assertThat(snap1.requestId()).isEqualTo("fh-1");
                Assertions.assertThat(snap1.data()).doesNotContain(rawUsbSerial);
                Assertions.assertThat(snap1.data()).doesNotContain(h.clientSpkiHex);
                Assertions.assertThat(snap1.data()).doesNotContain(h.offlinePeerSpkiHex);

                List<FleetHostPeerContract.PeerHost> peers1 = FleetHostPeerContract.decodeSnapshot(snap1.data());
                Assertions.assertThat(peers1).hasSize(3);
                Assertions.assertThat(peers1)
                        .anySatisfy(p -> {
                            Assertions.assertThat(p.peerId()).isEqualTo(expectedAdbPeerId);
                            Assertions.assertThat(p.hostKind()).isEqualTo(FleetHostPeerContract.HostKind.ANDROID_ADB);
                            Assertions.assertThat(p.transport()).isEqualTo(FleetHostPeerContract.TransportState.ADB_USB);
                            Assertions.assertThat(p.shizukuReady()).isTrue();
                            Assertions.assertThat(p.online()).isTrue();
                        })
                        .anySatisfy(p -> {
                            Assertions.assertThat(p.peerId()).isEqualTo(livePeerId1);
                            Assertions.assertThat(p.hostKind()).isEqualTo(FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER);
                            Assertions.assertThat(p.transport()).isEqualTo(FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT);
                            Assertions.assertThat(p.online()).isTrue();
                            Assertions.assertThat(p.streamFps()).isEqualTo(60);
                        })
                        .anySatisfy(p -> {
                            Assertions.assertThat(p.peerId()).isEqualTo(
                                    "paired-" + h.offlinePeerSpkiHex.substring(0, 12));
                            Assertions.assertThat(p.transport()).isEqualTo(FleetHostPeerContract.TransportState.OFFLINE);
                            Assertions.assertThat(p.online()).isFalse();
                        });

                // 2. Live push fan-out on second CTFM peer handoff
                String livePeerId2 = "dev-mobile2-" + h.clientSpkiHex.substring(0, 12);
                FleetMeshPeerHandoffFrame handoff2 = new FleetMeshPeerHandoffFrame(
                        livePeerId2,
                        "mobile-backup",
                        h.clientSpkiHex,
                        FleetMeshPeerHandoffFrame.LinkTransport.E2EE_BLIND_RELAY,
                        30,
                        2L);
                server.ingestFleetMeshPeerHandoff(handoff2.encode(), h.clientSpkiHex);

                WsEnvelope pushed = readEnvelope(in);
                Assertions.assertThat(pushed.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT);
                Assertions.assertThat(pushed.requestId()).isNull();
                List<FleetHostPeerContract.PeerHost> peers2 = FleetHostPeerContract.decodeSnapshot(pushed.data());
                Assertions.assertThat(peers2)
                        .extracting(FleetHostPeerContract.PeerHost::peerId)
                        .contains(expectedAdbPeerId, livePeerId1, livePeerId2);

                // 3. Start bounded android-adb session with target spec and verify I/O + stop
                String targetJson = FleetHostPeerContract.encodeTargetHostJson(
                        new FleetHostPeerContract.TargetHostSpec(
                                expectedAdbPeerId, FleetHostPeerContract.HostKind.ANDROID_ADB));
                WsEnvelope startAdb = WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-adb-1")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .cols(100)
                        .rows(40)
                        .data(targetJson)
                        .build();
                writeEnvelope(out, startAdb);

                WsEnvelope startedList = readEnvelope(in);
                Assertions.assertThat(startedList.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);
                Assertions.assertThat(startedList.requestId()).isEqualTo("start-adb-1");
                String adbSessionId = startedList.createdSessionId();
                Assertions.assertThat(adbSessionId).startsWith("adb-");
                Assertions.assertThat(capturedAdbTitle.get()).isEqualTo("Android \u00B7 Mobile Lab USB");
                Assertions.assertThat(capturedAdbArgv.get()).containsExactly(
                        "adb", "-s", rawUsbSerial, "shell",
                        "stty cols 100 rows 40 2>/dev/null; exec /system/bin/sh -i");
                Assertions.assertThat(ptyMgr.activeSessionsCount()).isZero();

                // Input -> Output echo via remote bridge session
                writeEnvelope(out, WsEnvelope.sessionInput(
                        "in-1", adbSessionId, "ping\n".getBytes(StandardCharsets.UTF_8)));
                WsEnvelope outFrame = readEnvelope(in);
                Assertions.assertThat(outFrame.type()).isEqualTo(WsEnvelope.TYPE_SESSION_OUTPUT);
                Assertions.assertThat(outFrame.sessionId()).isEqualTo(adbSessionId);
                Assertions.assertThat(new String(outFrame.decodeDataBytes(), StandardCharsets.UTF_8))
                        .isEqualTo("adb-echo:ping\n");

                // SESSION_ATTACH for an active remote Android session succeeds (does NOT return NOT_FOUND)
                writeEnvelope(out, WsEnvelope.sessionAttach("attach-adb-1", adbSessionId));
                WsEnvelope attachResp = readEnvelope(in);
                Assertions.assertThat(attachResp.type()).isEqualTo(WsEnvelope.TYPE_SESSION_OUTPUT);
                Assertions.assertThat(attachResp.replayComplete()).isTrue();
                Assertions.assertThat(attachResp.sessionId()).isEqualTo(adbSessionId);

                // Stop remote session cleanly
                writeEnvelope(out, WsEnvelope.sessionStop("stop-1", adbSessionId, false));
                WsEnvelope afterStop = awaitFrameType(in, WsEnvelope.TYPE_SESSION_LIST);
                Assertions.assertThat(afterStop.requestId()).isEqualTo("stop-1");
                Assertions.assertThat(bridge.hasActiveSession(adbSessionId)).isFalse();

                // 4. Fail-closed rejections: unknown ADB peer, injected path, disallowed shell, .. traversal, unconfigured relay
                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("bad-adb-1")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .data(FleetHostPeerContract.encodeTargetHostJson(
                                new FleetHostPeerContract.TargetHostSpec(
                                        "adb-000000000000", FleetHostPeerContract.HostKind.ANDROID_ADB)))
                        .build());
                WsEnvelope err1 = readEnvelope(in);
                Assertions.assertThat(err1.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(err1.code()).isEqualTo("BAD_REQUEST");

                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("bad-adb-2")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .data("{\"targetHostId\":\"../evil\",\"hostKind\":\"ANDROID_ADB\"}")
                        .build());
                WsEnvelope err2 = readEnvelope(in);
                Assertions.assertThat(err2.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(err2.code()).isEqualTo("BAD_REQUEST");

                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("bad-shell-1")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .shell("/bin/sh; rm -rf /")
                        .data(targetJson)
                        .build());
                WsEnvelope err3 = readEnvelope(in);
                Assertions.assertThat(err3.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(err3.code()).isEqualTo("BAD_REQUEST");

                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("bad-shell-traversal")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .shell("/data/../system/bin/sh")
                        .data(targetJson)
                        .build());
                WsEnvelope errTraversal = readEnvelope(in);
                Assertions.assertThat(errTraversal.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(errTraversal.code()).isEqualTo("BAD_REQUEST");

                // Unconfigured relay hop MUST fail closed with UNAVAILABLE (never spawn workstation shell!)
                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("relay-unavail")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER)
                        .data(FleetHostPeerContract.encodeTargetHostJson(
                                new FleetHostPeerContract.TargetHostSpec(
                                        livePeerId1, FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER)))
                        .build());
                WsEnvelope err4 = readEnvelope(in);
                Assertions.assertThat(err4.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(err4.code()).isEqualTo("UNAVAILABLE");
                Assertions.assertThat(ptyMgr.activeSessionsCount()).isZero();
            }
        }
    }

    @Test
    public void verifyRemoteSessionMergedAcrossLocalActionsSecondClientAndEmergencyStop() throws Exception {
        TestHarness h = createHarness(false);
        String rawUsbSerial = "LOCAL-USB-MERGE-7744";
        String expectedAdbPeerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawUsbSerial);

        // Leading '-' serial MUST be rejected fail-closed
        Assertions.assertThatThrownBy(() -> new AndroidFleetHostBridge.TetheredAndroidDevice(
                "-flag", "Bad Serial", false, true))
                .isInstanceOf(IllegalArgumentException.class);

        AndroidFleetHostBridge bridge = new AndroidFleetHostBridge(
                () -> List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                        rawUsbSerial, "Mobile Merge USB", false, true)),
                req -> new FakeRemoteSessionHandle(req, "merge-echo:"),
                null);

        // Path traversal shell MUST be rejected fail-closed
        bridge.buildFleetHostPeers(null, List.of());
        Assertions.assertThatThrownBy(() -> bridge.resolveAdbShellCommand(
                expectedAdbPeerId, 80, 24, "/data/../system/bin/sh"))
                .isInstanceOf(IllegalArgumentException.class);

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-merge"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.setAndroidFleetHostBridge(bridge);
            server.start();

            try (SSLSocket sock1 = PinnedMtlsFactory.connectPinnedTls13Socket(
                    h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                InputStream in1 = sock1.getInputStream();
                OutputStream out1 = sock1.getOutputStream();
                performUpgradeAndAuth(h, in1, out1);
                Assertions.assertThat(readEnvelope(in1).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(readEnvelope(in1).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                // Start remote Android ADB session on client 1
                String targetJson = FleetHostPeerContract.encodeTargetHostJson(
                        new FleetHostPeerContract.TargetHostSpec(
                                expectedAdbPeerId, FleetHostPeerContract.HostKind.ANDROID_ADB));
                writeEnvelope(out1, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-adb-merge")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .cols(80)
                        .rows(24)
                        .data(targetJson)
                        .build());
                WsEnvelope adbStarted = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_SESSION_LIST, "start-adb-merge");
                String adbSessionId = adbStarted.createdSessionId();
                Assertions.assertThat(adbSessionId).startsWith("adb-");

                // Start a local workstation session; remote Android session MUST remain in SESSION_LIST
                writeEnvelope(out1, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-local-1")
                        .cols(80)
                        .rows(24)
                        .title("Local One")
                        .build());
                WsEnvelope localStarted = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_SESSION_LIST, "start-local-1");
                String localSessionId = localStarted.createdSessionId();
                Assertions.assertThat(localStarted.sessions())
                        .extracting(SessionSummary::sessionId)
                        .contains(adbSessionId, localSessionId);

                // Rename local session; remote Android session MUST remain in SESSION_LIST
                writeEnvelope(out1, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_RENAME)
                        .requestId("rename-local-1")
                        .sessionId(localSessionId)
                        .title("Local Renamed")
                        .build());
                WsEnvelope afterRename = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_SESSION_LIST, "rename-local-1");
                Assertions.assertThat(afterRename.sessions())
                        .extracting(SessionSummary::sessionId)
                        .contains(adbSessionId, localSessionId);

                // Connect second client; AUTH_OK and initial SESSION_LIST MUST include the active remote Android session
                try (SSLSocket sock2 = PinnedMtlsFactory.connectPinnedTls13Socket(
                        h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                    InputStream in2 = sock2.getInputStream();
                    OutputStream out2 = sock2.getOutputStream();
                    performUpgradeAndAuthWithNonce(h, in2, out2, "1112131415161718191a1b1c1d1e1f20");
                    WsEnvelope authOk2 = readEnvelope(in2);
                    Assertions.assertThat(authOk2.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                    Assertions.assertThat(authOk2.sessions())
                            .extracting(SessionSummary::sessionId)
                            .contains(adbSessionId, localSessionId);

                    WsEnvelope initList2 = awaitFrameType(in2, WsEnvelope.TYPE_SESSION_LIST);
                    Assertions.assertThat(initList2.sessions())
                            .extracting(SessionSummary::sessionId)
                            .contains(adbSessionId, localSessionId);

                    // Trigger TYPE_CC_EMERGENCY_STOP; MUST terminate active remote Android session too
                    writeEnvelope(out1, WsEnvelope.builder(WsEnvelope.TYPE_CC_EMERGENCY_STOP)
                            .requestId("estop-1")
                            .nonceHex("2122232425262728292a2b2c2d2e2f30")
                            .build());
                    WsEnvelope stopAck = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_STOP_ACK, "estop-1");
                    Assertions.assertThat(stopAck.type()).isEqualTo(WsEnvelope.TYPE_STOP_ACK);
                    Assertions.assertThat(bridge.hasActiveSession(adbSessionId)).isFalse();
                    Assertions.assertThat(bridge.listActiveSessionSummaries()).isEmpty();
                }
            }
        }
    }

    @Test
    public void verifyAtomicMaxRemoteSessionsReservation() throws Exception {
        String rawUsbSerial = "LOCAL-USB-CAP-0001";
        String peerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawUsbSerial);
        AndroidFleetHostBridge bridge = new AndroidFleetHostBridge(
                () -> List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                        rawUsbSerial, "Cap Device", false, true)),
                req -> new FakeRemoteSessionHandle(req, "cap:"),
                null);
        bridge.buildFleetHostPeers(null, List.of());

        int attempts = AndroidFleetHostBridge.MAX_REMOTE_SESSIONS + 12;
        CountDownLatch startGate = new CountDownLatch(1);
        AtomicInteger succeeded = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<?>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < attempts; i++) {
                futures.add(pool.submit(() -> {
                    try {
                        startGate.await();
                        bridge.launchAdbSession(peerId, 80, 24, null, null, null);
                        succeeded.incrementAndGet();
                    } catch (IllegalStateException ex) {
                        rejected.incrementAndGet();
                    } catch (Exception ex) {
                        throw new RuntimeException(ex);
                    }
                }));
            }
            startGate.countDown();
            for (Future<?> f : futures) {
                f.get(10, TimeUnit.SECONDS);
            }
            Assertions.assertThat(succeeded.get()).isEqualTo(AndroidFleetHostBridge.MAX_REMOTE_SESSIONS);
            Assertions.assertThat(rejected.get()).isEqualTo(attempts - AndroidFleetHostBridge.MAX_REMOTE_SESSIONS);
            Assertions.assertThat(bridge.listActiveSessionSummaries())
                    .hasSize(AndroidFleetHostBridge.MAX_REMOTE_SESSIONS);
            bridge.closeAllSessions();
            Assertions.assertThat(bridge.listActiveSessionSummaries()).isEmpty();
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    public void verifyRelayPeerValidationAndClamping() throws Exception {
        TestHarness h = createHarness(false);
        String rawSerial = "EMU-PORT-5554";
        String adbPeerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawSerial);
        AndroidFleetHostBridge bridge = new AndroidFleetHostBridge(
                () -> List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                        rawSerial, "Emulator Android", false, true)),
                null,
                req -> new FakeRemoteSessionHandle(req, "relay-echo:"));

        List<FleetHostPeerContract.PeerHost> snap = bridge.buildFleetHostPeers(null, List.of());
        Assertions.assertThat(snap).hasSize(1);
        List<String> clampedArgv = bridge.resolveAdbShellCommand(adbPeerId, 5, 999, null);
        Assertions.assertThat(clampedArgv.get(4)).isEqualTo("stty cols 20 rows 200 2>/dev/null; exec /system/bin/sh -i");

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-relay"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.setAndroidFleetHostBridge(bridge);
            server.start();

            String offlinePeerId = "dev-idle1-" + h.clientSpkiHex.substring(0, 12);
            FleetMeshPeerHandoffFrame idleFrame = new FleetMeshPeerHandoffFrame(
                    offlinePeerId,
                    "mobile-idle",
                    h.clientSpkiHex,
                    FleetMeshPeerHandoffFrame.LinkTransport.IDLE_LINK_REST,
                    0,
                    3L);
            server.ingestFleetMeshPeerHandoff(idleFrame.encode(), h.clientSpkiHex);

            String onlinePeerId = "dev-live1-" + h.clientSpkiHex.substring(0, 12);
            FleetMeshPeerHandoffFrame liveFrame = new FleetMeshPeerHandoffFrame(
                    onlinePeerId,
                    "mobile-live",
                    h.clientSpkiHex,
                    FleetMeshPeerHandoffFrame.LinkTransport.E2EE_BLIND_RELAY,
                    30,
                    4L);
            server.ingestFleetMeshPeerHandoff(liveFrame.encode(), h.clientSpkiHex);

            try (SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                InputStream in = sock.getInputStream();
                OutputStream out = sock.getOutputStream();
                performUpgradeAndAuth(h, in, out);
                Assertions.assertThat(readEnvelope(in).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(readEnvelope(in).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                // Offline/idle peer rejected fail-closed with FORBIDDEN
                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("relay-idle")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER)
                        .data(FleetHostPeerContract.encodeTargetHostJson(
                                new FleetHostPeerContract.TargetHostSpec(
                                        offlinePeerId, FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER)))
                        .build());
                WsEnvelope err = readEnvelope(in);
                Assertions.assertThat(err.type()).isEqualTo(WsEnvelope.TYPE_ERROR);
                Assertions.assertThat(err.code()).isEqualTo("FORBIDDEN");

                // Online peer succeeds via relay launcher without touching workstation PTY manager
                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("relay-ok")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER)
                        .data(FleetHostPeerContract.encodeTargetHostJson(
                                new FleetHostPeerContract.TargetHostSpec(
                                        onlinePeerId, FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER)))
                        .build());
                WsEnvelope started = readEnvelope(in);
                Assertions.assertThat(started.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);
                Assertions.assertThat(started.createdSessionId()).startsWith("peer-");
                Assertions.assertThat(ptyMgr.activeSessionsCount()).isZero();
            }
        }
    }

    @Test
    public void verifyAdbColdCacheSyncAsyncCallbackAndMeshPeerCap() throws Exception {
        String rawUsbSerial = "LOCAL-USB-TTL-2026";
        String adbPeerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawUsbSerial);
        AtomicInteger probeCalls = new AtomicInteger(0);
        AtomicBoolean returnDevice = new AtomicBoolean(true);
        CountDownLatch refreshCallbackFired = new CountDownLatch(1);

        // Cold-cache resolveAdbShellCommand must perform one bounded synchronous probe when TTL > 0
        AndroidFleetHostBridge coldBridge = new AndroidFleetHostBridge(
                () -> {
                    probeCalls.incrementAndGet();
                    return returnDevice.get()
                            ? List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                                    rawUsbSerial, "Mobile Cold USB", false, true))
                            : List.of();
                },
                req -> new FakeRemoteSessionHandle(req, "ttl:"),
                null,
                50L);
        coldBridge.setOnAdbRefreshComplete(refreshCallbackFired::countDown);

        List<String> argv = coldBridge.resolveAdbShellCommand(adbPeerId, 80, 24, null);
        Assertions.assertThat(argv).contains("-s", rawUsbSerial);
        Assertions.assertThat(probeCalls.get()).isEqualTo(1);

        // Confirm warm cache does not trigger callback, then wait out the 50ms TTL window
        Assertions.assertThat(refreshCallbackFired.await(75L, TimeUnit.MILLISECONDS)).isFalse();
        returnDevice.set(false);
        coldBridge.buildFleetHostPeers(null, List.of());
        Assertions.assertThat(refreshCallbackFired.await(5, TimeUnit.SECONDS)).isTrue();
        Assertions.assertThat(probeCalls.get()).isGreaterThanOrEqualTo(2);

        // Verify fleetMeshPeers strictly caps at FleetHostPeerContract.MAX_PEERS by evicting lowest generationEpoch
        TestHarness h = createHarness(false);
        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-cap"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.start();
            String spkiPrefix = h.clientSpkiHex.substring(0, 12);
            int totalPeers = FleetHostPeerContract.MAX_PEERS + 5;
            for (int i = 1; i <= totalPeers; i++) {
                String deviceId = "dev-p" + i + "-" + spkiPrefix;
                FleetMeshPeerHandoffFrame frame = new FleetMeshPeerHandoffFrame(
                        deviceId,
                        "mobile-" + i,
                        h.clientSpkiHex,
                        FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                        30,
                        i);
                server.ingestFleetMeshPeerHandoff(frame.encode(), h.clientSpkiHex);
            }
            java.util.Map<String, FleetMeshPeerHandoffFrame> snap = server.fleetMeshPeersSnapshot();
            Assertions.assertThat(snap).hasSize(FleetHostPeerContract.MAX_PEERS);
            for (int i = 1; i <= 5; i++) {
                Assertions.assertThat(snap).doesNotContainKey("dev-p" + i + "-" + spkiPrefix);
            }
            for (int i = 6; i <= totalPeers; i++) {
                Assertions.assertThat(snap).containsKey("dev-p" + i + "-" + spkiPrefix);
            }

            // Updating an existing peer must not evict any other peer
            String existingId = "dev-p6-" + spkiPrefix;
            server.ingestFleetMeshPeerHandoff(
                    new FleetMeshPeerHandoffFrame(
                            existingId,
                            "mobile-6-updated",
                            h.clientSpkiHex,
                            FleetMeshPeerHandoffFrame.LinkTransport.E2EE_BLIND_RELAY,
                            60,
                            999L).encode(),
                    h.clientSpkiHex);
            java.util.Map<String, FleetMeshPeerHandoffFrame> updatedSnap = server.fleetMeshPeersSnapshot();
            Assertions.assertThat(updatedSnap).hasSize(FleetHostPeerContract.MAX_PEERS);
            Assertions.assertThat(updatedSnap.get(existingId).generationEpoch()).isEqualTo(999L);
        }
    }

    @Test
    public void verifyWakeOnReconnectBeaconDeliveryAndCrossHostLinuxAndroidIdentityOverMtls() throws Exception {
        TestHarness h = createHarness(false);
        AtomicReference<FleetHostPeerContract.WakeOnReconnectNotice> listenerCaptured =
                new AtomicReference<>();

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-wake"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.setLocalServerSpkiHex(h.serverSpkiHex);
            server.setWakeOnReconnectListener(listenerCaptured::set);
            server.start();

            long nowMs = System.currentTimeMillis();
            // Register cross-host normalized descriptors (LINUX workstation + ANDROID mobile peer)
            FleetHostPeerContract.NormalizedFleetHostDescriptor linuxWorkstation =
                    new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                            "workstation-linux",
                            "LINUX",
                            h.serverSpkiHex,
                            "4.20261231.0",
                            FleetHostPeerContract.HostKind.WORKSTATION,
                            FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT,
                            true,
                            nowMs);
            FleetHostPeerContract.NormalizedFleetHostDescriptor androidPeer =
                    new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                            "mobile-field",
                            "ANDROID",
                            h.clientSpkiHex,
                            "4.20261231.1",
                            FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER,
                            FleetHostPeerContract.TransportState.E2EE_BLIND_RELAY,
                            true,
                            nowMs);
            server.registerLocalWorkstationDescriptor(linuxWorkstation);
            server.registerNormalizedFleetHostDescriptor(androidPeer, h.clientSpkiHex);

            // Fail-closed: null/blank caller SPKI & cross-device SPKI impersonation MUST be rejected
            Assertions.assertThatThrownBy(
                            () -> server.registerNormalizedFleetHostDescriptor(androidPeer, null))
                    .isInstanceOf(SecurityException.class);
            Assertions.assertThatThrownBy(
                            () -> server.registerNormalizedFleetHostDescriptor(androidPeer, "   "))
                    .isInstanceOf(SecurityException.class);
            Assertions.assertThatThrownBy(
                            () -> server.registerNormalizedFleetHostDescriptor(linuxWorkstation, h.clientSpkiHex))
                    .isInstanceOf(SecurityException.class);

            try (SSLSocket sock1 = PinnedMtlsFactory.connectPinnedTls13Socket(
                    h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000);
                 SSLSocket sock2 = PinnedMtlsFactory.connectPinnedTls13Socket(
                         h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                InputStream in1 = sock1.getInputStream();
                OutputStream out1 = sock1.getOutputStream();
                performUpgradeAndAuthWithNonce(h, in1, out1, "a1a2a3a4a5a6a7a8a9aaabacadaeafb0");
                Assertions.assertThat(readEnvelope(in1).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(readEnvelope(in1).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                InputStream in2 = sock2.getInputStream();
                OutputStream out2 = sock2.getOutputStream();
                performUpgradeAndAuthWithNonce(h, in2, out2, "b1b2b3b4b5b6b7b8b9babbbcbdbebfc0");
                Assertions.assertThat(readEnvelope(in2).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(readEnvelope(in2).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                // 1. Cross-host (LINUX + ANDROID) peer identity verification with zero raw SPKI leak
                writeEnvelope(out1, WsEnvelope.fleetHostsRequest("fh-xhost-1"));
                WsEnvelope snapEnv = awaitFrameWithRequestId(
                        in1, WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT, "fh-xhost-1");
                Assertions.assertThat(snapEnv.data())
                        .doesNotContain(h.serverSpkiHex)
                        .doesNotContain(h.clientSpkiHex)
                        .doesNotContain(h.offlinePeerSpkiHex);

                List<FleetHostPeerContract.PeerHost> peers = FleetHostPeerContract.decodeSnapshot(snapEnv.data());
                Assertions.assertThat(peers)
                        .anySatisfy(p -> {
                            Assertions.assertThat(p.displayName()).isEqualTo("workstation-linux");
                            Assertions.assertThat(p.osFamily()).isEqualTo(FleetHostPeerContract.OS_LINUX);
                            Assertions.assertThat(p.hostKind()).isEqualTo(FleetHostPeerContract.HostKind.WORKSTATION);
                            Assertions.assertThat(p.calverVersion()).isEqualTo("4.20261231.0");
                            Assertions.assertThat(p.online()).isTrue();
                        })
                        .anySatisfy(p -> {
                            Assertions.assertThat(p.displayName()).isEqualTo("mobile-field");
                            Assertions.assertThat(p.osFamily()).isEqualTo(FleetHostPeerContract.OS_ANDROID);
                            Assertions.assertThat(p.hostKind()).isEqualTo(FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER);
                            Assertions.assertThat(p.calverVersion()).isEqualTo("4.20261231.1");
                            Assertions.assertThat(p.online()).isTrue();
                        });

                // 2a. Workstation daemon dispatches local wake-on-reconnect beacon -> BOTH live mTLS clients receive it
                long localWakeTs = System.currentTimeMillis();
                FleetHostPeerContract.WakeOnReconnectTrigger localWakeTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "workstation-linux",
                                "LINUX",
                                h.serverSpkiHex,
                                "4.20261231.2",
                                localWakeTs,
                                "2122232425262728292a2b2c2d2e2f30",
                                SALT_HEX);
                FleetHostPeerContract.WakeOnReconnectNotice localNotice =
                        server.dispatchLocalWorkstationWakeOnReconnect(
                                FleetHostPeerContract.encodeWakeTriggerJson(localWakeTrigger),
                                localWakeTs);
                Assertions.assertThat(localNotice.spkiSha256Prefix())
                        .isEqualTo(h.serverSpkiHex.substring(0, 16));
                WsEnvelope pushedLocal1 = awaitFrameType(in1, WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT);
                WsEnvelope pushedLocal2 = awaitFrameType(in2, WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT);
                Assertions.assertThat(pushedLocal1.data()).doesNotContain(h.serverSpkiHex);
                Assertions.assertThat(FleetHostPeerContract.decodeWakeNoticeJson(pushedLocal1.data()))
                        .isEqualTo(localNotice);
                Assertions.assertThat(FleetHostPeerContract.decodeWakeNoticeJson(pushedLocal2.data()))
                        .isEqualTo(localNotice);

                // 2b. Live authenticated peer wake-on-reconnect trigger bound to peer's own SPKI
                long wakeTs = System.currentTimeMillis();
                String wakeNonce = "3132333435363738393a3b3c3d3e3f40";
                FleetHostPeerContract.WakeOnReconnectTrigger wakeTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "mobile-field",
                                "ANDROID",
                                h.clientSpkiHex,
                                "4.20261231.2",
                                wakeTs,
                                wakeNonce,
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-req-1", FleetHostPeerContract.encodeWakeTriggerJson(wakeTrigger)));

                WsEnvelope wakeAck1 = awaitFrameWithRequestId(
                        in1, WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT, "wake-req-1");
                Assertions.assertThat(wakeAck1.data()).doesNotContain(h.clientSpkiHex);
                FleetHostPeerContract.WakeOnReconnectNotice decodedAck =
                        FleetHostPeerContract.decodeWakeNoticeJson(wakeAck1.data());
                Assertions.assertThat(decodedAck.deviceNickname()).isEqualTo("mobile-field");
                Assertions.assertThat(decodedAck.osFamily()).isEqualTo(FleetHostPeerContract.OS_ANDROID);
                Assertions.assertThat(decodedAck.spkiSha256Prefix())
                        .isEqualTo(h.clientSpkiHex.substring(0, 16));
                Assertions.assertThat(decodedAck.calverVersion()).isEqualTo("4.20261231.2");

                // Second connected mTLS client receives live wake-on-reconnect beacon push
                WsEnvelope pushedWake2 = awaitFrameType(in2, WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT);
                Assertions.assertThat(pushedWake2.requestId()).isNull();
                Assertions.assertThat(pushedWake2.data()).doesNotContain(h.clientSpkiHex);
                Assertions.assertThat(FleetHostPeerContract.decodeWakeNoticeJson(pushedWake2.data()))
                        .isEqualTo(decodedAck);
                Assertions.assertThat(listenerCaptured.get()).isEqualTo(decodedAck);
                // Zero coupling of local shell/PTY logic
                Assertions.assertThat(ptyMgr.activeSessionsCount()).isZero();

                // 3. Fail-closed cross-device impersonation: peer MUST NOT wake serverSpkiHex or offlinePeerSpkiHex
                FleetHostPeerContract.WakeOnReconnectTrigger spoofServerTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "workstation-linux",
                                "LINUX",
                                h.serverSpkiHex,
                                "4.20261231.2",
                                System.currentTimeMillis(),
                                "35363738393a3b3c3d3e3f4041424344",
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-spoof-srv", FleetHostPeerContract.encodeWakeTriggerJson(spoofServerTrigger)));
                WsEnvelope spoofErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-spoof-srv");
                Assertions.assertThat(spoofErr.code()).isEqualTo("FORBIDDEN");

                // 4. Fail-closed replay rejection with same nonce (including across 120s..150s future-skew window!)
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-replay", FleetHostPeerContract.encodeWakeTriggerJson(wakeTrigger)));
                WsEnvelope replayErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-replay");
                Assertions.assertThat(replayErr.code()).isEqualTo("FORBIDDEN");

                long futureSkewTs = localWakeTs + 25_000L;
                FleetHostPeerContract.WakeOnReconnectTrigger futureSkewTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "workstation-linux",
                                "LINUX",
                                h.serverSpkiHex,
                                "4.20261231.3",
                                futureSkewTs,
                                "8182838485868788898a8b8c8d8e8f90",
                                SALT_HEX);
                String futureSkewJson = FleetHostPeerContract.encodeWakeTriggerJson(futureSkewTrigger);
                server.dispatchLocalWorkstationWakeOnReconnect(futureSkewJson, localWakeTs);
                // Replay at t = localWakeTs + 130s (past 120s MAX_WAKE_AGE_MS, still inside 150s future-skew span)
                Assertions.assertThatThrownBy(() -> server.dispatchLocalWorkstationWakeOnReconnect(
                                futureSkewJson, localWakeTs + 130_000L))
                        .isInstanceOf(SecurityException.class);

                // 5. Fail-closed null/blank caller SPKI on handleWakeOnReconnectTrigger
                Assertions.assertThatThrownBy(() -> server.handleWakeOnReconnectTrigger(
                                FleetHostPeerContract.encodeWakeTriggerJson(wakeTrigger), null, System.currentTimeMillis()))
                        .isInstanceOf(SecurityException.class);

                // 6. Fail-closed wrong HMAC rejection
                FleetHostPeerContract.WakeOnReconnectTrigger badHmac =
                        FleetHostPeerContract.signWakeTrigger(
                                "mobile-field",
                                "ANDROID",
                                h.clientSpkiHex,
                                "4.20261231.2",
                                System.currentTimeMillis(),
                                "4142434445464748494a4b4c4d4e4f50",
                                "00".repeat(32));
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-bad-hmac", FleetHostPeerContract.encodeWakeTriggerJson(badHmac)));
                WsEnvelope badHmacErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-bad-hmac");
                Assertions.assertThat(badHmacErr.code()).isEqualTo("FORBIDDEN");

                // 7. Fail-closed rogue SPKI rejection (frozen mTLS/SPKI contract preserved)
                String rogueSpki = "99".repeat(32);
                FleetHostPeerContract.WakeOnReconnectTrigger rogueTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "rogue-box",
                                "LINUX",
                                rogueSpki,
                                "4.20261231.2",
                                System.currentTimeMillis(),
                                "5152535455565758595a5b5c5d5e5f60",
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-rogue-spki", FleetHostPeerContract.encodeWakeTriggerJson(rogueTrigger)));
                WsEnvelope rogueErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-rogue-spki");
                Assertions.assertThat(rogueErr.code()).isEqualTo("FORBIDDEN");

                // 8. Fail-closed expired timestamp rejection
                FleetHostPeerContract.WakeOnReconnectTrigger staleTrigger =
                        FleetHostPeerContract.signWakeTrigger(
                                "mobile-field",
                                "ANDROID",
                                h.clientSpkiHex,
                                "4.20261231.2",
                                System.currentTimeMillis() - 600_000L,
                                "6162636465666768696a6b6c6d6e6f70",
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-stale", FleetHostPeerContract.encodeWakeTriggerJson(staleTrigger)));
                WsEnvelope staleErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-stale");
                Assertions.assertThat(staleErr.code()).isEqualTo("FORBIDDEN");

                // 9. Per-SPKI rate-limit guard blocks nonce-cache exhaustion floods (4 slots/10s:
                //    wake-req-1 + wake-replay consumed 2 slots, next 2 succeed, 5th is rejected)
                for (int r = 0; r < 2; r++) {
                    String nHex = String.format(java.util.Locale.ROOT, "909192939495969798999a9b9c9d9e%02x", r);
                    FleetHostPeerContract.WakeOnReconnectTrigger burst =
                            FleetHostPeerContract.signWakeTrigger(
                                    "mobile-field",
                                    "ANDROID",
                                    h.clientSpkiHex,
                                    "4.20261231.2",
                                    System.currentTimeMillis(),
                                    nHex,
                                    SALT_HEX);
                    writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                            "wake-burst-" + r, FleetHostPeerContract.encodeWakeTriggerJson(burst)));
                    awaitFrameWithRequestId(in1, WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT, "wake-burst-" + r);
                }
                FleetHostPeerContract.WakeOnReconnectTrigger overLimit =
                        FleetHostPeerContract.signWakeTrigger(
                                "mobile-field",
                                "ANDROID",
                                h.clientSpkiHex,
                                "4.20261231.2",
                                System.currentTimeMillis(),
                                "909192939495969798999a9b9c9d9eff",
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-over-limit", FleetHostPeerContract.encodeWakeTriggerJson(overLimit)));
                WsEnvelope rateErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-over-limit");
                Assertions.assertThat(rateErr.code()).isEqualTo("FORBIDDEN");

                // 10. Dedicated wakeSigningKeyHex rejects shared installationSaltHex and accepts dedicated key
                String dedicatedWakeKey = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
                server.setWakeSigningKeyHex(dedicatedWakeKey);
                long dedicatedTs = System.currentTimeMillis();
                FleetHostPeerContract.WakeOnReconnectTrigger signedWithSalt =
                        FleetHostPeerContract.signWakeTrigger(
                                "workstation-linux",
                                "LINUX",
                                h.serverSpkiHex,
                                "4.20261231.3",
                                dedicatedTs,
                                "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
                                SALT_HEX);
                Assertions.assertThatThrownBy(() -> server.dispatchLocalWorkstationWakeOnReconnect(
                                FleetHostPeerContract.encodeWakeTriggerJson(signedWithSalt), dedicatedTs))
                        .isInstanceOf(SecurityException.class);
                FleetHostPeerContract.WakeOnReconnectTrigger signedWithDedicated =
                        FleetHostPeerContract.signWakeTrigger(
                                "workstation-linux",
                                "LINUX",
                                h.serverSpkiHex,
                                "4.20261231.3",
                                dedicatedTs,
                                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                                dedicatedWakeKey);
                FleetHostPeerContract.WakeOnReconnectNotice dedicatedNotice =
                        server.dispatchLocalWorkstationWakeOnReconnect(
                                FleetHostPeerContract.encodeWakeTriggerJson(signedWithDedicated), dedicatedTs);
                Assertions.assertThat(dedicatedNotice.calverVersion()).isEqualTo("4.20261231.3");

                // 11. Optional handler disabled fails closed
                server.setWakeOnReconnectEnabled(false);
                FleetHostPeerContract.WakeOnReconnectTrigger freshWhileDisabled =
                        FleetHostPeerContract.signWakeTrigger(
                                "mobile-field",
                                "ANDROID",
                                h.clientSpkiHex,
                                "4.20261231.3",
                                System.currentTimeMillis(),
                                "7172737475767778797a7b7c7d7e7f80",
                                SALT_HEX);
                writeEnvelope(out1, WsEnvelope.fleetWakeOnReconnect(
                        "wake-disabled", FleetHostPeerContract.encodeWakeTriggerJson(freshWhileDisabled)));
                WsEnvelope disabledErr = awaitFrameWithRequestId(in1, WsEnvelope.TYPE_ERROR, "wake-disabled");
                Assertions.assertThat(disabledErr.code()).isEqualTo("FORBIDDEN");
                Assertions.assertThat(ptyMgr.activeSessionsCount()).isZero();
            }
        }
    }

    @Test
    public void verifyCtfmPeerBroadcastAndroidPtyEchoAndChunkedFileAttachmentE2eJourney() throws Exception {
        // assert-justified: end-to-end #324 journey (CTFM peer -> mTLS 1.3 SPKI PTY -> echo -> FILE_PASTE READY/PROGRESS/COMMITTED)
        TestHarness h = createHarness(false);
        String rawUsbSerial = "LOCAL-USB-E2E-7721";
        String expectedAdbPeerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(rawUsbSerial);

        AndroidFleetHostBridge bridge = new AndroidFleetHostBridge(
                () -> List.of(new AndroidFleetHostBridge.TetheredAndroidDevice(
                        rawUsbSerial, "Mobile Peer Lab", true, true)),
                req -> new FakeRemoteSessionHandle(req, "android-echo:"),
                null);

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket("fleet-attach-e2e"));
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     h.serverCfg, h.srvSsl, 0, InetAddress.getLoopbackAddress(),
                     h.arpGate, h.oidcVerifier, ptyMgr)) {
            server.setAndroidFleetHostBridge(bridge);
            server.start();

            try (SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    h.cliSsl, "127.0.0.1", server.boundPort(), 5000, 5000)) {
                InputStream in = sock.getInputStream();
                OutputStream out = sock.getOutputStream();
                performUpgradeAndAuth(h, in, out);

                Assertions.assertThat(readEnvelope(in).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                Assertions.assertThat(readEnvelope(in).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                // 1. Live CTFM peer broadcast pushes ANDROID peer snapshot
                String ctfmPeerId = "dev-mobile9-" + h.clientSpkiHex.substring(0, 12);
                FleetMeshPeerHandoffFrame handoff = new FleetMeshPeerHandoffFrame(
                        ctfmPeerId,
                        "mobile-e2e-peer",
                        h.clientSpkiHex,
                        FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                        60,
                        1L);
                server.ingestFleetMeshPeerHandoff(handoff.encode(), h.clientSpkiHex);

                WsEnvelope pushedSnap = readEnvelope(in);
                Assertions.assertThat(pushedSnap.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT);
                List<FleetHostPeerContract.PeerHost> peers =
                        FleetHostPeerContract.decodeSnapshot(pushedSnap.data());
                Assertions.assertThat(peers)
                        .extracting(FleetHostPeerContract.PeerHost::peerId)
                        .contains(ctfmPeerId, expectedAdbPeerId);

                // 2. Select Android peer and open mTLS 1.3 SPKI-verified remote PTY session
                String targetJson = FleetHostPeerContract.encodeTargetHostJson(
                        new FleetHostPeerContract.TargetHostSpec(
                                expectedAdbPeerId, FleetHostPeerContract.HostKind.ANDROID_ADB));
                writeEnvelope(out, WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("e2e-start-android")
                        .backend(FleetHostPeerContract.BACKEND_ANDROID_ADB)
                        .cols(100)
                        .rows(40)
                        .data(targetJson)
                        .build());
                WsEnvelope startedList = awaitFrameWithRequestId(in, WsEnvelope.TYPE_SESSION_LIST, "e2e-start-android");
                String sid = startedList.createdSessionId();
                Assertions.assertThat(sid).isNotBlank();

                // 3. Interactive echo round-trip on the remote Android PTY session
                writeEnvelope(out, WsEnvelope.sessionInput(
                        "e2e-echo", sid, "echo FLEET_ANDROID_OK\n".getBytes(StandardCharsets.UTF_8)));
                WsEnvelope echoOut = awaitFrameType(in, WsEnvelope.TYPE_SESSION_OUTPUT);
                Assertions.assertThat(echoOut.sessionId()).isEqualTo(sid);
                Assertions.assertThat(new String(echoOut.decodeDataBytes(), StandardCharsets.UTF_8))
                        .contains("android-echo:echo FLEET_ANDROID_OK");

                // 4. High-RTT multi-chunk FILE_PASTE upload lifecycle (READY -> PROGRESS -> COMMITTED)
                byte[] part1 = "fleet-android-chunk-1-".getBytes(StandardCharsets.UTF_8);
                byte[] part2 = "fleet-android-chunk-2".getBytes(StandardCharsets.UTF_8);
                byte[] fullBody = new byte[part1.length + part2.length];
                System.arraycopy(part1, 0, fullBody, 0, part1.length);
                System.arraycopy(part2, 0, fullBody, part1.length, part2.length);
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(fullBody);
                StringBuilder shaHex = new StringBuilder(64);
                for (byte b : digest) {
                    shaHex.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
                }

                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-begin", sid,
                        FilePasteWireProtocol.encodeBegin(
                                "tx-fleet-1", "batch-fleet-1", 0, 1, "trace.log",
                                "text/plain", fullBody.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                WsEnvelope readyAck = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-begin");
                Assertions.assertThat(readyAck.data()).contains(FilePasteWireProtocol.PHASE_READY);

                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-c0", sid,
                        FilePasteWireProtocol.encodeChunk("tx-fleet-1", 0, part1.length),
                        Base64.getEncoder().encodeToString(part1)));
                WsEnvelope prog0 = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-c0");
                Assertions.assertThat(prog0.data()).contains(FilePasteWireProtocol.PHASE_PROGRESS);

                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-c1", sid,
                        FilePasteWireProtocol.encodeChunk("tx-fleet-1", 1, part2.length),
                        Base64.getEncoder().encodeToString(part2)));
                WsEnvelope prog1 = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-c1");
                Assertions.assertThat(prog1.data()).contains(FilePasteWireProtocol.PHASE_PROGRESS);

                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-end", sid,
                        FilePasteWireProtocol.encodeEnd("tx-fleet-1", 2, fullBody.length, shaHex.toString()),
                        null));
                WsEnvelope commitAck = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-end");
                Assertions.assertThat(commitAck.data()).contains(FilePasteWireProtocol.PHASE_COMMITTED);

                // 5. Fail closed when injectToPty=true or TARGET_CWD is requested on a remote Android session
                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-bad-inject", sid,
                        FilePasteWireProtocol.encodeBegin(
                                "tx-fleet-inject", "batch-fleet-2", 0, 1, "bad.log",
                                "text/plain", 16, FilePasteWireProtocol.TARGET_STAGE, true),
                        null));
                WsEnvelope badInject = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-bad-inject");
                Assertions.assertThat(badInject.data()).contains("UNSUPPORTED_REMOTE_PASTE");

                writeEnvelope(out, WsEnvelope.filePaste(
                        "fp-bad-cwd", sid,
                        FilePasteWireProtocol.encodeBegin(
                                "tx-fleet-cwd", "batch-fleet-3", 0, 1, "bad2.log",
                                "text/plain", 16, FilePasteWireProtocol.TARGET_CWD, false),
                        null));
                WsEnvelope badCwd = awaitFrameWithRequestId(in, WsEnvelope.TYPE_FILE_PASTE, "fp-bad-cwd");
                Assertions.assertThat(badCwd.data()).contains("UNSUPPORTED_REMOTE_PASTE");

                // Cleanup remote Android session cleanly
                writeEnvelope(out, WsEnvelope.sessionStop("e2e-stop", sid, false));
                awaitFrameWithRequestId(in, WsEnvelope.TYPE_SESSION_LIST, "e2e-stop");
            }
        }
    }

    private static final class FakeRemoteSessionHandle implements AndroidFleetHostBridge.RemoteSessionHandle {
        private final AndroidFleetHostBridge.LaunchRequest req;
        private final String prefix;
        private final AtomicBoolean alive = new AtomicBoolean(true);
        private final long createdAtMs = System.currentTimeMillis();

        FakeRemoteSessionHandle(AndroidFleetHostBridge.LaunchRequest req, String prefix) {
            this.req = req;
            this.prefix = prefix;
        }

        @Override
        public SessionSummary summary() {
            return new SessionSummary(
                    req.sessionId(),
                    req.title(),
                    "/",
                    req.cols(),
                    req.rows(),
                    req.hostKind() == FleetHostPeerContract.HostKind.ANDROID_ADB
                            ? FleetHostPeerContract.BACKEND_ANDROID_ADB
                            : FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER,
                    alive.get(),
                    alive.get() ? 0 : 0,
                    "",
                    createdAtMs);
        }

        @Override
        public void sendInput(byte[] data) {
            String echo = prefix + new String(data, StandardCharsets.UTF_8);
            req.onOutput().accept(echo.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void resize(int cols, int rows) {
        }

        @Override
        public void sendSignal(String signal) {
        }

        @Override
        public boolean stop(boolean force) {
            if (alive.compareAndSet(true, false)) {
                req.onExit().accept(0);
            }
            return true;
        }
    }

    private record TestHarness(
            BuildLockConfig serverCfg,
            SSLContext srvSsl,
            SSLContext cliSsl,
            KernelArpMacGate arpGate,
            OidcTokenVerifier oidcVerifier,
            String serverSpkiHex,
            String clientSpkiHex,
            String offlinePeerSpkiHex,
            String idToken) {}

    private static TestHarness createHarness(boolean locked) throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-fleet-e2e");
        Path serverP12 = tmpDir.resolve("server.p12");
        Path clientP12 = tmpDir.resolve("client.p12");
        char[] ksPass = "test-pass-fleet-2026".toCharArray();
        genEcP12(serverP12, "chaos-server", new String(ksPass));
        genEcP12(clientP12, "mobile-client", new String(ksPass));

        KeyStore srvKs = loadP12(serverP12, ksPass);
        KeyStore cliKs = loadP12(clientP12, ksPass);
        String serverSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) srvKs.getCertificate("chaos-server"));
        String clientSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) cliKs.getCertificate("mobile-client"));
        String offlinePeerSpkiHex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, HOST_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_SEAL);
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);

        MultiDeviceAllowlistStore allowlist = MultiDeviceAllowlistStore.inMemory(List.of(
                new MultiDeviceAllowlistStore.PairedDevice(
                        "handset-offline-slot",
                        "Handset Dormant",
                        "android",
                        offlinePeerSpkiHex,
                        "",
                        "",
                        System.currentTimeMillis(),
                        false)));

        BuildLockConfig serverCfg = new BuildLockConfig(
                SALT_HEX, hostHwHash, phoneMacHash, phoneDevHash, oidcIdHash,
                OAUTH_CLIENT_ID, clientSpkiHex, serverP12.toString(), ksPass, locked, !locked)
                .withDeviceAllowlist(allowlist);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
        String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"kid\":\"k1\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";

        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                serverCfg.withOidcEndpoints(TEST_ISSUER, TEST_ISSUER + "/jwks"),
                () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                serverCfg,
                tmpDir.resolve("absent-arp"),
                (argv, timeoutMs) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, clientSpkiHex);
        SSLContext cliSsl = PinnedMtlsFactory.createClientSslContext(cliKs, ksPass, serverSpkiHex);
        String idToken = signRs256Jwt(oidcKp, "k1", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
        return new TestHarness(serverCfg, srvSsl, cliSsl, arpGate, oidcVerifier,
                serverSpkiHex, clientSpkiHex, offlinePeerSpkiHex, idToken);
    }

    private static void performUpgradeAndAuth(TestHarness h, InputStream in, OutputStream out) throws Exception {
        performUpgradeAndAuthWithNonce(h, in, out, "0102030405060708090a0b0c0d0e0f10");
    }

    private static void performUpgradeAndAuthWithNonce(
            TestHarness h, InputStream in, OutputStream out, String nonce) throws Exception {
        byte[] wsKeyBytes = new byte[16];
        new SecureRandom().nextBytes(wsKeyBytes);
        String wsKey = Base64.getEncoder().encodeToString(wsKeyBytes);
        String req = "GET /chaosterm/ws HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String upgradeResp = readHttpHeaders(in);
        Assertions.assertThat(upgradeResp).startsWith("HTTP/1.1 101");

        long ts = System.currentTimeMillis();
        String aidHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid|mobile-client|node");
        String sealHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_SEAL);
        String transcript = "AUTH_HELLO|" + h.idToken + "|" + aidHash + "|" + sealHash
                + "|" + ts + "|" + nonce + "|" + h.serverSpkiHex;
        String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
        writeEnvelope(out, WsEnvelope.authHelloWithResume(
                "auth-1", h.idToken, aidHash, sealHash, ts, nonce, hmac, null, null));
    }

    private static WsEnvelope awaitFrameType(InputStream in, String expectedType) throws IOException {
        for (int i = 0; i < 8; i++) {
            WsEnvelope env = readEnvelope(in);
            if (expectedType.equals(env.type())) {
                return env;
            }
        }
        throw new AssertionError("Did not receive frame type: " + expectedType);
    }

    private static WsEnvelope awaitFrameWithRequestId(
            InputStream in, String expectedType, String expectedRequestId) throws IOException {
        for (int i = 0; i < 16; i++) {
            WsEnvelope env = readEnvelope(in);
            if (expectedType.equals(env.type()) && expectedRequestId.equals(env.requestId())) {
                return env;
            }
        }
        throw new AssertionError("Did not receive frame type: " + expectedType + " requestId=" + expectedRequestId);
    }

    private static void writeEnvelope(OutputStream out, WsEnvelope env) throws IOException {
        byte[] payload = WsEnvelopeCodec.encode(env).getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
        out.write(0x81);
        if (payload.length < 126) {
            out.write(0x80 | payload.length);
        } else {
            out.write(0x80 | 126);
            out.write((payload.length >>> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        }
        out.write(mask);
        for (int i = 0; i < payload.length; i++) {
            out.write((payload[i] ^ mask[i & 3]) & 0xFF);
        }
        out.flush();
    }

    private static WsEnvelope readEnvelope(InputStream in) throws IOException {
        int b0 = in.read();
        if (b0 < 0) {
            throw new IOException("EOF reading WS frame");
        }
        int b1 = in.read();
        int len = b1 & 0x7F;
        if (len == 126) {
            len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
        } else if (len == 127) {
            long ext = 0L;
            for (int i = 0; i < 8; i++) {
                ext = (ext << 8) | (in.read() & 0xFF);
            }
            len = (int) ext;
        }
        byte[] data = in.readNBytes(len);
        return WsEnvelopeCodec.decode(new String(data, StandardCharsets.UTF_8));
    }

    private static String readHttpHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(256);
        int state = 0;
        while (true) {
            int b = in.read();
            if (b < 0) {
                break;
            }
            out.write(b);
            if ((state == 0 || state == 2) && b == '\r') {
                state++;
            } else if ((state == 1 || state == 3) && b == '\n') {
                state++;
                if (state == 4) {
                    break;
                }
            } else {
                state = (b == '\r') ? 1 : 0;
            }
        }
        return out.toString(StandardCharsets.US_ASCII);
    }

    private static void genEcP12(Path dest, String alias, String password) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                TestBinaryPaths.resolveKeytoolBinaryPath(), "-genkeypair", "-alias", alias,
                "-keyalg", "EC", "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "30",
                "-dname", "CN=" + alias + ",O=ChaosTermTest",
                "-keystore", dest.toString(),
                "-storetype", "PKCS12",
                "-storepass", password,
                "-keypass", password);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IllegalStateException("keytool failed: " + out);
        }
    }

    private static KeyStore loadP12(Path path, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static String signRs256Jwt(
            KeyPair kp, String kid, String aud, String sub, String email) throws Exception {
        long nowSec = Instant.now().getEpochSecond();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payload = "{\"iss\":\"" + TEST_ISSUER + "\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":true,\"iat\":" + (nowSec - 10)
                + ",\"exp\":" + (nowSec + 3600) + "}";
        String signingInput = b64Url(header.getBytes(StandardCharsets.UTF_8))
                + "." + b64Url(payload.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64Url(sig.sign());
    }

    private static String b64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static final java.util.Set<String> TRACKED_TEST_TMUX_SOCKETS =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    static {
        Runtime.getRuntime().addShutdownHook(
                new Thread(FleetAndroidHostsE2ETest::reapTrackedTestTmuxSockets, "fleet-e2e-tmux-reaper"));
    }

    private static String newIsolatedTestTmuxSocket(String label) {
        String s = "chaosterm-test-" + label + "-"
                + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        TRACKED_TEST_TMUX_SOCKETS.add(s);
        return s;
    }

    private static void reapTrackedTestTmuxSockets() {
        if (PtySessionManager.isWindowsHost()) {
            TRACKED_TEST_TMUX_SOCKETS.clear();
            return;
        }
        for (String sock : TRACKED_TEST_TMUX_SOCKETS) {
            if (PtySessionManager.isTestTmuxSocket(sock)) {
                try {
                    new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                            .redirectErrorStream(true)
                            .start()
                            .waitFor(2, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                }
            }
        }
        TRACKED_TEST_TMUX_SOCKETS.clear();
    }

    @org.testng.annotations.AfterMethod(alwaysRun = true)
    public void cleanupIsolatedTestTmuxSocketsAfterMethod() {
        reapTrackedTestTmuxSockets();
    }

    @org.testng.annotations.AfterClass(alwaysRun = true)
    public void cleanupIsolatedTestTmuxSocketsAfterClass() {
        reapTrackedTestTmuxSockets();
    }

    @Test(groups = "posix-pty", timeOut = 20_000L)
    public void testForcedFailureReapsTestTmuxServerAndEphemeralHome() throws Exception {
        if (PtySessionManager.isWindowsHost()) {
            return;
        }
        Assertions.assertThat(PtySessionManager.isTestTmuxSocket(null)).isFalse();
        Assertions.assertThat(PtySessionManager.isTestTmuxSocket("default")).isFalse();
        Assertions.assertThat(PtySessionManager.isTestTmuxSocket("user-prod-socket")).isFalse();

        String sock = newIsolatedTestTmuxSocket("reap-check");
        Assertions.assertThat(PtySessionManager.isTestTmuxSocket(sock)).isTrue();
        AtomicReference<Path> capturedEphemeralHome = new AtomicReference<>();

        Assertions.assertThatThrownBy(() -> {
            try (PtySessionManager ptyMgr = new PtySessionManager(false, sock)) {
                Path ephemeralHome = ptyMgr.ownedEphemeralHomeDir();
                Assertions.assertThat(ephemeralHome).isNotNull();
                Assertions.assertThat(Files.exists(ephemeralHome, java.nio.file.LinkOption.NOFOLLOW_LINKS)).isTrue();
                capturedEphemeralHome.set(ephemeralHome);

                ptyMgr.startSession(
                        "reap-probe",
                        System.getProperty("java.io.tmpdir"),
                        80,
                        24,
                        "/bin/sh");
                throw new IllegalStateException("simulated test assertion failure");
            }
        }).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("simulated test assertion failure");

        Path ephemeralHome = capturedEphemeralHome.get();
        Assertions.assertThat(ephemeralHome).isNotNull();
        Assertions.assertThat(Files.exists(ephemeralHome, java.nio.file.LinkOption.NOFOLLOW_LINKS))
                .as("Owned chaosterm-ephemeral-home-* directory must be deleted on PtySessionManager.close()")
                .isFalse();

        if (PtySessionManager.probeTmuxAvailable()) {
            Process probe = new ProcessBuilder(
                    PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "list-sessions")
                    .redirectErrorStream(true)
                    .start();
            String output = new String(probe.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            boolean finished = probe.waitFor(5, TimeUnit.SECONDS);
            Assertions.assertThat(finished).isTrue();
            Assertions.assertThat(probe.exitValue())
                    .as("Isolated test tmux server must be reaped after close(): %s", output)
                    .isNotEqualTo(0);
        }
    }

    private static String b64UrlUnsigned(BigInteger bi) {
        byte[] raw = bi.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            raw = trimmed;
        }
        return b64Url(raw);
    }
}
