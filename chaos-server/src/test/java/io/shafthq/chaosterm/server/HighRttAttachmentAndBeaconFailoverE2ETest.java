package io.shafthq.chaosterm.server;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.shafthq.chaosterm.core.AppleSwiftTermClientContract;
import io.shafthq.chaosterm.core.EncryptedRendezvousBeacon;
import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Real fault-injected E2E tests verifying:
 * 1) High-RTT (300ms RTT) mTLS 1.3 WebSocket session + mid-upload drop + server restart +
 *    encrypted CTB1/RTB1 rendezvous beacon re-discovery + attachment retry completion.
 * 2) Apple SwiftTerm 2.0 cryptographic wire-parity (leaf SPKI pin, TLSv1.3, PTY I/O, [Attach] @path).
 */
public final class HighRttAttachmentAndBeaconFailoverE2ETest {

    private static final String SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String HOST_PREIMAGE =
            "02:11:22:33:44:55|0123456789abcdef0123456789abcdef|CHAOS-E2E-Host";
    private static final String PHONE_MAC = "02:aa:bb:cc:dd:ee";
    private static final String PHONE_SEAL = "synthetic-e2e-seal-315";
    private static final String OIDC_SUB = "100000000000000000315";
    private static final String OIDC_EMAIL = "e2e@example.com";
    private static final String OIDC_CLIENT_ID = "0000000315-e2e.apps.example.invalid";
    private static final String LOCAL_OIDC_ISSUER = "https://127.0.0.1/oidc";
    private static final String LOCAL_OIDC_JWKS = "https://127.0.0.1/jwks";

    @Test(timeOut = 15_000L)
    public void pureJvmBeaconRotationAndAppleContractParityCheck() throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-pure-");
        try {
            char[] pass = "e2e-pure-pass".toCharArray();
            Path srvP12 = tmp.resolve("srv.p12");
            Path cliP12 = tmp.resolve("cli.p12");
            genEcP12(srvP12, "srv", pass);
            genEcP12(cliP12, "cli", pass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(srvP12, pass), pass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(cliP12, pass), pass);

            long t0 = System.currentTimeMillis();
            String oldRtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                    EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1,
                    "wss://old-host.trycloudflare.com",
                    t0 - 5_000L,
                    SALT_HEX,
                    srvId,
                    cliId.spkiSha256Hex());
            String newCtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                    EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                    "wss://restarted-host.trycloudflare.com",
                    t0,
                    SALT_HEX,
                    srvId,
                    cliId.spkiSha256Hex());

            EncryptedRendezvousBeacon.VerifiedBeacon vOld = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                    oldRtb, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), t0 + 1_000L);
            EncryptedRendezvousBeacon.VerifiedBeacon vNew = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                    newCtb, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), t0 + 1_000L);
            Assertions.assertThat(vNew.timestampMs()).isGreaterThan(vOld.timestampMs());
            Assertions.assertThat(vNew.wssUrl()).isEqualTo("wss://restarted-host.trycloudflare.com");

            Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                    "TLSv1.3", 1, false, srvId.spkiSha256Hex(), srvId.spkiSha256Hex(), null)).isTrue();
            Assertions.assertThat(AppleSwiftTermClientContract.formatAttachInjectionPayload(
                    AppleSwiftTermClientContract.MIN_KEY_DOCK_HEIGHT_PT,
                    false,
                    "STAGE",
                    "AGENT_AT",
                    "/tmp/stage/notes.txt")).isEqualTo("@/tmp/stage/notes.txt ");
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(groups = "posix-pty", timeOut = 30_000L)
    public void test1_highRtt300msMidUploadDropRestartBeaconFailoverAndRetryCompletion() throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-rtt-");
        TestEnv env = buildEnv(tmp);
        try (LatencyProxy proxy = new LatencyProxy(150L)) {
            int proxyPort = proxy.port();
            final EncryptedRendezvousBeacon.VerifiedBeacon disc1;
            final String beaconV1;
            byte[] payload = "FAULT_INJECTED_ATTACHMENT_PAYLOAD_315\n".repeat(128).getBytes(StandardCharsets.UTF_8);
            String sha256 = sha256Hex(payload);

            try (PtySessionManager pty1 = new PtySessionManager(false, newIsolatedTmuxSocket());
                 MtlsWebSocketServer srv1 = newServer(env, pty1)) {
                srv1.start();
                proxy.setUpstreamPort(srv1.boundPort());

                long tStart = System.currentTimeMillis();
                beaconV1 = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1,
                        "wss://node-one.trycloudflare.com:" + srv1.boundPort(),
                        tStart,
                        SALT_HEX,
                        env.srvId,
                        env.cliId.spkiSha256Hex());
                disc1 = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        beaconV1, SALT_HEX, env.srvId.spkiSha256Hex(), env.cliId.spkiSha256Hex(), tStart + 1_000L);
                Assertions.assertThat(disc1.wssUrl()).endsWith(":" + srv1.boundPort());
                Assertions.assertThat(disc1.prefix()).isEqualTo(EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1);

                // Connect through 300ms RTT proxy (150ms one-way each direction)
                try (MtlsWsTestClient c1 = connectMtlsClient(env, proxyPort)) {
                    c1.authHello();
                    String sid1 = c1.startSession("rtt-s1", tmp.toString());
                    c1.sendInput(sid1, "echo E2E_OK\n");
                    Assertions.assertThat(c1.awaitSessionOutputContains(sid1, "E2E_OK", 8_000L)).isTrue();

                    // Begin upload and send partial chunk, then simulate mid-upload TCP drop
                    String tid1 = "tx_drop_1";
                    c1.sendEnvelope(WsEnvelope.filePaste(
                            "fp-b1", sid1,
                            FilePasteWireProtocol.encodeBegin(tid1, "batch1", 0, 1, "report.bin",
                                    "application/octet-stream", payload.length, FilePasteWireProtocol.TARGET_STAGE, true),
                            null));
                    WsEnvelope rdy1 = c1.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    Assertions.assertThat(rdy1.data()).contains(FilePasteWireProtocol.PHASE_READY);

                    byte[] firstHalf = Arrays.copyOfRange(payload, 0, payload.length / 2);
                    c1.sendEnvelope(WsEnvelope.filePaste(
                            "fp-c1", sid1,
                            FilePasteWireProtocol.encodeChunk(tid1, 0, firstHalf.length),
                            Base64.getEncoder().encodeToString(firstHalf)));

                    // Inject hard mid-upload disconnect
                    proxy.dropAllActiveLinks();
                }
            }

            // Simulate daemon restart on a fresh port with rotated CTB1 beacon
            try (PtySessionManager pty2 = new PtySessionManager(false, newIsolatedTmuxSocket());
                 MtlsWebSocketServer srv2 = newServer(env, pty2)) {
                srv2.start();
                proxy.setUpstreamPort(srv2.boundPort());

                long tRestart = System.currentTimeMillis() + 500L;
                String beaconV2 = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                        "wss://node-two.trycloudflare.com:" + srv2.boundPort(),
                        tRestart,
                        SALT_HEX,
                        env.srvId,
                        env.cliId.spkiSha256Hex());
                EncryptedRendezvousBeacon.VerifiedBeacon disc2 = discoverBeaconOverLoopbackFailoverHttps(
                        env, beaconV1, beaconV2, tRestart + 500L);
                Assertions.assertThat(disc2).isNotNull();
                Assertions.assertThat(disc2.wssUrl()).endsWith(":" + srv2.boundPort());
                Assertions.assertThat(disc2.timestampMs()).isGreaterThan(disc1.timestampMs());
                Assertions.assertThat(disc2.prefix()).isEqualTo(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1);

                // Reconnect over 300ms RTT proxy to restarted server and retry upload to completion
                try (MtlsWsTestClient c2 = connectMtlsClient(env, proxyPort)) {
                    c2.authHello();
                    String sid2 = c2.startSession("rtt-s2", tmp.toString());
                    String tid2 = "tx_retry_2";
                    c2.sendEnvelope(WsEnvelope.filePaste(
                            "fp-b2", sid2,
                            FilePasteWireProtocol.encodeBegin(tid2, "batch2", 0, 1, "report.bin",
                                    "application/octet-stream", payload.length, FilePasteWireProtocol.TARGET_STAGE, false),
                            null));
                    WsEnvelope rdy2 = c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    Assertions.assertThat(rdy2.data()).contains(FilePasteWireProtocol.PHASE_READY);

                    c2.sendEnvelope(WsEnvelope.filePaste(
                            "fp-c2", sid2,
                            FilePasteWireProtocol.encodeChunk(tid2, 0, payload.length),
                            Base64.getEncoder().encodeToString(payload)));
                    WsEnvelope prog2 = c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    Assertions.assertThat(prog2.data()).contains(FilePasteWireProtocol.PHASE_PROGRESS);
                    Assertions.assertThat(prog2.data()).contains("\"chunkSeq\":0");
                    c2.sendEnvelope(WsEnvelope.filePaste(
                            "fp-e2", sid2,
                            FilePasteWireProtocol.encodeEnd(tid2, 1, payload.length, sha256),
                            null));
                    WsEnvelope ack = c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    Assertions.assertThat(ack.data()).contains(FilePasteWireProtocol.PHASE_COMMITTED);
                    Assertions.assertThat(ack.data()).contains(sha256);

                    c2.sendEnvelope(WsEnvelope.ping("clean-ping"));
                    WsEnvelope pong = c2.awaitEnvelopeType(WsEnvelope.TYPE_PONG, 8_000L);
                    Assertions.assertThat(pong.requestId()).isEqualTo("clean-ping");
                }
            }
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(groups = "posix-pty", timeOut = 30_000L)
    public void test2_appleSwiftTermCryptographicWireParityAgainstLiveServer() throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-apple-");
        TestEnv env = buildEnv(tmp);
        try (PtySessionManager pty = new PtySessionManager(false, newIsolatedTmuxSocket());
             MtlsWebSocketServer srv = newServer(env, pty)) {
            srv.start();
            try (MtlsWsTestClient cli = connectMtlsClient(env, srv.boundPort())) {
                SSLSession session = cli.sslSocket.getSession();
                Certificate[] peerChain = session.getPeerCertificates();
                Assertions.assertThat(peerChain).hasSize(1);
                X509Certificate leaf = (X509Certificate) peerChain[0];
                String liveSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(leaf);
                boolean isCa = leaf.getBasicConstraints() >= 0;

                // Verify live server certificate satisfies Apple SwiftTerm leaf-SPKI mTLS 1.3 contract
                Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                        session.getProtocol(), peerChain.length, isCa, liveSpkiHex, env.srvId.spkiSha256Hex(), null))
                        .isTrue();
                Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                        session.getProtocol(), peerChain.length, true, liveSpkiHex, env.srvId.spkiSha256Hex(), null))
                        .isFalse();
                Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                        "TLSv1.2", peerChain.length, isCa, liveSpkiHex, env.srvId.spkiSha256Hex(), null))
                        .isFalse();
                Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                        session.getProtocol(), 2, isCa, liveSpkiHex, env.srvId.spkiSha256Hex(), null))
                        .isFalse();

                cli.authHello();
                String sid = cli.startSession("apple-parity", tmp.toString());
                cli.sendInput(sid, "echo APPLE_PARITY_OK\n");
                Assertions.assertThat(cli.awaitSessionOutputContains(sid, "APPLE_PARITY_OK", 6_000L)).isTrue();

                // Upload attachment and verify [Attach] @path injection parity payload
                byte[] attachBytes = "apple-swiftterm-attach-body".getBytes(StandardCharsets.UTF_8);
                String attachSha = sha256Hex(attachBytes);
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "ap-b", sid,
                        FilePasteWireProtocol.encodeBegin("aptx1", "apb1", 0, 1, "spec.md",
                                "text/markdown", attachBytes.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 6_000L).data())
                        .contains(FilePasteWireProtocol.PHASE_READY);
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "ap-c", sid,
                        FilePasteWireProtocol.encodeChunk("aptx1", 0, attachBytes.length),
                        Base64.getEncoder().encodeToString(attachBytes)));
                WsEnvelope prog = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 6_000L);
                Assertions.assertThat(prog.data()).contains(FilePasteWireProtocol.PHASE_PROGRESS);
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "ap-e", sid,
                        FilePasteWireProtocol.encodeEnd("aptx1", 1, attachBytes.length, attachSha),
                        null));
                WsEnvelope ack = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 6_000L);
                Assertions.assertThat(ack.data()).contains(FilePasteWireProtocol.PHASE_COMMITTED);

                String remotePath = extractJsonField(ack.data(), "remotePath");
                Assertions.assertThat(remotePath).startsWith("/");
                String injectedToken = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        AppleSwiftTermClientContract.MIN_KEY_DOCK_HEIGHT_PT,
                        false,
                        FilePasteWireProtocol.TARGET_STAGE,
                        FilePasteWireProtocol.FORMAT_AGENT_AT_PATH,
                        remotePath);
                Assertions.assertThat(injectedToken).startsWith("@").endsWith(" ");
                cli.sendInput(sid, "echo " + injectedToken.replace("@", "AT_") + "\n");
                Assertions.assertThat(cli.awaitSessionOutputContains(sid, "AT_" + remotePath, 6_000L)).isTrue();

                // Ensure clean disconnect
                cli.sendEnvelope(WsEnvelope.ping("ap-bye"));
                Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_PONG, 5_000L).requestId())
                        .isEqualTo("ap-bye");
            }
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(groups = "posix-pty", timeOut = 30_000L)
    public void test3_highRttMultiChunkSlidingWindowReceivesMonotonicProgressAcksAndCommits() throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-win-");
        TestEnv env = buildEnv(tmp);
        // 518.5 KiB payload (9 chunks at 64 KiB) matching the 5G + Quick Tunnel screenshot report (#340)
        byte[] payload = new byte[530_944];
        new java.util.Random(340L).nextBytes(payload);
        String sha256 = sha256Hex(payload);
        int chunkBytes = FilePasteWireProtocol.DEFAULT_CHUNK_BYTES;
        int totalChunks = (payload.length + chunkBytes - 1) / chunkBytes;
        Assertions.assertThat(chunkBytes).isEqualTo(64 * 1024);
        Assertions.assertThat(totalChunks).isEqualTo(9);

        try (LatencyProxy proxy = new LatencyProxy(60L);
             PtySessionManager pty = new PtySessionManager(false, newIsolatedTmuxSocket());
             MtlsWebSocketServer srv = newServer(env, pty)) {
            srv.start();
            proxy.setUpstreamPort(srv.boundPort());

            try (MtlsWsTestClient cli = connectMtlsClient(env, proxy.port())) {
                cli.authHello();
                String sid = cli.startSession("win-s1", tmp.toString());
                String tid = "tx_win_340";
                String bid = "b_win_340";
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "b-win", sid,
                        FilePasteWireProtocol.encodeBegin(
                                tid, bid, 0, 1, "Screenshot_518KB.png", "image/png",
                                payload.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                WsEnvelope ready = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                Assertions.assertThat(FilePasteWireProtocol.str(
                        FilePasteWireProtocol.decodeControl(ready.data()), "phase"))
                        .isEqualTo(FilePasteWireProtocol.PHASE_READY);

                int maxInFlight = 3;
                int nextSend = 0;
                int acked = 0;
                long prevWritten = 0L;
                int peakInFlight = 0;

                while (acked < totalChunks) {
                    while (nextSend < totalChunks && (nextSend - acked) < maxInFlight) {
                        int off = nextSend * chunkBytes;
                        int len = Math.min(chunkBytes, payload.length - off);
                        byte[] slice = Arrays.copyOfRange(payload, off, off + len);
                        cli.sendEnvelope(WsEnvelope.filePaste(
                                "k-" + nextSend, sid,
                                FilePasteWireProtocol.encodeChunk(tid, nextSend, len),
                                Base64.getEncoder().encodeToString(slice)));
                        nextSend++;
                        peakInFlight = Math.max(peakInFlight, nextSend - acked);
                        Assertions.assertThat(nextSend - acked).isLessThanOrEqualTo(maxInFlight);
                    }
                    WsEnvelope prog = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    java.util.Map<String, Object> ctrl = FilePasteWireProtocol.decodeControl(prog.data());
                    Assertions.assertThat(FilePasteWireProtocol.str(ctrl, "phase"))
                            .isEqualTo(FilePasteWireProtocol.PHASE_PROGRESS);
                    int ackSeq = FilePasteWireProtocol.num(ctrl, "chunkSeq", -1);
                    long written = FilePasteWireProtocol.lnum(ctrl, "totalBytes", -1L);
                    Assertions.assertThat(ackSeq).isEqualTo(acked);
                    Assertions.assertThat(written).isGreaterThan(prevWritten);
                    prevWritten = written;
                    acked++;
                }

                Assertions.assertThat(peakInFlight).isEqualTo(maxInFlight);
                Assertions.assertThat(prevWritten).isEqualTo(payload.length);

                cli.sendEnvelope(WsEnvelope.filePaste(
                        "e-win", sid,
                        FilePasteWireProtocol.encodeEnd(tid, totalChunks, payload.length, sha256),
                        null));
                WsEnvelope committed = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                java.util.Map<String, Object> commitCtrl = FilePasteWireProtocol.decodeControl(committed.data());
                Assertions.assertThat(FilePasteWireProtocol.str(commitCtrl, "phase"))
                        .isEqualTo(FilePasteWireProtocol.PHASE_COMMITTED);
                Assertions.assertThat(FilePasteWireProtocol.str(commitCtrl, "sha256Hex")).isEqualTo(sha256);
                Path remoteFile = Path.of(FilePasteWireProtocol.str(commitCtrl, "remotePath"));
                Assertions.assertThat(Files.readAllBytes(remoteFile)).isEqualTo(payload);
            }
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(groups = "posix-pty", timeOut = 45_000L)
    public void test4_highRtt300To1200msConcurrentMultiFileCancelMidFlightAndSendWithOptionalText()
            throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-multi345-");
        TestEnv env = buildEnv(tmp);
        int chunkBytes = FilePasteWireProtocol.DEFAULT_CHUNK_BYTES;
        byte[] payloadA = new byte[chunkBytes * 2 + 12_345];
        byte[] payloadB = new byte[chunkBytes * 2 + 7_777];
        byte[] payloadC = new byte[chunkBytes + 4_321];
        java.util.Random rng = new java.util.Random(345L);
        rng.nextBytes(payloadA);
        rng.nextBytes(payloadB);
        rng.nextBytes(payloadC);
        String shaA = sha256Hex(payloadA);
        String shaC = sha256Hex(payloadC);

        // Deterministic variable high-RTT proxy spanning 300ms..1200ms RTT (150ms..600ms one-way).
        try (LatencyProxy proxy = new LatencyProxy(150L, 600L);
             PtySessionManager pty = new PtySessionManager(false, newIsolatedTmuxSocket());
             MtlsWebSocketServer srv = newServer(env, pty)) {
            srv.start();
            proxy.setUpstreamPort(srv.boundPort());

            try (MtlsWsTestClient cli = connectMtlsClient(env, proxy.port())) {
                cli.authHello();
                String sid = cli.startSession("multi-345", tmp.toString());
                String bid = "batch_345_multi";

                // Start 2 concurrent transfers (A and B) under MAX_CONCURRENT_TRANSFERS_PER_CLIENT=2
                String tidA = "tx_a_345";
                String tidB = "tx_b_cancel_345";
                String tidC = "tx_c_345";
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "b-a", sid,
                        FilePasteWireProtocol.encodeBegin(
                                tidA, bid, 0, 3, "app.log", "text/plain",
                                payloadA.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L).data())
                        .contains(FilePasteWireProtocol.PHASE_READY);

                cli.sendEnvelope(WsEnvelope.filePaste(
                        "b-b", sid,
                        FilePasteWireProtocol.encodeBegin(
                                tidB, bid, 1, 3, "cancelled.bin", "application/octet-stream",
                                payloadB.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L).data())
                        .contains(FilePasteWireProtocol.PHASE_READY);

                // Interleave first chunk of A and first chunk of B over 300..1200ms RTT proxy
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "k-a-0", sid,
                        FilePasteWireProtocol.encodeChunk(tidA, 0, chunkBytes),
                        Base64.getEncoder().encodeToString(Arrays.copyOfRange(payloadA, 0, chunkBytes))));
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "k-b-0", sid,
                        FilePasteWireProtocol.encodeChunk(tidB, 0, chunkBytes),
                        Base64.getEncoder().encodeToString(Arrays.copyOfRange(payloadB, 0, chunkBytes))));

                WsEnvelope p1 = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L);
                WsEnvelope p2 = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L);
                Assertions.assertThat(p1.data() + p2.data())
                        .contains(tidA)
                        .contains(tidB)
                        .contains(FilePasteWireProtocol.PHASE_PROGRESS);

                // Per-item 'x' cancel of B mid-flight
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "c-b", sid,
                        FilePasteWireProtocol.encodeCancel(tidB, "user_removed"),
                        null));
                WsEnvelope cancelResp = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L);
                Assertions.assertThat(cancelResp.data()).contains(FilePasteWireProtocol.OP_ERROR);
                Assertions.assertThat(cancelResp.data()).contains("CANCELLED");
                Assertions.assertThat(cancelResp.data()).contains(tidB);

                // Start file C in the freed slot and complete both A and C to byte-exact SHA-256
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "b-c", sid,
                        FilePasteWireProtocol.encodeBegin(
                                tidC, bid, 2, 3, "shot.png", "image/png",
                                payloadC.length, FilePasteWireProtocol.TARGET_STAGE, false),
                        null));
                Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L).data())
                        .contains(FilePasteWireProtocol.PHASE_READY);

                // Finish A (chunks 1 & 2)
                for (int seq = 1; seq < 3; seq++) {
                    int off = seq * chunkBytes;
                    int len = Math.min(chunkBytes, payloadA.length - off);
                    cli.sendEnvelope(WsEnvelope.filePaste(
                            "k-a-" + seq, sid,
                            FilePasteWireProtocol.encodeChunk(tidA, seq, len),
                            Base64.getEncoder().encodeToString(Arrays.copyOfRange(payloadA, off, off + len))));
                    Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L).data())
                            .contains(FilePasteWireProtocol.PHASE_PROGRESS);
                }
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "e-a", sid,
                        FilePasteWireProtocol.encodeEnd(tidA, 3, payloadA.length, shaA),
                        null));
                WsEnvelope commitA = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L);
                java.util.Map<String, Object> ctrlA = FilePasteWireProtocol.decodeControl(commitA.data());
                Assertions.assertThat(FilePasteWireProtocol.str(ctrlA, "phase"))
                        .isEqualTo(FilePasteWireProtocol.PHASE_COMMITTED);
                Assertions.assertThat(FilePasteWireProtocol.str(ctrlA, "sha256Hex")).isEqualTo(shaA);
                Path remoteA = Path.of(FilePasteWireProtocol.str(ctrlA, "remotePath"));
                Assertions.assertThat(Files.readAllBytes(remoteA)).isEqualTo(payloadA);

                // Finish C (chunks 0 & 1)
                for (int seq = 0; seq < 2; seq++) {
                    int off = seq * chunkBytes;
                    int len = Math.min(chunkBytes, payloadC.length - off);
                    cli.sendEnvelope(WsEnvelope.filePaste(
                            "k-c-" + seq, sid,
                            FilePasteWireProtocol.encodeChunk(tidC, seq, len),
                            Base64.getEncoder().encodeToString(Arrays.copyOfRange(payloadC, off, off + len))));
                    Assertions.assertThat(cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L).data())
                            .contains(FilePasteWireProtocol.PHASE_PROGRESS);
                }
                cli.sendEnvelope(WsEnvelope.filePaste(
                        "e-c", sid,
                        FilePasteWireProtocol.encodeEnd(tidC, 2, payloadC.length, shaC),
                        null));
                WsEnvelope commitC = cli.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 10_000L);
                java.util.Map<String, Object> ctrlC = FilePasteWireProtocol.decodeControl(commitC.data());
                Assertions.assertThat(FilePasteWireProtocol.str(ctrlC, "phase"))
                        .isEqualTo(FilePasteWireProtocol.PHASE_COMMITTED);
                Assertions.assertThat(FilePasteWireProtocol.str(ctrlC, "sha256Hex")).isEqualTo(shaC);
                Path remoteC = Path.of(FilePasteWireProtocol.str(ctrlC, "remotePath"));
                Assertions.assertThat(Files.readAllBytes(remoteC)).isEqualTo(payloadC);

                // Verify cancelled file B left zero orphan .part files in staging directory
                Path batchStagingDir = remoteA.getParent();
                try (var walk = Files.walk(batchStagingDir)) {
                    List<Path> orphanParts = walk
                            .filter(p -> p.getFileName().toString().endsWith(".part"))
                            .toList();
                    Assertions.assertThat(orphanParts).as("Cancelled transfer must clean up .part FD/file").isEmpty();
                }

                // Send-with-optional-text: dispatch committed shell args + optional prompt text to live PTY
                String shellArgA = FilePasteWireProtocol.str(ctrlA, "formattedShellArg");
                String shellArgC = FilePasteWireProtocol.str(ctrlC, "formattedShellArg");
                cli.sendInput(sid, "echo MULTI_SENT " + shellArgA + " " + shellArgC + " optional_note_345\n");
                Assertions.assertThat(cli.awaitSessionOutputContains(sid, "optional_note_345", 10_000L)).isTrue();
                Assertions.assertThat(ManagementFactory.getThreadMXBean().findDeadlockedThreads()).isNull();
            }
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(groups = "posix-pty", timeOut = 45_000L)
    public void test5_beaconFailoverReconnectPreservesActivePtyScrollbackWithoutDuplicateChunks()
            throws Exception {
        Path tmp = Files.createTempDirectory("ct-e2e-scroll345-");
        TestEnv env = buildEnv(tmp);
        int chunkBytes = FilePasteWireProtocol.DEFAULT_CHUNK_BYTES;
        byte[] payload = new byte[chunkBytes * 2 + 5_000];
        new java.util.Random(34599L).nextBytes(payload);
        String sha256 = sha256Hex(payload);
        String sharedTmuxSocket = newIsolatedTmuxSocket();

        try (LatencyProxy proxy = new LatencyProxy(150L);
             PtySessionManager persistentPty = new PtySessionManager(false, sharedTmuxSocket)) {
            final String survivingSessionId;
            final String beaconV1;

            try (MtlsWebSocketServer srv1 = newServer(env, persistentPty)) {
                srv1.start();
                proxy.setUpstreamPort(srv1.boundPort());
                long t1 = System.currentTimeMillis();
                beaconV1 = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1,
                        "wss://primary-node.trycloudflare.com:" + srv1.boundPort(),
                        t1,
                        SALT_HEX,
                        env.srvId,
                        env.cliId.spkiSha256Hex());

                try (MtlsWsTestClient c1 = connectMtlsClient(env, proxy.port())) {
                    c1.authHello();
                    survivingSessionId = c1.startSession("scrollback-345", tmp.toString());
                    c1.sendInput(survivingSessionId, "echo SCROLLBACK_SURVIVES_FAILOVER_345\n");
                    Assertions.assertThat(
                            c1.awaitSessionOutputContains(survivingSessionId, "SCROLLBACK_SURVIVES_FAILOVER_345", 8_000L))
                            .isTrue();

                    // Begin chunked upload, transmit chunk 0, then inject hard socket drop mid-transfer
                    String tid1 = "tx_partial_345";
                    c1.sendEnvelope(WsEnvelope.filePaste(
                            "b-p1", survivingSessionId,
                            FilePasteWireProtocol.encodeBegin(
                                    tid1, "batch_failover", 0, 1, "bundle.tar",
                                    "application/x-tar", payload.length, FilePasteWireProtocol.TARGET_STAGE, false),
                            null));
                    Assertions.assertThat(c1.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L).data())
                            .contains(FilePasteWireProtocol.PHASE_READY);
                    c1.sendEnvelope(WsEnvelope.filePaste(
                            "k-p1-0", survivingSessionId,
                            FilePasteWireProtocol.encodeChunk(tid1, 0, chunkBytes),
                            Base64.getEncoder().encodeToString(Arrays.copyOfRange(payload, 0, chunkBytes))));
                    Assertions.assertThat(c1.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L).data())
                            .contains(FilePasteWireProtocol.PHASE_PROGRESS);

                    proxy.dropAllActiveLinks();
                }
            }

            // Failover to fresh server instance sharing the surviving PtySessionManager (tmux scrollback preserved)
            try (MtlsWebSocketServer srv2 = newServer(env, persistentPty)) {
                srv2.start();
                proxy.setUpstreamPort(srv2.boundPort());
                long t2 = System.currentTimeMillis() + 500L;
                String beaconV2 = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                        "wss://failover-node.trycloudflare.com:" + srv2.boundPort(),
                        t2,
                        SALT_HEX,
                        env.srvId,
                        env.cliId.spkiSha256Hex());

                EncryptedRendezvousBeacon.VerifiedBeacon disc = discoverBeaconOverLoopbackFailoverHttps(
                        env, beaconV1, beaconV2, t2 + 500L);
                Assertions.assertThat(disc.wssUrl()).endsWith(":" + srv2.boundPort());

                try (MtlsWsTestClient c2 = connectMtlsClient(env, proxy.port())) {
                    c2.authHello();
                    // Re-attach to the exact same surviving PTY session and assert scrollback replay preserved without duplication
                    c2.sendEnvelope(WsEnvelope.sessionAttach("reattach-345", survivingSessionId));
                    String replayed = c2.collectSessionOutputUntilContains(
                            survivingSessionId, "SCROLLBACK_SURVIVES_FAILOVER_345", 8_000L);
                    Assertions.assertThat(replayed).contains("SCROLLBACK_SURVIVES_FAILOVER_345");
                    int markerCount = countOccurrences(replayed, "SCROLLBACK_SURVIVES_FAILOVER_345");
                    Assertions.assertThat(markerCount)
                            .as("Scrollback marker must be preserved without duplicate replay chunks (replayed=%s)", replayed)
                            .isBetween(1, 2); // shell echo command + output line at most once

                    // Retry full file cleanly and assert byte-exact SHA-256 with ZERO duplicated chunks
                    String tid2 = "tx_retry_clean_345";
                    c2.sendEnvelope(WsEnvelope.filePaste(
                            "b-p2", survivingSessionId,
                            FilePasteWireProtocol.encodeBegin(
                                    tid2, "batch_failover_retry", 0, 1, "bundle.tar",
                                    "application/x-tar", payload.length, FilePasteWireProtocol.TARGET_STAGE, false),
                            null));
                    Assertions.assertThat(c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L).data())
                            .contains(FilePasteWireProtocol.PHASE_READY);

                    int totalChunks = (payload.length + chunkBytes - 1) / chunkBytes;
                    for (int seq = 0; seq < totalChunks; seq++) {
                        int off = seq * chunkBytes;
                        int len = Math.min(chunkBytes, payload.length - off);
                        c2.sendEnvelope(WsEnvelope.filePaste(
                                "k-p2-" + seq, survivingSessionId,
                                FilePasteWireProtocol.encodeChunk(tid2, seq, len),
                                Base64.getEncoder().encodeToString(Arrays.copyOfRange(payload, off, off + len))));
                        Assertions.assertThat(c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L).data())
                                .contains(FilePasteWireProtocol.PHASE_PROGRESS);
                    }
                    c2.sendEnvelope(WsEnvelope.filePaste(
                            "e-p2", survivingSessionId,
                            FilePasteWireProtocol.encodeEnd(tid2, totalChunks, payload.length, sha256),
                            null));
                    WsEnvelope committed = c2.awaitEnvelopeType(WsEnvelope.TYPE_FILE_PASTE, 8_000L);
                    java.util.Map<String, Object> commitCtrl = FilePasteWireProtocol.decodeControl(committed.data());
                    Assertions.assertThat(FilePasteWireProtocol.str(commitCtrl, "phase"))
                            .isEqualTo(FilePasteWireProtocol.PHASE_COMMITTED);
                    Assertions.assertThat(FilePasteWireProtocol.str(commitCtrl, "sha256Hex")).isEqualTo(sha256);
                    Path remoteFile = Path.of(FilePasteWireProtocol.str(commitCtrl, "remotePath"));
                    byte[] persisted = Files.readAllBytes(remoteFile);
                    Assertions.assertThat(persisted).hasSize(payload.length);
                    Assertions.assertThat(persisted).isEqualTo(payload);
                    Assertions.assertThat(ManagementFactory.getThreadMXBean().findDeadlockedThreads()).isNull();
                }
            }
        } finally {
            deleteTree(tmp);
        }
    }

    private static final class LatencyProxy implements AutoCloseable {
        private final long minOneWayDelayMs;
        private final long maxOneWayDelayMs;
        private final AtomicInteger packetCounter = new AtomicInteger();
        private final ServerSocket listener;
        private final ExecutorService pool = Executors.newCachedThreadPool();
        private final AtomicInteger upstreamPort = new AtomicInteger();
        private final CopyOnWriteArrayList<Socket> activeSockets = new CopyOnWriteArrayList<>();
        private final CountDownLatch closedLatch = new CountDownLatch(1);
        private volatile boolean closed;

        LatencyProxy(long oneWayDelayMs) throws IOException {
            this(oneWayDelayMs, oneWayDelayMs);
        }

        LatencyProxy(long minOneWayDelayMs, long maxOneWayDelayMs) throws IOException {
            this.minOneWayDelayMs = Math.max(0L, minOneWayDelayMs);
            this.maxOneWayDelayMs = Math.max(this.minOneWayDelayMs, maxOneWayDelayMs);
            this.listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
            pool.submit(this::acceptLoop);
        }

        private long nextDelayMs() {
            if (maxOneWayDelayMs <= minOneWayDelayMs) {
                return minOneWayDelayMs;
            }
            long span = maxOneWayDelayMs - minOneWayDelayMs + 1L;
            int idx = packetCounter.getAndIncrement() & 0x7FFF_FFFF;
            return minOneWayDelayMs + ((idx * 97L) % span);
        }

        int port() {
            return listener.getLocalPort();
        }

        void setUpstreamPort(int port) {
            upstreamPort.set(port);
        }

        void dropAllActiveLinks() {
            for (Socket s : activeSockets) {
                closeQuietly(s);
            }
            activeSockets.clear();
        }

        private void acceptLoop() {
            while (!closed) {
                try {
                    Socket client = listener.accept();
                    int upPort = upstreamPort.get();
                    if (upPort <= 0) {
                        closeQuietly(client);
                        continue;
                    }
                    Socket upstream = new Socket("127.0.0.1", upPort);
                    client.setTcpNoDelay(true);
                    upstream.setTcpNoDelay(true);
                    activeSockets.add(client);
                    activeSockets.add(upstream);
                    pool.submit(() -> relay(client, upstream));
                    pool.submit(() -> relay(upstream, client));
                } catch (IOException e) {
                    if (closed) {
                        return;
                    }
                }
            }
        }

        private void relay(Socket src, Socket dst) {
            byte[] buf = new byte[16 * 1024];
            try (InputStream in = src.getInputStream(); OutputStream out = dst.getOutputStream()) {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    long delayMs = nextDelayMs();
                    if (delayMs > 0L && closedLatch.await(delayMs, TimeUnit.MILLISECONDS)) {
                        return;
                    }
                    out.write(buf, 0, n);
                    out.flush();
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
            } finally {
                closeQuietly(src);
                closeQuietly(dst);
                activeSockets.remove(src);
                activeSockets.remove(dst);
            }
        }

        @Override
        public void close() {
            closed = true;
            closedLatch.countDown();
            closeQuietly(listener);
            dropAllActiveLinks();
            pool.shutdownNow();
        }
    }

    private static final class TestEnv {
        final BuildLockConfig cfg;
        final SSLContext srvSsl;
        final SSLContext cliSsl;
        final SSLContext relaySrvSsl;
        final SSLContext relayCliSsl;
        final KernelArpMacGate arpGate;
        final OidcTokenVerifier oidc;
        final PinnedEcdhE2eeChannel.IdentityMaterial srvId;
        final PinnedEcdhE2eeChannel.IdentityMaterial cliId;
        final KeyPair oidcKp;

        TestEnv(
                BuildLockConfig cfg,
                SSLContext srvSsl,
                SSLContext cliSsl,
                SSLContext relaySrvSsl,
                SSLContext relayCliSsl,
                KernelArpMacGate arpGate,
                OidcTokenVerifier oidc,
                PinnedEcdhE2eeChannel.IdentityMaterial srvId,
                PinnedEcdhE2eeChannel.IdentityMaterial cliId,
                KeyPair oidcKp) {
            this.cfg = cfg;
            this.srvSsl = srvSsl;
            this.cliSsl = cliSsl;
            this.relaySrvSsl = relaySrvSsl;
            this.relayCliSsl = relayCliSsl;
            this.arpGate = arpGate;
            this.oidc = oidc;
            this.srvId = srvId;
            this.cliId = cliId;
            this.oidcKp = oidcKp;
        }
    }

    private static EncryptedRendezvousBeacon.VerifiedBeacon discoverBeaconOverLoopbackFailoverHttps(
            TestEnv env, String oldBeacon, String newBeacon, long nowMs) throws Exception {
        String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                SALT_HEX, env.srvId.spkiSha256Hex(), env.cliId.spkiSha256Hex());
        HttpsServer failingRelay = null;
        HttpsServer staleRelay = null;
        HttpsServer freshRelay = null;
        synchronized (HttpsURLConnection.class) {
            SSLSocketFactory prevSslFactory = HttpsURLConnection.getDefaultSSLSocketFactory();
            HostnameVerifier prevHv = HttpsURLConnection.getDefaultHostnameVerifier();
            try {
                HttpsURLConnection.setDefaultSSLSocketFactory(env.relayCliSsl.getSocketFactory());
                HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> "127.0.0.1".equals(host));

                failingRelay = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                failingRelay.setHttpsConfigurator(new HttpsConfigurator(env.relaySrvSsl));
                failingRelay.createContext("/", ex -> {
                    ex.sendResponseHeaders(503, -1);
                    ex.close();
                });
                failingRelay.start();

                staleRelay = startBeaconRelay(env.relaySrvSsl, "/" + topicId + "/raw", oldBeacon + "\n");
                freshRelay = startBeaconRelay(env.relaySrvSsl, "/" + topicId + "/raw", oldBeacon + "\n" + newBeacon + "\n");

                String downUrl = "https://127.0.0.1:" + failingRelay.getAddress().getPort();
                String staleUrl = "https://127.0.0.1:" + staleRelay.getAddress().getPort();
                String freshUrl = "https://127.0.0.1:" + freshRelay.getAddress().getPort();
                return EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                        List.of(downUrl, staleUrl, freshUrl),
                        SALT_HEX,
                        env.srvId.spkiSha256Hex(),
                        env.cliId.spkiSha256Hex(),
                        nowMs,
                        3_000);
            } finally {
                HttpsURLConnection.setDefaultSSLSocketFactory(prevSslFactory);
                HttpsURLConnection.setDefaultHostnameVerifier(prevHv);
                for (HttpsServer srv : new HttpsServer[]{failingRelay, staleRelay, freshRelay}) {
                    if (srv != null) {
                        srv.stop(0);
                    }
                }
            }
        }
    }

    private static HttpsServer startBeaconRelay(SSLContext serverCtx, String path, String body) throws IOException {
        HttpsServer srv = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
        srv.createContext(path, ex -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(bytes);
            }
        });
        srv.start();
        return srv;
    }

    private static TestEnv buildEnv(Path tmp) throws Exception {
        Path srvP12 = tmp.resolve("srv.p12");
        Path cliP12 = tmp.resolve("cli.p12");
        char[] pass = "e2e-synthetic-pass".toCharArray();
        genEcP12(srvP12, "chaos-server", pass);
        genEcP12(cliP12, "apple-client", pass);

        KeyStore srvKs = loadP12(srvP12, pass);
        KeyStore cliKs = loadP12(cliP12, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

        String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, HOST_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_SEAL);
        String oidcHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, hostHwHash, phoneMacHash, phoneDevHash, oidcHash,
                OIDC_CLIENT_ID, cliId.spkiSha256Hex(), srvP12.toString(), pass, false, true);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) oidcKp.getPublic();
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"e2e-kid\","
                + "\"n\":\"" + b64UrlUnsigned(pub.getModulus()) + "\","
                + "\"e\":\"" + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";

        OidcTokenVerifier oidc = new OidcTokenVerifier(
                cfg.withOidcEndpoints(LOCAL_OIDC_ISSUER, LOCAL_OIDC_JWKS),
                () -> new OidcTokenVerifier.JwksResponse(jwks, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                cfg,
                tmp.resolve("absent-arp"),
                (argv, t) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, pass, cliId.spkiSha256Hex());
        SSLContext cliSsl = PinnedMtlsFactory.createClientSslContext(cliKs, pass, srvId.spkiSha256Hex());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(srvKs, pass);
        SSLContext relaySrvSsl = SSLContext.getInstance("TLSv1.3");
        relaySrvSsl.init(kmf.getKeyManagers(), null, new SecureRandom());
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null, null);
        trust.setCertificateEntry("chaos-server", srvKs.getCertificate("chaos-server"));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext relayCliSsl = SSLContext.getInstance("TLSv1.3");
        relayCliSsl.init(null, tmf.getTrustManagers(), new SecureRandom());
        return new TestEnv(cfg, srvSsl, cliSsl, relaySrvSsl, relayCliSsl, arpGate, oidc, srvId, cliId, oidcKp);
    }

    private static MtlsWebSocketServer newServer(TestEnv env, PtySessionManager ptyMgr) throws Exception {
        return new MtlsWebSocketServer(
                env.cfg, env.srvSsl, 0, InetAddress.getLoopbackAddress(), env.arpGate, env.oidc, ptyMgr, env.srvId);
    }

    private static MtlsWsTestClient connectMtlsClient(TestEnv env, int port) throws Exception {
        SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(env.cliSsl, "127.0.0.1", port, 8_000, 8_000);
        sock.setTcpNoDelay(true);
        InputStream in = sock.getInputStream();
        OutputStream out = sock.getOutputStream();
        performWsUpgrade(in, out, port);
        return new MtlsWsTestClient(env, sock, in, out);
    }

    private static final class MtlsWsTestClient implements AutoCloseable {
        final TestEnv env;
        final SSLSocket sslSocket;
        final InputStream in;
        final OutputStream out;

        MtlsWsTestClient(TestEnv env, SSLSocket sslSocket, InputStream in, OutputStream out) {
            this.env = env;
            this.sslSocket = sslSocket;
            this.in = in;
            this.out = out;
        }

        void authHello() throws Exception {
            String idToken = signRs256Jwt(env.oidcKp, "e2e-kid", OIDC_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
            byte[] nb = new byte[16];
            new SecureRandom().nextBytes(nb);
            String nonceHex = LockHashEngine.encodeHexLower(nb);
            long ts = System.currentTimeMillis();
            String devHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_SEAL);
            String transcript = "AUTH_HELLO|" + idToken + "|" + devHash + "|" + devHash + "|"
                    + ts + "|" + nonceHex + "|" + env.srvId.spkiSha256Hex();
            String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
            String json = "{\"type\":\"AUTH_HELLO\","
                    + "\"idToken\":\"" + idToken + "\","
                    + "\"clientAndroidIdHash\":\"" + devHash + "\","
                    + "\"clientDeviceSealHash\":\"" + devHash + "\","
                    + "\"timestampMs\":" + ts + ","
                    + "\"nonceHex\":\"" + nonceHex + "\","
                    + "\"transcriptHmacHex\":\"" + hmac + "\"}";
            writeMaskedText(out, json);
            WsEnvelope ok = awaitEnvelopeType(WsEnvelope.TYPE_AUTH_OK, 8_000L);
            Assertions.assertThat(ok.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
        }

        String startSession(String title, String cwd) throws Exception {
            String reqId = "start-" + UUID.randomUUID().toString().substring(0, 8);
            sendEnvelope(WsEnvelope.sessionStart(reqId, title, cwd, 80, 24, null));
            long deadline = System.currentTimeMillis() + 8_000L;
            String sid = null;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(100L, deadline - System.currentTimeMillis());
                sslSocket.setSoTimeout(rem);
                String raw = readUnmaskedText(in);
                Assertions.assertThat(raw).as("Unexpected EOF waiting for SESSION_LIST").isNotNull();
                WsEnvelope ev = WsEnvelopeCodec.decode(raw);
                if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && reqId.equals(ev.requestId())) {
                    sid = ev.sessionId();
                    if (sid == null || sid.isBlank()) {
                        for (io.shafthq.chaosterm.core.SessionSummary s : ev.sessions()) {
                            if (title.equals(s.title())) {
                                sid = s.sessionId();
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            Assertions.assertThat(sid).as("Session ID for " + title).isNotBlank();
            sendEnvelope(WsEnvelope.sessionAttach("att-" + reqId, sid));
            return sid;
        }

        void sendInput(String sid, String text) throws Exception {
            String b64 = Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
            writeMaskedText(out, "{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + sid
                    + "\",\"dataBase64\":\"" + b64 + "\"}");
        }

        void sendEnvelope(WsEnvelope envlp) throws Exception {
            writeMaskedText(out, WsEnvelopeCodec.encode(envlp));
        }

        WsEnvelope awaitEnvelopeType(String type, long timeoutMs) throws Exception {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(100L, deadline - System.currentTimeMillis());
                sslSocket.setSoTimeout(rem);
                String raw = readUnmaskedText(in);
                Assertions.assertThat(raw).as("Unexpected EOF waiting for " + type).isNotNull();
                WsEnvelope ev = WsEnvelopeCodec.decode(raw);
                if (type.equals(ev.type())) {
                    return ev;
                }
            }
            throw new AssertionError("Timed out waiting for envelope type " + type);
        }

        boolean awaitSessionOutputContains(String sid, String needle, long timeoutMs) throws Exception {
            return collectSessionOutputUntilContains(sid, needle, timeoutMs).contains(needle);
        }

        String collectSessionOutputUntilContains(String sid, String needle, long timeoutMs) throws Exception {
            long deadline = System.currentTimeMillis() + timeoutMs;
            StringBuilder acc = new StringBuilder();
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(100L, deadline - System.currentTimeMillis());
                sslSocket.setSoTimeout(rem);
                String raw = readUnmaskedText(in);
                if (raw == null) {
                    return acc.toString();
                }
                WsEnvelope ev = WsEnvelopeCodec.decode(raw);
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && sid.equals(ev.sessionId())) {
                    acc.append(new String(ev.decodeDataBytes(), StandardCharsets.UTF_8));
                    if (acc.indexOf(needle) >= 0) {
                        return acc.toString();
                    }
                }
            }
            return acc.toString();
        }

        @Override
        public void close() {
            closeQuietly(sslSocket);
        }
    }

    private static String extractJsonField(String json, String key) {
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) {
            return "";
        }
        int start = idx + marker.length();
        int end = json.indexOf('"', start);
        return end > start ? json.substring(start, end) : "";
    }

    private static void performWsUpgrade(InputStream in, OutputStream out, int port) throws Exception {
        byte[] wsKeyBytes = new byte[16];
        new SecureRandom().nextBytes(wsKeyBytes);
        String wsKey = Base64.getEncoder().encodeToString(wsKeyBytes);
        String req = "GET /chaosterm/ws HTTP/1.1\r\n"
                + "Host: 127.0.0.1:" + port + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int st = 0;
        while (st < 4) {
            int b = in.read();
            if (b < 0) {
                break;
            }
            buf.write(b);
            st = switch (st) {
                case 0 -> b == '\r' ? 1 : 0;
                case 1 -> b == '\n' ? 2 : 0;
                case 2 -> b == '\r' ? 3 : 0;
                case 3 -> b == '\n' ? 4 : 0;
                default -> 0;
            };
        }
        Assertions.assertThat(buf.toString(StandardCharsets.US_ASCII)).startsWith("HTTP/1.1 101");
    }

    private static void writeMaskedText(OutputStream out, String text) throws Exception {
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x21, 0x43, 0x65, (byte) 0x87};
        ByteArrayOutputStream frame = new ByteArrayOutputStream(payload.length + 14);
        frame.write(0x81);
        if (payload.length <= 125) {
            frame.write(0x80 | payload.length);
        } else if (payload.length <= 0xFFFF) {
            frame.write(0x80 | 126);
            frame.write((payload.length >>> 8) & 0xFF);
            frame.write(payload.length & 0xFF);
        } else {
            frame.write(0x80 | 127);
            long l = payload.length;
            for (int shift = 56; shift >= 0; shift -= 8) {
                frame.write((int) ((l >>> shift) & 0xFF));
            }
        }
        frame.write(mask);
        for (int i = 0; i < payload.length; i++) {
            frame.write(payload[i] ^ mask[i & 3]);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    private static String readUnmaskedText(InputStream in) throws Exception {
        while (true) {
            int b0 = in.read();
            if (b0 < 0) {
                return null;
            }
            int b1 = in.read();
            if (b1 < 0) {
                return null;
            }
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
            if (len < 0 || len > 4 * 1024 * 1024) {
                throw new IOException("Frame length exceeds test cap: " + len);
            }
            byte[] buf = in.readNBytes((int) len);
            if (opcode == 0x8) {
                return null;
            }
            if (opcode == 0x1) {
                return new String(buf, StandardCharsets.UTF_8);
            }
        }
    }

    private static String signRs256Jwt(KeyPair kp, String kid, String aud, String sub, String email) throws Exception {
        long now = Instant.now().getEpochSecond();
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payload = "{\"iss\":\"" + LOCAL_OIDC_ISSUER + "\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":true,\"iat\":" + (now - 2) + ",\"exp\":" + (now + 3600) + "}";
        String signingInput = enc.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + enc.encodeToString(sig.sign());
    }

    private static void genEcP12(Path path, String alias, char[] pass) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                TestBinaryPaths.resolveKeytoolBinaryPath(), "-genkeypair", "-keystore", path.toString(),
                "-storetype", "PKCS12", "-storepass:env", "CT_TEST_KS_PASS", "-keypass:env", "CT_TEST_KS_PASS",
                "-alias", alias, "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-validity", "30", "-dname", "CN=" + alias + ", O=ExampleTest")
                .redirectErrorStream(true);
        pb.environment().put("CT_TEST_KS_PASS", new String(pass));
        Process p = pb.start();
        byte[] out = p.getInputStream().readAllBytes();
        if (!p.waitFor(20L, TimeUnit.SECONDS) || p.exitValue() != 0) {
            p.destroyForcibly();
            throw new IllegalStateException("keytool failed: " + new String(out, StandardCharsets.UTF_8));
        }
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static KeyStore loadP12(Path path, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static String b64UrlUnsigned(BigInteger bi) {
        byte[] b = bi.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            b = Arrays.copyOfRange(b, 1, b.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static String newIsolatedTmuxSocket() {
        return "chaosterm-e2e-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void deleteTree(Path root) {
        try (var stream = Files.walk(root)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}
