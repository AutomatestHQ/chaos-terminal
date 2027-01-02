package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.EncryptedRendezvousBeacon;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import java.net.Socket;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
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
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Cross-slice E2E TestNG verification simulating the exact JSON frames, transcript HMACs,
 * mutual CHAOS MAC proof HMAC, Base64 PTY command streaming, and TrueColor ANSI rendering
 * performed by Android's MtlsWsClient against CHAOS's MtlsWebSocketServer over TLS 1.3 mTLS.
 */
public final class AndroidClientWireCompatibilityTest {

    private static final String SALT_HEX = "ca22b3d518b72079bc59b7bda5c7724c9120ffce2fc1e225b7a77d2a903679c1";
    private static final String CHAOS_PREIMAGE = "a8:5e:45:aa:bb:cc|0123456789abcdef0123456789abcdef|dev-workstation";
    private static final String PHONE_WIFI_MAC = "24:fc:e5:11:22:33";
    private static final String PHONE_ENROLL_SEAL = "A1B2-C3D4-E5F6-0718";
    private static final String OIDC_SUB = "100000000000000000000";
    private static final String OIDC_EMAIL = "owner.host@example.com";
    private static final String OAUTH_CLIENT_ID = "987654321-mobileclient.apps.example.invalid";

    @Test(groups = "posix-pty")
    public void verifyAndroidMtlsWsClientProtocolEndToEnd() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-e2e-wire");
        Path serverP12 = tmpDir.resolve("server.p12");
        Path clientP12 = tmpDir.resolve("client.p12");
        char[] ksPass = "test-mtls-pass-2026".toCharArray();

        genEcP12(serverP12, "chaos-server", new String(ksPass));
        genEcP12(clientP12, "android-client", new String(ksPass));

        KeyStore srvKs = loadP12(serverP12, ksPass);
        KeyStore cliKs = loadP12(clientP12, ksPass);
        String serverSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) srvKs.getCertificate("chaos-server"));
        String clientSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) cliKs.getCertificate("android-client"));

        String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CHAOS_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_ENROLL_SEAL);
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);

        BuildLockConfig serverCfg = new BuildLockConfig(
                SALT_HEX, hostHwHash, phoneMacHash, phoneDevHash, oidcIdHash,
                OAUTH_CLIENT_ID, clientSpkiHex, serverP12.toString(), ksPass, false, true);

        // Prepare RSA-2048 OIDC ID token & mock OIDC JWKS
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
        String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"kid\":\"gkey-1\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";

        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                serverCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                serverCfg,
                tmpDir.resolve("absent-arp"),
                (argv, timeoutMs) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_WIFI_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, clientSpkiHex);
        SSLContext cliSsl = PinnedMtlsFactory.createClientSslContext(cliKs, ksPass, serverSpkiHex);

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket());
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), arpGate, oidcVerifier, ptyMgr)) {
            server.start();
            int port = server.boundPort();

            String idToken = signRs256Jwt(oidcKp, "gkey-1", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);

            try (SSLSocket cliSock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    cliSsl, "127.0.0.1", port, 5000, 5000)) {
                InputStream in = cliSock.getInputStream();
                OutputStream out = cliSock.getOutputStream();

                // 1. Perform HTTP/1.1 WebSocket Upgrade identical to Android MtlsWsClient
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
                String upgradeResp = readHttpHeaders(in);
                Assertions.assertThat(upgradeResp.startsWith("HTTP/1.1 101")).as("%s", "Expected 101 upgrade").isTrue();

                // 2. Send Android MtlsWsClient AUTH_HELLO with transcriptHmacHex & clientDeviceSealHash
                String clientNonceHex = "0102030405060708090a0b0c0d0e0f10";
                long ts = System.currentTimeMillis();
                String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid123|mobile-client|DEV-PHONE-01");
                String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_ENROLL_SEAL);
                String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                        + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + serverSpkiHex;
                String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(SALT_HEX), transcript);

                String androidHelloJson = "{"
                        + "\"type\":\"AUTH_HELLO\","
                        + "\"idToken\":\"" + idToken + "\","
                        + "\"clientAndroidIdHash\":\"" + clientAndroidIdHash + "\","
                        + "\"clientDeviceSealHash\":\"" + clientDeviceSealHash + "\","
                        + "\"timestampMs\":" + ts + ","
                        + "\"nonceHex\":\"" + clientNonceHex + "\","
                        + "\"transcriptHmacHex\":\"" + transcriptHmacHex + "\""
                        + "}";
                writeMaskedText(out, androidHelloJson);

                // 3. Verify AUTH_OK mutual CHAOS MAC proof HMAC identically to Android MtlsWsClient!
                WsEnvelope authOk = WsEnvelopeCodec.decode(readUnmaskedText(in));
                Assertions.assertThat(authOk.type()).isEqualTo("AUTH_OK");
                Assertions.assertThat(authOk.serverNonceHex()).isNotNull();
                Assertions.assertThat(authOk.hostMacProofHmacHex()).isNotNull();

                String expectedProofTranscript = "AUTH_OK|" + clientNonceHex + "|"
                        + authOk.serverNonceHex() + "|" + serverSpkiHex;
                String expectedProof = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(hostHwHash), expectedProofTranscript);
                Assertions.assertThat(LockHashEngine.constantTimeEqualsHex(expectedProof, authOk.hostMacProofHmacHex())).as("%s", "Mutual CHAOS MAC proof HMAC must match!").isTrue();

                // Drain initial SESSION_LIST
                WsEnvelope initialList = WsEnvelopeCodec.decode(readUnmaskedText(in));
                Assertions.assertThat(initialList.type()).isEqualTo("SESSION_LIST");

                // 4. Spawn a new PTY terminal from Android
                writeMaskedText(out, "{\"type\":\"SESSION_START\",\"title\":\"Mobile-Tab-1\",\"cwd\":\"/tmp\",\"cols\":96,\"rows\":36,\"shell\":\"/bin/bash\"}");

                String newSessionId = null;
                long deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && newSessionId == null) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(readUnmaskedText(in));
                    if ("SESSION_LIST".equals(ev.type()) && !ev.sessions().isEmpty()) {
                        newSessionId = ev.createdSessionId() != null
                                ? ev.createdSessionId()
                                : ev.sessions().get(0).sessionId();
                    }
                }
                Assertions.assertThat(newSessionId).as("%s", "Expected createdSessionId from SESSION_START").isNotNull();

                // 5. Send Agent Chat Bubble command with 24-bit TrueColor ANSI Ion Blue (#2F7DFF = 47,125,255)
                String cmd = "printf '\\033[1;38;2;47;125;255mQUANTUM_MOBILE_OK\\033[0m\\n'\n";
                String cmdB64 = Base64.getEncoder().encodeToString(cmd.getBytes(StandardCharsets.UTF_8));
                writeMaskedText(out, "{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + newSessionId
                        + "\",\"dataBase64\":\"" + cmdB64 + "\"}");

                AnsiTerminalBuffer androidBuffer = new AnsiTerminalBuffer(96, 36, 4000);
                boolean sawTrueColorSpan = false;
                deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && !sawTrueColorSpan) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(readUnmaskedText(in));
                    if ("SESSION_OUTPUT".equals(ev.type()) && newSessionId.equals(ev.sessionId())) {
                        androidBuffer.feedBytes(Base64.getDecoder().decode(ev.dataBase64()));
                        for (AnsiTerminalBuffer.StyledLine line : androidBuffer.snapshotLines()) {
                            for (AnsiTerminalBuffer.StyledSpan span : line.spans()) {
                                if (span.text().contains("QUANTUM_MOBILE_OK")
                                        && span.fgArgb() == 0xFF2F7DFF
                                        && span.bold()) {
                                    sawTrueColorSpan = true;
                                }
                            }
                        }
                    }
                }
                Assertions.assertThat(sawTrueColorSpan).as("%s", "Android AnsiTerminalBuffer parsed bold 24-bit TrueColor Ion Blue output from live CHAOS PTY!").isTrue();

                // 6. Stop session from Android vertical tab close button
                writeMaskedText(out, "{\"type\":\"SESSION_STOP\",\"sessionId\":\"" + newSessionId + "\",\"force\":true}");
            }
        }
    }


    @Test(groups = "posix-pty")
    public void verifyInternetRelayPinnedEcdhAes256GcmEndToEndAndMitmRejection() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-internet-e2ee");
        Path serverP12 = tmpDir.resolve("server.p12");
        Path clientP12 = tmpDir.resolve("client.p12");
        Path rogueP12 = tmpDir.resolve("rogue.p12");
        char[] ksPass = "internet-e2ee-2026".toCharArray();

        genEcP12(serverP12, "chaos-server", new String(ksPass));
        genEcP12(clientP12, "android-client", new String(ksPass));
        genEcP12(rogueP12, "rogue-attacker", new String(ksPass));

        KeyStore srvKs = loadP12(serverP12, ksPass);
        KeyStore cliKs = loadP12(clientP12, ksPass);
        KeyStore rogueKs = loadP12(rogueP12, ksPass);

        PinnedEcdhE2eeChannel.IdentityMaterial srvId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, ksPass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, ksPass);
        PinnedEcdhE2eeChannel.IdentityMaterial rogueId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(rogueKs, ksPass);

        String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CHAOS_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
        String phoneSerialHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "TESTSERIAL999");
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);

        BuildLockConfig serverCfg = new BuildLockConfig(
                SALT_HEX, hostHwHash, phoneMacHash, phoneSerialHash, oidcIdHash,
                OAUTH_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), ksPass, false, true);

        // Verify hybrid KernelArpMacGate admits public Internet WAN IP (e.g. 156.204.10.25 Egypt 5G) into crypto gate
        // while STILL rejecting wrong L2 MAC on local Wi-Fi!
        KernelArpMacGate hybridGate = new KernelArpMacGate(
                serverCfg,
                tmpDir.resolve("absent-arp"),
                (argv, t) -> argv.contains("192.168.100.99")
                        ? Optional.of("192.168.100.99 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n")
                        : Optional.empty(),
                false,
                false);
        Assertions.assertThat(hybridGate.evaluate(InetAddress.getByName("156.204.10.25"))
                        instanceof KernelArpMacGate.GateDecision.AllowedInternetCryptoBound).as("%s", "Public 5G WAN IP must enter cryptographic E2EE/mTLS gate").isTrue();
        Assertions.assertThat(hybridGate.evaluate(InetAddress.getByName("192.168.100.99"))
                        instanceof KernelArpMacGate.GateDecision.Rejected).as("%s", "Same-subnet LAN peer with unapproved L2 MAC must STILL be rejected immediately!").isTrue();

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
        String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"kid\":\"gkey-wan\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";

        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                serverCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                Clock.systemUTC());
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, cliId.spkiSha256Hex());

        try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket());
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), hybridGate, oidcVerifier, ptyMgr, srvId)) {
            server.start();
            int relayPort = server.startLoopbackInternetRelay(0);
            String hkdfCtx = SALT_HEX + "|" + hostHwHash;

            // Negative Test: Rogue Internet client without pinned ECDSA P-256 key MUST be dropped on frame #1!
            try (Socket rogueSock = new Socket("127.0.0.1", relayPort)) {
                rogueSock.setSoTimeout(3000);
                InputStream rIn = rogueSock.getInputStream();
                OutputStream rOut = rogueSock.getOutputStream();
                performWsUpgrade(rIn, rOut, relayPort);
                PinnedEcdhE2eeChannel.ClientHandshakeState rogueHs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(rogueId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(rOut, rogueHs.initFrameJson());
                int eofOrClose = rIn.read();
                Assertions.assertThat(eofOrClose == -1 || eofOrClose == 0x88).as("%s", "Rogue Internet client must be disconnected immediately!").isTrue();
            }

            // Positive Test: Enrolled phone over Internet WSS Relay with full AES-256-GCM E2EE!
            try (Socket wanSock = new Socket("127.0.0.1", relayPort)) {
                wanSock.setSoTimeout(5000);
                InputStream in = wanSock.getInputStream();
                OutputStream out = wanSock.getOutputStream();
                performWsUpgrade(in, out, relayPort);

                PinnedEcdhE2eeChannel.ClientHandshakeState clientHs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(out, clientHs.initFrameJson());
                String replyJson = readUnmaskedText(in);
                PinnedEcdhE2eeChannel e2ee = clientHs.completeWithServerReply(replyJson);

                String idToken = signRs256Jwt(oidcKp, "gkey-wan", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
                String clientNonceHex = "fedcba9876543210fedcba9876543210";
                long ts = System.currentTimeMillis();
                String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid-wan|mobile-client|DEV-PHONE-01");
                String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, "TESTSERIAL999");
                String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                        + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + srvId.spkiSha256Hex();
                String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(SALT_HEX), transcript);

                String plainHello = "{"
                        + "\"type\":\"AUTH_HELLO\","
                        + "\"idToken\":\"" + idToken + "\","
                        + "\"clientAndroidIdHash\":\"" + clientAndroidIdHash + "\","
                        + "\"clientDeviceSealHash\":\"" + clientDeviceSealHash + "\","
                        + "\"timestampMs\":" + ts + ","
                        + "\"nonceHex\":\"" + clientNonceHex + "\","
                        + "\"transcriptHmacHex\":\"" + transcriptHmacHex + "\""
                        + "}";
                // Every byte over the Internet tunnel is AES-256-GCM ciphertext!
                String sealedHello = e2ee.sealUtf8Frame(plainHello);
                Assertions.assertThat(sealedHello.contains(idToken)).as("%s", "OIDC JWT must never appear in cleartext over Internet relay!").isFalse();
                writeMaskedText(out, sealedHello);

                WsEnvelope authOk = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                Assertions.assertThat(authOk.type()).isEqualTo("AUTH_OK");

                // Drain SESSION_LIST & run a real command over Internet E2EE!
                WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                writeMaskedText(out, e2ee.sealUtf8Frame(
                        "{\"type\":\"SESSION_START\",\"title\":\"5G-Internet-Tab\",\"cwd\":\"/tmp\",\"cols\":90,\"rows\":30,\"shell\":\"/bin/bash\"}"));

                String wanSessionId = null;
                long deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && wanSessionId == null) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    if ("SESSION_LIST".equals(ev.type()) && !ev.sessions().isEmpty()) {
                        wanSessionId = ev.createdSessionId();
                    }
                }
                Assertions.assertThat(wanSessionId).isNotNull();

                String cmdB64 = Base64.getEncoder().encodeToString("echo INTERNET_5G_E2EE_OK\n".getBytes(StandardCharsets.UTF_8));
                writeMaskedText(out, e2ee.sealUtf8Frame(
                        "{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + wanSessionId + "\",\"dataBase64\":\"" + cmdB64 + "\"}"));

                StringBuilder outAcc = new StringBuilder();
                deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && !outAcc.toString().contains("INTERNET_5G_E2EE_OK")) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    if ("SESSION_OUTPUT".equals(ev.type())) {
                        outAcc.append(new String(Base64.getDecoder().decode(ev.dataBase64()), StandardCharsets.UTF_8));
                    }
                }
                Assertions.assertThat(outAcc.toString().contains("INTERNET_5G_E2EE_OK")).isTrue();
                writeMaskedText(out, e2ee.sealUtf8Frame("{\"type\":\"SESSION_STOP\",\"sessionId\":\"" + wanSessionId + "\",\"force\":true}"));
            }
        }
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
        Assertions.assertThat(readHttpHeaders(in).startsWith("HTTP/1.1 101")).isTrue();
    }

    private static void genEcP12(Path path, String alias, String pass) throws Exception {
        Process p = new ProcessBuilder(
                TestBinaryPaths.resolveKeytoolBinaryPath(), "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                "-storepass", pass, "-keypass", pass, "-alias", alias,
                "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-validity", "30", "-dname", "CN=" + alias + ", O=Automatest"
        ).start();
        Assertions.assertThat(p.waitFor()).isEqualTo(0);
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
            byte[] trimmed = new byte[b.length - 1];
            System.arraycopy(b, 1, trimmed, 0, trimmed.length);
            b = trimmed;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String signRs256Jwt(KeyPair kp, String kid, String aud, String sub, String email) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payload = "{\"iss\":\"https://idp.example.invalid\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":true,\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}";
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String signingInput = enc.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + enc.encodeToString(sig.sign());
    }

    private static String readHttpHeaders(InputStream in) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0;
        while (true) {
            int b = in.read();
            if (b < 0) break;
            buf.write(b);
            state = switch (state) {
                case 0 -> b == '\r' ? 1 : 0;
                case 1 -> b == '\n' ? 2 : 0;
                case 2 -> b == '\r' ? 3 : 0;
                case 3 -> b == '\n' ? 4 : 0;
                default -> 0;
            };
            if (state == 4) break;
        }
        return buf.toString(StandardCharsets.US_ASCII);
    }

    private static void writeMaskedText(OutputStream out, String text) throws Exception {
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
        out.write(0x81);
        if (payload.length <= 125) {
            out.write(0x80 | payload.length);
        } else {
            out.write(0x80 | 126);
            out.write((payload.length >>> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        }
        out.write(mask);
        for (int i = 0; i < payload.length; i++) {
            out.write(payload[i] ^ mask[i & 3]);
        }
        out.flush();
    }

    private static String readUnmaskedText(InputStream in) throws Exception {
        while (true) {
            int b0 = in.read();
            int b1 = in.read();
            int opcode = b0 & 0x0F;
            int len = b1 & 0x7F;
            if (len == 126) {
                len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
            } else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; i++) len = (len << 8) | (in.read() & 0xFF);
            }
            byte[] buf = in.readNBytes(len);
            if (opcode == 0x1) {
                return new String(buf, StandardCharsets.UTF_8);
            }
        }
    }

    @Test
    public void verifyEncryptedRendezvousBeaconAutoDiscoveryAndTamperRejection() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-beacon-test");
        Path srvP12 = tmpDir.resolve("srv.p12");
        Path cliP12 = tmpDir.resolve("cli.p12");
        Path rogueP12 = tmpDir.resolve("rogue.p12");
        char[] pass = "beacon-test-2026".toCharArray();

        genEcP12(srvP12, "chaos-server", new String(pass));
        genEcP12(cliP12, "android-client", new String(pass));
        genEcP12(rogueP12, "rogue-server", new String(pass));

        PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(srvP12, pass), pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(cliP12, pass), pass);
        PinnedEcdhE2eeChannel.IdentityMaterial rogueId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(rogueP12, pass), pass);

        long now = System.currentTimeMillis();
        String wssUrl = "wss://post-reboot-auto-sync.trycloudflare.com";
        String sealed = EncryptedRendezvousBeacon.sealBeacon(
                wssUrl, now, SALT_HEX, srvId, cliId.spkiSha256Hex());

        Assertions.assertThat(sealed.contains("trycloudflare")).as("%s", "Encrypted beacon must contain zero plaintext URL bytes!").isFalse();

        EncryptedRendezvousBeacon.VerifiedBeacon opened = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                sealed, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now);
        Assertions.assertThat(opened.wssUrl()).isEqualTo(wssUrl);
        Assertions.assertThat(opened.timestampMs()).isEqualTo(now);

        // Rogue server signature MUST fail SPKI pin check before decryption!
        String rogueSealed = EncryptedRendezvousBeacon.sealBeacon(
                "wss://evil-mitm.trycloudflare.com", now, SALT_HEX, rogueId, cliId.spkiSha256Hex());
        Assertions.assertThatExceptionOfType(java.security.GeneralSecurityException.class).isThrownBy(() -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        rogueSealed, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now)).actual();
    }

    private static String signRsaJwt(java.security.PrivateKey priv, String kid, String aud, String sub, String email, long nowSec) throws Exception {
        java.util.Base64.Encoder enc = java.util.Base64.getUrlEncoder().withoutPadding();
        String h = enc.encodeToString(("{\"alg\":\"RS256\",\"kid\":\"" + kid + "\",\"typ\":\"JWT\"}").getBytes(StandardCharsets.UTF_8));
        String p = enc.encodeToString(("{\"iss\":\"https://idp.example.invalid\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email + "\",\"email_verified\":true,\"iat\":"
                + (nowSec - 5) + ",\"exp\":" + (nowSec + 3600) + "}").getBytes(StandardCharsets.UTF_8));
        java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
        sig.initSign(priv);
        sig.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + enc.encodeToString(sig.sign());
    }

    private static void readHttpUpgradeHeaders(InputStream in) throws Exception {
        int st = 0;
        while (st < 4) {
            int b = in.read();
            if (b < 0) throw new java.io.EOFException("EOF in HTTP upgrade");
            st = switch (st) {
                case 0 -> (b == '\r') ? 1 : 0;
                case 1 -> (b == '\n') ? 2 : 0;
                case 2 -> (b == '\r') ? 3 : 0;
                case 3 -> (b == '\n') ? 4 : 0;
                default -> 0;
            };
        }
    }

    @Test(groups = "posix-pty")
    public void verifyCycle3AuthOkStrictOrderingAndFairMultiTabQueueIsolation() throws Exception {
        // TC-ADV2-04a: Spawn unattached tmux session inside poll window right before AUTH_HELLO -> frame[0] MUST be AUTH_OK!
        String raceSock = "chaosterm_auth_race_" + java.util.UUID.randomUUID().toString().substring(0, 8);
        Path tmpDir = Files.createTempDirectory("chaosterm-c3-wire");
        Path srvP12 = tmpDir.resolve("srv.p12");
        Path cliP12 = tmpDir.resolve("cli.p12");
        Path arpFile = tmpDir.resolve("arp");
        char[] pass = "c3-wire-2026".toCharArray();

        genEcP12(srvP12, "chaos-server", new String(pass));
        genEcP12(cliP12, "android-client", new String(pass));

        java.security.KeyStore srvKs = loadP12(srvP12, pass);
        java.security.KeyStore cliKs = loadP12(cliP12, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial srvId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

        String phoneMac = "a4:c3:f0:11:22:33";
        String hostLockHash = io.shafthq.chaosterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "host-hw-c3");
        String macHash = io.shafthq.chaosterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, phoneMac);
        String devHash = io.shafthq.chaosterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "mobile-client-c3");
        String clientId = "6602-c3.apps.example.invalid";
        String oidcHash = io.shafthq.chaosterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "sub-c3|dev@example.com");

        Files.writeString(arpFile,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + phoneMac + "     *        lo\n",
                StandardCharsets.UTF_8);

        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, hostLockHash, macHash, devHash, oidcHash,
                clientId, cliId.spkiSha256Hex(), srvP12.toString(), pass);
        javax.net.ssl.SSLContext srvSsl = io.shafthq.chaosterm.core.PinnedMtlsFactory.createServerSslContext(
                srvKs, pass, cliId.spkiSha256Hex());

        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        java.security.KeyPair rsa = kpg.generateKeyPair();
        java.security.interfaces.RSAPublicKey pub = (java.security.interfaces.RSAPublicKey) rsa.getPublic();
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"c3k\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\""
                + b64UrlUnsigned(pub.getModulus()) + "\",\"e\":\""
                + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";
        long nowSec = System.currentTimeMillis() / 1000L;
        String jwt = signRsaJwt(rsa.getPrivate(), "c3k", clientId, "sub-c3", "dev@example.com", nowSec);

        OidcTokenVerifier oidc = new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"), () -> new OidcTokenVerifier.JwksResponse(jwks, java.util.Optional.of("max-age=600")), java.time.Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(cfg, arpFile, (a, t) -> java.util.Optional.empty(), false);

        try (PtySessionManager pty = new PtySessionManager(true, raceSock, "headless");
             MtlsWebSocketServer ws = new MtlsWebSocketServer(
                     cfg, srvSsl, 0, java.net.InetAddress.getByName("127.0.0.1"), arpGate, oidc, pty, srvId)) {
            int relayPort = ws.startLoopbackInternetRelay(0);
            new ProcessBuilder(resolveSystemBinary("tmux"), "-L", raceSock, "new-session", "-d", "-s", "chaos-desk-213412-5501", "-x", "180", "-y", "44", "/bin/sh")
                    .redirectErrorStream(true).start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);

            try (java.net.Socket s = new java.net.Socket("127.0.0.1", relayPort)) {
                s.setSoTimeout(5000);
                InputStream in = s.getInputStream();
                java.io.OutputStream out = s.getOutputStream();
                String wsKey = java.util.Base64.getEncoder().encodeToString("0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
                out.write(("GET /chaosterm/ws HTTP/1.1\r\nHost: 127.0.0.1:" + relayPort
                        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
                        + wsKey + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                readHttpUpgradeHeaders(in);

                String hkdfCtx = SALT_HEX + "|" + hostLockHash;
                PinnedEcdhE2eeChannel.ClientHandshakeState hs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(out, hs.initFrameJson());
                PinnedEcdhE2eeChannel ch = hs.completeWithServerReply(readUnmaskedText(in));

                long ts = System.currentTimeMillis();
                String nonce = "fedcba9876543210fedcba9876543210";
                String transcript = "AUTH_HELLO|" + jwt + "|" + devHash + "|" + devHash + "|" + ts + "|" + nonce + "|" + srvId.spkiSha256Hex();
                String hmac = io.shafthq.chaosterm.core.LockHashEngine.hmacSha256Hex(
                        io.shafthq.chaosterm.core.LockHashEngine.decodeHex(SALT_HEX), transcript);
                String hello = "{\"type\":\"AUTH_HELLO\",\"idToken\":\"" + jwt
                        + "\",\"clientAndroidIdHash\":\"" + devHash
                        + "\",\"clientDeviceSealHash\":\"" + devHash
                        + "\",\"timestampMs\":" + ts
                        + ",\"nonceHex\":\"" + nonce
                        + "\",\"transcriptHmacHex\":\"" + hmac + "\"}";
                writeMaskedText(out, ch.sealUtf8Frame(hello));

                io.shafthq.chaosterm.core.WsEnvelope frame0 =
                        io.shafthq.chaosterm.core.WsEnvelopeCodec.decode(ch.openUtf8Frame(readUnmaskedText(in)));
                Assertions.assertThat(frame0.type()).as("%s", "TC-ADV2-04a: AUTH_OK MUST strictly be frame #0 even when new tmux session is discovered on connect!").isEqualTo("AUTH_OK");
                Assertions.assertThat(frame0.sessions().isEmpty()).as("%s", "TC-ADV2-04a: AUTH_OK must carry discovered initial sessions").isFalse();
            }

            // TC-ADV2-04b & TC-ADV2-11: Reflection audit on ClientConnection fair 4-tab replay & cross-session self-heal
            Class<?> ccClass = Class.forName("io.shafthq.chaosterm.server.MtlsWebSocketServer$ClientConnection");
            java.lang.reflect.Constructor<?> ctor = ccClass.getDeclaredConstructors()[0];
            ctor.setAccessible(true);
            java.lang.reflect.Method enqOut = ccClass.getDeclaredMethod("enqueueSessionOutput", String.class, byte[].class, boolean.class);
            enqOut.setAccessible(true);
            java.lang.reflect.Field outQField = ccClass.getDeclaredField("outputQueue");
            outQField.setAccessible(true);

            Object cc = ctor.newInstance(ws, new java.net.Socket(), InputStream.nullInputStream(), new java.io.ByteArrayOutputStream());
            byte[] chunk32k = new byte[32 * 1024];
            java.util.Arrays.fill(chunk32k, (byte) 'Q');
            String[] tabs = {"tab-1", "tab-2", "tab-3", "tab-4"};
            for (String t : tabs) {
                for (int i = 0; i < 64; i++) {
                    enqOut.invoke(cc, t, chunk32k, true);
                }
            }
            java.util.Map<String, Integer> tabCounts = new java.util.LinkedHashMap<>();
            java.lang.reflect.Field sidF = null;
            java.lang.reflect.Field dataF = null;
            for (Object item : (java.util.ArrayDeque<?>) outQField.get(cc)) {
                if (sidF == null) {
                    sidF = item.getClass().getDeclaredField("sessionId");
                    sidF.setAccessible(true);
                    dataF = item.getClass().getDeclaredField("data");
                    dataF.setAccessible(true);
                }
                tabCounts.merge((String) sidF.get(item), 1, Integer::sum);
            }
            for (String t : tabs) {
                int cnt = tabCounts.getOrDefault(t, 0);
                Assertions.assertThat(cnt >= 14).as("%s", "TC-ADV2-04b: Tab " + t + " must keep fair ~1 MiB replay quota (>=14 chunks), got " + cnt).isTrue();
            }

            // Cross-session eviction self-heal check (TC-ADV2-11)
            Object cc2 = ctor.newInstance(ws, new java.net.Socket(), InputStream.nullInputStream(), new java.io.ByteArrayOutputStream());
            for (int i = 0; i < 96; i++) enqOut.invoke(cc2, "victim-tab", chunk32k, false);
            for (int i = 0; i < 96; i++) enqOut.invoke(cc2, "flood-tab", chunk32k, false);
            enqOut.invoke(cc2, "victim-tab", "RECOVERED_LINE".getBytes(StandardCharsets.UTF_8), false);
            boolean sawVictimHeal = false;
            for (Object item : (java.util.ArrayDeque<?>) outQField.get(cc2)) {
                if ("victim-tab".equals(sidF.get(item))) {
                    String s = new String((byte[]) dataF.get(item), StandardCharsets.UTF_8);
                    if (s.startsWith("\u001B\\\u001B[0mRECOVERED_LINE")) {
                        sawVictimHeal = true;
                    }
                }
            }
            Assertions.assertThat(sawVictimHeal).as("%s", "TC-ADV2-11: Cross-session eviction must emit PARSER_SELF_HEAL_SYNC on victim's next chunk").isTrue();
        } finally {
            new ProcessBuilder(resolveSystemBinary("tmux"), "-L", raceSock, "kill-server").start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
        }
    }

    @Test(groups = "posix-pty")
    public void verifyCycle3ForceDiscoveryTruePartialReplayAndPreExistingDeskOrphanReap() throws Exception {
        String sock = "adv3-act-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        try (PtySessionManager pty = new PtySessionManager(true, sock, "headless")) {
            // ADV3-01: Immediate tmux session created within <50ms of constructor's t=0 poll MUST be returned by listSessions(true)
            int rc = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", sock, "new-session", "-d", "-s", "chaos-desk-instant", "-x", "180", "-y", "44")
                    .start().waitFor();
            if (rc == 0) {
                java.util.List<io.shafthq.chaosterm.core.SessionSummary> forced = pty.listSessions(true);
                Assertions.assertThat(forced.isEmpty()).as("%s", "ADV3-01: listSessions(true) must bypass 350ms cooldown and discover newly opened tmux session").isFalse();

                // ADV3-05: Detached chaos-desk-* orphan (0 external GUI clients attached at startup) must be reaped automatically!
                boolean reaped = TestWaitHelper.awaitCondition(() -> {
                    try {
                        Process p = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", sock, "has-session", "-t", "chaos-desk-instant")
                                .redirectErrorStream(true)
                                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                                .start();
                        if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                            p.destroyForcibly();
                            return false;
                        }
                        return p.exitValue() != 0;
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return false;
                    } catch (java.io.IOException e) {
                        return false;
                    }
                }, 2_500L, 60L);
                Assertions.assertThat(reaped).as("%s", "ADV3-05: Pre-existing detached chaos-desk-* orphan must be reaped immediately on daemon attach").isTrue();
            }

            // ADV3-02: Verify subscribeWithTailReplayOutcome sets truncated=false for <=256 KiB and truncated=true for >256 KiB
            io.shafthq.chaosterm.core.SessionSummary sSmall =
                    pty.startSession("small-pty", "/tmp", 80, 24, "/bin/sh", "PTY", false);
            pty.sendInput(sSmall.sessionId(), "echo hello_\"\"adv3\n".getBytes(StandardCharsets.UTF_8));
            TestWaitHelper.awaitConditionOrFail(
                    () -> new String(pty.snapshotScrollback(sSmall.sessionId()), StandardCharsets.UTF_8)
                            .contains("hello_adv3"),
                    4_000L,
                    25L,
                    "ADV3-02: Expected hello_adv3 output in small-pty scrollback");
            java.util.concurrent.atomic.AtomicBoolean smallPartialFlag = new java.util.concurrent.atomic.AtomicBoolean(true);
            PtySessionManager.SubscribeReplayOutcome smallOut = pty.subscribeWithTailReplayOutcome(
                    sSmall.sessionId(),
                    PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                    new PtySessionManager.SessionOutputListener() {
                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {}

                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                            if (isReplay) {
                                smallPartialFlag.set(partialReplay);
                            }
                        }
                    });
            Assertions.assertThat(smallOut.subscribed()).isTrue();
            Assertions.assertThat(smallOut.truncated()).as("%s", "ADV3-02: Small <=256 KiB history must NOT be marked truncated").isFalse();
            Assertions.assertThat(smallPartialFlag.get()).as("%s", "ADV3-02: Small replay chunk must carry partialReplay=false").isFalse();

            java.util.concurrent.atomic.AtomicBoolean cappedPartialFlag = new java.util.concurrent.atomic.AtomicBoolean(false);
            PtySessionManager.SubscribeReplayOutcome cappedOut = pty.subscribeWithTailReplayOutcome(
                    sSmall.sessionId(),
                    4, // cap to 4 bytes so history > maxReplayBytes
                    new PtySessionManager.SessionOutputListener() {
                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {}

                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                            if (isReplay) {
                                cappedPartialFlag.set(partialReplay);
                            }
                        }
                    });
            Assertions.assertThat(cappedOut.truncated()).as("%s", "ADV3-02: Capped history > maxReplayBytes MUST be marked truncated").isTrue();
            Assertions.assertThat(cappedPartialFlag.get()).as("%s", "ADV3-02: Capped replay chunk must carry partialReplay=true").isTrue();
        } finally {
            new ProcessBuilder(resolveSystemBinary("tmux"), "-L", sock, "kill-server").start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
        }
    }

    @Test(groups = "posix-pty")
    public void verifyRelayBackpressureNeverDeadlocksPingOrSessionStopAndSlicesOutputChunks() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-relay-nonblock");
        try {
            Path serverP12 = tmpDir.resolve("server.p12");
            Path clientP12 = tmpDir.resolve("client.p12");
            char[] ksPass = "relay-bp-2026".toCharArray();
            genEcP12(serverP12, "chaos-server", new String(ksPass));
            genEcP12(clientP12, "android-client", new String(ksPass));

            KeyStore srvKs = loadP12(serverP12, ksPass);
            KeyStore cliKs = loadP12(clientP12, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, ksPass);

            String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CHAOS_PREIMAGE);
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
            String phoneSerialHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "TESTSERIAL999");
            String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);
            BuildLockConfig serverCfg = new BuildLockConfig(
                    SALT_HEX, hostHwHash, phoneMacHash, phoneSerialHash, oidcIdHash,
                    OAUTH_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), ksPass, false, true);
            KernelArpMacGate hybridGate = new KernelArpMacGate(
                    serverCfg, tmpDir.resolve("absent-arp"), (argv, t) -> Optional.empty(), false, false);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair oidcKp = kpg.generateKeyPair();
            RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
            String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                    + "\"kid\":\"gkey-wan\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                    + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";
            OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                    serverCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                    () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                    Clock.systemUTC());
            SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, cliId.spkiSha256Hex());

            try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket());
                 MtlsWebSocketServer server = new MtlsWebSocketServer(
                         serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), hybridGate, oidcVerifier, ptyMgr, srvId)) {
                server.start();
                int relayPort = server.startLoopbackInternetRelay(0);
                String hkdfCtx = SALT_HEX + "|" + hostHwHash;

                try (Socket wanSock = new Socket("127.0.0.1", relayPort)) {
                    wanSock.setSoTimeout(5000);
                    InputStream in = wanSock.getInputStream();
                    OutputStream out = wanSock.getOutputStream();
                    performWsUpgrade(in, out, relayPort);

                    PinnedEcdhE2eeChannel.ClientHandshakeState clientHs =
                            PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                    writeMaskedText(out, clientHs.initFrameJson());
                    String replyJson = readUnmaskedText(in);
                    PinnedEcdhE2eeChannel e2ee = clientHs.completeWithServerReply(replyJson);

                    String idToken = signRs256Jwt(oidcKp, "gkey-wan", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
                    String clientNonceHex = "0123456789abcdef0123456789abcdef";
                    long ts = System.currentTimeMillis();
                    String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid-wan|mobile-client|DEV-PHONE-01");
                    String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, "TESTSERIAL999");
                    String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                            + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + srvId.spkiSha256Hex();
                    String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                            LockHashEngine.decodeHex(SALT_HEX), transcript);
                    String plainHello = WsEnvelopeCodec.encode(
                            WsEnvelope.builder(WsEnvelope.TYPE_AUTH_HELLO)
                                    .idToken(idToken)
                                    .clientAndroidIdHash(clientAndroidIdHash)
                                    .clientDeviceSealHash(clientDeviceSealHash)
                                    .timestampMs(ts)
                                    .nonceHex(clientNonceHex)
                                    .transcriptHmacHex(transcriptHmacHex)
                                    .build());
                    writeMaskedText(out, e2ee.sealUtf8Frame(plainHello));
                    WsEnvelope authOk = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    Assertions.assertThat(authOk.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                    WsEnvelope initList = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    Assertions.assertThat(initList.type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                    WsEnvelope startEnv = WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                            .requestId("start-bp")
                            .title("bp-tab")
                            .cwd("/tmp")
                            .cols(80)
                            .rows(24)
                            .shell("/bin/sh")
                            .backend("PTY")
                            .headed(false)
                            .build();
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(startEnv)));
                    String startedSid = null;
                    long deadline = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < deadline && startedSid == null) {
                        WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                        if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "start-bp".equals(ev.requestId())) {
                            startedSid = ev.createdSessionId();
                        }
                    }
                    Assertions.assertThat(startedSid).isNotNull();

                    // Pause output drain to simulate Cloudflare tunnel backpressure, emit 70 KB output,
                    // then send raw WS_OP_PING + SERVER_HEALTH_REQUEST + SESSION_STOP.
                    server.setPauseOutputWriterForTesting(true);
                    ptyMgr.sendInput(
                            startedSid,
                            "head -c 70000 /dev/zero | tr '\\0' 'A'\n".getBytes(StandardCharsets.UTF_8));

                    byte[] pingPayload = "hb-under-bp".getBytes(StandardCharsets.UTF_8);
                    writeMaskedControlFrameForTest(out, 0x9, pingPayload);
                    writeMaskedText(
                            out,
                            e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(WsEnvelope.serverHealthRequest("health-bp-1"))));
                    writeMaskedText(
                            out,
                            e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(WsEnvelope.sessionStop("stop-bp-1", startedSid, true))));

                    boolean gotPong = false;
                    boolean gotHealth = false;
                    boolean gotStopList = false;
                    long ctrlDeadline = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < ctrlDeadline && (!gotPong || !gotHealth || !gotStopList)) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0xA) {
                            Assertions.assertThat(rf.payload).isEqualTo(pingPayload);
                            gotPong = true;
                        } else if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_SERVER_HEALTH.equals(ev.type())
                                    && "health-bp-1".equals(ev.requestId())) {
                                Assertions.assertThat(ev.serverHealth().transportMode()).isEqualTo("INTERNET_E2EE");
                                gotHealth = true;
                            } else if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type())
                                    && "stop-bp-1".equals(ev.requestId())) {
                                gotStopList = true;
                            }
                        }
                    }
                    Assertions.assertThat(gotPong).as("%s", "Raw WS_OP_PONG must preempt paused output without reader deadlock").isTrue();
                    Assertions.assertThat(gotHealth).as("%s", "SERVER_HEALTH must preempt paused output").isTrue();
                    Assertions.assertThat(gotStopList).as("%s", "SESSION_STOP must execute without blocking behind output").isTrue();
                    Assertions.assertThat(ptyMgr.activeSessionsCount()).isEqualTo(0);

                    server.setPauseOutputWriterForTesting(false);
                    writeMaskedText(
                            out,
                            e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(WsEnvelope.ping("barrier-drain-1"))));
                    boolean sawBarrier = false;
                    long drainDeadline = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < drainDeadline && !sawBarrier) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())) {
                                byte[] raw = ev.decodeDataBytes();
                                if (raw != null) {
                                    Assertions.assertThat(raw.length <= 16 * 1024 + 16).as("%s", "Relay chunk exceeded 16 KiB slice cap: " + raw.length).isTrue();
                                }
                            } else if (WsEnvelope.TYPE_PONG.equals(ev.type())
                                    && "barrier-drain-1".equals(ev.requestId())) {
                                sawBarrier = true;
                            }
                        }
                    }
                    Assertions.assertThat(sawBarrier).isTrue();
                } finally {
                    server.setPauseOutputWriterForTesting(false);
                }
            }
        } finally {
            Files.walk(tmpDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(q -> {
                        try {
                            Files.deleteIfExists(q);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    @Test(groups = "posix-pty")
    public void testConcurrentTwoSessionBurstEvictionHealsWithoutDeadlock() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) {
            return;
        }
        Path tmpDir = Files.createTempDirectory("chaosterm-2sess-evict-");
        try {
            Path serverP12 = tmpDir.resolve("server.p12");
            Path clientP12 = tmpDir.resolve("client.p12");
            char[] ksPass = "WireCompatTestPass123!".toCharArray();
            genEcP12(serverP12, "chaos-server", new String(ksPass));
            genEcP12(clientP12, "android-client", new String(ksPass));

            KeyStore srvKs = loadP12(serverP12, ksPass);
            KeyStore cliKs = loadP12(clientP12, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, ksPass);

            String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CHAOS_PREIMAGE);
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
            String phoneSerialHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "TESTSERIAL999");
            String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);
            BuildLockConfig serverCfg = new BuildLockConfig(
                    SALT_HEX, hostHwHash, phoneMacHash, phoneSerialHash, oidcIdHash,
                    OAUTH_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), ksPass, false, true);
            KernelArpMacGate hybridGate = new KernelArpMacGate(
                    serverCfg, tmpDir.resolve("absent-arp"), (argv, t) -> Optional.empty(), false, false);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair oidcKp = kpg.generateKeyPair();
            RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
            String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                    + "\"kid\":\"gkey-2s\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                    + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";
            OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                    serverCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                    () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                    Clock.systemUTC());
            SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, cliId.spkiSha256Hex());

            try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket());
                 MtlsWebSocketServer server = new MtlsWebSocketServer(
                         serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), hybridGate, oidcVerifier, ptyMgr, srvId)) {
                server.start();
                int relayPort = server.startLoopbackInternetRelay(0);
                String hkdfCtx = SALT_HEX + "|" + hostHwHash;

                try (Socket wanSock = new Socket("127.0.0.1", relayPort)) {
                    wanSock.setSoTimeout(8000);
                    InputStream in = wanSock.getInputStream();
                    OutputStream out = wanSock.getOutputStream();
                    performWsUpgrade(in, out, relayPort);

                    PinnedEcdhE2eeChannel.ClientHandshakeState clientHs =
                            PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                    writeMaskedText(out, clientHs.initFrameJson());
                    PinnedEcdhE2eeChannel e2ee = clientHs.completeWithServerReply(readUnmaskedText(in));

                    String idToken = signRs256Jwt(oidcKp, "gkey-2s", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
                    String clientNonceHex = "fedcba9876543210fedcba9876543210";
                    long ts = System.currentTimeMillis();
                    String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid-2s|mobile-client|DEV-PHONE-01");
                    String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, "TESTSERIAL999");
                    String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                            + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + srvId.spkiSha256Hex();
                    String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                            LockHashEngine.decodeHex(SALT_HEX), transcript);
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.builder(WsEnvelope.TYPE_AUTH_HELLO)
                                    .idToken(idToken)
                                    .clientAndroidIdHash(clientAndroidIdHash)
                                    .clientDeviceSealHash(clientDeviceSealHash)
                                    .timestampMs(ts)
                                    .nonceHex(clientNonceHex)
                                    .transcriptHmacHex(transcriptHmacHex)
                                    .build())));
                    Assertions.assertThat(WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in))).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                    Assertions.assertThat(WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in))).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                    String[] sids = new String[2];
                    for (int idx = 0; idx < 2; idx++) {
                        String req = "start-2s-" + idx;
                        writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                                        .requestId(req)
                                        .title("burst-" + idx)
                                        .cwd("/tmp")
                                        .cols(80)
                                        .rows(24)
                                        .shell("/bin/sh")
                                        .backend("PTY")
                                        .headed(false)
                                        .build())));
                        long dl = System.currentTimeMillis() + 5000L;
                        while (System.currentTimeMillis() < dl && sids[idx] == null) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                            if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && req.equals(ev.requestId())) {
                                sids[idx] = ev.createdSessionId();
                            }
                        }
                        Assertions.assertThat(sids[idx]).isNotNull();
                    }

                    // Pause drain and blast >320 KiB from BOTH sessions concurrently so fair eviction crosses A<->B.
                    server.setPauseOutputWriterForTesting(true);
                    ptyMgr.sendInput(sids[0], "head -c 200000 /dev/zero | tr '\\0' 'A'; printf '\\nDONE_A\\n'\n".getBytes(StandardCharsets.UTF_8));
                    ptyMgr.sendInput(sids[1], "head -c 200000 /dev/zero | tr '\\0' 'B'; printf '\\nDONE_B\\n'\n".getBytes(StandardCharsets.UTF_8));

                    long burstWait = System.currentTimeMillis() + 4000L;
                    while (System.currentTimeMillis() < burstWait) {
                        if (ptyMgr.currentOutputWatermark(sids[0]) >= 200_000L
                                && ptyMgr.currentOutputWatermark(sids[1]) >= 200_000L) {
                            break;
                        }
                        java.util.concurrent.locks.LockSupport.parkNanos(25_000_000L);
                    }
                    Assertions.assertThat(ptyMgr.currentOutputWatermark(sids[0]) >= 200_000L
                                    && ptyMgr.currentOutputWatermark(sids[1]) >= 200_000L).as("%s", "Both PTY pumps must complete bursts without cross-session AB-BA deadlock").isTrue();

                    // Resume drain and verify authoritative heal snapshots arrive for both sessions with <=16 KiB slices.
                    server.setPauseOutputWriterForTesting(false);
                    java.util.Set<String> healedSessions = new java.util.HashSet<>();
                    long healDl = System.currentTimeMillis() + 8000L;
                    while (System.currentTimeMillis() < healDl && healedSessions.size() < 2) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())) {
                                byte[] raw = ev.decodeDataBytes();
                                if (raw != null) {
                                    Assertions.assertThat(raw.length <= 16 * 1024 + 16).as("%s", "Relay chunk exceeded 16 KiB slice cap: " + raw.length).isTrue();
                                }
                                if (Boolean.TRUE.equals(ev.isReplay()) && ev.isPartialReplay() && ev.sessionId() != null) {
                                    healedSessions.add(ev.sessionId());
                                }
                            } else if (WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(ev.type())
                                    && ev.isPartialReplay()
                                    && ev.sessionId() != null) {
                                healedSessions.add(ev.sessionId());
                            }
                        }
                    }
                    Assertions.assertThat(healedSessions.size()).as("%s", "Both evicted sessions must receive authoritative heal snapshots: " + healedSessions).isEqualTo(2);

                    // Clean up sessions
                    ptyMgr.stopSession(sids[0], true);
                    ptyMgr.stopSession(sids[1], true);
                } finally {
                    server.setPauseOutputWriterForTesting(false);
                }
            }
        } finally {
            Files.walk(tmpDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(q -> {
                        try {
                            Files.deleteIfExists(q);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    @Test(groups = "posix-pty")
    public void testFiveSessionHealHeadroomInFlightReplayClosureAndWatchModeCooldown() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) {
            return;
        }
        Path tmpDir = Files.createTempDirectory("chaosterm-r2-fixes-");
        try {
            Path serverP12 = tmpDir.resolve("server.p12");
            Path clientP12 = tmpDir.resolve("client.p12");
            char[] ksPass = "WireCompatTestPass123!".toCharArray();
            genEcP12(serverP12, "chaos-server", new String(ksPass));
            genEcP12(clientP12, "android-client", new String(ksPass));

            KeyStore srvKs = loadP12(serverP12, ksPass);
            KeyStore cliKs = loadP12(clientP12, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, ksPass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, ksPass);

            String hostHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CHAOS_PREIMAGE);
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
            String phoneSerialHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "TESTSERIAL999");
            String oidcIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OIDC_SUB + "|" + OIDC_EMAIL);
            BuildLockConfig serverCfg = new BuildLockConfig(
                    SALT_HEX, hostHwHash, phoneMacHash, phoneSerialHash, oidcIdHash,
                    OAUTH_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), ksPass, false, true);
            KernelArpMacGate hybridGate = new KernelArpMacGate(
                    serverCfg, tmpDir.resolve("absent-arp"), (argv, t) -> Optional.empty(), false, false);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair oidcKp = kpg.generateKeyPair();
            RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
            String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                    + "\"kid\":\"gkey-r2\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                    + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";
            OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                    serverCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                    () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                    Clock.systemUTC());
            SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, cliId.spkiSha256Hex());

            try (PtySessionManager ptyMgr = new PtySessionManager(false, newIsolatedTestTmuxSocket());
                 MtlsWebSocketServer server = new MtlsWebSocketServer(
                         serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), hybridGate, oidcVerifier, ptyMgr, srvId)) {
                server.start();
                int relayPort = server.startLoopbackInternetRelay(0);
                String hkdfCtx = SALT_HEX + "|" + hostHwHash;

                try (Socket wanSock = new Socket("127.0.0.1", relayPort)) {
                    wanSock.setSoTimeout(8000);
                    InputStream in = wanSock.getInputStream();
                    OutputStream out = wanSock.getOutputStream();
                    performWsUpgrade(in, out, relayPort);

                    PinnedEcdhE2eeChannel.ClientHandshakeState clientHs =
                            PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                    writeMaskedText(out, clientHs.initFrameJson());
                    PinnedEcdhE2eeChannel e2ee = clientHs.completeWithServerReply(readUnmaskedText(in));

                    String idToken = signRs256Jwt(oidcKp, "gkey-r2", OAUTH_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
                    String clientNonceHex = "0123456789abcdef0123456789abcdef";
                    long ts = System.currentTimeMillis();
                    String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid-r2|mobile-client|DEV-PHONE-01");
                    String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, "TESTSERIAL999");
                    String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                            + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + srvId.spkiSha256Hex();
                    String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                            LockHashEngine.decodeHex(SALT_HEX), transcript);
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.builder(WsEnvelope.TYPE_AUTH_HELLO)
                                    .idToken(idToken)
                                    .clientAndroidIdHash(clientAndroidIdHash)
                                    .clientDeviceSealHash(clientDeviceSealHash)
                                    .timestampMs(ts)
                                    .nonceHex(clientNonceHex)
                                    .transcriptHmacHex(transcriptHmacHex)
                                    .build())));
                    Assertions.assertThat(WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in))).type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);
                    Assertions.assertThat(WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in))).type()).isEqualTo(WsEnvelope.TYPE_SESSION_LIST);

                    // 1) P1-1: 5 sessions burst concurrently > 256 KiB relay cap; every healed snapshot's chunk 0 must keep its header intact.
                    String[] sids = new String[5];
                    for (int idx = 0; idx < 5; idx++) {
                        String req = "start-5s-" + idx;
                        writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                                        .requestId(req)
                                        .title("burst5-" + idx)
                                        .cwd("/tmp")
                                        .cols(80)
                                        .rows(24)
                                        .shell("/bin/sh")
                                        .backend("PTY")
                                        .headed(false)
                                        .build())));
                        long dl = System.currentTimeMillis() + 5000L;
                        while (System.currentTimeMillis() < dl && sids[idx] == null) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                            if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && req.equals(ev.requestId())) {
                                sids[idx] = ev.createdSessionId();
                            }
                        }
                        Assertions.assertThat(sids[idx]).isNotNull();
                    }

                    server.setPauseOutputWriterForTesting(true);
                    for (int idx = 0; idx < 5; idx++) {
                        ptyMgr.sendInput(
                                sids[idx],
                                ("head -c 150000 /dev/zero | tr '\\0' '" + (char) ('A' + idx) + "'; printf '\\nEND_" + idx + "\\n'\n")
                                        .getBytes(StandardCharsets.UTF_8));
                    }
                    long burstDl = System.currentTimeMillis() + 6000L;
                    boolean allBurstDone = false;
                    while (System.currentTimeMillis() < burstDl) {
                        allBurstDone = true;
                        for (String s : sids) {
                            if (ptyMgr.currentOutputWatermark(s) < 150_000L) {
                                allBurstDone = false;
                                break;
                            }
                        }
                        if (allBurstDone) {
                            break;
                        }
                        java.util.concurrent.locks.LockSupport.parkNanos(25_000_000L);
                    }
                    Assertions.assertThat(allBurstDone).as("%s", "All 5 sessions must finish 150KB burst before drain").isTrue();

                    server.setPauseOutputWriterForTesting(false);
                    String expectedHdr = "\033\\\033[0m\033[?2026l";
                    java.util.Map<String, Boolean> firstReplayHeaderOk = new java.util.HashMap<>();
                    java.util.Set<String> completedHeals = new java.util.HashSet<>();
                    long healDl = System.currentTimeMillis() + 10_000L;
                    try {
                        while (System.currentTimeMillis() < healDl && completedHeals.size() < 5) {
                            RawFrameForTest rf = readRawFrameForTest(in);
                            if (rf.opcode == 0x1) {
                                WsEnvelope ev = WsEnvelopeCodec.decode(
                                        e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                                        && Boolean.TRUE.equals(ev.isReplay())
                                        && ev.isPartialReplay()
                                        && ev.sessionId() != null) {
                                    byte[] raw = ev.decodeDataBytes();
                                    Assertions.assertThat(raw.length <= 16 * 1024 + 16).isTrue();
                                    firstReplayHeaderOk.putIfAbsent(
                                            ev.sessionId(),
                                            new String(raw, StandardCharsets.UTF_8).startsWith(expectedHdr));
                                } else if ((WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(ev.type())
                                                || Boolean.TRUE.equals(ev.replayComplete()))
                                        && ev.isPartialReplay()
                                        && ev.sessionId() != null
                                        && firstReplayHeaderOk.containsKey(ev.sessionId())) {
                                    completedHeals.add(ev.sessionId());
                                }
                            }
                        }
                    } catch (java.net.SocketTimeoutException ste) {
                        Assertions.fail("Timeout waiting for 5 heals: completed=" + completedHeals.size()
                                + " headers=" + firstReplayHeaderOk, ste);
                    }
                    Assertions.assertThat(completedHeals.size()).as("%s", "All 5 sessions must complete heals: " + completedHeals).isEqualTo(5);
                    for (String s : sids) {
                        Assertions.assertThat(firstReplayHeaderOk.get(s)).as("%s", "Heal chunk 0 header decapitated for session " + s).isEqualTo(Boolean.TRUE);
                    }

                    // Stop the 5 burst sessions before P1-2 & P2-1 test.
                    for (String s : sids) {
                        ptyMgr.stopSession(s, true);
                    }

                    // 2) P1-2 + P2-1: start a fresh session with >20 KiB snapshot (>16 KiB relay slice -> >=2 chunks).
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                                    .requestId("start-p12")
                                    .title("p12-tab")
                                    .cwd("/tmp")
                                    .cols(80)
                                    .rows(24)
                                    .shell("/bin/sh")
                                    .backend("PTY")
                                    .headed(false)
                                    .build())));
                    String p12Sid = null;
                    long p12Dl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < p12Dl && p12Sid == null) {
                        WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                        if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "start-p12".equals(ev.requestId())) {
                            p12Sid = ev.createdSessionId();
                        }
                    }
                    Assertions.assertThat(p12Sid).isNotNull();

                    ptyMgr.sendInput(
                            p12Sid,
                            "head -c 35000 /dev/zero | tr '\\0' 'X'; printf '\\nP12_READY\\n'\n"
                                    .getBytes(StandardCharsets.UTF_8));
                    long readyDl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < readyDl && ptyMgr.currentOutputWatermark(p12Sid) < 35_000L) {
                        java.util.concurrent.locks.LockSupport.parkNanos(25_000_000L);
                    }
                    Assertions.assertThat(ptyMgr.currentOutputWatermark(p12Sid) >= 35_000L).isTrue();

                    // Pause automatically right after chunk 0 of SESSION_ATTACH replay is sent so inFlightReplaySessions contains p12Sid.
                    server.setPauseAfterFirstReplayChunkForTesting(true);
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.sessionAttach("attach-p12", p12Sid))));

                    boolean sawChunk0 = false;
                    long c0Dl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < c0Dl && !sawChunk0) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                                    && p12Sid.equals(ev.sessionId())
                                    && Boolean.TRUE.equals(ev.isReplay())) {
                                sawChunk0 = true;
                            }
                        }
                    }
                    Assertions.assertThat(sawChunk0).as("%s", "Expected chunk 0 of SESSION_ATTACH replay").isTrue();

                    // Interrupt in-flight replay with forceRedraw=true (fresh session -> no prior cooldown).
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.sessionResize("fr-p12-1", p12Sid, 80, 24, true))));
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(WsEnvelope.ping("p12-armed"))));
                    boolean armedPong = false;
                    long armDl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < armDl && !armedPong) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_PONG.equals(ev.type()) && "p12-armed".equals(ev.requestId())) {
                                armedPong = true;
                            }
                        }
                    }
                    Assertions.assertThat(armedPong).isTrue();

                    // Resume drain: CT-REPLAY-SYNC-E2 (#450) - must NOT emit a premature SESSION_REPLAY_COMPLETE
                    // before replacement snapshot chunk 0; instead replacement snapshot chunk 0 starts with the
                    // authoritative header and a single authoritative SESSION_REPLAY_COMPLETE closes the stream.
                    server.setPauseOutputWriterForTesting(false);
                    boolean sawPrematureCompleteBeforeSnapshot = false;
                    boolean sawReplacementHeader = false;
                    boolean sawReplacementComplete = false;
                    long repDl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < repDl && !sawReplacementComplete) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (!p12Sid.equals(ev.sessionId())) {
                                continue;
                            }
                            if (WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(ev.type())
                                    || Boolean.TRUE.equals(ev.replayComplete())) {
                                if (!sawReplacementHeader) {
                                    sawPrematureCompleteBeforeSnapshot = true;
                                } else {
                                    sawReplacementComplete = true;
                                }
                            } else if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && Boolean.TRUE.equals(ev.isReplay())) {
                                if (!sawReplacementHeader) {
                                    String txt = new String(ev.decodeDataBytes(), StandardCharsets.UTF_8);
                                    Assertions.assertThat(txt.startsWith(expectedHdr)).as("%s", "Replacement snapshot chunk 0 missing authoritative header").isTrue();
                                    sawReplacementHeader = true;
                                }
                            }
                        }
                    }
                    Assertions.assertThat(sawPrematureCompleteBeforeSnapshot)
                            .as("%s", "CT-REPLAY-SYNC-E2 (#450): Must not emit premature SESSION_REPLAY_COMPLETE before replacement snapshot")
                            .isFalse();
                    Assertions.assertThat(sawReplacementHeader && sawReplacementComplete).isTrue();

                    // 3) P2-1: WATCH_MODE_SET toggle immediately after forceRedraw must NOT clear lastAuthHealNs cooldown.
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.watchModeSet("wm-on", true, java.util.List.of("*")))));
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.watchModeSet("wm-off", false, java.util.List.of()))));
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(
                            WsEnvelope.sessionResize("fr-p12-2-bypass", p12Sid, 80, 24, true))));
                    writeMaskedText(out, e2ee.sealUtf8Frame(WsEnvelopeCodec.encode(WsEnvelope.ping("p21-barrier"))));
                    boolean sawWatchOffList = false;
                    int replayChunksAfterWatchOff = 0;
                    boolean sawP21Barrier = false;
                    long p21Dl = System.currentTimeMillis() + 5000L;
                    while (System.currentTimeMillis() < p21Dl && !sawP21Barrier) {
                        RawFrameForTest rf = readRawFrameForTest(in);
                        if (rf.opcode == 0x1) {
                            WsEnvelope ev = WsEnvelopeCodec.decode(
                                    e2ee.openUtf8Frame(new String(rf.payload, StandardCharsets.UTF_8)));
                            if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "wm-off".equals(ev.requestId())) {
                                sawWatchOffList = true;
                            } else if (sawWatchOffList
                                    && WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                                    && p12Sid.equals(ev.sessionId())
                                    && Boolean.TRUE.equals(ev.isReplay())) {
                                replayChunksAfterWatchOff++;
                            } else if (WsEnvelope.TYPE_PONG.equals(ev.type()) && "p21-barrier".equals(ev.requestId())) {
                                sawP21Barrier = true;
                            }
                        }
                    }
                    Assertions.assertThat(sawWatchOffList && sawP21Barrier).isTrue();
                    Assertions.assertThat(replayChunksAfterWatchOff).as("%s", "P2-1: WATCH_MODE_SET toggle must not reset lastAuthHealNs cooldown for forceRedraw").isEqualTo(0);

                    ptyMgr.stopSession(p12Sid, true);
                } finally {
                    server.setPauseAfterFirstReplayChunkForTesting(false);
                    server.setPauseOutputWriterForTesting(false);
                }
            }
        } finally {
            Files.walk(tmpDir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(q -> {
                        try {
                            Files.deleteIfExists(q);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    private record RawFrameForTest(int opcode, byte[] payload) {}

    private static void writeMaskedControlFrameForTest(OutputStream out, int opcode, byte[] payload) throws java.io.IOException {
        byte[] mask = new byte[]{0x21, 0x43, 0x65, 0x77};
        ByteArrayOutputStream frame = new ByteArrayOutputStream(payload.length + 8);
        frame.write(0x80 | (opcode & 0x0F));
        frame.write(0x80 | (payload.length & 0x7F));
        frame.write(mask);
        for (int i = 0; i < payload.length; i++) {
            frame.write(payload[i] ^ mask[i & 3]);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    private static RawFrameForTest readRawFrameForTest(InputStream in) throws java.io.IOException {
        int b0 = in.read();
        int b1 = in.read();
        if (b0 < 0 || b1 < 0) {
            throw new java.io.EOFException("EOF reading raw WS frame");
        }
        int opcode = b0 & 0x0F;
        long len = b1 & 0x7F;
        if (len == 126) {
            len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
        } else if (len == 127) {
            len = 0L;
            for (int i = 0; i < 8; i++) {
                len = (len << 8) | (in.read() & 0xFF);
            }
        }
        byte[] payload = in.readNBytes((int) len);
        return new RawFrameForTest(opcode, payload);
    }

    private static String resolveSystemBinary(String name) {
        for (String dir : List.of("/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin")) {
            Path candidate = Path.of(dir, name);
            if (Files.isExecutable(candidate)) {
                return candidate.toString();
            }
        }
        throw new IllegalStateException("Required test binary not found in standard paths: " + name);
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
}
