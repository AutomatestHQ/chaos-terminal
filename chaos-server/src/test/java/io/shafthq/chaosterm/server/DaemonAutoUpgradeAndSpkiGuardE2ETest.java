package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Real loopback mTLS 1.3 & subprocess upgrade E2E suite verifying Issue #346 deliverables:
 * 1) Authenticated mTLS 1.3 {@code GET /health} exposes commit-derived CalVer daemon version and
 *    server leaf SPKI SHA-256 while rejecting unpinned clients at TLS handshake.
 * 2) Isolated temp-dir daemon upgrade simulation executing real {@code scripts/install_autostart.py upgrade}
 *    with runnable CalVer JARs (vN -> vN+1) and a real broken Main-Class JAR rollback, verifying
 *    unchanged SPKI pin fingerprint and uninterrupted mTLS 1.3 client reconnect.
 */
public final class DaemonAutoUpgradeAndSpkiGuardE2ETest {

    private static final String SALT_HEX =
            "223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11";
    private static final String HOST_PREIMAGE =
            "02:22:33:44:55:66|123456789abcdef0123456789abcdef0|CHAOS-UPG-Host";
    private static final String PHONE_MAC = "02:bb:cc:dd:ee:ff";
    private static final String PHONE_SEAL = "synthetic-e2e-seal-346";
    private static final String OIDC_SUB = "100000000000000000346";
    private static final String OIDC_EMAIL = "upgrade-e2e@example.com";
    private static final String OIDC_CLIENT_ID = "0000000346-e2e.apps.example.invalid";
    private static final String LOCAL_OIDC_ISSUER = "https://127.0.0.1/oidc";
    private static final String LOCAL_OIDC_JWKS = "https://127.0.0.1/jwks";
    private static final int MAX_WS_TEST_FRAME_BYTES = 4 * 1024 * 1024;

    /** Real runnable Main-Class packaged into test JARs so `java -jar ... --status-json` executes genuinely. */
    public static final class RunnableProbeDaemonMain {
        public static void main(String[] args) throws Exception {
            try (InputStream in = RunnableProbeDaemonMain.class.getResourceAsStream("/status-payload.json")) {
                if (in == null) {
                    System.err.println("missing /status-payload.json");
                    System.exit(2);
                }
                System.out.println(new String(in.readAllBytes(), StandardCharsets.UTF_8).trim());
            }
        }
    }

    @Test(timeOut = 20_000L)
    public void mtlsHealthEndpointExposesCalVerAndSpkiAndRejectsUnpinnedClient() throws Exception {
        Path tmp = Files.createTempDirectory("ct-health-346-");
        try {
            TestIdentityEnv env = createTestIdentityEnv(tmp);
            try (PtySessionManager pty = new PtySessionManager(false, "chaosterm-health-346");
                 MtlsWebSocketServer srv = newLoopbackServer(env, pty)) {
                srv.start();

                HealthProbeResult probe = probeMtlsHealth(env.cliSsl, srv.boundPort());
                Assertions.assertThat(probe.statusLine).startsWith("HTTP/1.1 200 OK");
                Assertions.assertThat(probe.livePeerSpkiHex).isEqualTo(env.srvId.spkiSha256Hex());

                Map<String, Object> body = StrictJson.parseObject(probe.jsonBody);
                Assertions.assertThat(body.get("status")).isEqualTo("ok");
                Assertions.assertThat(body.get("healthy")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(body.get("version")).isEqualTo(ChaosDaemonMain.runtimeVersion());
                Assertions.assertThat(body.get("spkiSha256Hex")).isEqualTo(env.srvId.spkiSha256Hex());
                Assertions.assertThat(body.get("protocol")).isEqualTo("TLSv1.3");

                // Unpinned rogue client must be rejected at TLS 1.3 mTLS handshake before reaching /health.
                Assertions.assertThatThrownBy(() -> probeMtlsHealth(env.rogueCliSsl, srv.boundPort()))
                        .isInstanceOf(IOException.class);
            }
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(timeOut = 45_000L)
    public void daemonUpgradeSimulationVnToVn1AndBrokenJarRollbackPreservesSpkiAndMtlsReconnect()
            throws Exception {
        Path tmp = Files.createTempDirectory("ct-upg-e2e-346-");
        try {
            Path home = tmp.resolve("home");
            Path cfgDir = home.resolve(".config").resolve("chaos-terminal");
            Files.createDirectories(cfgDir);

            TestIdentityEnv env = createTestIdentityEnv(cfgDir);
            String preSpkiPin = env.srvId.spkiSha256Hex();
            String spkiPrefix = preSpkiPin.substring(0, 16);
            byte[] preKeystoreBytes = Files.readAllBytes(env.srvP12);

            // Write real 0600 chaosterm-lock.properties in canonical home path so `install_autostart.py upgrade`
            // auto-discovers it even without explicit --config (verifying B1 auto-discovery & SPKI snapshot).
            Path lockFile = cfgDir.resolve("chaosterm-lock.properties");
            String escapedKs = env.srvP12.toString().replace("\\", "\\\\").replace(":", "\\:");
            String lockProps = "INSTALLATION_SALT_HEX=" + SALT_HEX + "\n"
                    + "CHAOS_HARDWARE_LOCK_HASH=" + env.cfg.hostHardwareLockHash() + "\n"
                    + "ALLOWED_PHONE_MAC_HASH=" + env.cfg.allowedPhoneMacHash() + "\n"
                    + "ALLOWED_PHONE_DEVICE_HASH=" + env.cfg.allowedPhoneDeviceHash() + "\n"
                    + "OIDC_IDENTITY_HASH=" + env.cfg.allowedOidcIdentityHash() + "\n"
                    + "OIDC_CLIENT_ID=" + OIDC_CLIENT_ID + "\n"
                    + "CLIENT_SPKI_SHA256_HEX=" + env.cliId.spkiSha256Hex() + "\n"
                    + "SERVER_KEYSTORE_PATH=" + escapedKs + "\n"
                    + "SERVER_KEYSTORE_PASSWORD=" + new String(env.pass) + "\n";
            Files.writeString(lockFile, lockProps, StandardCharsets.UTF_8);
            setOwnerOnlyIfPosix(lockFile);
            setOwnerOnlyIfPosix(env.srvP12);

            // Build real runnable vN & vN+1 JARs + a genuinely broken JAR (non-existent Main-Class)
            Path jarVn = createRunnableProbeJar(tmp.resolve("daemon-vN.jar"), "3.20261230.0", spkiPrefix);
            Path jarVn1 = createRunnableProbeJar(tmp.resolve("daemon-vN1.jar"), "3.20261230.1", spkiPrefix);
            Path jarBroken = createBrokenMainJar(tmp.resolve("daemon-broken.jar"));

            Path installAutostart = resolveRepoScript("scripts/install_autostart.py");
            String pythonBin = resolvePythonBinary();
            String javaBin = Path.of(System.getProperty("java.home"), "bin", isWindows() ? "java.exe" : "java")
                    .toString();

            // Phase 1: Initial supervised stage of vN + live loopback mTLS 1.3 /health & WS check
            ScriptResult resV0 = runAutostartUpgrade(
                    pythonBin, installAutostart, javaBin, home, jarVn, "3.20261230.0");
            Assertions.assertThat(resV0.exitCode).as("vN install stdout=%s stderr=%s", resV0.stdout, resV0.stderr).isEqualTo(0);
            Map<String, Object> jsonV0 = StrictJson.parseObject(resV0.stdout);
            Assertions.assertThat(jsonV0.get("upgraded")).isEqualTo(Boolean.TRUE);
            Assertions.assertThat(jsonV0.get("spki_pin_preserved")).isEqualTo(Boolean.TRUE);
            Assertions.assertThat(jsonV0.get("spki_sha256_before")).isEqualTo(preSpkiPin);
            Assertions.assertThat(jsonV0.get("spki_sha256_after")).isEqualTo(preSpkiPin);

            try (PtySessionManager pty1 = new PtySessionManager(false, "chaosterm-upg-346-1");
                 MtlsWebSocketServer srv1 = newLoopbackServer(env, pty1)) {
                srv1.start();
                HealthProbeResult h1 = probeMtlsHealth(env.cliSsl, srv1.boundPort());
                Assertions.assertThat(h1.livePeerSpkiHex).isEqualTo(preSpkiPin);
                assertMtlsWsPingPong(env, srv1.boundPort(), "ping-vN");
            }

            // Phase 2: Real `install_autostart.py upgrade` vN -> vN+1 WITH live mTLS 1.3 GET /health SPKI probe
            Path clientCertPem = tmp.resolve("client-cert.pem");
            Path clientKeyPem = tmp.resolve("client-key.pem");
            writeClientPemFiles(env.cliKs, "android-client", env.pass, clientCertPem, clientKeyPem);

            try (PtySessionManager pty2 = new PtySessionManager(false, "chaosterm-upg-346-2");
                 MtlsWebSocketServer srv2 = newLoopbackServer(env, pty2)) {
                srv2.start();
                ScriptResult resV1 = runAutostartUpgrade(
                        pythonBin,
                        installAutostart,
                        javaBin,
                        home,
                        jarVn1,
                        "3.20261230.1",
                        srv2.boundPort(),
                        clientCertPem,
                        clientKeyPem);
                Assertions.assertThat(resV1.exitCode).as("vN+1 upgrade stdout=%s stderr=%s", resV1.stdout, resV1.stderr).isEqualTo(0);
                Map<String, Object> jsonV1 = StrictJson.parseObject(resV1.stdout);
                Assertions.assertThat(jsonV1.get("upgraded")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(jsonV1.get("rolled_back")).isEqualTo(Boolean.FALSE);
                Assertions.assertThat(jsonV1.get("spki_pin_preserved")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(jsonV1.get("spki_sha256_before")).isEqualTo(preSpkiPin);
                Assertions.assertThat(jsonV1.get("spki_sha256_after")).isEqualTo(preSpkiPin);

                HealthProbeResult h2 = probeMtlsHealth(env.cliSsl, srv2.boundPort());
                Assertions.assertThat(h2.livePeerSpkiHex).isEqualTo(preSpkiPin);
                Assertions.assertThat(Files.readAllBytes(env.srvP12)).isEqualTo(preKeystoreBytes);
                assertMtlsWsPingPong(env, srv2.boundPort(), "ping-vN1");

                // Phase 3: Real `install_autostart.py upgrade` with genuinely broken JAR -> auto-rollback within bounded timeout
                ScriptResult resBroken = runAutostartUpgrade(
                        pythonBin, installAutostart, javaBin, home, jarBroken, null);
                Assertions.assertThat(resBroken.exitCode).as("broken upgrade stdout=%s stderr=%s", resBroken.stdout, resBroken.stderr).isEqualTo(2);
                Map<String, Object> jsonBroken = StrictJson.parseObject(resBroken.stdout);
                Assertions.assertThat(jsonBroken.get("upgraded")).isEqualTo(Boolean.FALSE);
                Assertions.assertThat(jsonBroken.get("rolled_back")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(jsonBroken.get("restored_healthy")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(jsonBroken.get("spki_pin_preserved")).isEqualTo(Boolean.TRUE);
                Assertions.assertThat(jsonBroken.get("spki_sha256_after")).isEqualTo(preSpkiPin);
                Assertions.assertThat(jsonBroken.get("active_sha256")).isEqualTo(jsonV1.get("active_sha256"));
            }

            try (PtySessionManager pty3 = new PtySessionManager(false, "chaosterm-upg-346-3");
                 MtlsWebSocketServer srv3 = newLoopbackServer(env, pty3)) {
                srv3.start();
                HealthProbeResult h3 = probeMtlsHealth(env.cliSsl, srv3.boundPort());
                Assertions.assertThat(h3.livePeerSpkiHex).isEqualTo(preSpkiPin);
                Assertions.assertThat(Files.readAllBytes(env.srvP12)).isEqualTo(preKeystoreBytes);
                assertMtlsWsPingPong(env, srv3.boundPort(), "ping-post-rollback");
            }
        } finally {
            deleteTree(tmp);
        }
    }

    private record ScriptResult(int exitCode, String stdout, String stderr) {}

    private static ScriptResult runAutostartUpgrade(
            String pythonBin,
            Path installAutostart,
            String javaBin,
            Path homeDir,
            Path candidateJar,
            String expectedVersion) throws Exception {
        return runAutostartUpgrade(
                pythonBin, installAutostart, javaBin, homeDir, candidateJar, expectedVersion, null, null, null);
    }

    private static ScriptResult runAutostartUpgrade(
            String pythonBin,
            Path installAutostart,
            String javaBin,
            Path homeDir,
            Path candidateJar,
            String expectedVersion,
            Integer liveMtlsPort,
            Path clientCertPem,
            Path clientKeyPem) throws Exception {
        List<String> cmd = new java.util.ArrayList<>(List.of(
                pythonBin,
                installAutostart.toString(),
                "upgrade",
                "--os", isWindows() ? "windows" : "linux",
                "--home-dir", homeDir.toString(),
                "--java-bin", javaBin,
                "--daemon-jar", candidateJar.toString(),
                "--no-activate",
                "--health-probe-timeout", "10",
                "--json"));
        if (expectedVersion != null) {
            cmd.add("--expected-version");
            cmd.add(expectedVersion);
        }
        if (liveMtlsPort != null && clientCertPem != null && clientKeyPem != null) {
            cmd.add("--probe-port");
            cmd.add("--port");
            cmd.add(String.valueOf(liveMtlsPort));
            cmd.add("--client-cert-pem");
            cmd.add(clientCertPem.toString());
            cmd.add("--client-key-pem");
            cmd.add(clientKeyPem.toString());
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        Process proc = pb.start();
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        Thread tOut = new Thread(() -> copyQuietly(proc.getInputStream(), outBuf));
        Thread tErr = new Thread(() -> copyQuietly(proc.getErrorStream(), errBuf));
        tOut.start();
        tErr.start();
        boolean finished = proc.waitFor(25L, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            throw new AssertionError("install_autostart.py upgrade timed out");
        }
        tOut.join(2_000L);
        tErr.join(2_000L);
        return new ScriptResult(
                proc.exitValue(),
                outBuf.toString(StandardCharsets.UTF_8),
                errBuf.toString(StandardCharsets.UTF_8));
    }

    private static void copyQuietly(InputStream in, OutputStream out) {
        try {
            in.transferTo(out);
        } catch (IOException ignored) {
        }
    }

    private static Path createRunnableProbeJar(Path dst, String version, String spkiPrefix) throws IOException {
        String classRes = RunnableProbeDaemonMain.class.getName().replace('.', '/') + ".class";
        byte[] classBytes;
        try (InputStream in = RunnableProbeDaemonMain.class.getClassLoader().getResourceAsStream(classRes)) {
            if (in == null) {
                throw new IOException("Unable to load compiled class bytes for " + classRes);
            }
            classBytes = in.readAllBytes();
        }
        String manifest = "Manifest-Version: 1.0\nMain-Class: " + RunnableProbeDaemonMain.class.getName() + "\n";
        String payload = "{\"status\":\"HEALTHY\",\"healthy\":true,\"version\":\"" + version
                + "\",\"serverSpkiPinPrefix\":\"" + spkiPrefix + "\"}";
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(dst))) {
            zos.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            zos.write(manifest.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry(classRes));
            zos.write(classBytes);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("status-payload.json"));
            zos.write(payload.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return dst;
    }

    private static Path createBrokenMainJar(Path dst) throws IOException {
        String manifest = "Manifest-Version: 1.0\nMain-Class: io.shafthq.chaosterm.server.NonExistentBrokenMain\n";
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(dst))) {
            zos.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            zos.write(manifest.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return dst;
    }

    private static Path resolveRepoScript(String rel) {
        Path p = Path.of("").toAbsolutePath().resolve(rel);
        if (Files.isRegularFile(p)) {
            return p;
        }
        Path parent = Path.of("").toAbsolutePath().resolve("..").resolve(rel).normalize();
        if (Files.isRegularFile(parent)) {
            return parent;
        }
        throw new IllegalStateException("Cannot locate repo script: " + rel);
    }

    private static String resolvePythonBinary() {
        return isWindows() ? "python" : "python3";
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static void setOwnerOnlyIfPosix(Path path) {
        if (!isWindows()) {
            try {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            } catch (IOException | UnsupportedOperationException ignored) {
            }
        }
    }

    private record HealthProbeResult(String statusLine, String jsonBody, String livePeerSpkiHex) {}

    private static HealthProbeResult probeMtlsHealth(SSLContext clientSsl, int port) throws Exception {
        try (SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(clientSsl, "127.0.0.1", port, 5_000, 5_000)) {
            sock.setTcpNoDelay(true);
            X509Certificate peerLeaf = (X509Certificate) sock.getSession().getPeerCertificates()[0];
            String liveSpki = PinnedMtlsFactory.computeSpkiSha256Hex(peerLeaf);
            OutputStream out = sock.getOutputStream();
            out.write(("GET /health HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            byte[] raw = sock.getInputStream().readAllBytes();
            String resp = new String(raw, StandardCharsets.UTF_8);
            int split = resp.indexOf("\r\n\r\n");
            Assertions.assertThat(split).as("HTTP header/body separator in response: %s", resp).isGreaterThan(0);
            String headerBlock = resp.substring(0, split);
            String body = resp.substring(split + 4);
            String statusLine = headerBlock.split("\r\n", 2)[0];
            return new HealthProbeResult(statusLine, body, liveSpki);
        }
    }

    private static void assertMtlsWsPingPong(TestIdentityEnv env, int port, String pingId) throws Exception {
        try (SSLSocket sock = PinnedMtlsFactory.connectPinnedTls13Socket(env.cliSsl, "127.0.0.1", port, 5_000, 5_000)) {
            sock.setTcpNoDelay(true);
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();
            byte[] wsKey = new byte[16];
            new SecureRandom().nextBytes(wsKey);
            String upgradeReq = "GET /chaosterm/ws HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + Base64.getEncoder().encodeToString(wsKey) + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(upgradeReq.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String status = new String(MtlsWebSocketWireCodec.readHttpHeadersBounded(in, 4096, 1024), StandardCharsets.US_ASCII);
            Assertions.assertThat(status).startsWith("HTTP/1.1 101");

            String idToken = signRs256Jwt(env.oidcKp, "upg-kid", OIDC_CLIENT_ID, OIDC_SUB, OIDC_EMAIL);
            byte[] nonceBytes = new byte[16];
            new SecureRandom().nextBytes(nonceBytes);
            String nonceHex = LockHashEngine.encodeHexLower(nonceBytes);
            long ts = System.currentTimeMillis();
            String devHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_SEAL);
            String transcript = "AUTH_HELLO|" + idToken + "|" + devHash + "|" + devHash + "|"
                    + ts + "|" + nonceHex + "|" + env.srvId.spkiSha256Hex();
            String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
            String authJson = "{\"type\":\"AUTH_HELLO\",\"idToken\":\"" + idToken
                    + "\",\"clientAndroidIdHash\":\"" + devHash
                    + "\",\"clientDeviceSealHash\":\"" + devHash
                    + "\",\"timestampMs\":" + ts
                    + ",\"nonceHex\":\"" + nonceHex
                    + "\",\"transcriptHmacHex\":\"" + hmac + "\"}";
            writeMaskedText(out, authJson);
            WsEnvelope authOk = awaitEnvelope(in, WsEnvelope.TYPE_AUTH_OK);
            Assertions.assertThat(authOk.type()).isEqualTo(WsEnvelope.TYPE_AUTH_OK);

            writeMaskedText(out, WsEnvelopeCodec.encode(WsEnvelope.ping(pingId)));
            WsEnvelope pong = awaitEnvelope(in, WsEnvelope.TYPE_PONG);
            Assertions.assertThat(pong.requestId()).isEqualTo(pingId);
        }
    }

    private static WsEnvelope awaitEnvelope(InputStream in, String expectedType) throws Exception {
        for (int i = 0; i < 32; i++) {
            String raw = readUnmaskedText(in);
            Assertions.assertThat(raw).as("Unexpected EOF waiting for %s", expectedType).isNotNull();
            WsEnvelope ev = WsEnvelopeCodec.decode(raw);
            if (expectedType.equals(ev.type())) {
                return ev;
            }
        }
        throw new AssertionError("Did not receive envelope type " + expectedType);
    }

    private static void writeClientPemFiles(
            KeyStore ks, String alias, char[] pass, Path certOut, Path keyOut) throws Exception {
        Base64.Encoder pemEnc = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
        byte[] certDer = ks.getCertificate(alias).getEncoded();
        byte[] keyDer = ks.getKey(alias, pass).getEncoded();
        String certPem = "-----BEGIN CERTIFICATE-----\n"
                + pemEnc.encodeToString(certDer)
                + "\n-----END CERTIFICATE-----\n";
        String keyPem = "-----BEGIN PRIVATE KEY-----\n"
                + pemEnc.encodeToString(keyDer)
                + "\n-----END PRIVATE KEY-----\n";
        Files.writeString(certOut, certPem, StandardCharsets.US_ASCII);
        Files.writeString(keyOut, keyPem, StandardCharsets.US_ASCII);
        setOwnerOnlyIfPosix(certOut);
        setOwnerOnlyIfPosix(keyOut);
    }

    private record TestIdentityEnv(
            Path srvP12,
            char[] pass,
            KeyStore cliKs,
            BuildLockConfig cfg,
            SSLContext srvSsl,
            SSLContext cliSsl,
            SSLContext rogueCliSsl,
            KernelArpMacGate arpGate,
            OidcTokenVerifier oidc,
            PinnedEcdhE2eeChannel.IdentityMaterial srvId,
            PinnedEcdhE2eeChannel.IdentityMaterial cliId,
            KeyPair oidcKp) {}

    private static TestIdentityEnv createTestIdentityEnv(Path dir) throws Exception {
        Path srvP12 = dir.resolve("srv.p12");
        Path cliP12 = dir.resolve("cli.p12");
        Path rogueP12 = dir.resolve("rogue.p12");
        char[] pass = "upg-e2e-pass".toCharArray();
        genEcP12(srvP12, "chaos-server", pass);
        genEcP12(cliP12, "android-client", pass);
        genEcP12(rogueP12, "rogue-client", pass);

        KeyStore srvKs = loadP12(srvP12, pass);
        KeyStore cliKs = loadP12(cliP12, pass);
        KeyStore rogueKs = loadP12(rogueP12, pass);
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
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"upg-kid\","
                + "\"n\":\"" + b64UrlUnsigned(pub.getModulus()) + "\","
                + "\"e\":\"" + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";

        OidcTokenVerifier oidc = new OidcTokenVerifier(
                cfg.withOidcEndpoints(LOCAL_OIDC_ISSUER, LOCAL_OIDC_JWKS),
                () -> new OidcTokenVerifier.JwksResponse(jwks, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                cfg,
                dir.resolve("absent-arp"),
                (argv, t) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, pass, cliId.spkiSha256Hex());
        SSLContext cliSsl = PinnedMtlsFactory.createClientSslContext(cliKs, pass, srvId.spkiSha256Hex());
        SSLContext rogueCliSsl = PinnedMtlsFactory.createClientSslContext(rogueKs, pass, srvId.spkiSha256Hex());
        return new TestIdentityEnv(srvP12, pass, cliKs, cfg, srvSsl, cliSsl, rogueCliSsl, arpGate, oidc, srvId, cliId, oidcKp);
    }

    private static MtlsWebSocketServer newLoopbackServer(TestIdentityEnv env, PtySessionManager pty)
            throws IOException {
        return new MtlsWebSocketServer(
                env.cfg, env.srvSsl, 0, InetAddress.getLoopbackAddress(), env.arpGate, env.oidc, pty, env.srvId);
    }

    private static void writeMaskedText(OutputStream out, String text) throws Exception {
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x13, 0x37, 0x55, (byte) 0xA9};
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
            if (b0 < 0) return null;
            int b1 = in.read();
            if (b1 < 0) return null;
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
            if (len < 0 || len > MAX_WS_TEST_FRAME_BYTES) {
                throw new IOException("Frame length exceeds test cap: " + len);
            }
            byte[] buf = in.readNBytes((int) len);
            if (opcode == 0x8) return null;
            if (opcode == 0x1) return new String(buf, StandardCharsets.UTF_8);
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
