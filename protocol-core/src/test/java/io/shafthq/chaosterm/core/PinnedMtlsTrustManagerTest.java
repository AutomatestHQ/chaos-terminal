package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.PinnedMtlsFactory.SpkiPinnedTrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link SpkiPinnedTrustManager} enforcing 32-byte pin validation, single-leaf
 * {@code chain.length == 1} chains, non-CA {@code BasicConstraints} ({@code CA:FALSE}), validity
 * window checks, and constant-time SPKI SHA-256 pinning across all six trust-manager overloads.
 */
public class PinnedMtlsTrustManagerTest {

    private static final String AUTH_TYPE = "ECDHE_ECDSA";
    private static final char[] TEST_STORE_PASSWORD = "test-store-password".toCharArray();
    private static final int TRUST_MANAGER_OVERLOAD_COUNT = 6;
    private static final long KEYTOOL_TIMEOUT_SECONDS = 10L;
    private static final int KEYTOOL_MAX_OUTPUT_BYTES = 64 * 1024;

    private Path tempDir;
    private X509Certificate validLeafCert;
    private byte[] validLeafPin;
    private X509Certificate caCert;
    private byte[] caPin;
    private X509Certificate caPathLenZeroCert;
    private byte[] caPathLenZeroPin;
    private X509Certificate keyCertSignLeafCert;
    private byte[] keyCertSignLeafPin;
    private X509Certificate expiredLeafCert;
    private byte[] expiredLeafPin;
    private X509Certificate notYetValidLeafCert;
    private byte[] notYetValidLeafPin;

    @BeforeClass
    public void generateCertificates() throws Exception {
        tempDir = Files.createTempDirectory("chaosterm-pin-tm-test-");
        try {
            validLeafCert = generateAndLoadCert(
                    tempDir.resolve("leaf.p12"),
                    "leaf",
                    "CN=leaf,O=ChaosTermTest",
                    null,
                    7,
                    "BasicConstraints:critical=ca:false"
            );
            validLeafPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(validLeafCert));

            caCert = generateAndLoadCert(
                    tempDir.resolve("ca.p12"),
                    "ca",
                    "CN=ca,O=ChaosTermTest",
                    null,
                    7,
                    "BasicConstraints:critical=ca:true"
            );
            caPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(caCert));

            caPathLenZeroCert = generateAndLoadCert(
                    tempDir.resolve("ca-pathlen0.p12"),
                    "ca-pathlen0",
                    "CN=ca-pathlen0,O=ChaosTermTest",
                    null,
                    7,
                    "BasicConstraints:critical=ca:true,pathlen:0"
            );
            caPathLenZeroPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(caPathLenZeroCert));

            keyCertSignLeafCert = generateAndLoadCert(
                    tempDir.resolve("leaf-keycertsign.p12"),
                    "leaf-keycertsign",
                    "CN=leaf-keycertsign,O=ChaosTermTest",
                    null,
                    7,
                    "BasicConstraints:critical=ca:false",
                    "KeyUsage:critical=keyCertSign"
            );
            keyCertSignLeafPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(keyCertSignLeafCert));

            expiredLeafCert = generateAndLoadCert(
                    tempDir.resolve("expired.p12"),
                    "expired",
                    "CN=expired,O=ChaosTermTest",
                    "-10d",
                    1,
                    "BasicConstraints:critical=ca:false"
            );
            expiredLeafPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(expiredLeafCert));

            notYetValidLeafCert = generateAndLoadCert(
                    tempDir.resolve("future.p12"),
                    "future",
                    "CN=future,O=ChaosTermTest",
                    "+10d",
                    1,
                    "BasicConstraints:critical=ca:false"
            );
            notYetValidLeafPin = LockHashEngine.decodeHex(PinnedMtlsFactory.computeSpkiSha256Hex(notYetValidLeafCert));

            Assertions.assertThat(validLeafCert.getBasicConstraints()).as("%s", "Leaf fixture must be CA:FALSE").isEqualTo(-1);
            Assertions.assertThat(caCert.getBasicConstraints()).as("%s", "CA fixture must be CA:TRUE").isNotEqualTo(-1);
            Assertions.assertThat(caPathLenZeroCert.getBasicConstraints()).as("%s", "CA pathlen:0 fixture must report BasicConstraints 0").isEqualTo(0);
            Assertions.assertThat(keyCertSignLeafCert.getBasicConstraints()).as("%s", "keyCertSign leaf fixture must be CA:FALSE").isEqualTo(-1);
            boolean[] keyUsage = keyCertSignLeafCert.getKeyUsage();
            Assertions.assertThat(keyUsage != null && keyUsage.length > 5 && keyUsage[5]).as("%s", "keyCertSign leaf fixture must assert KeyUsage keyCertSign").isTrue();
            caCert.checkValidity();
            caPathLenZeroCert.checkValidity();
            keyCertSignLeafCert.checkValidity();
        } catch (Exception ex) {
            deleteRecursively(tempDir);
            tempDir = null;
            throw ex;
        }
    }

    @AfterClass(alwaysRun = true)
    public void cleanupCertificates() {
        deleteRecursively(tempDir);
        tempDir = null;
    }

    @Test
    public void constructorRejectsNullAndWrongLengthPin() {
        Assertions.assertThat(captureConstructorFailure(null, "null pin")).isNotNull();
        Assertions.assertThat(captureConstructorFailure(new byte[0], "empty pin")).isNotNull();
        Assertions.assertThat(captureConstructorFailure(new byte[31], "31-byte pin")).isNotNull();
        Assertions.assertThat(captureConstructorFailure(new byte[33], "33-byte pin")).isNotNull();
    }

    @Test
    public void constructorDefensivelyCopiesPinBytes() throws Exception {
        byte[] callerPin = validLeafPin.clone();
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(callerPin);
        Arrays.fill(callerPin, (byte) 0);
        Assertions.assertThat(verifyAcceptedAllOverloads(tm, new X509Certificate[]{validLeafCert}, AUTH_TYPE)).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void acceptsValidSingleLeafCaFalseAcrossAllSixOverloads() throws Exception {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assertions.assertThat(tm.getAcceptedIssuers().length).isEqualTo(0);
        Assertions.assertThat(verifyAcceptedAllOverloads(tm, new X509Certificate[]{validLeafCert}, AUTH_TYPE)).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsCaTrueCertEvenWhenPinMatchesAndCertValid() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(caPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{caCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "CA:FALSE"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsCaTruePathLenZeroCertEvenWhenPinMatchesAndCertValid() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(caPathLenZeroPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{caPathLenZeroCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "CA:FALSE"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsKeyCertSignLeafEvenWhenPinMatchesAndCaFalse() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(keyCertSignLeafPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{keyCertSignLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "keyCertSign"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsMultiCertChainsEvenWhenLeafMatchesPinAndIsCaFalse() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert, validLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "chain.length == 1"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert, caCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "chain.length == 1"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsNullEmptyMalformedChainAndAuthType() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assertions.assertThat(verifyRejectedAllOverloads(tm, null, AUTH_TYPE, CertificateException.class, "non-empty")).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[0],
                        AUTH_TYPE,
                        CertificateException.class,
                        "non-empty"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{null},
                        AUTH_TYPE,
                        CertificateException.class,
                        "null"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        null,
                        CertificateException.class,
                        "authType"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        "",
                        CertificateException.class,
                        "authType"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        "   ",
                        CertificateException.class,
                        "authType"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsWrongSpkiPin() {
        byte[] wrongPin = validLeafPin.clone();
        wrongPin[0] ^= (byte) 0xFF;
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(wrongPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "SPKI"
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsExpiredCertEvenWhenPinMatches() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(expiredLeafPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{expiredLeafCert},
                        AUTH_TYPE,
                        CertificateExpiredException.class,
                        null
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    @Test
    public void rejectsNotYetValidCertEvenWhenPinMatches() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(notYetValidLeafPin);
        Assertions.assertThat(verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{notYetValidLeafCert},
                        AUTH_TYPE,
                        CertificateNotYetValidException.class,
                        null
                )).isEqualTo(TRUST_MANAGER_OVERLOAD_COUNT);
    }

    private static String captureConstructorFailure(byte[] pin, String label) {
        try {
            new SpkiPinnedTrustManager(pin);
            Assertions.fail("Expected IllegalArgumentException for " + label);
            return null;
        } catch (IllegalArgumentException expected) {
            return expected.getMessage();
        }
    }

    private static int verifyAcceptedAllOverloads(
            SpkiPinnedTrustManager tm,
            X509Certificate[] chain,
            String authType
    ) throws CertificateException {
        int checked = 0;
        tm.checkClientTrusted(chain, authType);
        checked++;
        tm.checkServerTrusted(chain, authType);
        checked++;
        tm.checkClientTrusted(chain, authType, (Socket) null);
        checked++;
        tm.checkServerTrusted(chain, authType, (Socket) null);
        checked++;
        tm.checkClientTrusted(chain, authType, (SSLEngine) null);
        checked++;
        tm.checkServerTrusted(chain, authType, (SSLEngine) null);
        checked++;
        return checked;
    }

    private static int verifyRejectedAllOverloads(
            SpkiPinnedTrustManager tm,
            X509Certificate[] chain,
            String authType,
            Class<? extends CertificateException> expectedType,
            String expectedMessagePart
    ) {
        int checked = 0;
        assertRejected(() -> tm.checkClientTrusted(chain, authType),
                expectedType, expectedMessagePart, "checkClientTrusted(chain, authType)");
        checked++;
        assertRejected(() -> tm.checkServerTrusted(chain, authType),
                expectedType, expectedMessagePart, "checkServerTrusted(chain, authType)");
        checked++;
        assertRejected(() -> tm.checkClientTrusted(chain, authType, (Socket) null),
                expectedType, expectedMessagePart, "checkClientTrusted(chain, authType, Socket)");
        checked++;
        assertRejected(() -> tm.checkServerTrusted(chain, authType, (Socket) null),
                expectedType, expectedMessagePart, "checkServerTrusted(chain, authType, Socket)");
        checked++;
        assertRejected(() -> tm.checkClientTrusted(chain, authType, (SSLEngine) null),
                expectedType, expectedMessagePart, "checkClientTrusted(chain, authType, SSLEngine)");
        checked++;
        assertRejected(() -> tm.checkServerTrusted(chain, authType, (SSLEngine) null),
                expectedType, expectedMessagePart, "checkServerTrusted(chain, authType, SSLEngine)");
        checked++;
        return checked;
    }

    private static void assertRejected(
            ThrowingCheck check,
            Class<? extends CertificateException> expectedType,
            String expectedMessagePart,
            String overload
    ) {
        try {
            check.run();
            Assertions.fail("Expected " + expectedType.getSimpleName() + " from " + overload);
        } catch (CertificateException ex) {
            Assertions.assertThat(expectedType.isInstance(ex)).as("%s", overload + " threw " + ex.getClass().getName() + ", expected " + expectedType.getName()).isTrue();
            if (expectedMessagePart != null) {
                Assertions.assertThat(ex.getMessage()).as("%s", overload + " exception message must not be null").isNotNull();
                Assertions.assertThat(ex.getMessage().contains(expectedMessagePart)).as("%s", overload + " message '" + ex.getMessage() + "' did not contain '" + expectedMessagePart + "'").isTrue();
            }
        }
    }

    private static X509Certificate generateAndLoadCert(
            Path keystorePath,
            String alias,
            String dname,
            String startDateOrNull,
            int validityDays,
            String... extensions
    ) throws Exception {
        List<String> cmd = new ArrayList<>(Arrays.asList(
                resolveKeytoolExecutable(),
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-storetype", "PKCS12",
                "-keystore", keystorePath.toString(),
                "-storepass", new String(TEST_STORE_PASSWORD),
                "-keypass", new String(TEST_STORE_PASSWORD),
                "-dname", dname,
                "-validity", Integer.toString(validityDays)
        ));
        for (String ext : extensions) {
            cmd.add("-ext");
            cmd.add(ext);
        }
        if (startDateOrNull != null) {
            cmd.add("-startdate");
            cmd.add(startDateOrNull);
        }
        Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        Thread drainer = new Thread(() -> {
            try (InputStream in = proc.getInputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) != -1) {
                    synchronized (outBuf) {
                        int remaining = KEYTOOL_MAX_OUTPUT_BYTES - outBuf.size();
                        if (remaining > 0) {
                            outBuf.write(buf, 0, Math.min(n, remaining));
                        }
                    }
                }
            } catch (IOException ignored) {
                // Stream closed on process exit or forced termination.
            }
        }, "keytool-output-drainer");
        drainer.setDaemon(true);
        drainer.start();
        final boolean finished;
        try {
            finished = proc.waitFor(KEYTOOL_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            proc.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for keytool", ex);
        }
        if (!finished) {
            proc.destroyForcibly();
            try {
                proc.waitFor(1L, TimeUnit.SECONDS);
                drainer.join(1000L);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
            throw new IllegalStateException(
                    "keytool timed out after " + KEYTOOL_TIMEOUT_SECONDS + "s: " + snapshotOutput(outBuf)
            );
        }
        try {
            drainer.join(2000L);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while draining keytool output", ex);
        }
        int exit = proc.exitValue();
        if (exit != 0) {
            throw new IllegalStateException("keytool exited with " + exit + ": " + snapshotOutput(outBuf));
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystorePath)) {
            ks.load(in, TEST_STORE_PASSWORD);
        }
        return (X509Certificate) ks.getCertificate(alias);
    }

    @Test
    public void liveBidirectionalMtls13SpkiAcceptAndRejectE2E() throws Exception {
        Path serverP12 = tempDir.resolve("live-server.p12");
        Path clientP12 = tempDir.resolve("live-client.p12");
        Path rogueP12 = tempDir.resolve("live-rogue.p12");

        X509Certificate serverCert = generateAndLoadCert(
                serverP12, "server", "CN=live-server.local,O=ChaosTermTest", null, 7,
                "BasicConstraints:critical=ca:false");
        X509Certificate clientCert = generateAndLoadCert(
                clientP12, "client", "CN=live-client.local,O=ChaosTermTest", null, 7,
                "BasicConstraints:critical=ca:false");
        X509Certificate rogueCert = generateAndLoadCert(
                rogueP12, "rogue", "CN=live-rogue.local,O=ChaosTermTest", null, 7,
                "BasicConstraints:critical=ca:false");

        KeyStore serverKs = loadPkcs12(serverP12);
        KeyStore clientKs = loadPkcs12(clientP12);
        KeyStore rogueKs = loadPkcs12(rogueP12);
        KeyStore caKs = loadPkcs12(tempDir.resolve("ca.p12"));

        String serverPin = PinnedMtlsFactory.computeSpkiSha256Hex(serverCert);
        String clientPin = PinnedMtlsFactory.computeSpkiSha256Hex(clientCert);
        String roguePin = PinnedMtlsFactory.computeSpkiSha256Hex(rogueCert);
        String caPinHex = PinnedMtlsFactory.computeSpkiSha256Hex(caCert);

        // 1. Valid bidirectional TLSv1.3 mTLS handshake over 127.0.0.1 with NO IP SAN succeeds
        SSLContext srvCtx = PinnedMtlsFactory.createServerSslContext(serverKs, TEST_STORE_PASSWORD, clientPin);
        SSLContext cliCtx = PinnedMtlsFactory.createClientSslContext(clientKs, TEST_STORE_PASSWORD, serverPin);
        try (SSLServerSocket srvSock =
                PinnedMtlsFactory.createPinnedServerSocket(srvCtx, 0, 4, InetAddress.getByName("127.0.0.1"))) {
            AtomicReference<Throwable> srvErr = new AtomicReference<>();
            Thread t = new Thread(() -> {
                try (SSLSocket s = (SSLSocket) srvSock.accept()) {
                    s.setSoTimeout(5_000);
                    s.startHandshake();
                    byte[] ping = s.getInputStream().readNBytes(4);
                    if (!Arrays.equals(ping, "PING".getBytes(StandardCharsets.US_ASCII))) {
                        throw new IOException("Unexpected ping payload");
                    }
                    OutputStream out = s.getOutputStream();
                    out.write("PONG".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Throwable ex) {
                    srvErr.set(ex);
                }
            }, "mtls-e2e-accept");
            t.setDaemon(true);
            t.start();

            try (SSLSocket cliSock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    cliCtx, "127.0.0.1", srvSock.getLocalPort(), 5_000, 5_000)) {
                Assertions.assertThat(cliSock.getSSLParameters().getEndpointIdentificationAlgorithm())
                        .isEqualTo("HTTPS");
                Assertions.assertThat(cliSock.getSession().getProtocol()).isEqualTo(PinnedMtlsFactory.TLS_PROTOCOL);
                Assertions.assertThat(cliSock.getSession().getCipherSuite())
                        .isIn(
                                "TLS_AES_256_GCM_SHA384",
                                "TLS_CHACHA20_POLY1305_SHA256",
                                "TLS_AES_128_GCM_SHA256");
                cliSock.getOutputStream().write("PING".getBytes(StandardCharsets.US_ASCII));
                cliSock.getOutputStream().flush();
                byte[] pong = cliSock.getInputStream().readNBytes(4);
                Assertions.assertThat(pong).hasSize(4);
                Assertions.assertThat(new String(pong, StandardCharsets.US_ASCII)).isEqualTo("PONG");
            }
            t.join(5_000L);
            Assertions.assertThat(srvErr.get()).isNull();
        }

        // 2. Client pinning mismatched/unpinned server SPKI fails closed
        SSLContext mismatchedCliCtx = PinnedMtlsFactory.createClientSslContext(clientKs, TEST_STORE_PASSWORD, roguePin);
        assertHandshakeFailsClosed(srvCtx, mismatchedCliCtx, "mismatched server SPKI");

        // 3. Rogue unpinned client rejected by server (setNeedClientAuth(true))
        SSLContext rogueCliCtx = PinnedMtlsFactory.createClientSslContext(rogueKs, TEST_STORE_PASSWORD, serverPin);
        assertHandshakeFailsClosed(srvCtx, rogueCliCtx, "unpinned rogue client");

        // 4. CA:TRUE server cert rejected even when its SPKI matches client pin
        SSLContext caSrvCtx = PinnedMtlsFactory.createServerSslContext(caKs, TEST_STORE_PASSWORD, clientPin);
        SSLContext caPinnedCliCtx = PinnedMtlsFactory.createClientSslContext(clientKs, TEST_STORE_PASSWORD, caPinHex);
        assertHandshakeFailsClosed(caSrvCtx, caPinnedCliCtx, "CA:TRUE server cert");
    }

    private static void assertHandshakeFailsClosed(SSLContext srvCtx, SSLContext cliCtx, String label)
            throws Exception {
        try (SSLServerSocket srvSock =
                PinnedMtlsFactory.createPinnedServerSocket(srvCtx, 0, 4, InetAddress.getByName("127.0.0.1"))) {
            CountDownLatch serverDone = new CountDownLatch(1);
            AtomicReference<Throwable> srvErr = new AtomicReference<>();
            Thread t = new Thread(() -> {
                try (SSLSocket s = (SSLSocket) srvSock.accept()) {
                    s.setSoTimeout(3_000);
                    s.startHandshake();
                    s.getInputStream().read();
                } catch (Throwable ex) {
                    srvErr.set(ex);
                } finally {
                    serverDone.countDown();
                }
            }, "mtls-e2e-reject");
            t.setDaemon(true);
            t.start();

            AtomicReference<Throwable> cliErr = new AtomicReference<>();
            boolean clientGotEof = false;
            try (SSLSocket cliSock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    cliCtx, "127.0.0.1", srvSock.getLocalPort(), 3_000, 3_000)) {
                // In TLS 1.3, server alert on client CertificateVerify arrives on first post-handshake read.
                if (cliSock.getInputStream().read() == -1) {
                    clientGotEof = true;
                }
            } catch (SocketTimeoutException timeoutEx) {
                Assertions.fail("Handshake for " + label + " timed out instead of failing closed", timeoutEx);
            } catch (IOException ex) {
                cliErr.set(ex);
            }
            Assertions.assertThat(serverDone.await(5L, TimeUnit.SECONDS)).isTrue();
            Assertions.assertThat(srvErr.get())
                    .as("Server must not time out for %s", label)
                    .isNotInstanceOf(SocketTimeoutException.class);
            boolean tlsRejected =
                    (cliErr.get() instanceof SSLException)
                            || (srvErr.get() instanceof SSLException)
                            || (clientGotEof && (srvErr.get() instanceof SSLException));
            Assertions.assertThat(tlsRejected)
                    .as(
                            "Expected TLS SSLException rejection for %s (cliErr=%s, srvErr=%s, eof=%s)",
                            label, cliErr.get(), srvErr.get(), clientGotEof)
                    .isTrue();
        }
    }

    private static KeyStore loadPkcs12(Path path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, TEST_STORE_PASSWORD);
        }
        return ks;
    }

    private static String snapshotOutput(ByteArrayOutputStream outBuf) {
        synchronized (outBuf) {
            return new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String resolveKeytoolExecutable() {
        String javaHome = System.getProperty("java.home");
        if (javaHome != null && !javaHome.isEmpty()) {
            String exeName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")
                    ? "keytool.exe"
                    : "keytool";
            Path candidate = Path.of(javaHome, "bin", exeName);
            if (Files.isExecutable(candidate)) {
                return candidate.toString();
            }
        }
        return "keytool";
    }

    private static void deleteRecursively(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Best-effort temp directory cleanup.
                }
            });
        } catch (IOException ignored) {
            // Best-effort temp directory cleanup.
        }
    }

    @FunctionalInterface
    private interface ThrowingCheck {
        void run() throws CertificateException;
    }
}
