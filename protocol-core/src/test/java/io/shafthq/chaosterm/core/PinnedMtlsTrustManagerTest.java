package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.PinnedMtlsFactory.SpkiPinnedTrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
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
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.net.ssl.SSLEngine;
import org.testng.Assert;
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

            Assert.assertEquals(validLeafCert.getBasicConstraints(), -1, "Leaf fixture must be CA:FALSE");
            Assert.assertNotEquals(caCert.getBasicConstraints(), -1, "CA fixture must be CA:TRUE");
            Assert.assertEquals(
                    caPathLenZeroCert.getBasicConstraints(),
                    0,
                    "CA pathlen:0 fixture must report BasicConstraints 0"
            );
            Assert.assertEquals(
                    keyCertSignLeafCert.getBasicConstraints(),
                    -1,
                    "keyCertSign leaf fixture must be CA:FALSE"
            );
            boolean[] keyUsage = keyCertSignLeafCert.getKeyUsage();
            Assert.assertTrue(
                    keyUsage != null && keyUsage.length > 5 && keyUsage[5],
                    "keyCertSign leaf fixture must assert KeyUsage keyCertSign"
            );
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
        Assert.assertNotNull(captureConstructorFailure(null, "null pin"));
        Assert.assertNotNull(captureConstructorFailure(new byte[0], "empty pin"));
        Assert.assertNotNull(captureConstructorFailure(new byte[31], "31-byte pin"));
        Assert.assertNotNull(captureConstructorFailure(new byte[33], "33-byte pin"));
    }

    @Test
    public void constructorDefensivelyCopiesPinBytes() throws Exception {
        byte[] callerPin = validLeafPin.clone();
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(callerPin);
        Arrays.fill(callerPin, (byte) 0);
        Assert.assertEquals(
                verifyAcceptedAllOverloads(tm, new X509Certificate[]{validLeafCert}, AUTH_TYPE),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void acceptsValidSingleLeafCaFalseAcrossAllSixOverloads() throws Exception {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assert.assertEquals(tm.getAcceptedIssuers().length, 0);
        Assert.assertEquals(
                verifyAcceptedAllOverloads(tm, new X509Certificate[]{validLeafCert}, AUTH_TYPE),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsCaTrueCertEvenWhenPinMatchesAndCertValid() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(caPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{caCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "CA:FALSE"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsCaTruePathLenZeroCertEvenWhenPinMatchesAndCertValid() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(caPathLenZeroPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{caPathLenZeroCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "CA:FALSE"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsKeyCertSignLeafEvenWhenPinMatchesAndCaFalse() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(keyCertSignLeafPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{keyCertSignLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "keyCertSign"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsMultiCertChainsEvenWhenLeafMatchesPinAndIsCaFalse() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert, validLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "chain.length == 1"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert, caCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "chain.length == 1"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsNullEmptyMalformedChainAndAuthType() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(validLeafPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(tm, null, AUTH_TYPE, CertificateException.class, "non-empty"),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[0],
                        AUTH_TYPE,
                        CertificateException.class,
                        "non-empty"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{null},
                        AUTH_TYPE,
                        CertificateException.class,
                        "null"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        null,
                        CertificateException.class,
                        "authType"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        "",
                        CertificateException.class,
                        "authType"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        "   ",
                        CertificateException.class,
                        "authType"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsWrongSpkiPin() {
        byte[] wrongPin = validLeafPin.clone();
        wrongPin[0] ^= (byte) 0xFF;
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(wrongPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{validLeafCert},
                        AUTH_TYPE,
                        CertificateException.class,
                        "SPKI"
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsExpiredCertEvenWhenPinMatches() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(expiredLeafPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{expiredLeafCert},
                        AUTH_TYPE,
                        CertificateExpiredException.class,
                        null
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    @Test
    public void rejectsNotYetValidCertEvenWhenPinMatches() {
        SpkiPinnedTrustManager tm = new SpkiPinnedTrustManager(notYetValidLeafPin);
        Assert.assertEquals(
                verifyRejectedAllOverloads(
                        tm,
                        new X509Certificate[]{notYetValidLeafCert},
                        AUTH_TYPE,
                        CertificateNotYetValidException.class,
                        null
                ),
                TRUST_MANAGER_OVERLOAD_COUNT
        );
    }

    private static String captureConstructorFailure(byte[] pin, String label) {
        try {
            new SpkiPinnedTrustManager(pin);
            Assert.fail("Expected IllegalArgumentException for " + label);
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
            Assert.fail("Expected " + expectedType.getSimpleName() + " from " + overload);
        } catch (CertificateException ex) {
            Assert.assertTrue(
                    expectedType.isInstance(ex),
                    overload + " threw " + ex.getClass().getName() + ", expected " + expectedType.getName()
            );
            if (expectedMessagePart != null) {
                Assert.assertNotNull(ex.getMessage(), overload + " exception message must not be null");
                Assert.assertTrue(
                        ex.getMessage().contains(expectedMessagePart),
                        overload + " message '" + ex.getMessage() + "' did not contain '" + expectedMessagePart + "'"
                );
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
