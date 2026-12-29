package io.shafthq.chaosterm.core;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.List;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class EncryptedRendezvousBeaconFailoverTest {

    private static final String SALT_HEX =
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    @Test
    public void rtb1AndCtb1RoundTripAndRejectPrefixTampering() throws Exception {
        Path tmp = Files.createTempDirectory("ct-beacon-prefix-");
        try {
            char[] pass = "beacon-test-pass".toCharArray();
            KeyStore srvKs = generateEcKeyStore(tmp.resolve("srv.p12"), "srv", pass);
            KeyStore cliKs = generateEcKeyStore(tmp.resolve("cli.p12"), "cli", pass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

            long now = System.currentTimeMillis();
            String rtbUrl = "wss://alpha-one.trycloudflare.com";
            String ctbUrl = "wss://beta-two.trycloudflare.com";

            String rtbDefault = EncryptedRendezvousBeacon.sealBeacon(
                    rtbUrl, now, SALT_HEX, srvId, cliId.spkiSha256Hex());
            String ctbToken = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                    EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                    ctbUrl,
                    now + 1000L,
                    SALT_HEX,
                    srvId,
                    cliId.spkiSha256Hex());

            Assertions.assertThat(rtbDefault).startsWith(EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1 + ".");
            Assertions.assertThat(ctbToken).startsWith(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1 + ".");

            EncryptedRendezvousBeacon.VerifiedBeacon vRtb = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                    rtbDefault, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now + 2000L);
            EncryptedRendezvousBeacon.VerifiedBeacon vCtb = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                    ctbToken, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now + 2000L);

            Assertions.assertThat(vRtb.wssUrl()).isEqualTo(rtbUrl);
            Assertions.assertThat(vCtb.wssUrl()).isEqualTo(ctbUrl);

            // Prefix substitution/downgrade must fail signature verification
            String tamperedToCtb = EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1
                    + rtbDefault.substring(EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1.length());
            String tamperedToRtb = EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1
                    + ctbToken.substring(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1.length());
            Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() ->
                    EncryptedRendezvousBeacon.openAndVerifyBeacon(
                            tamperedToCtb, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now + 2000L));
            Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() ->
                    EncryptedRendezvousBeacon.openAndVerifyBeacon(
                            tamperedToRtb, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now + 2000L));

            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                    EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                            "BAD1", rtbUrl, now, SALT_HEX, srvId, cliId.spkiSha256Hex()));

            // readBoundedBeaconLines must retain both RTB1 and CTB1 lines and skip noise
            String mixedBody = "noise\n" + rtbDefault + "\n" + ctbToken + "\nBAD1.a.b.c.d\n";
            List<String> parsed = EncryptedRendezvousBeacon.readBoundedBeaconLines(
                    new ByteArrayInputStream(mixedBody.getBytes(StandardCharsets.UTF_8)),
                    EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES,
                    EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES);
            Assertions.assertThat(parsed).containsExactly(rtbDefault, ctbToken);
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(timeOut = 15_000L)
    public void failoverRelayDiscoverySkipsUnhealthyRelaysAndReturnsFreshestVerifiedBeacon() throws Exception {
        Path tmp = Files.createTempDirectory("ct-beacon-failover-");
        HttpsServer failingRelay = null;
        HttpsServer healthyRelay = null;
        synchronized (HttpsURLConnection.class) {
            SSLSocketFactory prevSslFactory = HttpsURLConnection.getDefaultSSLSocketFactory();
            javax.net.ssl.HostnameVerifier prevHv = HttpsURLConnection.getDefaultHostnameVerifier();
            try {
                char[] pass = "beacon-tls-pass".toCharArray();
                KeyStore srvKs = generateEcKeyStore(tmp.resolve("srv.p12"), "srv", pass, "CN=127.0.0.1", "SAN=IP:127.0.0.1");
                KeyStore cliKs = generateEcKeyStore(tmp.resolve("cli.p12"), "cli", pass, "CN=cli", null);
                PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
                PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

                SSLContext serverCtx = buildServerSsl(srvKs, pass);
                SSLContext clientCtx = buildTrustingSsl(srvKs, "srv");
                HttpsURLConnection.setDefaultSSLSocketFactory(clientCtx.getSocketFactory());
                HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> "127.0.0.1".equals(host));

                long now = System.currentTimeMillis();
                String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                        SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex());
                String olderRtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1,
                        "wss://old-one.trycloudflare.com",
                        now - 10_000L,
                        SALT_HEX,
                        srvId,
                        cliId.spkiSha256Hex());
                String newerCtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                        "wss://fresh-two.trycloudflare.com",
                        now - 1_000L,
                        SALT_HEX,
                        srvId,
                        cliId.spkiSha256Hex());

                failingRelay = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                failingRelay.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
                failingRelay.createContext("/", ex -> {
                    ex.sendResponseHeaders(503, -1);
                    ex.close();
                });
                failingRelay.start();

                healthyRelay = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                healthyRelay.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
                String body = olderRtb + "\n" + newerCtb + "\n";
                healthyRelay.createContext("/" + topicId + "/raw", ex -> {
                    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "text/plain");
                    ex.sendResponseHeaders(200, bytes.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(bytes);
                    }
                });
                healthyRelay.start();

                String downUrl = "https://127.0.0.1:" + failingRelay.getAddress().getPort();
                String goodUrl = "https://127.0.0.1:" + healthyRelay.getAddress().getPort();
                EncryptedRendezvousBeacon.VerifiedBeacon found =
                        EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                                List.of(downUrl, goodUrl),
                                SALT_HEX,
                                srvId.spkiSha256Hex(),
                                cliId.spkiSha256Hex(),
                                now,
                                3_000);
                Assertions.assertThat(found).isNotNull();
                Assertions.assertThat(found.wssUrl()).isEqualTo("wss://fresh-two.trycloudflare.com");
                Assertions.assertThat(found.prefix()).isEqualTo(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1);

                Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
                        EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                                List.of(downUrl),
                                SALT_HEX,
                                srvId.spkiSha256Hex(),
                                cliId.spkiSha256Hex(),
                                now,
                                3_000));
            } finally {
                HttpsURLConnection.setDefaultSSLSocketFactory(prevSslFactory);
                HttpsURLConnection.setDefaultHostnameVerifier(prevHv);
                if (failingRelay != null) {
                    failingRelay.stop(0);
                }
                if (healthyRelay != null) {
                    healthyRelay.stop(0);
                }
                deleteTree(tmp);
            }
        }
    }

    @Test(timeOut = 15_000L)
    public void failoverRelayDiscoveryPollsAllRelaysAndReturnsFresherCtb1OverOlderRtb1() throws Exception {
        Path tmp = Files.createTempDirectory("ct-beacon-freshest-");
        HttpsServer olderRelay = null;
        HttpsServer fresherRelay = null;
        HttpsServer emptyRelay = null;
        HttpsServer errorRelay = null;
        synchronized (HttpsURLConnection.class) {
            SSLSocketFactory prevSslFactory = HttpsURLConnection.getDefaultSSLSocketFactory();
            javax.net.ssl.HostnameVerifier prevHv = HttpsURLConnection.getDefaultHostnameVerifier();
            try {
                char[] pass = "beacon-tls-pass".toCharArray();
                KeyStore srvKs = generateEcKeyStore(tmp.resolve("srv.p12"), "srv", pass, "CN=127.0.0.1", "SAN=IP:127.0.0.1");
                KeyStore cliKs = generateEcKeyStore(tmp.resolve("cli.p12"), "cli", pass, "CN=cli", null);
                PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
                PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

                SSLContext serverCtx = buildServerSsl(srvKs, pass);
                SSLContext clientCtx = buildTrustingSsl(srvKs, "srv");
                HttpsURLConnection.setDefaultSSLSocketFactory(clientCtx.getSocketFactory());
                HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> "127.0.0.1".equals(host));

                long now = System.currentTimeMillis();
                String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                        SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex());
                String olderRtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1,
                        "wss://older-rtb.trycloudflare.com",
                        now - 60_000L,
                        SALT_HEX,
                        srvId,
                        cliId.spkiSha256Hex());
                String fresherCtb = EncryptedRendezvousBeacon.sealBeaconWithPrefix(
                        EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                        "wss://fresher-ctb.trycloudflare.com",
                        now - 1_000L,
                        SALT_HEX,
                        srvId,
                        cliId.spkiSha256Hex());

                olderRelay = startTextRelay(serverCtx, "/" + topicId + "/raw", olderRtb + "\n");
                fresherRelay = startTextRelay(serverCtx, "/" + topicId + "/raw", fresherCtb + "\n");
                emptyRelay = startTextRelay(serverCtx, "/" + topicId + "/raw", "");
                errorRelay = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                errorRelay.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
                errorRelay.createContext("/", ex -> {
                    ex.sendResponseHeaders(503, -1);
                    ex.close();
                });
                errorRelay.start();

                String olderUrl = "https://127.0.0.1:" + olderRelay.getAddress().getPort();
                String fresherUrl = "https://127.0.0.1:" + fresherRelay.getAddress().getPort();
                String emptyUrl = "https://127.0.0.1:" + emptyRelay.getAddress().getPort();
                String errUrl = "https://127.0.0.1:" + errorRelay.getAddress().getPort();

                EncryptedRendezvousBeacon.VerifiedBeacon found =
                        EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                                List.of(olderUrl, fresherUrl),
                                SALT_HEX,
                                srvId.spkiSha256Hex(),
                                cliId.spkiSha256Hex(),
                                now,
                                3_000);
                Assertions.assertThat(found).isNotNull();
                Assertions.assertThat(found.wssUrl()).isEqualTo("wss://fresher-ctb.trycloudflare.com");
                Assertions.assertThat(found.prefix()).isEqualTo(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1);

                // Healthy empty relay + failing relay must return null instead of throwing IOException.
                EncryptedRendezvousBeacon.VerifiedBeacon none =
                        EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                                List.of(emptyUrl, errUrl),
                                SALT_HEX,
                                srvId.spkiSha256Hex(),
                                cliId.spkiSha256Hex(),
                                now,
                                3_000);
                Assertions.assertThat(none).isNull();
            } finally {
                HttpsURLConnection.setDefaultSSLSocketFactory(prevSslFactory);
                HttpsURLConnection.setDefaultHostnameVerifier(prevHv);
                for (HttpsServer srv : new HttpsServer[]{olderRelay, fresherRelay, emptyRelay, errorRelay}) {
                    if (srv != null) {
                        srv.stop(0);
                    }
                }
                deleteTree(tmp);
            }
        }
    }

    private static HttpsServer startTextRelay(SSLContext serverCtx, String path, String body) throws IOException {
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

    private static KeyStore generateEcKeyStore(Path path, String alias, char[] pass) throws Exception {
        return generateEcKeyStore(path, alias, pass, "CN=" + alias, null);
    }

    private static KeyStore generateEcKeyStore(
            Path path, String alias, char[] pass, String dname, String sanExt) throws Exception {
        String keytool = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "keytool.exe" : "keytool").toString();
        ProcessBuilder pb = sanExt == null
                ? new ProcessBuilder(
                        keytool, "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                        "-storepass", new String(pass), "-keypass", new String(pass), "-alias", alias,
                        "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                        "-validity", "10", "-dname", dname)
                : new ProcessBuilder(
                        keytool, "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                        "-storepass", new String(pass), "-keypass", new String(pass), "-alias", alias,
                        "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                        "-validity", "10", "-dname", dname, "-ext", sanExt);
        Process p = pb.redirectErrorStream(true).start();
        byte[] out = p.getInputStream().readAllBytes();
        if (p.waitFor() != 0) {
            throw new IllegalStateException("keytool failed: " + new String(out, StandardCharsets.UTF_8));
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static SSLContext buildServerSsl(KeyStore ks, char[] pass) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, new SecureRandom());
        return ctx;
    }

    private static SSLContext buildTrustingSsl(KeyStore srvKs, String alias) throws Exception {
        Certificate cert = srvKs.getCertificate(alias);
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null, null);
        trust.setCertificateEntry(alias, cert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ctx;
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
