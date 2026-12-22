package io.shafthq.chaosterm.server;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Security tests enforcing issue #61 (CWE-214): raw {@code --cloudflared-token} CLI arguments
 * must be rejected without echoing secret values, while {@code --cloudflared-token-file} loads
 * an owner-only {@code 0600} token file cleanly.
 */
public final class ChaosDaemonCliSecurityTest {

    private static final String SENTINEL = "super-secret-sentinel";

    @Test
    public void parseArgsRejectsRawCloudflaredTokenFormsWithoutLeakingSecret() {
        String[][] forbiddenInvocations = {
            {"--cloudflared-token", SENTINEL},
            {"--cloudflared-token=" + SENTINEL},
            {"--CLOUDFLARED-TOKEN", SENTINEL},
            {"--CLOUDFLARED-TOKEN=" + SENTINEL},
            {"--cloudflared-token=insecure-" + SENTINEL},
            {"--cloudflared-token"},
            {"-cloudflared-token=" + SENTINEL},
            {" --cloudflared-token=" + SENTINEL},
            {"--cloudflared_token=" + SENTINEL},
            {"--cloudflared-token-insecure=" + SENTINEL},
            {"--cloudflared-token:" + SENTINEL},
            {"--cloudflared-token " + SENTINEL},
            {"--cloudflared-token\t" + SENTINEL},
            {"--cloudflared_token:" + SENTINEL},
            {"\u00A0--cloudflared-token=" + SENTINEL}
        };
        for (String[] args : forbiddenInvocations) {
            SecurityException ex = expectSecurityException(() -> ChaosDaemonMain.parseArgs(args));
            String msg = ex.getMessage() == null ? "" : ex.getMessage();
            Assert.assertFalse(
                    msg.contains(SENTINEL),
                    "Exception message leaked sentinel for args=" + String.join(" ", args));
            Assert.assertTrue(
                    msg.contains("--cloudflared-token-file") && msg.contains("CHAOSTERM_CLOUDFLARED_TOKEN"),
                    "Exception message should guide callers to safe token sources: " + msg);
        }
    }

    @Test
    public void executeCliRejectsRawCloudflaredTokenWithoutLeakingToStdoutOrStderr() {
        String[][] forbiddenInvocations = {
            {"--cloudflared-token", SENTINEL},
            {"--cloudflared-token=" + SENTINEL},
            {"--CLOUDFLARED-TOKEN", SENTINEL},
            {"--cloudflared-token"},
            {"-cloudflared-token=" + SENTINEL},
            {" --cloudflared-token=" + SENTINEL},
            {"--cloudflared_token=" + SENTINEL},
            {"--cloudflared-token-insecure=" + SENTINEL},
            {"--cloudflared-token:" + SENTINEL},
            {"--cloudflared-token " + SENTINEL},
            {"--cloudflared-token\t" + SENTINEL},
            {"--cloudflared_token:" + SENTINEL},
            {"\u00A0--cloudflared-token=" + SENTINEL}
        };
        for (String[] args : forbiddenInvocations) {
            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                 PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
                int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
                Assert.assertNotEquals(exitCode, ChaosDaemonMain.EX_OK);
            }
            String stdout = outBuf.toString(StandardCharsets.UTF_8);
            String stderr = errBuf.toString(StandardCharsets.UTF_8);
            Assert.assertFalse(stdout.contains(SENTINEL), "stdout leaked sentinel");
            Assert.assertFalse(stderr.contains(SENTINEL), "stderr leaked sentinel");
        }
    }

    @Test
    public void unknownFlagWithValueDoesNotLeakSecret() {
        String[][] invocations = {
            {"--unknown-flag=" + SENTINEL},
            {"--unknown-flag:" + SENTINEL},
            {"--unknown-flag\t" + SENTINEL}
        };
        for (String[] args : invocations) {
            try {
                ChaosDaemonMain.parseArgs(args);
                Assert.fail("Expected IllegalArgumentException but no exception was thrown");
            } catch (IllegalArgumentException ex) {
                String msg = ex.getMessage() == null ? "" : ex.getMessage();
                Assert.assertFalse(msg.contains(SENTINEL), "Exception message leaked sentinel");
                Assert.assertTrue(msg.contains("--unknown-flag"), "Exception message should retain flag name: " + msg);
            }

            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                 PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
                int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
                Assert.assertNotEquals(exitCode, ChaosDaemonMain.EX_OK);
            }
            String stdout = outBuf.toString(StandardCharsets.UTF_8);
            String stderr = errBuf.toString(StandardCharsets.UTF_8);
            Assert.assertFalse(stdout.contains(SENTINEL), "stdout leaked sentinel");
            Assert.assertFalse(stderr.contains(SENTINEL), "stderr leaked sentinel");
        }
    }

    @Test
    public void forbiddenDevFlagWithColonDoesNotLeakSecret() {
        String[] args = {"--dev-insecure:" + SENTINEL};
        SecurityException ex = expectSecurityException(() -> ChaosDaemonMain.parseArgs(args));
        String msg = ex.getMessage() == null ? "" : ex.getMessage();
        Assert.assertFalse(msg.contains(SENTINEL), "Exception message leaked sentinel");
        Assert.assertTrue(msg.contains("--dev-insecure"), "Exception message should retain flag name: " + msg);

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
            Assert.assertNotEquals(exitCode, ChaosDaemonMain.EX_OK);
        }
        String stdout = outBuf.toString(StandardCharsets.UTF_8);
        String stderr = errBuf.toString(StandardCharsets.UTF_8);
        Assert.assertFalse(stdout.contains(SENTINEL), "stdout leaked sentinel");
        Assert.assertFalse(stderr.contains(SENTINEL), "stderr leaked sentinel");
    }

    @Test
    public void nullArgRejectedWithIllegalArgumentAndNonZeroExit() {
        String[] args = new String[]{null};
        try {
            ChaosDaemonMain.parseArgs(args);
            Assert.fail("Expected IllegalArgumentException but no exception was thrown");
        } catch (IllegalArgumentException ex) {
            Assert.assertNotNull(ex.getMessage());
        }

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
            Assert.assertNotEquals(exitCode, ChaosDaemonMain.EX_OK);
        }
    }

    @Test
    public void parseArgsAndApplyToLoadsOwnerOnlyCloudflaredTokenFile() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-token-file-test");
        Path tokenFile = tempDir.resolve("cloudflared.token");
        try {
            Files.writeString(tokenFile, SENTINEL + "\n", StandardCharsets.UTF_8);
            PosixFileAttributeView posixView =
                    Files.getFileAttributeView(tokenFile, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (posixView != null) {
                Set<PosixFilePermission> ownerOnly = PosixFilePermissions.fromString("rw-------");
                Files.setPosixFilePermissions(tokenFile, ownerOnly);
                Assert.assertEquals(posixView.readAttributes().permissions(), ownerOnly);
            }

            ChaosDaemonMain.CliOptions opts =
                    ChaosDaemonMain.parseArgs(new String[]{"--cloudflared-token-file", tokenFile.toString()});
            Assert.assertTrue(opts.internetTunnel());
            Assert.assertEquals(opts.cloudflaredToken(), "");
            Assert.assertNull(opts.runtimeOverrides().cloudflaredToken());
            Assert.assertEquals(opts.runtimeOverrides().cloudflaredTokenFile(), tokenFile);

            RuntimeDaemonConfig.Builder builder = new RuntimeDaemonConfig.Builder(Map.of());
            opts.runtimeOverrides().applyTo(builder);
            RuntimeDaemonConfig cfg = builder.build();
            Assert.assertTrue(cfg.internetTunnel());
            Assert.assertEquals(cfg.cloudflaredToken(), SENTINEL);
        } finally {
            Files.deleteIfExists(tokenFile);
            Files.deleteIfExists(tempDir);
        }
    }

    @Test
    public void statusJsonAndPairUriAreParsedAndStatusJsonLeaksNoSecrets() {
        ChaosDaemonMain.CliOptions status = ChaosDaemonMain.parseArgs(new String[] {"--status-json"});
        Assert.assertTrue(status.statusJson());
        ChaosDaemonMain.CliOptions pair = ChaosDaemonMain.parseArgs(new String[] {"--pair-uri"});
        Assert.assertTrue(pair.pairUri());

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        long started = System.nanoTime();
        int exit;
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            exit =
                    ChaosDaemonMain.executeCli(
                            new String[] {"--status-json"},
                            Map.of(
                                    CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                    "/no/such/chaosterm-control-hud.json"),
                            out,
                            err);
        }
        long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
        String json = outBuf.toString(StandardCharsets.UTF_8).trim();
        Assert.assertTrue(json.startsWith("{") && json.endsWith("}"), json);
        Assert.assertTrue(json.contains("\"version\""), json);
        Assert.assertTrue(json.contains("\"mtlsListener\""), json);
        Assert.assertTrue(json.contains("\"pinnedClientSpkiCount\""), json);
        Assert.assertFalse(json.toLowerCase().contains("password"), json);
        Assert.assertFalse(json.contains("BEGIN "), json);
        Assert.assertTrue(elapsedMs < 500L, "status-json exceeded 500ms: " + elapsedMs);
        Assert.assertTrue(
                exit == ChaosDaemonMain.EX_OK
                        || exit == ChaosDaemonMain.EX_CONFIG
                        || exit == ChaosDaemonMain.EX_UNAVAILABLE,
                "unexpected status-json exit " + exit);
        Assert.assertTrue(json.contains("\"tmuxReady\":true") || json.contains("\"tmuxReady\":false"), json);
        Assert.assertTrue(json.contains("\"mcp_policy_alert\":"), json);
        Assert.assertTrue(json.contains("\"lsp_heap_alert\":"), json);
        Assert.assertTrue(json.contains("\"browser_guard\":"), json);
        Assert.assertTrue(json.contains("\"kernel_sandbox\":"), json);
        Assert.assertTrue(json.contains("\"cwv_last\":"), json);
        Assert.assertTrue(json.contains("\"mobile_bridge\":"), json);
        Assert.assertTrue(json.contains("\"durable_queue\":"), json);
        Assert.assertTrue(json.contains("\"usage_budget\":"), json);
        Assert.assertTrue(json.contains("\"stuck_detector\":"), json);
        Assert.assertTrue(json.contains("\"isolation_tier\":"), json);
        Assert.assertEquals(
                json.contains("\"tmuxReady\":true"),
                PtySessionManager.probeTmuxAvailable(),
                json);
    }

    @Test
    public void statusJsonProbesEffectiveListenPortAfterEnvPrecedence() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-status-port");
        try (ServerSocket listener = new ServerSocket()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            int effectivePort = listener.getLocalPort();
            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            int exit;
            try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                    PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
                exit =
                        ChaosDaemonMain.executeCli(
                                new String[] {"--status-json"},
                                Map.of(
                                        "XDG_CONFIG_HOME",
                                        tempDir.toString(),
                                        "CHAOSTERM_PORT",
                                        Integer.toString(effectivePort),
                                        CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                        "/no/such/chaosterm-control-hud.json"),
                                out,
                                err);
            }
            String json = outBuf.toString(StandardCharsets.UTF_8).trim();
            Assert.assertTrue(json.contains("\"mtlsListener\":\"up\""), json + " exit=" + exit);
        } finally {
            Files.deleteIfExists(tempDir);
        }
    }

    @Test
    public void executeCliPairUriEmitsHostPortAndNextServerSpkiWithoutSecrets() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-pair-uri");
        Path keystore = tempDir.resolve("server.p12");
        Path props = tempDir.resolve("chaosterm-lock.properties");
        String pass = "pair-uri-test-pass";
        String nextPin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        try {
            Process keytool =
                    new ProcessBuilder(
                                    TestBinaryPaths.resolveKeytoolBinaryPath(),
                                    "-genkeypair",
                                    "-keystore",
                                    keystore.toString(),
                                    "-storetype",
                                    "PKCS12",
                                    "-storepass",
                                    pass,
                                    "-keypass",
                                    pass,
                                    "-alias",
                                    "chaos-server",
                                    "-keyalg",
                                    "EC",
                                    "-groupname",
                                    "secp256r1",
                                    "-sigalg",
                                    "SHA256withECDSA",
                                    "-validity",
                                    "2",
                                    "-dname",
                                    "CN=chaos-server, O=ExampleTest")
                            .redirectErrorStream(true)
                            .start();
            Assert.assertTrue(keytool.waitFor(15, TimeUnit.SECONDS), "keytool timed out");
            Assert.assertEquals(keytool.exitValue(), 0, "keytool failed");
            String salt = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
            String hash = "11".repeat(32);
            Files.writeString(
                    props,
                    "LOCKED_PRODUCTION_BUILD=true\n"
                            + "INSTALLATION_SALT_HEX="
                            + salt
                            + "\n"
                            + "CHAOS_HARDWARE_LOCK_HASH="
                            + hash
                            + "\n"
                            + "ALLOWED_PHONE_MAC_HASH="
                            + hash
                            + "\n"
                            + "ALLOWED_PHONE_DEVICE_HASH="
                            + hash
                            + "\n"
                            + "ALLOWED_GOOGLE_IDENTITY_HASH="
                            + hash
                            + "\n"
                            + "GOOGLE_OAUTH_CLIENT_ID=pair-uri-test.apps.googleusercontent.com\n"
                            + "CLIENT_SPKI_SHA256_HEX="
                            + hash
                            + "\n"
                            + "SERVER_KEYSTORE_PASSWORD="
                            + pass
                            + "\n"
                            + "SERVER_KEYSTORE_PATH="
                            + propertiesFilePath(keystore)
                            + "\n"
                            + "NEXT_SERVER_SPKI_SHA256_HEX="
                            + nextPin
                            + "\n",
                    StandardCharsets.UTF_8);
            if (Files.getFileAttributeView(props, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                    != null) {
                Files.setPosixFilePermissions(props, PosixFilePermissions.fromString("rw-------"));
                Files.setPosixFilePermissions(keystore, PosixFilePermissions.fromString("rw-------"));
            }

            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            int exit;
            try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                    PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
                exit =
                        ChaosDaemonMain.executeCli(
                                new String[] {
                                    "--config",
                                    props.toString(),
                                    "--pair-uri",
                                    "--bind",
                                    "127.0.0.1",
                                    "--port",
                                    "19443"
                                },
                                Map.of("XDG_CONFIG_HOME", tempDir.toString()),
                                out,
                                err);
            }
            String stdout = outBuf.toString(StandardCharsets.UTF_8).trim();
            String stderr = errBuf.toString(StandardCharsets.UTF_8);
            Assert.assertEquals(exit, ChaosDaemonMain.EX_OK, stderr + " / " + stdout);
            Assert.assertTrue(stdout.startsWith("chaosterm://pair/v1?"), stdout);
            Assert.assertTrue(stdout.contains("serverSpki="), stdout);
            Assert.assertTrue(stdout.contains("nextServerSpki=" + nextPin), stdout);
            Assert.assertTrue(stdout.contains("host=127.0.0.1"), stdout);
            Assert.assertTrue(stdout.contains("port=19443"), stdout);
            Assert.assertFalse(stdout.contains(pass), stdout);
            Assert.assertFalse(stderr.contains(pass), stderr);
            Assert.assertFalse(stdout.toLowerCase().contains("password"), stdout);
        } finally {
            Files.deleteIfExists(props);
            Files.deleteIfExists(keystore);
            Files.deleteIfExists(tempDir);
        }
    }

    @Test
    public void pairUriDefaultBindAdvertisesReachableHost() throws Exception {
        RuntimeDaemonConfig wildcard =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .bindHost("0.0.0.0")
                        .port(9443)
                        .build();
        String advertised = ChaosDaemonMain.pairingAdvertiseHost(wildcard);
        Assert.assertFalse(advertised.isBlank());
        Assert.assertFalse(io.shafthq.chaosterm.core.SingleQrPairingCodec.isWildcardHost(advertised), advertised);
        Assert.assertFalse(io.shafthq.chaosterm.core.SingleQrPairingCodec.isLoopbackHost(advertised), advertised);
        java.util.Enumeration<java.net.NetworkInterface> interfaces = java.net.NetworkInterface.getNetworkInterfaces();
        while (interfaces.hasMoreElements()) {
            java.net.NetworkInterface nif = interfaces.nextElement();
            if (!HostHardwareGuard.isIgnoredInterfaceName(nif.getName())) {
                continue;
            }
            java.util.Enumeration<java.net.InetAddress> addresses = nif.getInetAddresses();
            while (addresses.hasMoreElements()) {
                Assert.assertNotEquals(advertised, addresses.nextElement().getHostAddress());
            }
        }
        RuntimeDaemonConfig loopback =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .bindHost("127.0.0.1")
                        .port(9443)
                        .build();
        Assert.assertEquals(ChaosDaemonMain.pairingAdvertiseHost(loopback), "127.0.0.1");
        RuntimeDaemonConfig tunnel =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .tunnelOnly(true)
                        .bindHost("0.0.0.0")
                        .build();
        try {
            ChaosDaemonMain.pairingAdvertiseHost(tunnel);
            Assert.fail("tunnel-only pairing must not advertise a loopback LAN host");
        } catch (IllegalStateException expected) {
            Assert.assertTrue(expected.getMessage().contains("tunnel-only"));
        }
        RuntimeDaemonConfig mappedWildcard =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .bindHost("::ffff:0.0.0.0")
                        .port(9443)
                        .build();
        String mappedAdvertised = ChaosDaemonMain.pairingAdvertiseHost(mappedWildcard);
        Assert.assertFalse(
                io.shafthq.chaosterm.core.SingleQrPairingCodec.isWildcardHost(mappedAdvertised),
                mappedAdvertised);
        Assert.assertNotEquals("::ffff:0.0.0.0", mappedAdvertised);
        String windowsRoute =
                "===========================================================================\n"
                        + "Active Routes:\n"
                        + "Network Destination        Netmask          Gateway       Interface  Metric\n"
                        + "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     35\n"
                        + "          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.8     15\n";
        Assert.assertEquals("10.0.0.8", ChaosDaemonMain.windowsDefaultRouteIpv4(windowsRoute));
        Assert.assertNull(ChaosDaemonMain.windowsDefaultRouteIpv4("no default route"));
    }

    /** Escape backslashes so Properties.load keeps Windows path separators. */
    private static String propertiesFilePath(Path path) {
        return path.toAbsolutePath().toString().replace("\\", "\\\\");
    }

    private static SecurityException expectSecurityException(Runnable action) {
        try {
            action.run();
        } catch (SecurityException ex) {
            return ex;
        } catch (Throwable unexpected) {
            Assert.fail("Expected SecurityException but got " + unexpected.getClass().getName(), unexpected);
            return null;
        }
        Assert.fail("Expected SecurityException but no exception was thrown");
        return null;
    }
}
