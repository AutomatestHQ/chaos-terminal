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
import org.assertj.core.api.Assertions;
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
            Assertions.assertThat(msg.contains(SENTINEL)).as("%s", "Exception message leaked sentinel for args=" + String.join(" ", args)).isFalse();
            Assertions.assertThat(msg.contains("--cloudflared-token-file") && msg.contains("CHAOSTERM_CLOUDFLARED_TOKEN")).as("%s", "Exception message should guide callers to safe token sources: " + msg).isTrue();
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
                Assertions.assertThat(exitCode).isNotEqualTo(ChaosDaemonMain.EX_OK);
            }
            String stdout = outBuf.toString(StandardCharsets.UTF_8);
            String stderr = errBuf.toString(StandardCharsets.UTF_8);
            Assertions.assertThat(stdout.contains(SENTINEL)).as("%s", "stdout leaked sentinel").isFalse();
            Assertions.assertThat(stderr.contains(SENTINEL)).as("%s", "stderr leaked sentinel").isFalse();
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
                Assertions.fail("Expected IllegalArgumentException but no exception was thrown");
            } catch (IllegalArgumentException ex) {
                String msg = ex.getMessage() == null ? "" : ex.getMessage();
                Assertions.assertThat(msg.contains(SENTINEL)).as("%s", "Exception message leaked sentinel").isFalse();
                Assertions.assertThat(msg.contains("--unknown-flag")).as("%s", "Exception message should retain flag name: " + msg).isTrue();
            }

            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
                 PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
                int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
                Assertions.assertThat(exitCode).isNotEqualTo(ChaosDaemonMain.EX_OK);
            }
            String stdout = outBuf.toString(StandardCharsets.UTF_8);
            String stderr = errBuf.toString(StandardCharsets.UTF_8);
            Assertions.assertThat(stdout.contains(SENTINEL)).as("%s", "stdout leaked sentinel").isFalse();
            Assertions.assertThat(stderr.contains(SENTINEL)).as("%s", "stderr leaked sentinel").isFalse();
        }
    }

    @Test
    public void forbiddenDevFlagWithColonDoesNotLeakSecret() {
        String[] args = {"--dev-insecure:" + SENTINEL};
        SecurityException ex = expectSecurityException(() -> ChaosDaemonMain.parseArgs(args));
        String msg = ex.getMessage() == null ? "" : ex.getMessage();
        Assertions.assertThat(msg.contains(SENTINEL)).as("%s", "Exception message leaked sentinel").isFalse();
        Assertions.assertThat(msg.contains("--dev-insecure")).as("%s", "Exception message should retain flag name: " + msg).isTrue();

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
            Assertions.assertThat(exitCode).isNotEqualTo(ChaosDaemonMain.EX_OK);
        }
        String stdout = outBuf.toString(StandardCharsets.UTF_8);
        String stderr = errBuf.toString(StandardCharsets.UTF_8);
        Assertions.assertThat(stdout.contains(SENTINEL)).as("%s", "stdout leaked sentinel").isFalse();
        Assertions.assertThat(stderr.contains(SENTINEL)).as("%s", "stderr leaked sentinel").isFalse();
    }

    @Test
    public void nullArgRejectedWithIllegalArgumentAndNonZeroExit() {
        String[] args = new String[]{null};
        try {
            ChaosDaemonMain.parseArgs(args);
            Assertions.fail("Expected IllegalArgumentException but no exception was thrown");
        } catch (IllegalArgumentException ex) {
            Assertions.assertThat(ex.getMessage()).isNotNull();
        }

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            int exitCode = ChaosDaemonMain.executeCli(args, Map.of(), out, err);
            Assertions.assertThat(exitCode).isNotEqualTo(ChaosDaemonMain.EX_OK);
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
                Assertions.assertThat(posixView.readAttributes().permissions()).isEqualTo(ownerOnly);
            }

            ChaosDaemonMain.CliOptions opts =
                    ChaosDaemonMain.parseArgs(new String[]{"--cloudflared-token-file", tokenFile.toString()});
            Assertions.assertThat(opts.internetTunnel()).isTrue();
            Assertions.assertThat(opts.cloudflaredToken()).isEqualTo("");
            Assertions.assertThat(opts.runtimeOverrides().cloudflaredToken()).isNull();
            Assertions.assertThat(opts.runtimeOverrides().cloudflaredTokenFile()).isEqualTo(tokenFile);

            RuntimeDaemonConfig.Builder builder = new RuntimeDaemonConfig.Builder(Map.of());
            opts.runtimeOverrides().applyTo(builder);
            RuntimeDaemonConfig cfg = builder.build();
            Assertions.assertThat(cfg.internetTunnel()).isTrue();
            Assertions.assertThat(cfg.cloudflaredToken()).isEqualTo(SENTINEL);
        } finally {
            Files.deleteIfExists(tokenFile);
            Files.deleteIfExists(tempDir);
        }
    }

    @Test
    public void statusJsonAndPairUriAreParsedAndStatusJsonLeaksNoSecrets() {
        ChaosDaemonMain.CliOptions status = ChaosDaemonMain.parseArgs(new String[] {"--status-json"});
        Assertions.assertThat(status.statusJson()).isTrue();
        ChaosDaemonMain.CliOptions pair = ChaosDaemonMain.parseArgs(new String[] {"--pair-uri"});
        Assertions.assertThat(pair.pairUri()).isTrue();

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
        Assertions.assertThat(json.startsWith("{") && json.endsWith("}")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"version\"")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"mtlsListener\"")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"pinnedClientSpkiCount\"")).as("%s", json).isTrue();
        Assertions.assertThat(json.toLowerCase().contains("password")).as("%s", json).isFalse();
        Assertions.assertThat(json.contains("BEGIN ")).as("%s", json).isFalse();
        Assertions.assertThat(elapsedMs < 500L).as("%s", "status-json exceeded 500ms: " + elapsedMs).isTrue();
        Assertions.assertThat(exit == ChaosDaemonMain.EX_OK
                        || exit == ChaosDaemonMain.EX_CONFIG
                        || exit == ChaosDaemonMain.EX_UNAVAILABLE).as("%s", "unexpected status-json exit " + exit).isTrue();
        Assertions.assertThat(json.contains("\"tmuxReady\":true") || json.contains("\"tmuxReady\":false")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"mcp_policy_alert\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"lsp_heap_alert\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"browser_guard\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"kernel_sandbox\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"cwv_last\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"mobile_bridge\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"durable_queue\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"usage_budget\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"stuck_detector\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"isolation_tier\":")).as("%s", json).isTrue();
        Assertions.assertThat(json.contains("\"tmuxReady\":true")).as("%s", json).isEqualTo(PtySessionManager.probeTmuxAvailable());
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
            Assertions.assertThat(json.contains("\"mtlsListener\":\"up\"")).as("%s", json + " exit=" + exit).isTrue();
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
            Assertions.assertThat(keytool.waitFor(15, TimeUnit.SECONDS)).as("%s", "keytool timed out").isTrue();
            Assertions.assertThat(keytool.exitValue()).as("%s", "keytool failed").isEqualTo(0);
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
                            + "ALLOWED_OIDC_IDENTITY_HASH="
                            + hash
                            + "\n"
                            + "OIDC_CLIENT_ID=pair-uri-test.apps.example.invalid\n"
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
            Assertions.assertThat(exit).as("%s", stderr + " / " + stdout).isEqualTo(ChaosDaemonMain.EX_OK);
            Assertions.assertThat(stdout.startsWith("chaosterm://pair/v1?")).as("%s", stdout).isTrue();
            Assertions.assertThat(stdout.contains("serverSpki=")).as("%s", stdout).isTrue();
            Assertions.assertThat(stdout.contains("nextServerSpki=" + nextPin)).as("%s", stdout).isTrue();
            Assertions.assertThat(stdout.contains("host=127.0.0.1")).as("%s", stdout).isTrue();
            Assertions.assertThat(stdout.contains("port=19443")).as("%s", stdout).isTrue();
            Assertions.assertThat(stdout.contains(pass)).as("%s", stdout).isFalse();
            Assertions.assertThat(stderr.contains(pass)).as("%s", stderr).isFalse();
            Assertions.assertThat(stdout.toLowerCase().contains("password")).as("%s", stdout).isFalse();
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
        Assertions.assertThat(advertised.isBlank()).isFalse();
        Assertions.assertThat(io.shafthq.chaosterm.core.SingleQrPairingCodec.isWildcardHost(advertised)).as("%s", advertised).isFalse();
        Assertions.assertThat(io.shafthq.chaosterm.core.SingleQrPairingCodec.isLoopbackHost(advertised)).as("%s", advertised).isFalse();
        java.util.Enumeration<java.net.NetworkInterface> interfaces = java.net.NetworkInterface.getNetworkInterfaces();
        while (interfaces.hasMoreElements()) {
            java.net.NetworkInterface nif = interfaces.nextElement();
            if (!HostHardwareGuard.isIgnoredInterfaceName(nif.getName())) {
                continue;
            }
            java.util.Enumeration<java.net.InetAddress> addresses = nif.getInetAddresses();
            while (addresses.hasMoreElements()) {
                Assertions.assertThat(advertised).isNotEqualTo(addresses.nextElement().getHostAddress());
            }
        }
        RuntimeDaemonConfig loopback =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .bindHost("127.0.0.1")
                        .port(9443)
                        .build();
        Assertions.assertThat(ChaosDaemonMain.pairingAdvertiseHost(loopback)).isEqualTo("127.0.0.1");
        RuntimeDaemonConfig tunnel =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .tunnelOnly(true)
                        .bindHost("0.0.0.0")
                        .build();
        try {
            ChaosDaemonMain.pairingAdvertiseHost(tunnel);
            Assertions.fail("tunnel-only pairing must not advertise a loopback LAN host");
        } catch (IllegalStateException expected) {
            Assertions.assertThat(expected.getMessage().contains("tunnel-only")).isTrue();
        }
        RuntimeDaemonConfig mappedWildcard =
                RuntimeDaemonConfig.builderWithFileAndEnv(null, Map.of())
                        .bindHost("::ffff:0.0.0.0")
                        .port(9443)
                        .build();
        String mappedAdvertised = ChaosDaemonMain.pairingAdvertiseHost(mappedWildcard);
        Assertions.assertThat(io.shafthq.chaosterm.core.SingleQrPairingCodec.isWildcardHost(mappedAdvertised)).as("%s", mappedAdvertised).isFalse();
        Assertions.assertThat("::ffff:0.0.0.0").isNotEqualTo(mappedAdvertised);
        String windowsRoute =
                "===========================================================================\n"
                        + "Active Routes:\n"
                        + "Network Destination        Netmask          Gateway       Interface  Metric\n"
                        + "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     35\n"
                        + "          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.8     15\n";
        Assertions.assertThat("10.0.0.8").isEqualTo(ChaosDaemonMain.windowsDefaultRouteIpv4(windowsRoute));
        Assertions.assertThat(ChaosDaemonMain.windowsDefaultRouteIpv4("no default route")).isNull();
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
            Assertions.fail("Expected SecurityException but got " + unexpected.getClass().getName(), unexpected);
            return null;
        }
        Assertions.fail("Expected SecurityException but no exception was thrown");
        return null;
    }
}
