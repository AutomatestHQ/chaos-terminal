package io.shafthq.chaosterm.server;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Set;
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
            exit = ChaosDaemonMain.executeCli(new String[] {"--status-json"}, Map.of(), out, err);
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
