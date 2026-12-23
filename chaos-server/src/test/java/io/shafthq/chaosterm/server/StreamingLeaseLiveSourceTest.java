package io.shafthq.chaosterm.server;

import java.io.IOException;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class StreamingLeaseLiveSourceTest {

    @Test
    public void envOverrideBeatsStatusFileAndAudit() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-lease-env");
        Path status = dir.resolve("lease-status.json");
        Path audit = dir.resolve("access.jsonl");
        Files.writeString(status, "{\"remainingTtlMs\":9000,\"denialLayer\":\"LEASE_POLICY\"}", StandardCharsets.UTF_8);
        Files.writeString(
                audit,
                "{\"decision\":\"DENY\",\"denial_layer\":\"PERIMETER_TRANSPORT\",\"ts_ms\":900}\n",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot snap =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_TTL_MS, "4000",
                                StreamingLeaseLiveSource.ENV_DENIAL, "CONTENT_SCANNER",
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, status.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()),
                        1_000L);
        Assert.assertEquals(snap.remainingTtlMs(), 4_000L);
        Assert.assertEquals(snap.denialLayer(), "CONTENT_SCANNER");
        Assert.assertTrue(snap.visible());
    }

    @Test
    public void statusFileAndLiveAuditDenialAreReadWithoutSecrets() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-lease-live");
        Path status = dir.resolve("lease-status.json");
        Path audit = dir.resolve("access.jsonl");
        Files.writeString(
                status,
                "{\"expires_at_ms\":5000,\"token\":\"must-not-leak\"}",
                StandardCharsets.UTF_8);
        Files.writeString(
                audit,
                "{\"decision\":\"ALLOW\",\"denial_layer\":\"LEASE_POLICY\",\"jti\":\"secret-jti\",\"ts_ms\":1500}\n"
                        + "{\"event\":\"access\",\"denial_layer\":\"PERIMETER_TRANSPORT\",\"ts_ms\":1800,"
                        + "\"data\":{\"decision\":\"DENY\",\"denial_layer\":\"PERIMETER_TRANSPORT\","
                        + "\"path\":\"/rpc\",\"jti\":\"secret-jti\"}}\n",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot snap =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, status.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()),
                        2_000L);
        Assert.assertEquals(snap.remainingTtlMs(), 3_000L);
        Assert.assertEquals(snap.denialLayer(), "PERIMETER_TRANSPORT");
        Assert.assertFalse(snap.toString().contains("must-not-leak"));
        Assert.assertFalse(snap.toString().contains("secret-jti"));

        Files.writeString(
                status,
                "{\"expires_at_ms\":9000,\"remainingTtlMs\":7000,\"denial_layer\":\"LEASE_POLICY\"}",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot published =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, status.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()),
                        2_000L);
        Assert.assertEquals(published.remainingTtlMs(), 7_000L);
        Assert.assertEquals(published.denialLayer(), "LEASE_POLICY");
        Assert.assertTrue(published.visible());
    }

    @Test
    public void missingOrSymlinkSourcesFailClosed() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-lease-closed");
        Path missing = dir.resolve("nope.json");
        StreamingLeaseLiveSource.Snapshot empty =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, missing.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, missing.toString()),
                        1L);
        Assert.assertEquals(empty.remainingTtlMs(), 0L);
        Assert.assertEquals(empty.denialLayer(), "");
        Assert.assertFalse(empty.visible());

        Path real = dir.resolve("real-status.json");
        Path link = dir.resolve("status-link.json");
        Files.writeString(real, "{\"remainingTtlMs\":8000}", StandardCharsets.UTF_8);
        try {
            Files.createSymbolicLink(link, real);
        } catch (java.io.IOException | UnsupportedOperationException ignored) {
            if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
                Assert.fail("symlink create must succeed on this host");
            }
            return;
        }
        StreamingLeaseLiveSource.Snapshot symlink =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, link.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, missing.toString()),
                        1L);
        Assert.assertEquals(symlink.remainingTtlMs(), 0L);
        Assert.assertFalse(symlink.visible());
    }

    @Test
    public void staleOrOversizedSourcesFailClosed() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-lease-stale");
        Path status = dir.resolve("lease-status.json");
        Path audit = dir.resolve("access.jsonl");
        Files.writeString(status, "x".repeat(5_000), StandardCharsets.UTF_8);
        Files.writeString(
                audit,
                "{\"decision\":\"DENY\",\"denial_layer\":\"PERIMETER_TRANSPORT\",\"ts_ms\":1000}\n",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot stale =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, status.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()),
                        20_000L);
        Assert.assertEquals(stale.remainingTtlMs(), 0L);
        Assert.assertEquals(stale.denialLayer(), "");
        Assert.assertFalse(stale.visible());

        Files.writeString(
                audit,
                "{\"decision\":\"DENY\",\"denial_layer\":\"LEASE_POLICY\"}\n",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot missingTs =
                StreamingLeaseLiveSource.read(
                        Map.of(StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()), 2_000L);
        Assert.assertEquals(missingTs.denialLayer(), "");
        Assert.assertFalse(missingTs.visible());
    }

    @Test
    public void unsetOrBlankAuditEnvDoesNotPollSharedTmp() {
        Path expectedSuffix = Path.of("chaos-control-relay", "access.jsonl");
        assertTrue(StreamingLeaseLiveSource.defaultAuditPath().endsWith(expectedSuffix));

        StreamingLeaseLiveSource.Snapshot unset = StreamingLeaseLiveSource.read(Map.of(), 2_000L);
        assertFalse(unset.visible());
        assertEquals(unset.remainingTtlMs(), 0L);
        assertEquals(unset.denialLayer(), "");

        StreamingLeaseLiveSource.Snapshot blank =
                StreamingLeaseLiveSource.read(Map.of(StreamingLeaseLiveSource.ENV_AUDIT_PATH, "   "), 2_000L);
        assertFalse(blank.visible());
        assertEquals(blank.remainingTtlMs(), 0L);
        assertEquals(blank.denialLayer(), "");
    }

    @Test
    public void expiredStatusFileClampsFrozenTtlAndAgesOutStaleDenial() throws IOException {
        Path dir = Files.createTempDirectory("chaosterm-lease-expired-status");
        Path statusFile = dir.resolve("status.json");
        try {
            Files.writeString(
                    statusFile,
                    "{\"expires_at_ms\":5000,\"remainingTtlMs\":4000,\"denial_layer\":\"PERIMETER_TRANSPORT\"}");
            Map<String, String> env = Map.of(StreamingLeaseLiveSource.ENV_STATUS_FILE, statusFile.toString());

            StreamingLeaseLiveSource.Snapshot freshDenial = StreamingLeaseLiveSource.read(env, 6_000L);
            assertEquals(freshDenial.remainingTtlMs(), 0L);
            assertEquals(freshDenial.denialLayer(), "PERIMETER_TRANSPORT");

            StreamingLeaseLiveSource.Snapshot agedOut = StreamingLeaseLiveSource.read(env, 21_000L);
            assertFalse(agedOut.visible());
            assertEquals(agedOut.remainingTtlMs(), 0L);
            assertEquals(agedOut.denialLayer(), "");
        } finally {
            Files.deleteIfExists(statusFile);
            Files.deleteIfExists(dir);
        }
    }
}
