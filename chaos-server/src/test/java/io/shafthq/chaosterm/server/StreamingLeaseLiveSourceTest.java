package io.shafthq.chaosterm.server;

import java.io.IOException;
import org.assertj.core.api.Assertions;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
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
        Assertions.assertThat(snap.remainingTtlMs()).isEqualTo(4_000L);
        Assertions.assertThat(snap.denialLayer()).isEqualTo("CONTENT_SCANNER");
        Assertions.assertThat(snap.visible()).isTrue();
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
        Assertions.assertThat(snap.remainingTtlMs()).isEqualTo(3_000L);
        Assertions.assertThat(snap.denialLayer()).isEqualTo("PERIMETER_TRANSPORT");
        Assertions.assertThat(snap.toString().contains("must-not-leak")).isFalse();
        Assertions.assertThat(snap.toString().contains("secret-jti")).isFalse();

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
        Assertions.assertThat(published.remainingTtlMs()).isEqualTo(7_000L);
        Assertions.assertThat(published.denialLayer()).isEqualTo("LEASE_POLICY");
        Assertions.assertThat(published.visible()).isTrue();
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
        Assertions.assertThat(empty.remainingTtlMs()).isEqualTo(0L);
        Assertions.assertThat(empty.denialLayer()).isEqualTo("");
        Assertions.assertThat(empty.visible()).isFalse();

        Path real = dir.resolve("real-status.json");
        Path link = dir.resolve("status-link.json");
        Files.writeString(real, "{\"remainingTtlMs\":8000}", StandardCharsets.UTF_8);
        try {
            Files.createSymbolicLink(link, real);
        } catch (java.io.IOException | UnsupportedOperationException ignored) {
            if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
                Assertions.fail("symlink create must succeed on this host");
            }
            return;
        }
        StreamingLeaseLiveSource.Snapshot symlink =
                StreamingLeaseLiveSource.read(
                        Map.of(
                                StreamingLeaseLiveSource.ENV_STATUS_FILE, link.toString(),
                                StreamingLeaseLiveSource.ENV_AUDIT_PATH, missing.toString()),
                        1L);
        Assertions.assertThat(symlink.remainingTtlMs()).isEqualTo(0L);
        Assertions.assertThat(symlink.visible()).isFalse();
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
        Assertions.assertThat(stale.remainingTtlMs()).isEqualTo(0L);
        Assertions.assertThat(stale.denialLayer()).isEqualTo("");
        Assertions.assertThat(stale.visible()).isFalse();

        Files.writeString(
                audit,
                "{\"decision\":\"DENY\",\"denial_layer\":\"LEASE_POLICY\"}\n",
                StandardCharsets.UTF_8);
        StreamingLeaseLiveSource.Snapshot missingTs =
                StreamingLeaseLiveSource.read(
                        Map.of(StreamingLeaseLiveSource.ENV_AUDIT_PATH, audit.toString()), 2_000L);
        Assertions.assertThat(missingTs.denialLayer()).isEqualTo("");
        Assertions.assertThat(missingTs.visible()).isFalse();
    }

    @Test
    public void unsetOrBlankAuditEnvDoesNotPollSharedTmp() {
        Path expectedSuffix = Path.of("chaos-control-relay", "access.jsonl");
        Assertions.assertThat(StreamingLeaseLiveSource.defaultAuditPath().endsWith(expectedSuffix)).isTrue();

        StreamingLeaseLiveSource.Snapshot unset = StreamingLeaseLiveSource.read(Map.of(), 2_000L);
        Assertions.assertThat(unset.visible()).isFalse();
        Assertions.assertThat(unset.remainingTtlMs()).isEqualTo(0L);
        Assertions.assertThat(unset.denialLayer()).isEqualTo("");

        StreamingLeaseLiveSource.Snapshot blank =
                StreamingLeaseLiveSource.read(Map.of(StreamingLeaseLiveSource.ENV_AUDIT_PATH, "   "), 2_000L);
        Assertions.assertThat(blank.visible()).isFalse();
        Assertions.assertThat(blank.remainingTtlMs()).isEqualTo(0L);
        Assertions.assertThat(blank.denialLayer()).isEqualTo("");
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
            Assertions.assertThat(freshDenial.remainingTtlMs()).isEqualTo(0L);
            Assertions.assertThat(freshDenial.denialLayer()).isEqualTo("PERIMETER_TRANSPORT");

            StreamingLeaseLiveSource.Snapshot agedOut = StreamingLeaseLiveSource.read(env, 21_000L);
            Assertions.assertThat(agedOut.visible()).isFalse();
            Assertions.assertThat(agedOut.remainingTtlMs()).isEqualTo(0L);
            Assertions.assertThat(agedOut.denialLayer()).isEqualTo("");
        } finally {
            Files.deleteIfExists(statusFile);
            Files.deleteIfExists(dir);
        }
    }
}
