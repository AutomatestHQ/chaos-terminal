package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit and security tests for {@link MultiDeviceAllowlistStore} ({@code 0600} {@code NOFOLLOW_LINKS}
 * {@code devices.json}), backward-compatible scalar {@link BuildLockConfig} resolution, CLI
 * {@code --pair}/{@code --devices list|revoke}, and {@code CTFM} peer handoff validation (#276).
 */
public final class MultiDeviceAllowlistStoreTest {

    private static final String SALT_HEX =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String SPKI_A = "aa".repeat(32);
    private static final String SPKI_B = "bb".repeat(32);
    private static final String SPKI_C = "cc".repeat(32);

    @Test
    public void roundTripSaveLoadRevokeAndConstantTimeMatchingEnforce0600NoFollow() throws Exception {
        Path tmp = Files.createTempDirectory("ct-multi-dev-");
        try {
            Path devicesFile = tmp.resolve("devices.json");
            String sealB = LockHashEngine.computeSaltedHashHex(SALT_HEX, "seal-phone-b");
            String macB = LockHashEngine.computeSaltedHashHex(SALT_HEX, "aa:bb:cc:dd:ee:02");

            MultiDeviceAllowlistStore store = MultiDeviceAllowlistStore.loadIfPresent(devicesFile);
            Assertions.assertThat(store.isEmpty()).isTrue();

            store.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "dev-phone-" + SPKI_B.substring(0, 12),
                    "Secondary Handset",
                    "ios",
                    SPKI_B,
                    sealB,
                    macB,
                    1_700_000_000_000L,
                    false));
            store.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "dev-desk-" + SPKI_C.substring(0, 12),
                    "Mac Workstation",
                    "macos",
                    SPKI_C,
                    "",
                    "",
                    1_700_000_000_001L,
                    false));
            store.saveTo(devicesFile);

            // Verify strict 0600 permissions on POSIX
            if (Files.getFileStore(devicesFile).supportsFileAttributeView("posix")) {
                Assertions.assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(devicesFile))).isEqualTo("rw-------");
            }

            MultiDeviceAllowlistStore reloaded = MultiDeviceAllowlistStore.loadStrict(devicesFile);
            Assertions.assertThat(reloaded.listActive().size()).isEqualTo(2);
            Assertions.assertThat(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_B)).isTrue();
            Assertions.assertThat(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_C)).isTrue();
            Assertions.assertThat(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_A)).isFalse();
            Assertions.assertThat(reloaded.matchesAnyActiveDeviceSealHashConstantTime(sealB)).isTrue();
            Assertions.assertThat(reloaded.matchesAnyActiveMacConstantTime(
                            SALT_HEX, "aa:bb:cc:dd:ee:02", LockHashEngine.PBKDF2_ITERATIONS)).isTrue();

            // Revoke device B and persist
            Assertions.assertThat(reloaded.revoke("dev-phone-" + SPKI_B.substring(0, 12))).isTrue();
            reloaded.saveTo(devicesFile);

            MultiDeviceAllowlistStore afterRevoke = MultiDeviceAllowlistStore.loadStrict(devicesFile);
            Assertions.assertThat(afterRevoke.listActive().size()).isEqualTo(1);
            Assertions.assertThat(afterRevoke.matchesAnyActiveSpkiConstantTime(SPKI_B)).isFalse();
            Assertions.assertThat(afterRevoke.matchesAnyActiveDeviceSealHashConstantTime(sealB)).isFalse();
            Assertions.assertThat(afterRevoke.matchesAnyActiveSpkiConstantTime(SPKI_C)).isTrue();

            // Symlink fails closed
            Path symlink = tmp.resolve("devices-link.json");
            Files.createSymbolicLink(symlink, devicesFile);
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> MultiDeviceAllowlistStore.loadStrict(symlink)).actual();

            // Group-readable fails closed on POSIX
            if (Files.getFileStore(devicesFile).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(devicesFile, PosixFilePermissions.fromString("rw-r-----"));
                Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> MultiDeviceAllowlistStore.loadStrict(devicesFile)).actual();
                Files.setPosixFilePermissions(devicesFile, PosixFilePermissions.fromString("rw-------"));
            }

            // Empty file or missing 'devices' array fails closed (P3 #2)
            Path emptyDevices = tmp.resolve("empty-devices.json");
            Files.writeString(emptyDevices, "   \n", StandardCharsets.UTF_8);
            if (Files.getFileStore(emptyDevices).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(emptyDevices, PosixFilePermissions.fromString("rw-------"));
            }
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> MultiDeviceAllowlistStore.loadStrict(emptyDevices)).actual();

            Path missingArray = tmp.resolve("missing-array.json");
            Files.writeString(missingArray, "{\"schemaVersion\":1}\n", StandardCharsets.UTF_8);
            if (Files.getFileStore(missingArray).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(missingArray, PosixFilePermissions.fromString("rw-------"));
            }
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> MultiDeviceAllowlistStore.loadStrict(missingArray)).actual();
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void buildLockConfigCombinesScalarConfigWithMultiDeviceAllowlistAndNeutralLegacyKeys() {
        String scalarMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "aa:bb:cc:dd:ee:01");
        String extraMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "aa:bb:cc:dd:ee:09");
        String extraSealHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "extra-seal");

        Properties legacyProps = new Properties();
        legacyProps.setProperty("INSTALLATION_SALT_HEX", SALT_HEX);
        legacyProps.setProperty("CHAOS_HARDWARE_LOCK_HASH", "11".repeat(32));
        legacyProps.setProperty("ALLOWED_PHONE_MAC_HASH", scalarMacHash);
        legacyProps.setProperty("ALLOWED_PHONE_DEVICE_HASH", "22".repeat(32));
        legacyProps.setProperty("ALLOWED_LEGACY_IDENTITY_HASH", "33".repeat(32));
        legacyProps.setProperty("LEGACY_OAUTH_CLIENT_ID", "client-123.apps.example.invalid");
        legacyProps.setProperty("OIDC_ISSUER", "https://idp.example.invalid");
        legacyProps.setProperty("OIDC_JWKS_URI", "https://idp.example.invalid/jwks");
        legacyProps.setProperty("CLIENT_SPKI_SHA256_HEX", SPKI_A);
        legacyProps.setProperty("SERVER_KEYSTORE_RESOURCE", "/certs/chaos-server-mtls.p12");
        legacyProps.setProperty("SERVER_KEYSTORE_PASSWORD", "test-pass");

        MultiDeviceAllowlistStore allowlist = MultiDeviceAllowlistStore.inMemory(List.of(
                new MultiDeviceAllowlistStore.PairedDevice(
                        "dev-extra-" + SPKI_B.substring(0, 12),
                        "Second Phone",
                        "android",
                        SPKI_B,
                        extraSealHash,
                        extraMacHash,
                        1_700_000_000_000L,
                        false)));

        BuildLockConfig cfg = BuildLockConfig.fromLockedProperties(legacyProps, allowlist);
        Assertions.assertThat(cfg.oidcClientId()).isEqualTo("client-123.apps.example.invalid");
        Assertions.assertThat(cfg.allowedOidcIdentityHash()).isEqualTo("33".repeat(32));
        Assertions.assertThat(cfg.oidcIssuer()).isEqualTo("https://idp.example.invalid");
        Assertions.assertThat(cfg.oidcJwksUri()).isEqualTo("https://idp.example.invalid/jwks");
        Assertions.assertThat(cfg.allAllowedClientSpkiSha256Hex().contains(SPKI_A)).isTrue();
        Assertions.assertThat(cfg.allAllowedClientSpkiSha256Hex().contains(SPKI_B)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedClientSpkiConstantTime(SPKI_A)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedClientSpkiConstantTime(SPKI_B)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedClientSpkiConstantTime(SPKI_C)).isFalse();
        Assertions.assertThat(cfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:01")).isTrue();
        Assertions.assertThat(cfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:09")).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealHashConstantTime("22".repeat(32))).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealHashConstantTime(extraSealHash)).isTrue();

        // P1 #2: Peer-bound verification blocks cross-device seal and MAC mix-and-match
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, "22".repeat(32))).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, extraSealHash)).isFalse();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_B, extraSealHash)).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_B, "22".repeat(32))).isFalse();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:01")).isTrue();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:09")).isFalse();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_B, "aa:bb:cc:dd:ee:09")).isTrue();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_B, "aa:bb:cc:dd:ee:01")).isFalse();

        // P1 #2: Revoking primary scalar SPKI in devices.json subtracts it from scalar + multi matchers
        MultiDeviceAllowlistStore revokedPrimaryStore = MultiDeviceAllowlistStore.inMemory(List.of(
                new MultiDeviceAllowlistStore.PairedDevice(
                        "dev-primary-" + SPKI_A.substring(0, 12),
                        "Revoked Primary",
                        "android",
                        SPKI_A,
                        "22".repeat(32),
                        scalarMacHash,
                        1_700_000_000_000L,
                        true),
                new MultiDeviceAllowlistStore.PairedDevice(
                        "dev-extra-" + SPKI_B.substring(0, 12),
                        "Second Phone",
                        "android",
                        SPKI_B,
                        extraSealHash,
                        extraMacHash,
                        1_700_000_000_001L,
                        false)));
        BuildLockConfig revokedCfg = BuildLockConfig.fromLockedProperties(legacyProps, revokedPrimaryStore);
        Assertions.assertThat(revokedCfg.allAllowedClientSpkiSha256Hex().contains(SPKI_A)).isFalse();
        Assertions.assertThat(revokedCfg.allAllowedClientSpkiSha256Hex().contains(SPKI_B)).isTrue();
        Assertions.assertThat(revokedCfg.matchesAllowedClientSpkiConstantTime(SPKI_A)).isFalse();
        Assertions.assertThat(revokedCfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, "22".repeat(32))).isFalse();
        Assertions.assertThat(revokedCfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:01")).isFalse();
        Assertions.assertThat(revokedCfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:01")).isFalse();
        Assertions.assertThat(revokedCfg.matchesAllowedClientSpkiConstantTime(SPKI_B)).isTrue();

        // P2 #4: OidcTokenVerifier rejects non-https or hostless JWKS URIs
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "http://idp.example.invalid/jwks"))).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https:///no-host"))).actual();
    }

    @Test
    public void cliPairAndDevicesListRevokeOperateOnOwnerOnlyDevicesJson() throws Exception {
        Path tmp = Files.createTempDirectory("ct-cli-devices-");
        try {
            Path devicesFile = tmp.resolve("devices.json");
            String devId = "dev-tablet-" + SPKI_B.substring(0, 12);

            ByteArrayOutputStream out1 = new ByteArrayOutputStream();
            ByteArrayOutputStream err1 = new ByteArrayOutputStream();
            int rcPair = ChaosDaemonMain.executeCli(
                    new String[] {
                        "--pair",
                        "--devices-file", devicesFile.toString(),
                        "--device-id", devId,
                        "--device-label", "Tablet",
                        "--device-os", "ios",
                        "--device-spki", SPKI_B
                    },
                    Map.of(),
                    new PrintStream(out1, true, StandardCharsets.UTF_8),
                    new PrintStream(err1, true, StandardCharsets.UTF_8));
            Assertions.assertThat(rcPair).as("%s", err1.toString(StandardCharsets.UTF_8)).isEqualTo(ChaosDaemonMain.EX_OK);
            Assertions.assertThat(out1.toString(StandardCharsets.UTF_8).contains(devId)).isTrue();

            ByteArrayOutputStream out2 = new ByteArrayOutputStream();
            ByteArrayOutputStream err2 = new ByteArrayOutputStream();
            int rcList = ChaosDaemonMain.executeCli(
                    new String[] {"--devices", "list", "--devices-file", devicesFile.toString()},
                    Map.of(),
                    new PrintStream(out2, true, StandardCharsets.UTF_8),
                    new PrintStream(err2, true, StandardCharsets.UTF_8));
            Assertions.assertThat(rcList).as("%s", err2.toString(StandardCharsets.UTF_8)).isEqualTo(ChaosDaemonMain.EX_OK);
            Assertions.assertThat(out2.toString(StandardCharsets.UTF_8).contains(SPKI_B)).isTrue();

            ByteArrayOutputStream out3 = new ByteArrayOutputStream();
            ByteArrayOutputStream err3 = new ByteArrayOutputStream();
            int rcRevoke = ChaosDaemonMain.executeCli(
                    new String[] {"--devices", "revoke", devId, "--devices-file", devicesFile.toString()},
                    Map.of(),
                    new PrintStream(out3, true, StandardCharsets.UTF_8),
                    new PrintStream(err3, true, StandardCharsets.UTF_8));
            Assertions.assertThat(rcRevoke).as("%s", err3.toString(StandardCharsets.UTF_8)).isEqualTo(ChaosDaemonMain.EX_OK);
            Assertions.assertThat(out3.toString(StandardCharsets.UTF_8).contains("\"revoked\":true")).isTrue();
            Assertions.assertThat(out3.toString(StandardCharsets.UTF_8).contains("\"restartRequired\":true")).isTrue();
            Assertions.assertThat(err3.toString(StandardCharsets.UTF_8).contains("restart")).isTrue();

            // Verify CTFM peer handoff frame round-trips neutrally
            FleetMeshPeerHandoffFrame frame = new FleetMeshPeerHandoffFrame(
                    "dev-phone-" + SPKI_A.substring(0, 12),
                    "handset_primary",
                    SPKI_A,
                    FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                    60,
                    1_700_000_000_000L);
            FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(frame.encode());
            Assertions.assertThat(decoded.deviceId()).isEqualTo(frame.deviceId());
            Assertions.assertThat(decoded.leafSpkiSha256()).isEqualTo(SPKI_A);
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void deleteRecursively(Path root) throws Exception {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            List<Path> paths = stream.sorted((a, b) -> b.compareTo(a)).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }
}
