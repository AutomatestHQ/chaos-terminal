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
import org.testng.Assert;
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
            Assert.assertTrue(store.isEmpty());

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
                Assert.assertEquals(
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(devicesFile)),
                        "rw-------");
            }

            MultiDeviceAllowlistStore reloaded = MultiDeviceAllowlistStore.loadStrict(devicesFile);
            Assert.assertEquals(reloaded.listActive().size(), 2);
            Assert.assertTrue(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_B));
            Assert.assertTrue(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_C));
            Assert.assertFalse(reloaded.matchesAnyActiveSpkiConstantTime(SPKI_A));
            Assert.assertTrue(reloaded.matchesAnyActiveDeviceSealHashConstantTime(sealB));
            Assert.assertTrue(
                    reloaded.matchesAnyActiveMacConstantTime(
                            SALT_HEX, "aa:bb:cc:dd:ee:02", LockHashEngine.PBKDF2_ITERATIONS));

            // Revoke device B and persist
            Assert.assertTrue(reloaded.revoke("dev-phone-" + SPKI_B.substring(0, 12)));
            reloaded.saveTo(devicesFile);

            MultiDeviceAllowlistStore afterRevoke = MultiDeviceAllowlistStore.loadStrict(devicesFile);
            Assert.assertEquals(afterRevoke.listActive().size(), 1);
            Assert.assertFalse(afterRevoke.matchesAnyActiveSpkiConstantTime(SPKI_B));
            Assert.assertFalse(afterRevoke.matchesAnyActiveDeviceSealHashConstantTime(sealB));
            Assert.assertTrue(afterRevoke.matchesAnyActiveSpkiConstantTime(SPKI_C));

            // Symlink fails closed
            Path symlink = tmp.resolve("devices-link.json");
            Files.createSymbolicLink(symlink, devicesFile);
            Assert.expectThrows(
                    SecurityException.class, () -> MultiDeviceAllowlistStore.loadStrict(symlink));

            // Group-readable fails closed on POSIX
            if (Files.getFileStore(devicesFile).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(devicesFile, PosixFilePermissions.fromString("rw-r-----"));
                Assert.expectThrows(
                        SecurityException.class, () -> MultiDeviceAllowlistStore.loadStrict(devicesFile));
                Files.setPosixFilePermissions(devicesFile, PosixFilePermissions.fromString("rw-------"));
            }

            // Empty file or missing 'devices' array fails closed (P3 #2)
            Path emptyDevices = tmp.resolve("empty-devices.json");
            Files.writeString(emptyDevices, "   \n", StandardCharsets.UTF_8);
            if (Files.getFileStore(emptyDevices).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(emptyDevices, PosixFilePermissions.fromString("rw-------"));
            }
            Assert.expectThrows(
                    SecurityException.class, () -> MultiDeviceAllowlistStore.loadStrict(emptyDevices));

            Path missingArray = tmp.resolve("missing-array.json");
            Files.writeString(missingArray, "{\"schemaVersion\":1}\n", StandardCharsets.UTF_8);
            if (Files.getFileStore(missingArray).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(missingArray, PosixFilePermissions.fromString("rw-------"));
            }
            Assert.expectThrows(
                    SecurityException.class, () -> MultiDeviceAllowlistStore.loadStrict(missingArray));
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
        Assert.assertEquals(cfg.oidcClientId(), "client-123.apps.example.invalid");
        Assert.assertEquals(cfg.allowedOidcIdentityHash(), "33".repeat(32));
        Assert.assertEquals(cfg.oidcIssuer(), "https://idp.example.invalid");
        Assert.assertEquals(cfg.oidcJwksUri(), "https://idp.example.invalid/jwks");
        Assert.assertTrue(cfg.allAllowedClientSpkiSha256Hex().contains(SPKI_A));
        Assert.assertTrue(cfg.allAllowedClientSpkiSha256Hex().contains(SPKI_B));
        Assert.assertTrue(cfg.matchesAllowedClientSpkiConstantTime(SPKI_A));
        Assert.assertTrue(cfg.matchesAllowedClientSpkiConstantTime(SPKI_B));
        Assert.assertFalse(cfg.matchesAllowedClientSpkiConstantTime(SPKI_C));
        Assert.assertTrue(cfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:01"));
        Assert.assertTrue(cfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:09"));
        Assert.assertTrue(cfg.matchesAllowedDeviceSealHashConstantTime("22".repeat(32)));
        Assert.assertTrue(cfg.matchesAllowedDeviceSealHashConstantTime(extraSealHash));

        // P1 #2: Peer-bound verification blocks cross-device seal and MAC mix-and-match
        Assert.assertTrue(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, "22".repeat(32)));
        Assert.assertFalse(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, extraSealHash));
        Assert.assertTrue(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_B, extraSealHash));
        Assert.assertFalse(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_B, "22".repeat(32)));
        Assert.assertTrue(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:01"));
        Assert.assertFalse(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:09"));
        Assert.assertTrue(cfg.matchesPhoneMacForPeerConstantTime(SPKI_B, "aa:bb:cc:dd:ee:09"));
        Assert.assertFalse(cfg.matchesPhoneMacForPeerConstantTime(SPKI_B, "aa:bb:cc:dd:ee:01"));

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
        Assert.assertFalse(revokedCfg.allAllowedClientSpkiSha256Hex().contains(SPKI_A));
        Assert.assertTrue(revokedCfg.allAllowedClientSpkiSha256Hex().contains(SPKI_B));
        Assert.assertFalse(revokedCfg.matchesAllowedClientSpkiConstantTime(SPKI_A));
        Assert.assertFalse(revokedCfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, "22".repeat(32)));
        Assert.assertFalse(revokedCfg.matchesPhoneMacForPeerConstantTime(SPKI_A, "aa:bb:cc:dd:ee:01"));
        Assert.assertFalse(revokedCfg.matchesAllowedPhoneMacConstantTime("aa:bb:cc:dd:ee:01"));
        Assert.assertTrue(revokedCfg.matchesAllowedClientSpkiConstantTime(SPKI_B));

        // P2 #4: OidcTokenVerifier rejects non-https or hostless JWKS URIs
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "http://idp.example.invalid/jwks")));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https:///no-host")));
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
            Assert.assertEquals(rcPair, ChaosDaemonMain.EX_OK, err1.toString(StandardCharsets.UTF_8));
            Assert.assertTrue(out1.toString(StandardCharsets.UTF_8).contains(devId));

            ByteArrayOutputStream out2 = new ByteArrayOutputStream();
            ByteArrayOutputStream err2 = new ByteArrayOutputStream();
            int rcList = ChaosDaemonMain.executeCli(
                    new String[] {"--devices", "list", "--devices-file", devicesFile.toString()},
                    Map.of(),
                    new PrintStream(out2, true, StandardCharsets.UTF_8),
                    new PrintStream(err2, true, StandardCharsets.UTF_8));
            Assert.assertEquals(rcList, ChaosDaemonMain.EX_OK, err2.toString(StandardCharsets.UTF_8));
            Assert.assertTrue(out2.toString(StandardCharsets.UTF_8).contains(SPKI_B));

            ByteArrayOutputStream out3 = new ByteArrayOutputStream();
            ByteArrayOutputStream err3 = new ByteArrayOutputStream();
            int rcRevoke = ChaosDaemonMain.executeCli(
                    new String[] {"--devices", "revoke", devId, "--devices-file", devicesFile.toString()},
                    Map.of(),
                    new PrintStream(out3, true, StandardCharsets.UTF_8),
                    new PrintStream(err3, true, StandardCharsets.UTF_8));
            Assert.assertEquals(rcRevoke, ChaosDaemonMain.EX_OK, err3.toString(StandardCharsets.UTF_8));
            Assert.assertTrue(out3.toString(StandardCharsets.UTF_8).contains("\"revoked\":true"));
            Assert.assertTrue(out3.toString(StandardCharsets.UTF_8).contains("\"restartRequired\":true"));
            Assert.assertTrue(err3.toString(StandardCharsets.UTF_8).contains("restart"));

            // Verify CTFM peer handoff frame round-trips neutrally
            FleetMeshPeerHandoffFrame frame = new FleetMeshPeerHandoffFrame(
                    "dev-phone-" + SPKI_A.substring(0, 12),
                    "handset_primary",
                    SPKI_A,
                    FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                    60,
                    1_700_000_000_000L);
            FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(frame.encode());
            Assert.assertEquals(decoded.deviceId(), frame.deviceId());
            Assert.assertEquals(decoded.leafSpkiSha256(), SPKI_A);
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
