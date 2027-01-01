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

    @Test
    public void buildLockConfigSupportsCommaSeparatedMultiPhoneDeviceAndMacHashesFailClosed() {
        String macA = "aa:bb:cc:dd:ee:01";
        String macB = "aa:bb:cc:dd:ee:02";
        String macC = "aa:bb:cc:dd:ee:03";
        String macHashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, macA);
        String macHashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, macB);
        String sealHashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, "AAAA-1111-2222-3333");
        String sealHashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, "BBBB-4444-5555-6666");
        String sealHashC = LockHashEngine.computeSaltedHashHex(SALT_HEX, "CCCC-7777-8888-9999");

        Properties props = new Properties();
        props.setProperty("INSTALLATION_SALT_HEX", SALT_HEX);
        props.setProperty("CHAOS_HARDWARE_LOCK_HASH", "11".repeat(32));
        props.setProperty("ALLOWED_PHONE_MAC_HASH", " " + macHashA + " , " + macHashB + "," + macHashA);
        props.setProperty("ALLOWED_PHONE_DEVICE_HASH", sealHashA.toUpperCase() + " , " + sealHashB + "," + sealHashA);
        props.setProperty("ALLOWED_OIDC_IDENTITY_HASH", "33".repeat(32));
        props.setProperty("OIDC_CLIENT_ID", "client-123.apps.example.invalid");
        props.setProperty("CLIENT_SPKI_SHA256_HEX", SPKI_A);
        props.setProperty("SERVER_KEYSTORE_RESOURCE", "/certs/chaos-server-mtls.p12");
        props.setProperty("SERVER_KEYSTORE_PASSWORD", "test-pass");

        BuildLockConfig cfg = BuildLockConfig.fromLockedProperties(props);
        Assertions.assertThat(cfg.allowedPhoneDeviceHashes()).containsExactly(sealHashA, sealHashB);
        Assertions.assertThat(cfg.allowedPhoneMacHashes()).containsExactly(macHashA, macHashB);

        // Both enrolled phones sharing the sealed APK client SPKI pass seal (hashed + raw) + MAC gates
        Assertions.assertThat(cfg.matchesAllowedDeviceSealHashConstantTime(sealHashA)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealHashConstantTime(sealHashB)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealHashConstantTime(sealHashC)).isFalse();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, sealHashA)).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, sealHashB)).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, sealHashC)).isFalse();
        Assertions.assertThat(cfg.matchesDeviceSealHashForPeerConstantTime(SPKI_C, sealHashA)).isFalse();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealRawConstantTime("AAAA-1111-2222-3333")).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealRawConstantTime("BBBB-4444-5555-6666")).isTrue();
        Assertions.assertThat(cfg.matchesAllowedDeviceSealRawConstantTime("CCCC-7777-8888-9999")).isFalse();
        Assertions.assertThat(cfg.matchesDeviceSealRawForPeerConstantTime(SPKI_A, "AAAA-1111-2222-3333")).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealRawForPeerConstantTime(SPKI_A, "BBBB-4444-5555-6666")).isTrue();
        Assertions.assertThat(cfg.matchesDeviceSealRawForPeerConstantTime(SPKI_A, "CCCC-7777-8888-9999")).isFalse();
        Assertions.assertThat(cfg.matchesDeviceSealRawForPeerConstantTime(SPKI_C, "AAAA-1111-2222-3333")).isFalse();

        // ALLOWED_DEVICE_HASHES / allowed_device_hashes aliases work when primary key is absent
        for (String aliasKey : new String[] {"ALLOWED_DEVICE_HASHES", "allowed_device_hashes"}) {
            Properties aliasProps = new Properties();
            aliasProps.putAll(props);
            aliasProps.remove("ALLOWED_PHONE_DEVICE_HASH");
            aliasProps.setProperty(aliasKey, sealHashA + "," + sealHashB);
            BuildLockConfig aliasCfg = BuildLockConfig.fromLockedProperties(aliasProps);
            Assertions.assertThat(aliasCfg.allowedPhoneDeviceHashes()).containsExactly(sealHashA, sealHashB);
        }

        Assertions.assertThat(cfg.matchesAllowedPhoneMacConstantTime(macA)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedPhoneMacConstantTime(macB)).isTrue();
        Assertions.assertThat(cfg.matchesAllowedPhoneMacConstantTime(macC)).isFalse();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, macA)).isTrue();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, macB)).isTrue();
        Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(SPKI_A, macC)).isFalse();

        // Malformed comma-separated hashes (corrupt, trailing/leading/double commas) & > MAX_ALLOWLIST_HASHES fail closed at load time
        for (String badSeal : new String[] {sealHashA + ",not-a-valid-hash", "," + sealHashA, sealHashA + ",," + sealHashB}) {
            Properties badSealProps = new Properties();
            badSealProps.putAll(props);
            badSealProps.setProperty("ALLOWED_PHONE_DEVICE_HASH", badSeal);
            Assertions.assertThatThrownBy(() -> BuildLockConfig.fromLockedProperties(badSealProps))
                    .isInstanceOf(IllegalArgumentException.class);
        }

        Properties badMacProps = new Properties();
        badMacProps.putAll(props);
        badMacProps.setProperty("ALLOWED_PHONE_MAC_HASH", macHashA + ",");
        Assertions.assertThatThrownBy(() -> BuildLockConfig.fromLockedProperties(badMacProps))
                .isInstanceOf(IllegalArgumentException.class);

        StringBuilder overLimit = new StringBuilder(sealHashA);
        for (int i = 0; i < LockHashEngine.MAX_ALLOWLIST_HASHES; i++) {
            overLimit.append(',').append(String.format("%02x", i + 1).repeat(32));
        }
        Properties overLimitProps = new Properties();
        overLimitProps.putAll(props);
        overLimitProps.setProperty("ALLOWED_PHONE_DEVICE_HASH", overLimit.toString());
        Assertions.assertThatThrownBy(() -> BuildLockConfig.fromLockedProperties(overLimitProps))
                .isInstanceOf(IllegalArgumentException.class);

        // Revoking the primary SPKI blocks BOTH hashes in the scalar CSV allowlist
        MultiDeviceAllowlistStore revokedPrimary = MultiDeviceAllowlistStore.inMemory(List.of(
                new MultiDeviceAllowlistStore.PairedDevice(
                        "dev-primary-revoked",
                        "Primary Revoked",
                        "android",
                        SPKI_A,
                        sealHashA,
                        macHashA,
                        1_700_000_000_000L,
                        true)));
        BuildLockConfig revokedCfg = BuildLockConfig.fromLockedProperties(props, revokedPrimary);
        Assertions.assertThat(revokedCfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, sealHashA)).isFalse();
        Assertions.assertThat(revokedCfg.matchesDeviceSealHashForPeerConstantTime(SPKI_A, sealHashB)).isFalse();
        Assertions.assertThat(revokedCfg.matchesAllowedDeviceSealHashConstantTime(sealHashA)).isFalse();
        Assertions.assertThat(revokedCfg.matchesAllowedDeviceSealHashConstantTime(sealHashB)).isFalse();
        Assertions.assertThat(revokedCfg.matchesPhoneMacForPeerConstantTime(SPKI_A, macA)).isFalse();
        Assertions.assertThat(revokedCfg.matchesPhoneMacForPeerConstantTime(SPKI_A, macB)).isFalse();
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

    @org.testng.annotations.Test
    public void testSharedSpkiMultiDeviceSealResolutionAndFleetPeerVisibility() throws Exception {
        Path tmp = Files.createTempDirectory("ct-shared-spki-");
        try {
            MultiDeviceAllowlistStore store = MultiDeviceAllowlistStore.loadIfPresent(tmp.resolve("devices.json"));
            String sharedSpki = "a".repeat(64);
            String sealAlpha = "b".repeat(64);
            String sealBeta = "c".repeat(64);
            store.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "mobile-alpha", "Mobile Alpha", "android", sharedSpki, sealAlpha, "", 1_000L, false));
            store.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "mobile-beta", "Mobile Beta", "android", sharedSpki, sealBeta, "", 2_000L, false));

            Assertions.assertThat(store.findActiveBySpkiAndSealHashConstantTime(sharedSpki, sealBeta)).isPresent();
            Assertions.assertThat(store.findActiveBySpkiAndSealHashConstantTime(sharedSpki, sealBeta).get().deviceId())
                    .isEqualTo("mobile-beta");

            io.shafthq.chaosterm.server.fleet.AndroidFleetHostBridge bridge =
                    new io.shafthq.chaosterm.server.fleet.AndroidFleetHostBridge(java.util.Collections::emptyList);
            List<io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost> peers =
                    bridge.buildFleetHostPeers(
                            java.util.Collections.emptyMap(),
                            store.listActive(),
                            java.util.Collections.emptyMap(),
                            java.util.Set.of("mobile-alpha"));
            Assertions.assertThat(peers.size()).isEqualTo(2);
            Assertions.assertThat(peers.stream()
                            .map(io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost::peerId)
                            .distinct()
                            .count())
                    .isEqualTo(2L);
            for (io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost p : peers) {
                Assertions.assertThat(io.shafthq.chaosterm.core.FleetHostPeerContract.isValidPeerId(p.peerId()))
                        .isTrue();
            }
            long onlineCount = peers.stream().filter(io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost::online).count();
            Assertions.assertThat(onlineCount).isEqualTo(1L);
            Assertions.assertThat(peers.stream()
                            .filter(io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost::online)
                            .map(io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost::displayName)
                            .toList())
                    .containsExactly("Mobile Alpha");

            // R1 regression: shared-SPKI secondary device MAC check must succeed in constant time.
            String saltHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            String macAlpha = "aa:bb:cc:dd:ee:01";
            String macBeta = "aa:bb:cc:dd:ee:02";
            String macAlphaHash = io.shafthq.chaosterm.core.LockHashEngine.deriveHashHex(saltHex, macAlpha);
            String macBetaHash = io.shafthq.chaosterm.core.LockHashEngine.deriveHashHex(saltHex, macBeta);
            MultiDeviceAllowlistStore macStore = MultiDeviceAllowlistStore.loadIfPresent(tmp.resolve("devices-mac.json"));
            macStore.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "mobile-alpha", "Mobile Alpha", "android", sharedSpki, sealAlpha, macAlphaHash, 1_000L, false));
            macStore.addOrUpdate(new MultiDeviceAllowlistStore.PairedDevice(
                    "mobile-beta", "Mobile Beta", "android", sharedSpki, sealBeta, macBetaHash, 2_000L, false));
            BuildLockConfig cfg = new BuildLockConfig(
                    saltHex, "0".repeat(64), "f".repeat(64), "0".repeat(64), "0".repeat(64), "0".repeat(64),
                    "client-id", "https://oidc.example.invalid", "https://oidc.example.invalid/jwks",
                    sharedSpki, BuildLockConfig.DEFAULT_CERT_KEYSTORE_RESOURCE, "pw".toCharArray(),
                    false, false, BuildLockConfig.DEFAULT_PBKDF2_ITERATIONS, "", null, "", macStore);
            Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(sharedSpki, macAlpha)).isTrue();
            Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(sharedSpki, macBeta)).isTrue();
            Assertions.assertThat(cfg.matchesPhoneMacForPeerConstantTime(sharedSpki, "aa:bb:cc:dd:ee:99")).isFalse();

            // R1 regression: unique-SPKI online paired device with live CTFM descriptor must not duplicate.
            String uniqueSpki = "d".repeat(64);
            MultiDeviceAllowlistStore.PairedDevice uniqueDev = new MultiDeviceAllowlistStore.PairedDevice(
                    "mobile-uniq", "Mobile Uniq", "android", uniqueSpki, sealAlpha, "", 3_000L, false);
            io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame ctfm =
                    new io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame(
                            "dev-uniq-" + uniqueSpki.substring(0, 12),
                            "mobile-uniq",
                            uniqueSpki,
                            io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame.LinkTransport.LAN_MTLS_DIRECT,
                            60,
                            1L);
            List<io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost> dedupPeers =
                    bridge.buildFleetHostPeers(
                            java.util.Map.of(ctfm.deviceId(), ctfm),
                            List.of(uniqueDev),
                            java.util.Collections.emptyMap(),
                            java.util.Set.of("mobile-uniq"));
            Assertions.assertThat(dedupPeers).hasSize(1);

            // R1 regression: ChaosDaemonMain workstation nickname normalization never crashes on human labels.
            Assertions.assertThat(ChaosDaemonMain.normalizeWorkstationNickname("My Dev Box 01"))
                    .isEqualTo("my-dev-box-01");
            Assertions.assertThat(ChaosDaemonMain.normalizeWorkstationNickname("desktop"))
                    .isEqualTo("workstation");
        } finally {
            deleteRecursively(tmp);
        }
    }
}
