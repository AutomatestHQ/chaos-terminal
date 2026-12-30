package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.LockHashEngine;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG security tests for fail-closed multi-device allowlist enforcement in
 * {@link PhoneDeviceGuard} and {@link AndroidLockConfig}: single-hash backward compatibility,
 * dual-phone allowlist, unknown 3rd device rejection, malformed/empty/oversized allowlist
 * fail-closed behavior, active seal selection, and constant-time comparison.
 */
public final class PhoneDeviceGuardMultiPhoneTest {

    private static final String SALT_HEX =
            "102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff001";
    private static final String HOST_PROOF_HASH = "ab".repeat(32);
    private static final int ITERS = LockHashEngine.PBKDF2_MIN_ITERATIONS;

    private static final String PHONE_A_ID = "1111222233334444";
    private static final String PHONE_A_MFG = "VendorAlpha";
    private static final String PHONE_A_MODEL = "HANDSET-A1";

    private static final String PHONE_B_ID = "5555666677778888";
    private static final String PHONE_B_MFG = "VendorBeta";
    private static final String PHONE_B_MODEL = "HANDSET-B2";

    private static final String PHONE_C_ID = "9999aaaabbbbcccc";
    private static final String PHONE_C_MFG = "VendorGamma";
    private static final String PHONE_C_MODEL = "HANDSET-C3";

    private static AndroidLockConfig lockedConfigWithSeal(String keyName, String sealValue) {
        Properties props = new Properties();
        props.setProperty("LOCKED_PRODUCTION_BUILD", "true");
        props.setProperty("INSTALLATION_SALT_HEX", SALT_HEX);
        props.setProperty("PBKDF2_ITERATIONS", Integer.toString(ITERS));
        props.setProperty("CHAOS_HARDWARE_LOCK_HASH", HOST_PROOF_HASH);
        if (sealValue != null) {
            props.setProperty(keyName, sealValue);
        }
        return AndroidLockConfig.fromProperties(props);
    }

    @Test
    public void singleHashBackwardCompatibilityAllowsEnrolledAndRejectsOther() {
        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String diagB = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_B_ID, PHONE_B_MFG, PHONE_B_MODEL);
        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagA, ITERS);

        AndroidLockConfig cfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", hashA);
        PhoneDeviceGuard.IntegrityStatus statusA = PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null);
        Assertions.assertThat(statusA.allowed()).isTrue();
        Assertions.assertThat(statusA.failureReason()).isEmpty();
        Assertions.assertThat(statusA.diagnosticCode()).isEqualTo(diagA);

        PhoneDeviceGuard.IntegrityStatus statusB = PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, null, true, null);
        Assertions.assertThat(statusB.allowed()).isFalse();
        Assertions.assertThat(statusB.failureReason()).contains("Phone hardware seal rejected");
    }

    @Test
    public void dualHashAllowlistAllowsBothEnrolledPhonesAndRejectsUnknownThirdDevice() {
        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String diagB = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_B_ID, PHONE_B_MFG, PHONE_B_MODEL);
        String diagC = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_C_ID, PHONE_C_MFG, PHONE_C_MODEL);

        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagA, ITERS);
        String hashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagB, ITERS);
        String dualCsv = hashA + "," + hashB;

        for (String propKey : new String[] {
                "ALLOWED_PHONE_DEVICE_HASH", "EXPECTED_PHONE_SEAL_HASH", "ALLOWED_DEVICE_HASHES", "allowed_device_hashes"
        }) {
            AndroidLockConfig cfg = lockedConfigWithSeal(propKey, dualCsv);

            PhoneDeviceGuard.IntegrityStatus statusA = PhoneDeviceGuard.evaluateHardwareLockPins(
                    cfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null);
            Assertions.assertThat(statusA.allowed()).as("Phone A via %s", propKey).isTrue();

            PhoneDeviceGuard.IntegrityStatus statusB = PhoneDeviceGuard.evaluateHardwareLockPins(
                    cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, null, false, null);
            Assertions.assertThat(statusB.allowed()).as("Phone B via %s", propKey).isTrue();

            PhoneDeviceGuard.IntegrityStatus statusC = PhoneDeviceGuard.evaluateHardwareLockPins(
                    cfg, PHONE_C_MFG, PHONE_C_MODEL, PHONE_C_ID, diagC, null, true, null);
            Assertions.assertThat(statusC.allowed()).as("Unknown Phone C via %s", propKey).isFalse();
            Assertions.assertThat(statusC.failureReason()).contains("Phone hardware seal rejected");
        }
    }

    @Test
    public void dualModelAndAndroidIdHashesAllowEnrolledPairAndRejectThird() {
        String modelHashA = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_A_MFG.toLowerCase() + "|" + PHONE_A_MODEL, ITERS);
        String modelHashB = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_B_MFG.toLowerCase() + "|" + PHONE_B_MODEL, ITERS);
        String idHashA = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_A_ID + "|" + PHONE_A_MFG.toLowerCase() + "|" + PHONE_A_MODEL, ITERS);
        String idHashB = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_B_ID + "|" + PHONE_B_MFG.toLowerCase() + "|" + PHONE_B_MODEL, ITERS);

        Properties props = new Properties();
        props.setProperty("LOCKED_PRODUCTION_BUILD", "true");
        props.setProperty("INSTALLATION_SALT_HEX", SALT_HEX);
        props.setProperty("PBKDF2_ITERATIONS", Integer.toString(ITERS));
        props.setProperty("CHAOS_HARDWARE_LOCK_HASH", HOST_PROOF_HASH);
        props.setProperty("EXPECTED_DEVICE_MODEL_HASH", modelHashA + "," + modelHashB);
        props.setProperty("EXPECTED_ANDROID_ID_HASH", idHashA + "," + idHashB);
        AndroidLockConfig cfg = AndroidLockConfig.fromProperties(props);

        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String diagB = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_B_ID, PHONE_B_MFG, PHONE_B_MODEL);
        String diagC = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_C_ID, PHONE_C_MFG, PHONE_C_MODEL);

        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null).allowed()).isTrue();
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, null, true, null).allowed()).isTrue();
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_C_MFG, PHONE_C_MODEL, PHONE_C_ID, diagC, null, true, null).allowed()).isFalse();
        // Cross-device spoofing: Phone A model with Phone C ANDROID_ID must fail closed
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_C_ID, diagC, null, true, null).allowed()).isFalse();
    }

    @Test
    public void malformedEmptyAndOversizedAllowlistsFailClosedEvenWhenOneEntryMatches() {
        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagA, ITERS);

        // Missing lock hash in locked production build -> fail closed
        AndroidLockConfig emptyCfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", "");
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                emptyCfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null).allowed()).isFalse();

        // Trailing comma, leading comma, double comma, corrupt hex, truncated hex -> ALL fail closed!
        String[] malformedCsvs = new String[] {
            ",",
            hashA + ",",
            "," + hashA,
            hashA + ",," + "cd".repeat(32),
            hashA + ",not-valid-hex",
            hashA + ",deadbeef",
            "zz".repeat(32),
        };
        for (String badCsv : malformedCsvs) {
            AndroidLockConfig cfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", badCsv);
            PhoneDeviceGuard.IntegrityStatus status = PhoneDeviceGuard.evaluateHardwareLockPins(
                    cfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null);
            Assertions.assertThat(status.allowed())
                    .as("Malformed allowlist %s must fail closed", badCsv)
                    .isFalse();
        }

        // Oversized allowlist (> MAX_ALLOWLIST_HASHES) -> fail closed even if Phone A is first!
        StringBuilder oversized = new StringBuilder(hashA);
        for (int i = 0; i < LockHashEngine.MAX_ALLOWLIST_HASHES; i++) {
            oversized.append(',').append(String.format("%02x", i + 1).repeat(32));
        }
        AndroidLockConfig oversizedCfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", oversized.toString());
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                oversizedCfg, PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null).allowed()).isFalse();
    }

    @Test
    public void selectActiveDeviceSealHashAndStaleTokenEvictionWorkWithDualAllowlist() {
        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String diagB = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_B_ID, PHONE_B_MFG, PHONE_B_MODEL);
        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagA, ITERS);
        String hashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagB, ITERS);
        String dualCsv = hashA + "," + hashB;

        // Phone A selects hashA (even if a stale stored seal token exists)
        String selectedA = PhoneDeviceGuard.selectActiveDeviceSealHash(
                SALT_HEX, ITERS, dualCsv, diagA, "STALE-OLD-TOKEN");
        Assertions.assertThat(selectedA).isEqualTo(hashA);

        // Phone B selects hashB
        String selectedB = PhoneDeviceGuard.selectActiveDeviceSealHash(
                SALT_HEX, ITERS, dualCsv, diagB, "STALE-OLD-TOKEN");
        Assertions.assertThat(selectedB).isEqualTo(hashB);

        // Eviction callback fires when diagnostic code matches enrolled hash and stored seal is stale
        AtomicBoolean evicted = new AtomicBoolean(false);
        AndroidLockConfig cfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", dualCsv);
        PhoneDeviceGuard.IntegrityStatus statusB = PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, "STALE-OLD-TOKEN", true, () -> evicted.set(true));
        Assertions.assertThat(statusB.allowed()).isTrue();
        Assertions.assertThat(evicted.get()).isTrue();

        // Stored seal fallback: non-matching diag + storedSeal matching second hash passes without evicting
        String storedTokenB = "STORED-SEAL-TOKEN-B";
        String storedHashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, storedTokenB, ITERS);
        String dualWithStoredB = hashA + "," + storedHashB;
        AndroidLockConfig storedCfg = lockedConfigWithSeal("ALLOWED_PHONE_DEVICE_HASH", dualWithStoredB);
        AtomicBoolean evictedOnStored = new AtomicBoolean(false);
        PhoneDeviceGuard.IntegrityStatus storedStatus = PhoneDeviceGuard.evaluateHardwareLockPins(
                storedCfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, storedTokenB, true, () -> evictedOnStored.set(true));
        Assertions.assertThat(storedStatus.allowed()).isTrue();
        Assertions.assertThat(evictedOnStored.get()).isFalse();
        Assertions.assertThat(PhoneDeviceGuard.selectActiveDeviceSealHash(
                SALT_HEX, ITERS, dualWithStoredB, diagB, storedTokenB)).isEqualTo(storedHashB);

        // Malformed CSV in selectActiveDeviceSealHash strictly fails closed (empty seal hash)
        Assertions.assertThat(PhoneDeviceGuard.selectActiveDeviceSealHash(
                SALT_HEX, ITERS, hashA + ",corrupt", diagA, storedTokenB)).isEmpty();

        // Null config fails closed; null eviction callback does not NPE when stale seal exists
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                null, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, "STALE-OLD-TOKEN", true, null).allowed()).isFalse();
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, "STALE-OLD-TOKEN", true, null).allowed()).isTrue();
    }

    @Test
    public void aliasPrecedenceMatchesServerAndMalformedModelOrAndroidIdCsvFailsClosed() {
        String diagA = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_A_ID, PHONE_A_MFG, PHONE_A_MODEL);
        String diagB = PhoneDeviceGuard.computeEnrollmentDiagnosticCodeForHardware(
                PHONE_B_ID, PHONE_B_MFG, PHONE_B_MODEL);
        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagA, ITERS);
        String hashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, diagB, ITERS);

        // allowedPhoneDeviceHash > ALLOWED_PHONE_DEVICE_HASH > EXPECTED_PHONE_SEAL_HASH (1:1 parity with BuildLockConfig)
        Properties props = new Properties();
        props.setProperty("LOCKED_PRODUCTION_BUILD", "true");
        props.setProperty("INSTALLATION_SALT_HEX", SALT_HEX);
        props.setProperty("PBKDF2_ITERATIONS", Integer.toString(ITERS));
        props.setProperty("CHAOS_HARDWARE_LOCK_HASH", HOST_PROOF_HASH);
        props.setProperty("ALLOWED_PHONE_DEVICE_HASH", hashA + "," + hashB);
        props.setProperty("EXPECTED_PHONE_SEAL_HASH", hashA);
        AndroidLockConfig cfg = AndroidLockConfig.fromProperties(props);
        Assertions.assertThat(cfg.expectedPhoneSealHash()).isEqualTo(hashA + "," + hashB);
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                cfg, PHONE_B_MFG, PHONE_B_MODEL, PHONE_B_ID, diagB, null, true, null).allowed()).isTrue();

        Properties camelProps = new Properties();
        camelProps.putAll(props);
        camelProps.setProperty("allowedPhoneDeviceHash", hashB);
        Assertions.assertThat(AndroidLockConfig.fromProperties(camelProps).expectedPhoneSealHash()).isEqualTo(hashB);

        // Malformed CSV in EXPECTED_DEVICE_MODEL_HASH or EXPECTED_ANDROID_ID_HASH fails closed
        String modelHashA = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_A_MFG.toLowerCase() + "|" + PHONE_A_MODEL, ITERS);
        String idHashA = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, PHONE_A_ID + "|" + PHONE_A_MFG.toLowerCase() + "|" + PHONE_A_MODEL, ITERS);

        Properties badModelProps = new Properties();
        badModelProps.putAll(props);
        badModelProps.setProperty("EXPECTED_DEVICE_MODEL_HASH", modelHashA + ",corrupt");
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                AndroidLockConfig.fromProperties(badModelProps),
                PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null).allowed()).isFalse();

        Properties badIdProps = new Properties();
        badIdProps.putAll(props);
        badIdProps.setProperty("EXPECTED_ANDROID_ID_HASH", idHashA + ",");
        Assertions.assertThat(PhoneDeviceGuard.evaluateHardwareLockPins(
                AndroidLockConfig.fromProperties(badIdProps),
                PHONE_A_MFG, PHONE_A_MODEL, PHONE_A_ID, diagA, null, true, null).allowed()).isFalse();
    }
}
