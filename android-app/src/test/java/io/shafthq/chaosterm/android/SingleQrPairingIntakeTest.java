package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class SingleQrPairingIntakeTest {

    @Test
    public void intakeAcceptsDualPinUpgradeWithoutRelogin() {
        String current = AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX;
        String next = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String uri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(next, current, "", "chaosterm"));
        Assertions.assertThat(SingleQrPairingIntake.preservesExistingPin(uri, current)).isTrue();
        SingleQrPairingCodec.Payload payload = SingleQrPairingIntake.parse(uri);
        Assertions.assertThat(payload.serverSpkiSha256Hex()).isEqualTo(next);
        Assertions.assertThat(payload.nextServerSpkiSha256Hex()).isEqualTo(current);
    }

    @Test
    public void intakeRejectsUnrelatedPinAndSecretPayloads() {
        String uri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                "",
                                "",
                                "chaosterm"));
        Assertions.assertThat(SingleQrPairingIntake.preservesExistingPin(
                        uri, AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX)).isFalse();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingIntake.parse(uri + "&password=nope"));
    }

    @Test
    public void liveIntakeKeepsSealedPinAndAppliesHostPort() {
        String current = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        String next = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String uri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                next, current, "", "chaosterm", "10.0.0.8", 9443));
        SingleQrPairingCodec.Payload payload = SingleQrPairingIntake.acceptLivePayload(uri, current);
        Assertions.assertThat(SingleQrPairingIntake.preservesExistingPin(uri, current)).isTrue();
        Assertions.assertThat(payload.serverSpkiSha256Hex()).isEqualTo(next);
        Assertions.assertThat(payload.host()).isEqualTo("10.0.0.8");
        Assertions.assertThat(payload.port()).isEqualTo(9443);

        String unrelated =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                                "",
                                "",
                                "chaosterm"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingIntake.acceptLivePayload(unrelated, current));
        SingleQrPairingCodec.Payload firstUse =
                SingleQrPairingIntake.acceptLivePayload(
                        unrelated, AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX);
        Assertions.assertThat(firstUse.serverSpkiSha256Hex()).isEqualTo("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");

        // Locked production profile fails closed even if its pin matches the unsealed placeholder
        java.util.Properties lockedProps = new java.util.Properties();
        lockedProps.setProperty("LOCKED_PRODUCTION_BUILD", "true");
        lockedProps.setProperty(
                "PINNED_CHAOS_SPKI_SHA256_HEX", AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX);
        AndroidLockConfig lockedCfg = AndroidLockConfig.fromProperties(lockedProps);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(() -> SingleQrPairingIntake.acceptLivePayload(unrelated, lockedCfg));
    }

    @Test
    public void confirmationSummaryDisplaysWssNextSpkiAndExistingHostOverwriteWarnings() {
        String spki1 = "11".repeat(32);
        String spki2 = "22".repeat(32);
        String spki3 = "33".repeat(32);
        String attackerSpki = "ee".repeat(32);

        java.util.Map<String, String> backingMap = new java.util.HashMap<>();
        ServerProfileStore store =
                new ServerProfileStore(
                        new ServerProfileStore.KeyValueBacking() {
                            @Override
                            public String getString(String key) {
                                return backingMap.get(key);
                            }

                            @Override
                            public boolean putString(String key, String value) {
                                backingMap.put(key, value);
                                return true;
                            }
                        },
                        null);

        String brandNewConnect =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + spki1
                        + "&next_spki="
                        + spki2
                        + "&name=Mac+Box&os=macos&wss=wss%3A%2F%2Fmac.example.invalid%2Fws";

        // Brand-new host: displays WSS & Next SPKI without overwrite warning and does not mutate store
        String freshSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(brandNewConnect, store);
        Assertions.assertThat(freshSummary)
                .contains("Mac Box")
                .contains("192.168.10.20:9443")
                .contains("WSS: wss://mac.example.invalid/ws")
                .contains("SPKI: " + spki1.substring(0, 8))
                .contains("Next SPKI: " + spki2.substring(0, 8))
                .doesNotContain("Warning:");
        Assertions.assertThat(store.listProfiles()).isEmpty();

        // Seed the host in store
        store.upsertFromConnectUri(brandNewConnect);

        // Existing-host metadata/wss/next_spki overwrite via trailing-dot alias warns explicitly
        String overwriteUri =
                "chaosterm://connect?host=192.168.10.20.&port=9443&spki="
                        + spki1
                        + "&next_spki="
                        + spki3
                        + "&name=Mac+Box&os=macos&wss=wss%3A%2F%2Fnew.example.invalid%2Fws";
        String overwriteSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(overwriteUri, store);
        Assertions.assertThat(overwriteSummary)
                .contains("WSS: wss://new.example.invalid/ws")
                .contains("Next SPKI: " + spki3.substring(0, 8))
                .contains("Warning: Overwrites existing host \"Mac Box\"")
                .contains("next_spki")
                .contains("wss endpoint");

        // Omitting next_spki on a host that already has next_spki warns explicitly that next_spki is cleared
        String clearNextUri =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + spki1
                        + "&name=Mac+Box&os=macos";
        String clearNextSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(clearNextUri, store);
        Assertions.assertThat(clearNextSummary)
                .contains("Next SPKI: (clears existing " + spki2.substring(0, 8))
                .contains("Warning: Overwrites existing host \"Mac Box\"")
                .contains("clears next_spki");
        Assertions.assertThat(
                        SingleQrPairingIntake.isBlockedByExistingHostPin(clearNextUri, store))
                .isFalse();

        // Matching an existing profile by SPKI with a new host address warns about host address change
        String relocateHostUri =
                "chaosterm://connect?host=10.0.0.99&port=9443&spki="
                        + spki1
                        + "&next_spki="
                        + spki2
                        + "&name=Mac+Box&os=macos";
        String relocateSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(relocateHostUri, store);
        Assertions.assertThat(relocateSummary)
                .contains("Warning: Overwrites existing host \"Mac Box\"")
                .contains("changes host address");

        // Primary SPKI rotation (pre-pinned next_spki promoted to primary) warns explicitly
        String rotatePairUri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                spki2, spki3, "", "chaosterm", "192.168.10.20", 9443));
        String rotateSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(rotatePairUri, store);
        Assertions.assertThat(rotateSummary)
                .contains("Next SPKI: " + spki3.substring(0, 8))
                .contains("Warning: Overwrites existing host \"Mac Box\"")
                .contains("rotates primary SPKI pin");

        // Untrusted SPKI conflict warns that overwrite will be rejected and flags isBlockedByExistingHostPin
        String spoofUri =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki=" + attackerSpki;
        String spoofSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(spoofUri, store);
        Assertions.assertThat(spoofSummary)
                .contains("Warning: Existing host \"Mac Box\"")
                .contains("different sealed SPKI pin");
        Assertions.assertThat(SingleQrPairingIntake.isBlockedByExistingHostPin(spoofUri, store))
                .isTrue();

        // Hostless pair/v1 without store warns that it targets an existing host
        String hostlessPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(spki2, spki3, "", "chaosterm"));
        String hostlessSummary =
                SingleQrPairingIntake.describePendingUriForConfirmation(hostlessPair);
        Assertions.assertThat(hostlessSummary)
                .contains("(existing host)")
                .contains("Next SPKI: " + spki3.substring(0, 8))
                .contains("Warning:");
    }
}
