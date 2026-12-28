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
    }
}
