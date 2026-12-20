package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class SingleQrPairingIntakeTest {

    @Test
    public void intakeAcceptsDualPinUpgradeWithoutRelogin() {
        String current = AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX;
        String next = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String uri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(next, current, "", "chaosterm"));
        Assert.assertTrue(SingleQrPairingIntake.preservesExistingPin(uri, current));
        SingleQrPairingCodec.Payload payload = SingleQrPairingIntake.parse(uri);
        Assert.assertEquals(payload.serverSpkiSha256Hex(), next);
        Assert.assertEquals(payload.nextServerSpkiSha256Hex(), current);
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
        Assert.assertFalse(
                SingleQrPairingIntake.preservesExistingPin(
                        uri, AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.parse(uri + "&password=nope"));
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
        Assert.assertTrue(SingleQrPairingIntake.preservesExistingPin(uri, current));
        Assert.assertEquals(payload.serverSpkiSha256Hex(), next);
        Assert.assertEquals(payload.host(), "10.0.0.8");
        Assert.assertEquals(payload.port(), 9443);

        String unrelated =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                                "",
                                "",
                                "chaosterm"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.acceptLivePayload(unrelated, current));
        SingleQrPairingCodec.Payload firstUse =
                SingleQrPairingIntake.acceptLivePayload(
                        unrelated, AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX);
        Assert.assertEquals(
                firstUse.serverSpkiSha256Hex(),
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    }
}
