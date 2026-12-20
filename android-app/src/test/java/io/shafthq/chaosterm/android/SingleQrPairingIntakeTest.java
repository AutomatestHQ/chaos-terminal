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
}
