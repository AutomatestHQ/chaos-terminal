package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

public final class SingleQrPairingCodecTest {

    private static final String SERVER =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String NEXT =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String CLIENT =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    @Test
    public void roundTripDualPinAndUpgradeContinuity() {
        SingleQrPairingCodec.Payload payload =
                new SingleQrPairingCodec.Payload(SERVER, NEXT, CLIENT, "chaosterm,chaoscontrol");
        String uri = SingleQrPairingCodec.encode(payload);
        SingleQrPairingCodec.Payload decoded = SingleQrPairingCodec.decode(uri);
        Assert.assertEquals(decoded.serverSpkiSha256Hex(), SERVER);
        Assert.assertEquals(decoded.nextServerSpkiSha256Hex(), NEXT);
        Assert.assertEquals(decoded.clientSpkiSha256Hex(), CLIENT);
        Assert.assertEquals(decoded.slots(), "chaosterm,chaoscontrol");
        Assert.assertTrue(SingleQrPairingCodec.acceptsPinnedServerSpki(decoded, SERVER));
        Assert.assertTrue(SingleQrPairingCodec.acceptsPinnedServerSpki(decoded, NEXT));
        Assert.assertFalse(
                SingleQrPairingCodec.acceptsPinnedServerSpki(
                        decoded, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"));
    }

    @Test
    public void rejectsNonTls13SecretsAndMalformedPins() {
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingCodec.decode("https://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.2&serverSpki=" + SERVER));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER + "&token=abc"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingCodec.decode("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=zz"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki="
                                        + SERVER
                                        + "&serverSpki="
                                        + NEXT));
    }
}
