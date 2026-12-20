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
        Assert.assertEquals(decoded.host(), "");
        Assert.assertEquals(decoded.port(), 0);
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

    @Test
    public void roundTripHostPortAndRejectMalformedEndpoint() {
        SingleQrPairingCodec.Payload payload =
                new SingleQrPairingCodec.Payload(SERVER, NEXT, CLIENT, "chaosterm", "127.0.0.1", 9443);
        String uri = SingleQrPairingCodec.encode(payload);
        Assert.assertTrue(uri.contains("&host=127.0.0.1"), uri);
        Assert.assertTrue(uri.contains("&port=9443"), uri);
        SingleQrPairingCodec.Payload decoded = SingleQrPairingCodec.decode(uri);
        Assert.assertEquals(decoded.host(), "127.0.0.1");
        Assert.assertEquals(decoded.port(), 9443);
        Assert.assertEquals(decoded.nextServerSpkiSha256Hex(), NEXT);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER + "&port=0"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki="
                                        + SERVER
                                        + "&host=bad/host"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "0.0.0.0", 9443)));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "0:0:0:0:0:0:0:0", 9443)));
        Assert.assertTrue(SingleQrPairingCodec.isLoopbackHost("127.0.0.1"));
        Assert.assertFalse(SingleQrPairingCodec.isLoopbackHost("192.168.100.25"));
        Assert.assertTrue(SingleQrPairingCodec.isWildcardHost("0000:0000:0000:0000:0000:0000:0000:0000"));
        Assert.assertTrue(SingleQrPairingCodec.isWildcardHost("::ffff:0.0.0.0"));
        Assert.assertTrue(SingleQrPairingCodec.isWildcardHost("::ffff:0:0"));
        Assert.assertTrue(SingleQrPairingCodec.isLoopbackHost("0:0:0:0:0:0:0:1"));
        Assert.assertTrue(SingleQrPairingCodec.isLoopbackHost("::ffff:127.0.0.1"));
        Assert.assertTrue(SingleQrPairingCodec.isLoopbackHost("localhost."));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "::ffff:0.0.0.0", 9443)));
    }
}
