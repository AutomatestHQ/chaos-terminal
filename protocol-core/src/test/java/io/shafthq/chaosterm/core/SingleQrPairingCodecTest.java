package io.shafthq.chaosterm.core;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(decoded.serverSpkiSha256Hex()).isEqualTo(SERVER);
        Assertions.assertThat(decoded.nextServerSpkiSha256Hex()).isEqualTo(NEXT);
        Assertions.assertThat(decoded.clientSpkiSha256Hex()).isEqualTo(CLIENT);
        Assertions.assertThat(decoded.slots()).isEqualTo("chaosterm,chaoscontrol");
        Assertions.assertThat(decoded.host()).isEqualTo("");
        Assertions.assertThat(decoded.port()).isEqualTo(0);
        Assertions.assertThat(SingleQrPairingCodec.acceptsPinnedServerSpki(decoded, SERVER)).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.acceptsPinnedServerSpki(decoded, NEXT)).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.acceptsPinnedServerSpki(
                        decoded, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")).isFalse();
    }

    @Test
    public void rejectsNonTls13SecretsAndMalformedPins() {
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingCodec.decode("https://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.2&serverSpki=" + SERVER));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER + "&token=abc"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingCodec.decode("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=zz"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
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
        Assertions.assertThat(uri.contains("&host=127.0.0.1")).as("%s", uri).isTrue();
        Assertions.assertThat(uri.contains("&port=9443")).as("%s", uri).isTrue();
        SingleQrPairingCodec.Payload decoded = SingleQrPairingCodec.decode(uri);
        Assertions.assertThat(decoded.host()).isEqualTo("127.0.0.1");
        Assertions.assertThat(decoded.port()).isEqualTo(9443);
        Assertions.assertThat(decoded.nextServerSpkiSha256Hex()).isEqualTo(NEXT);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=" + SERVER + "&port=0"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.decode(
                                "chaosterm://pair/v1?tls=TLSv1.3&serverSpki="
                                        + SERVER
                                        + "&host=bad/host"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "0.0.0.0", 9443)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "0:0:0:0:0:0:0:0", 9443)));
        Assertions.assertThat(SingleQrPairingCodec.isLoopbackHost("127.0.0.1")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isLoopbackHost("192.168.100.25")).isFalse();
        Assertions.assertThat(SingleQrPairingCodec.isWildcardHost("0000:0000:0000:0000:0000:0000:0000:0000")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isWildcardHost("::ffff:0.0.0.0")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isWildcardHost("::ffff:0:0")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isLoopbackHost("0:0:0:0:0:0:0:1")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isLoopbackHost("::ffff:127.0.0.1")).isTrue();
        Assertions.assertThat(SingleQrPairingCodec.isLoopbackHost("localhost.")).isTrue();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() ->
                        SingleQrPairingCodec.encode(
                                new SingleQrPairingCodec.Payload(
                                        SERVER, NEXT, CLIENT, "chaosterm", "::ffff:0.0.0.0", 9443)));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void sharedCrossLanguageGoldenVectorsMatchCanonicalV1Contract() throws Exception {
        String rawJson;
        try (InputStream in = SingleQrPairingCodecTest.class.getResourceAsStream(
                "/fixtures/single-qr-pairing-v1-vectors.json")) {
            if (in != null) {
                rawJson = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            } else {
                Path fallback = Path.of("src/test/resources/fixtures/single-qr-pairing-v1-vectors.json");
                if (!Files.isRegularFile(fallback)) {
                    fallback = Path.of("protocol-core/src/test/resources/fixtures/single-qr-pairing-v1-vectors.json");
                }
                rawJson = Files.readString(fallback, StandardCharsets.UTF_8);
            }
        }
        Map<String, Object> root = StrictJson.parseObject(rawJson);
        List<Object> valid = (List<Object>) root.get("valid");
        List<Object> invalid = (List<Object>) root.get("invalid");
        Assertions.assertThat(valid).isNotEmpty();
        Assertions.assertThat(invalid).isNotEmpty();

        for (Object item : valid) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String id = String.valueOf(vec.get("id"));
            String uri = String.valueOf(vec.get("uri"));
            SingleQrPairingCodec.Payload decoded = SingleQrPairingCodec.decode(uri);
            Assertions.assertThat(decoded.serverSpkiSha256Hex()).as(id).isEqualTo(vec.get("serverSpki"));
            Assertions.assertThat(decoded.nextServerSpkiSha256Hex()).as(id).isEqualTo(vec.get("nextServerSpki"));
            Assertions.assertThat(decoded.clientSpkiSha256Hex()).as(id).isEqualTo(vec.get("clientSpki"));
            Assertions.assertThat(decoded.slots()).as(id).isEqualTo(vec.get("slots"));
            Assertions.assertThat(decoded.host()).as(id).isEqualTo(vec.get("host"));
            Assertions.assertThat(decoded.port()).as(id).isEqualTo(((Number) vec.get("port")).intValue());
            Assertions.assertThat(decoded.relay()).as(id).isEqualTo(vec.get("relay"));

            // Round-trip re-encode -> decode must preserve every field losslessly.
            SingleQrPairingCodec.Payload roundTripped = SingleQrPairingCodec.decode(SingleQrPairingCodec.encode(decoded));
            Assertions.assertThat(roundTripped).as("round-trip " + id).isEqualTo(decoded);
        }

        for (Object item : invalid) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String id = String.valueOf(vec.get("id"));
            String uri = String.valueOf(vec.get("uri"));
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                    .as("invalid vector must fail closed: " + id)
                    .isThrownBy(() -> SingleQrPairingCodec.decode(uri));
        }
    }
}
