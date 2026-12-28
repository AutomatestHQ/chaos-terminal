package io.shafthq.chaosterm.server.fleet;

import io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame.LinkTransport;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/** TestNG verification suite for {@link FleetMeshPeerHandoffFrame} ([CC-MESH-CT-E6]). */
public final class FleetMeshPeerHandoffFrameTest {

    private static final String SYNTH_SPKI = "0123456789abcdef".repeat(4);
    private static final String SYNTH_DEV_ID = "dev-linux-" + SYNTH_SPKI.substring(0, 12);

    @Test
    public void roundTripPreservesFleetPeerMetadataUnder4Kib() {
        FleetMeshPeerHandoffFrame frame = new FleetMeshPeerHandoffFrame(
                SYNTH_DEV_ID,
                "node-a",
                SYNTH_SPKI.toUpperCase(Locale.ROOT),
                LinkTransport.LAN_MTLS_DIRECT,
                60,
                42L);
        byte[] wire = frame.encode();
        Assertions.assertThat(wire.length <= FleetMeshPeerHandoffFrame.MAX_WIRE_BYTES).isTrue();
        ByteBuffer hdr = ByteBuffer.wrap(wire).order(ByteOrder.BIG_ENDIAN);
        Assertions.assertThat(hdr.getInt()).isEqualTo(FleetMeshPeerHandoffFrame.MAGIC);
        Assertions.assertThat(hdr.get()).isEqualTo(FleetMeshPeerHandoffFrame.VERSION);
        Assertions.assertThat(Byte.toUnsignedInt(hdr.get())).isEqualTo(LinkTransport.LAN_MTLS_DIRECT.code());
        Assertions.assertThat(Short.toUnsignedInt(hdr.getShort())).isEqualTo(60);
        Assertions.assertThat(hdr.getLong()).isEqualTo(42L);
        FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(wire);
        Assertions.assertThat(decoded.deviceId()).isEqualTo(SYNTH_DEV_ID);
        Assertions.assertThat(decoded.nickname()).isEqualTo("node-a");
        Assertions.assertThat(decoded.leafSpkiSha256()).isEqualTo(SYNTH_SPKI);
        Assertions.assertThat(decoded.transport()).isEqualTo(LinkTransport.LAN_MTLS_DIRECT);
        Assertions.assertThat(decoded.streamFps()).isEqualTo(60);
        Assertions.assertThat(decoded.generationEpoch()).isEqualTo(42L);
        Assertions.assertThat(decoded.transport().isActiveBright()).isTrue();
        Assertions.assertThat(LinkTransport.E2EE_BLIND_RELAY.isActiveBright()).isTrue();
        Assertions.assertThat(LinkTransport.IDLE_LINK_REST.isActiveBright()).isFalse();
        Assertions.assertThat(LinkTransport.OFFLINE_DOCTOR.isActiveBright()).isFalse();
    }

    @Test
    public void blocksHandsetModelNicknameSpkiMismatchControlsAndBounds() {
        IllegalArgumentException modelNick = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "p99", SYNTH_SPKI, LinkTransport.E2EE_BLIND_RELAY, 30, 1L)).actual();
        Assertions.assertThat(modelNick.getMessage().contains("nickname")).isTrue();

        IllegalArgumentException mismatch = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        "dev-linux-000000000000", "node-a", SYNTH_SPKI, LinkTransport.IDLE_LINK_REST, 0, 1L)).actual();
        Assertions.assertThat(mismatch.getMessage().contains("SPKI prefix")).isTrue();

        IllegalArgumentException nulNick = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a\0", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L)).actual();
        Assertions.assertThat(nulNick.getMessage().contains("nickname")).isTrue();

        IllegalArgumentException upperNick = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "NodeA", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L)).actual();
        Assertions.assertThat(upperNick.getMessage().contains("nickname")).isTrue();

        IllegalArgumentException shortNick = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L)).actual();
        Assertions.assertThat(shortNick.getMessage().contains("nickname")).isTrue();

        IllegalArgumentException nlDev = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID + "\n", "node-a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L)).actual();
        Assertions.assertThat(nlDev.getMessage().contains("deviceId")).isTrue();

        IllegalArgumentException longDev = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        "dev-" + "a".repeat(48) + "-" + SYNTH_SPKI.substring(0, 12),
                        "node-a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L)).actual();
        Assertions.assertThat(longDev.getMessage().contains("deviceId")).isTrue();

        IllegalArgumentException badSpki = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", "zz" + SYNTH_SPKI.substring(2), LinkTransport.OFFLINE_DOCTOR, 0, 1L)).actual();
        Assertions.assertThat(badSpki.getMessage().contains("SPKI")).isTrue();

        IllegalArgumentException negFps = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, -1, 1L)).actual();
        Assertions.assertThat(negFps.getMessage().contains("streamFps")).isTrue();

        IllegalArgumentException badFps = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 121, 1L)).actual();
        Assertions.assertThat(badFps.getMessage().contains("streamFps")).isTrue();

        IllegalArgumentException badEpoch = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 0, 0L)).actual();
        Assertions.assertThat(badEpoch.getMessage().contains("generationEpoch")).isTrue();
    }

    @Test
    public void decodeRejectsCorruptMagicVersionTransportLengthTrailingAndNonAscii() {
        byte[] valid = new FleetMeshPeerHandoffFrame(
                SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.E2EE_BLIND_RELAY, 30, 7L).encode();

        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(null)).actual().getMessage().contains("length")).isTrue();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(new byte[10])).actual().getMessage().contains("length")).isTrue();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(new byte[105])).actual().getMessage().contains("length")).isTrue();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(new byte[4097])).actual().getMessage().contains("length")).isTrue();

        byte[] badMagic = valid.clone();
        badMagic[0] ^= 0x01;
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(badMagic)).actual().getMessage().contains("magic")).isTrue();

        byte[] badVersion = valid.clone();
        badVersion[4] = 2;
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(badVersion)).actual().getMessage().contains("version")).isTrue();

        byte[] badTransport = valid.clone();
        badTransport[5] = (byte) 0xFF;
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(badTransport)).actual().getMessage().contains("LinkTransport")).isTrue();

        byte[] badFps = valid.clone();
        ByteBuffer.wrap(badFps).order(ByteOrder.BIG_ENDIAN).putShort(6, (short) 0x8000);
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(badFps)).actual().getMessage().contains("streamFps")).isTrue();

        byte[] zeroEpoch = valid.clone();
        ByteBuffer.wrap(zeroEpoch).order(ByteOrder.BIG_ENDIAN).putLong(8, 0L);
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(zeroEpoch)).actual().getMessage().contains("generationEpoch")).isTrue();

        byte[] badEpoch = valid.clone();
        ByteBuffer.wrap(badEpoch).order(ByteOrder.BIG_ENDIAN).putLong(8, -1L);
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(badEpoch)).actual().getMessage().contains("generationEpoch")).isTrue();

        byte[] zeroLenId = valid.clone();
        ByteBuffer.wrap(zeroLenId).order(ByteOrder.BIG_ENDIAN).putShort(16, (short) 0);
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(zeroLenId)).actual().getMessage().contains("bounded string length")).isTrue();

        byte[] upperSpki = valid.clone();
        int spkiStart = upperSpki.length - 64;
        upperSpki[spkiStart + 10] = 'A';
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(upperSpki)).actual().getMessage().contains("Non-canonical")).isTrue();

        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(trailing)).actual().getMessage().contains("Trailing")).isTrue();

        byte[] nonAscii = valid.clone();
        nonAscii[18] = (byte) 0xFF;
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(nonAscii)).actual().getMessage().contains("ASCII")).isTrue();

        byte[] delByte = valid.clone();
        delByte[18] = (byte) 0x7F;
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> FleetMeshPeerHandoffFrame.decode(delByte)).actual().getMessage().contains("ASCII")).isTrue();
    }

    @Test
    public void maxLengthDeviceIdRoundTripsAndFrozenCaliberInvariantsHold() {
        String maxDevId = "dev-" + "a".repeat(47) + "-" + SYNTH_SPKI.substring(0, 12);
        Assertions.assertThat(maxDevId.length()).isEqualTo(64);
        String maxNick = "r" + "b".repeat(31);
        Assertions.assertThat(maxNick.length()).isEqualTo(32);

        byte[] wire = new FleetMeshPeerHandoffFrame(
                maxDevId, maxNick, SYNTH_SPKI, LinkTransport.IDLE_LINK_REST, 120, Long.MAX_VALUE).encode();
        Assertions.assertThat(wire.length <= FleetMeshPeerHandoffFrame.MAX_WIRE_BYTES).isTrue();
        FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(wire);
        Assertions.assertThat(decoded.deviceId()).isEqualTo(maxDevId);
        Assertions.assertThat(decoded.nickname()).isEqualTo(maxNick);
        Assertions.assertThat(decoded.generationEpoch()).isEqualTo(Long.MAX_VALUE);

        String minDevId = "dev-a-" + SYNTH_SPKI.substring(0, 12);
        byte[] minWire = new FleetMeshPeerHandoffFrame(
                minDevId, "aa", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 0, 1L).encode();
        Assertions.assertThat(minWire.length).isEqualTo(106);
        Assertions.assertThat(FleetMeshPeerHandoffFrame.decode(minWire).nickname()).isEqualTo("aa");

        Assertions.assertThat(FleetMeshPeerHandoffFrame.FROZEN_VERSION_NAME).isEqualTo("4.3.5");
        Assertions.assertThat(FleetMeshPeerHandoffFrame.FROZEN_VERSION_CODE).isEqualTo(31);
        String bannedSapphire = "#0055" + "96";
        for (LinkTransport tr : LinkTransport.values()) {
            Assertions.assertThat(tr.caliberHex().toUpperCase(Locale.ROOT)).isNotEqualTo(bannedSapphire);
            Assertions.assertThat(LinkTransport.fromCode(tr.code())).isEqualTo(tr);
        }
        Assertions.assertThat(Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> LinkTransport.fromCode(99)).actual().getMessage().contains("LinkTransport")).isTrue();
    }
}
