package io.shafthq.chaosterm.server.fleet;

import io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame.LinkTransport;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Locale;
import org.testng.Assert;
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
        Assert.assertTrue(wire.length <= FleetMeshPeerHandoffFrame.MAX_WIRE_BYTES);
        ByteBuffer hdr = ByteBuffer.wrap(wire).order(ByteOrder.BIG_ENDIAN);
        Assert.assertEquals(hdr.getInt(), FleetMeshPeerHandoffFrame.MAGIC);
        Assert.assertEquals(hdr.get(), FleetMeshPeerHandoffFrame.VERSION);
        Assert.assertEquals(Byte.toUnsignedInt(hdr.get()), LinkTransport.LAN_MTLS_DIRECT.code());
        Assert.assertEquals(Short.toUnsignedInt(hdr.getShort()), 60);
        Assert.assertEquals(hdr.getLong(), 42L);
        FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(wire);
        Assert.assertEquals(decoded.deviceId(), SYNTH_DEV_ID);
        Assert.assertEquals(decoded.nickname(), "node-a");
        Assert.assertEquals(decoded.leafSpkiSha256(), SYNTH_SPKI);
        Assert.assertEquals(decoded.transport(), LinkTransport.LAN_MTLS_DIRECT);
        Assert.assertEquals(decoded.streamFps(), 60);
        Assert.assertEquals(decoded.generationEpoch(), 42L);
        Assert.assertTrue(decoded.transport().isActiveBright());
        Assert.assertTrue(LinkTransport.E2EE_BLIND_RELAY.isActiveBright());
        Assert.assertFalse(LinkTransport.IDLE_LINK_REST.isActiveBright());
        Assert.assertFalse(LinkTransport.OFFLINE_DOCTOR.isActiveBright());
    }

    @Test
    public void blocksHandsetModelNicknameSpkiMismatchControlsAndBounds() {
        IllegalArgumentException modelNick = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "p99", SYNTH_SPKI, LinkTransport.E2EE_BLIND_RELAY, 30, 1L));
        Assert.assertTrue(modelNick.getMessage().contains("nickname"));

        IllegalArgumentException mismatch = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        "dev-linux-000000000000", "node-a", SYNTH_SPKI, LinkTransport.IDLE_LINK_REST, 0, 1L));
        Assert.assertTrue(mismatch.getMessage().contains("SPKI prefix"));

        IllegalArgumentException nulNick = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a\0", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L));
        Assert.assertTrue(nulNick.getMessage().contains("nickname"));

        IllegalArgumentException upperNick = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "NodeA", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L));
        Assert.assertTrue(upperNick.getMessage().contains("nickname"));

        IllegalArgumentException shortNick = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L));
        Assert.assertTrue(shortNick.getMessage().contains("nickname"));

        IllegalArgumentException nlDev = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID + "\n", "node-a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L));
        Assert.assertTrue(nlDev.getMessage().contains("deviceId"));

        IllegalArgumentException longDev = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        "dev-" + "a".repeat(48) + "-" + SYNTH_SPKI.substring(0, 12),
                        "node-a", SYNTH_SPKI, LinkTransport.LAN_MTLS_DIRECT, 30, 1L));
        Assert.assertTrue(longDev.getMessage().contains("deviceId"));

        IllegalArgumentException badSpki = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", "zz" + SYNTH_SPKI.substring(2), LinkTransport.OFFLINE_DOCTOR, 0, 1L));
        Assert.assertTrue(badSpki.getMessage().contains("SPKI"));

        IllegalArgumentException negFps = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, -1, 1L));
        Assert.assertTrue(negFps.getMessage().contains("streamFps"));

        IllegalArgumentException badFps = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 121, 1L));
        Assert.assertTrue(badFps.getMessage().contains("streamFps"));

        IllegalArgumentException badEpoch = Assert.expectThrows(IllegalArgumentException.class,
                () -> new FleetMeshPeerHandoffFrame(
                        SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 0, 0L));
        Assert.assertTrue(badEpoch.getMessage().contains("generationEpoch"));
    }

    @Test
    public void decodeRejectsCorruptMagicVersionTransportLengthTrailingAndNonAscii() {
        byte[] valid = new FleetMeshPeerHandoffFrame(
                SYNTH_DEV_ID, "node-a", SYNTH_SPKI, LinkTransport.E2EE_BLIND_RELAY, 30, 7L).encode();

        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(null)).getMessage().contains("length"));
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(new byte[10])).getMessage().contains("length"));
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(new byte[105])).getMessage().contains("length"));
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(new byte[4097])).getMessage().contains("length"));

        byte[] badMagic = valid.clone();
        badMagic[0] ^= 0x01;
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(badMagic)).getMessage().contains("magic"));

        byte[] badVersion = valid.clone();
        badVersion[4] = 2;
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(badVersion)).getMessage().contains("version"));

        byte[] badTransport = valid.clone();
        badTransport[5] = (byte) 0xFF;
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(badTransport)).getMessage().contains("LinkTransport"));

        byte[] badFps = valid.clone();
        ByteBuffer.wrap(badFps).order(ByteOrder.BIG_ENDIAN).putShort(6, (short) 0x8000);
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(badFps)).getMessage().contains("streamFps"));

        byte[] zeroEpoch = valid.clone();
        ByteBuffer.wrap(zeroEpoch).order(ByteOrder.BIG_ENDIAN).putLong(8, 0L);
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(zeroEpoch)).getMessage().contains("generationEpoch"));

        byte[] badEpoch = valid.clone();
        ByteBuffer.wrap(badEpoch).order(ByteOrder.BIG_ENDIAN).putLong(8, -1L);
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(badEpoch)).getMessage().contains("generationEpoch"));

        byte[] zeroLenId = valid.clone();
        ByteBuffer.wrap(zeroLenId).order(ByteOrder.BIG_ENDIAN).putShort(16, (short) 0);
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(zeroLenId)).getMessage().contains("bounded string length"));

        byte[] upperSpki = valid.clone();
        int spkiStart = upperSpki.length - 64;
        upperSpki[spkiStart + 10] = 'A';
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(upperSpki)).getMessage().contains("Non-canonical"));

        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(trailing)).getMessage().contains("Trailing"));

        byte[] nonAscii = valid.clone();
        nonAscii[18] = (byte) 0xFF;
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(nonAscii)).getMessage().contains("ASCII"));

        byte[] delByte = valid.clone();
        delByte[18] = (byte) 0x7F;
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> FleetMeshPeerHandoffFrame.decode(delByte)).getMessage().contains("ASCII"));
    }

    @Test
    public void maxLengthDeviceIdRoundTripsAndFrozenCaliberInvariantsHold() {
        String maxDevId = "dev-" + "a".repeat(47) + "-" + SYNTH_SPKI.substring(0, 12);
        Assert.assertEquals(maxDevId.length(), 64);
        String maxNick = "r" + "b".repeat(31);
        Assert.assertEquals(maxNick.length(), 32);

        byte[] wire = new FleetMeshPeerHandoffFrame(
                maxDevId, maxNick, SYNTH_SPKI, LinkTransport.IDLE_LINK_REST, 120, Long.MAX_VALUE).encode();
        Assert.assertTrue(wire.length <= FleetMeshPeerHandoffFrame.MAX_WIRE_BYTES);
        FleetMeshPeerHandoffFrame decoded = FleetMeshPeerHandoffFrame.decode(wire);
        Assert.assertEquals(decoded.deviceId(), maxDevId);
        Assert.assertEquals(decoded.nickname(), maxNick);
        Assert.assertEquals(decoded.generationEpoch(), Long.MAX_VALUE);

        String minDevId = "dev-a-" + SYNTH_SPKI.substring(0, 12);
        byte[] minWire = new FleetMeshPeerHandoffFrame(
                minDevId, "aa", SYNTH_SPKI, LinkTransport.OFFLINE_DOCTOR, 0, 1L).encode();
        Assert.assertEquals(minWire.length, 106);
        Assert.assertEquals(FleetMeshPeerHandoffFrame.decode(minWire).nickname(), "aa");

        Assert.assertEquals(FleetMeshPeerHandoffFrame.FROZEN_VERSION_NAME, "4.3.5");
        Assert.assertEquals(FleetMeshPeerHandoffFrame.FROZEN_VERSION_CODE, 31);
        String bannedSapphire = "#0055" + "96";
        for (LinkTransport tr : LinkTransport.values()) {
            Assert.assertNotEquals(tr.caliberHex().toUpperCase(Locale.ROOT), bannedSapphire);
            Assert.assertEquals(LinkTransport.fromCode(tr.code()), tr);
        }
        Assert.assertTrue(Assert.expectThrows(IllegalArgumentException.class,
                () -> LinkTransport.fromCode(99)).getMessage().contains("LinkTransport"));
    }
}
