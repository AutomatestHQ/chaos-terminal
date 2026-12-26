package io.shafthq.chaosterm.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class Spatial3dInvariantPreviewFrameTest {

    @Test
    public void verifyRoundTripWireCodecAnd4KibCeiling() {
        short[] cubeSilhouette = {
                200, 200, 800, 200,
                800, 200, 800, 800,
                800, 800, 200, 800,
                200, 800, 200, 200
        };
        Spatial3dInvariantPreviewFrame frame = new Spatial3dInvariantPreviewFrame(
                "turntable_prop_01",
                true,
                0,
                false,
                "Apache-2.0",
                cubeSilhouette);
        byte[] wire = frame.encodeWireFrame();
        Assert.assertTrue(wire.length <= Spatial3dInvariantPreviewFrame.MAX_FRAME_BYTES);

        Spatial3dInvariantPreviewFrame decoded = Spatial3dInvariantPreviewFrame.decodeWireFrame(wire);
        Assert.assertEquals(decoded.sceneId(), "turntable_prop_01");
        Assert.assertTrue(decoded.watertight());
        Assert.assertEquals(decoded.nonManifoldEdges(), 0);
        Assert.assertFalse(decoded.approximateTaint());
        Assert.assertEquals(decoded.spdxId(), "Apache-2.0");
        Assert.assertEquals(decoded.badgeStatusColorKey(), "OK_EMERALD");
    }

    @Test
    public void verifyPortrait52ColHudAndStatusColors() {
        short[] diag = {100, 100, 900, 900};
        Spatial3dInvariantPreviewFrame tainted = new Spatial3dInvariantPreviewFrame(
                "draft_mesh", true, 0, true, "MIT", diag);
        Assert.assertEquals(tainted.badgeStatusColorKey(), "WARN_AMBER");

        Spatial3dInvariantPreviewFrame gplFail = new Spatial3dInvariantPreviewFrame(
                "blocked_mesh", true, 0, false, "GPL-3.0-or-later", diag);
        Assert.assertEquals(gplFail.badgeStatusColorKey(), "ERROR_GARNET");

        Spatial3dInvariantPreviewFrame nonManifold = new Spatial3dInvariantPreviewFrame(
                "open_mesh", true, 2, false, "MIT", diag);
        Assert.assertEquals(nonManifold.badgeStatusColorKey(), "ERROR_GARNET");

        List<String> lines = tainted.renderPortraitHudLines(52, 8);
        Assert.assertEquals(lines.size(), 10);
        for (String line : lines) {
            Assert.assertTrue(line.codePointCount(0, line.length()) <= 52, "Line exceeded 52 cols: " + line.length());
        }
    }

    @Test
    public void rejectRawMeshLeakInvalidFlagsAndMalformedUtf8() {
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new Spatial3dInvariantPreviewFrame("gltf_raw_dump", true, 0, false, "MIT", new short[]{0, 0, 10, 10}));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new Spatial3dInvariantPreviewFrame("\u001bmesh\u0000", true, 0, false, "MIT", new short[0]));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new Spatial3dInvariantPreviewFrame("ok_mesh", true, 0, false, "G\u200bPL-3.0", new short[0]));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new Spatial3dInvariantPreviewFrame("bad\uD800id", true, 0, false, "MIT", new short[0]));
        // 33 ASCII + 8 4-byte emoji = 65 UTF-8 bytes > 64 max even though length is 49 chars
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new Spatial3dInvariantPreviewFrame("a".repeat(33) + "\uD83D\uDE80".repeat(8), true, 0, false, "MIT", new short[0]));

        Spatial3dInvariantPreviewFrame valid = new Spatial3dInvariantPreviewFrame(
                "ok_id", true, 0, false, "MIT", new short[0]);
        byte[] wire = valid.encodeWireFrame();
        wire[5] = (byte) 0x04; // reserved flag bit
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> Spatial3dInvariantPreviewFrame.decodeWireFrame(wire));

        ByteBuffer badUtf8 = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
        badUtf8.putInt(Spatial3dInvariantPreviewFrame.MAGIC);
        badUtf8.put(Spatial3dInvariantPreviewFrame.PROTOCOL_VERSION);
        badUtf8.put((byte) 0x01);
        badUtf8.putInt(0);
        badUtf8.putShort((short) 2);
        badUtf8.put((byte) 0xC3).put((byte) 0x28); // invalid UTF-8 sequence
        badUtf8.putShort((short) 3);
        badUtf8.put(new byte[]{'M', 'I', 'T'});
        badUtf8.putShort((short) 0);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> Spatial3dInvariantPreviewFrame.decodeWireFrame(badUtf8.array()));
    }
}
