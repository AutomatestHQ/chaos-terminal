package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

import java.nio.ByteBuffer;

public class KidGamePlaytestHudFrameTest {

    @Test
    public void roundTripsValidFrame() {
        KidGamePlaytestHudFrame frame = new KidGamePlaytestHudFrame(
                "kgs-math-island-01", 6, 8, 12, true, true, 60, 240, 18, 905
        );
        byte[] encoded = frame.encode();
        Assert.assertTrue(encoded.length <= KidGamePlaytestHudFrame.MAX_FRAME_BYTES);
        KidGamePlaytestHudFrame decoded = KidGamePlaytestHudFrame.decode(encoded);
        Assert.assertEquals(decoded, frame);
        Assert.assertTrue(decoded.levelSolvable());
        Assert.assertTrue(decoded.psePass());
    }

    // assert-justified: TestNG expectedExceptions asserts IllegalArgumentException is thrown
    @Test(expectedExceptions = IllegalArgumentException.class)
    public void rejectsBadMagic() {
        KidGamePlaytestHudFrame frame = new KidGamePlaytestHudFrame(
                "kgs-level-02", 7, 9, 4, true, false, 30, 100, 8, 600
        );
        byte[] raw = frame.encode();
        ByteBuffer.wrap(raw).putInt(0, 0xDEADBEEF);
        KidGamePlaytestHudFrame.decode(raw);
    }

    // assert-justified: TestNG expectedExceptions asserts IllegalArgumentException is thrown
    @Test(expectedExceptions = IllegalArgumentException.class)
    public void rejectsUnsupportedVersion() {
        KidGamePlaytestHudFrame frame = new KidGamePlaytestHudFrame(
                "kgs-level-03", 5, 7, 1, false, true, 45, 50, 4, 300
        );
        byte[] raw = frame.encode();
        raw[4] = 9;
        KidGamePlaytestHudFrame.decode(raw);
    }

    // assert-justified: TestNG expectedExceptions asserts IllegalArgumentException is thrown
    @Test(expectedExceptions = IllegalArgumentException.class)
    public void rejectsOversizedFrame() {
        byte[] huge = new byte[KidGamePlaytestHudFrame.MAX_FRAME_BYTES + 1];
        KidGamePlaytestHudFrame.decode(huge);
    }

    // assert-justified: TestNG expectedExceptions asserts IllegalArgumentException is thrown
    @Test(expectedExceptions = IllegalArgumentException.class)
    public void rejectsNegativeParticlesOrPiiSlug() {
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new KidGamePlaytestHudFrame("kgs-valid-01", 6, 8, 2, true, true, 60, -1, 4, 120));
        byte[] valid =
                new KidGamePlaytestHudFrame("kgs-valid-01", 6, 8, 2, true, true, 60, 10, 4, 120).encode();
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(java.util.Arrays.copyOf(valid, valid.length - 1)));
        byte[] trailing = java.util.Arrays.copyOf(valid, valid.length + 1);
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(trailing));
        new KidGamePlaytestHudFrame(
                "kid@example.com", 6, 8, 2, true, true, 60, 10, 4, 120
        );
    }

    @Test
    public void formatsSigwinchFreeTwoRowHud() {
        KidGamePlaytestHudFrame frame = new KidGamePlaytestHudFrame(
                "kgs-voxel-09", 9, 12, 7, true, true, 60, 150, 12, 125
        );
        String hud = frame.formatTwoRowHud();
        String[] rows = hud.split("\n");
        Assert.assertEquals(rows.length, 2);
        Assert.assertTrue(rows[0].contains("SOL:OK PSE:OK"));
        Assert.assertTrue(rows[1].contains("LEFT:02:05"));
    }

    @Test
    public void masksUnknownUpperFlagBitsAndValidatesFrameBounds() {
        KidGamePlaytestHudFrame base = new KidGamePlaytestHudFrame(
                "a", 6, 8, 2, true, false, 60, 10, 4, 120
        );
        byte[] raw = base.encode();
        // Minimum valid frame is HEADER_BYTES (7) + 19 = 26 bytes for a 1-byte slug
        Assert.assertEquals(raw.length, 26);
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(new byte[25]));

        // Unknown upper flag bits (0xFC) must be masked off without affecting defined bits
        int flagsOffset = 7 + 1 + 1 + 1 + 1 + 2;
        byte[] withUpperFlags = raw.clone();
        withUpperFlags[flagsOffset] = (byte) (0xFC | KidGamePlaytestHudFrame.FLAG_LEVEL_SOLVABLE);
        KidGamePlaytestHudFrame decoded = KidGamePlaytestHudFrame.decode(withUpperFlags);
        Assert.assertEquals(decoded, base);
        Assert.assertTrue(decoded.levelSolvable());
        Assert.assertFalse(decoded.psePass());

        // Bad payloadLen header mismatch
        byte[] badPayloadLen = raw.clone();
        ByteBuffer.wrap(badPayloadLen).putShort(5, (short) (raw.length - 6));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(badPayloadLen));

        // slugLen == 0
        byte[] zeroSlug = raw.clone();
        zeroSlug[7] = 0;
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(zeroSlug));

        // slugLen == 49 (> 48)
        int longPayload = 1 + 49 + 17;
        byte[] overSlug = new byte[7 + longPayload];
        ByteBuffer.wrap(overSlug)
                .putInt(KidGamePlaytestHudFrame.MAGIC)
                .put(KidGamePlaytestHudFrame.VERSION)
                .putShort((short) longPayload)
                .put((byte) 49);
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(overSlug));

        // Invalid UTF-8 bytes in slug
        byte[] badUtf8 = new KidGamePlaytestHudFrame(
                "ab", 6, 8, 2, true, true, 60, 10, 4, 120).encode();
        badUtf8[8] = (byte) 0xFF;
        badUtf8[9] = (byte) 0xFE;
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> KidGamePlaytestHudFrame.decode(badUtf8));
    }
}
