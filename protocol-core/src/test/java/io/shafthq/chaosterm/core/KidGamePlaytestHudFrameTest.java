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
}
