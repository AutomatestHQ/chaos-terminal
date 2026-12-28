package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

import java.nio.ByteBuffer;

public class KidGamePlaytestHudFrameTest {

    @Test
    public void roundTripsValidFrame() {
        KidGamePlaytestHudFrame frame = new KidGamePlaytestHudFrame(
                "kgs-math-island-01", 6, 8, 12, true, true, 60, 240, 18, 905
        );
        byte[] encoded = frame.encode();
        Assertions.assertThat(encoded.length <= KidGamePlaytestHudFrame.MAX_FRAME_BYTES).isTrue();
        KidGamePlaytestHudFrame decoded = KidGamePlaytestHudFrame.decode(encoded);
        Assertions.assertThat(decoded).isEqualTo(frame);
        Assertions.assertThat(decoded.levelSolvable()).isTrue();
        Assertions.assertThat(decoded.psePass()).isTrue();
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
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new KidGamePlaytestHudFrame("kgs-valid-01", 6, 8, 2, true, true, 60, -1, 4, 120)).actual();
        byte[] valid =
                new KidGamePlaytestHudFrame("kgs-valid-01", 6, 8, 2, true, true, 60, 10, 4, 120).encode();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(java.util.Arrays.copyOf(valid, valid.length - 1))).actual();
        byte[] trailing = java.util.Arrays.copyOf(valid, valid.length + 1);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(trailing)).actual();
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
        Assertions.assertThat(rows.length).isEqualTo(2);
        Assertions.assertThat(rows[0].contains("SOL:OK PSE:OK")).isTrue();
        Assertions.assertThat(rows[1].contains("LEFT:02:05")).isTrue();
    }

    @Test
    public void masksUnknownUpperFlagBitsAndValidatesFrameBounds() {
        KidGamePlaytestHudFrame base = new KidGamePlaytestHudFrame(
                "a", 6, 8, 2, true, false, 60, 10, 4, 120
        );
        byte[] raw = base.encode();
        // Minimum valid frame is HEADER_BYTES (7) + 19 = 26 bytes for a 1-byte slug
        Assertions.assertThat(raw.length).isEqualTo(26);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(new byte[25])).actual();

        // Unknown upper flag bits (0xFC) must be masked off without affecting defined bits
        int flagsOffset = 7 + 1 + 1 + 1 + 1 + 2;
        byte[] withUpperFlags = raw.clone();
        withUpperFlags[flagsOffset] = (byte) (0xFC | KidGamePlaytestHudFrame.FLAG_LEVEL_SOLVABLE);
        KidGamePlaytestHudFrame decoded = KidGamePlaytestHudFrame.decode(withUpperFlags);
        Assertions.assertThat(decoded).isEqualTo(base);
        Assertions.assertThat(decoded.levelSolvable()).isTrue();
        Assertions.assertThat(decoded.psePass()).isFalse();

        // Bad payloadLen header mismatch
        byte[] badPayloadLen = raw.clone();
        ByteBuffer.wrap(badPayloadLen).putShort(5, (short) (raw.length - 6));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(badPayloadLen)).actual();

        // slugLen == 0
        byte[] zeroSlug = raw.clone();
        zeroSlug[7] = 0;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(zeroSlug)).actual();

        // slugLen == 49 (> 48)
        int longPayload = 1 + 49 + 17;
        byte[] overSlug = new byte[7 + longPayload];
        ByteBuffer.wrap(overSlug)
                .putInt(KidGamePlaytestHudFrame.MAGIC)
                .put(KidGamePlaytestHudFrame.VERSION)
                .putShort((short) longPayload)
                .put((byte) 49);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(overSlug)).actual();

        // Invalid UTF-8 bytes in slug
        byte[] badUtf8 = new KidGamePlaytestHudFrame(
                "ab", 6, 8, 2, true, true, 60, 10, 4, 120).encode();
        badUtf8[8] = (byte) 0xFF;
        badUtf8[9] = (byte) 0xFE;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> KidGamePlaytestHudFrame.decode(badUtf8)).actual();
    }
}
