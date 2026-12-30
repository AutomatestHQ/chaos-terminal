package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.ByteCapEvidencePreviewFrame.Receipt;
import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

/**
 * Self-contained unit test for {@link ByteCapEvidencePreviewFrame}.
 */
// assert-justified: verifies ANSI/OSC-52 stripping, byte budget, and banned palette rejection
public final class ByteCapEvidencePreviewFrameTest {

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    @Test
    public void testStripsAnsiAndOsc52AndEmDash() {
        // assert-justified: verifies CSI, OSC-52 (BEL and ST), unterminated OSC, and em-dash stripping
        String dirty = "clip\u001B]52;c;c2VjcmV0\u0007\u001B[31m-01\u001B[0m\u001B]52;c;aGlkZGVu\u001B\\\u2014";
        String clean = ByteCapEvidencePreviewFrame.stripAnsiAndOsc52(dirty);
        assertTrue("clip-01".equals(clean), "ANSI/OSC-52 strip mismatch: " + clean);
        assertTrue(ByteCapEvidencePreviewFrame.stripAnsiAndOsc52(null).isEmpty(), "null must return empty");
        assertTrue(
                "ok".equals(ByteCapEvidencePreviewFrame.stripAnsiAndOsc52("ok\u001B]52;c;dW50ZXJt")),
                "unterminated OSC must be stripped");
    }

    @Test
    public void testEncodesValidReceiptWithinBudget() {
        // assert-justified: checks schema, sigwinch false, UTF-8 cap, zero em-dash and zero legacy sapphire
        String dirty = "clip\u001B]52;c;c2VjcmV0\u0007\u001B[31m-01\u001B[0m";
        Receipt ok = new Receipt(dirty, 42_000_000L, 6_400_000L, 7_864_320L, 88.90d, 0.9920d, 0.02d, true, "#C4162A");
        String frame = ByteCapEvidencePreviewFrame.encodeFrame(ok);
        assertTrue(frame.getBytes(StandardCharsets.UTF_8).length <= 49_152, "frame exceeds 48 KiB");
        assertTrue(frame.contains("\"schema\":\"byte-cap-preview/v1\""), "missing schema");
        assertTrue(frame.contains("\"sigwinch\":false"), "missing sigwinch false");
        assertTrue(!frame.contains("\u2014"), "em-dash forbidden");
        assertTrue(!frame.contains("#005596"), "legacy sapphire forbidden");
    }

    @Test
    public void testRejectsBannedHexAndInvalidBounds() {
        // assert-justified: verifies banned legacy sapphire, null receipt, and invalid byte counts fail fast
        boolean rejected = false;
        try {
            ByteCapEvidencePreviewFrame.encodeFrame(
                    new Receipt("x", 100L, 50L, 200L, 85.0d, 0.98d, 0.1d, true, "#005596"));
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        assertTrue(rejected, "banned #005596 must throw");

        boolean nullRejected = false;
        try {
            ByteCapEvidencePreviewFrame.encodeFrame(null);
        } catch (NullPointerException expected) {
            nullRejected = true;
        }
        assertTrue(nullRejected, "null receipt must throw");

        boolean zeroCapRejected = false;
        try {
            ByteCapEvidencePreviewFrame.encodeFrame(
                    new Receipt("x", 100L, 50L, 0L, 85.0d, 0.98d, 0.1d, true, "#C4162A"));
        } catch (IllegalArgumentException expected) {
            zeroCapRejected = true;
        }
        assertTrue(zeroCapRejected, "capBytes <= 0 must throw");
    }

    @Test
    public void testRejectsNonFiniteMetrics() {
        // assert-justified: rejects NaN and Infinity for vmaf, ocrRecall, and lufsDriftDb
        double[] badValues = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY};
        for (double bad : badValues) {
            for (int field = 0; field < 3; field++) {
                double vmaf = field == 0 ? bad : 85.0d;
                double ocr = field == 1 ? bad : 0.98d;
                double lufs = field == 2 ? bad : 0.1d;
                boolean threw = false;
                try {
                    ByteCapEvidencePreviewFrame.encodeFrame(
                            new Receipt("x", 100L, 50L, 200L, vmaf, ocr, lufs, true, "#C4162A"));
                } catch (IllegalArgumentException expected) {
                    threw = true;
                }
                assertTrue(threw, "Non-finite metric must throw for field=" + field + " val=" + bad);
            }
        }
    }

    @Test
    public void testStripsC1EscapesJsonAndEnforcesFrameCap() {
        // assert-justified: verifies C1 stripping, quote/backslash JSON escaping, and >48 KiB rejection
        String c1Dirty = "a\u009B31mb\u009D52;c;sec\u009Cc\u009D0;t\u0007d\u0085e\u001B\\f\u001B";
        assertTrue("abcdef".equals(ByteCapEvidencePreviewFrame.stripAnsiAndOsc52(c1Dirty)),
                "C1 strip mismatch: " + ByteCapEvidencePreviewFrame.stripAnsiAndOsc52(c1Dirty));

        String escapedFrame = ByteCapEvidencePreviewFrame.encodeFrame(
                new Receipt("id\"with\\slash", 100L, 50L, 200L, 85.0d, 0.98d, 0.1d, true, "#00335C"));
        assertTrue(escapedFrame.contains("\"artifact_id\":\"id\\\"with\\\\slash\""),
                "JSON quote/backslash escaping missing: " + escapedFrame);

        boolean capThrew = false;
        try {
            ByteCapEvidencePreviewFrame.encodeFrame(
                    new Receipt("x".repeat(ByteCapEvidencePreviewFrame.MAX_FRAME_UTF8_BYTES + 1),
                            100L, 50L, 200L, 85.0d, 0.98d, 0.1d, true, "#00335C"));
        } catch (IllegalStateException expected) {
            capThrew = true;
        }
        assertTrue(capThrew, "Frame exceeding 48 KiB UTF-8 cap must throw IllegalStateException");
    }

    public static void main(String[] args) {
        ByteCapEvidencePreviewFrameTest t = new ByteCapEvidencePreviewFrameTest();
        t.testStripsAnsiAndOsc52AndEmDash();
        t.testEncodesValidReceiptWithinBudget();
        t.testRejectsBannedHexAndInvalidBounds();
        t.testRejectsNonFiniteMetrics();
        t.testStripsC1EscapesJsonAndEnforcesFrameCap();
        System.out.println("PASS: ByteCapEvidencePreviewFrameTest (5/5 tests)");
    }
}
