package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class DubBatchAttentionSummaryFrameTest {

    @Test
    public void roundTripsCompactWireFrameUnderCeiling() {
        DubBatchAttentionSummaryFrame.Summary input = new DubBatchAttentionSummaryFrame.Summary(
                "dub-20261226-01",
                "qwen3-tts-lora",
                DubBatchAttentionSummaryFrame.Status.NEEDS_ATTENTION,
                DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                42,
                List.of(3, 17),
                List.of(12),
                List.of(29, 30),
                1798286181729L);
        byte[] wire = DubBatchAttentionSummaryFrame.encode(input);
        Assert.assertTrue(wire.length <= DubBatchAttentionSummaryFrame.MAX_WIRE_BYTES);
        Assert.assertTrue(wire.length < DubBatchAttentionSummaryFrame.TRANSPORT_CEILING_BYTES);

        DubBatchAttentionSummaryFrame.Summary decoded = DubBatchAttentionSummaryFrame.decode(wire);
        Assert.assertEquals(decoded, input);
        Assert.assertEquals(decoded.drawerBadge(), DubBatchAttentionSummaryFrame.DrawerBadge.ATTENTION_AMBER);
    }

    @Test
    public void mapsAllStatusesAndTerminationReasonsToFourColorBadges() {
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                        DubBatchAttentionSummaryFrame.TerminationReason.OFFLINE_CACHE_READY_5008),
                DubBatchAttentionSummaryFrame.DrawerBadge.ACTIVE_BRIGHT_GREEN);
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.INTERRUPTED_RESUMABLE,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE),
                DubBatchAttentionSummaryFrame.DrawerBadge.ATTENTION_AMBER);
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.PARKED_VRAM_FREED,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE),
                DubBatchAttentionSummaryFrame.DrawerBadge.INACTIVE_DIM_PARKED);
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.ENGINE_TERMINATED,
                        DubBatchAttentionSummaryFrame.TerminationReason.ENGINE_OOM),
                DubBatchAttentionSummaryFrame.DrawerBadge.ALERT_RED);
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.ENGINE_TERMINATED,
                        DubBatchAttentionSummaryFrame.TerminationReason.ENGINE_CRASH),
                DubBatchAttentionSummaryFrame.DrawerBadge.ALERT_RED);
        Assert.assertEquals(
                DubBatchAttentionSummaryFrame.mapDrawerBadge(
                        DubBatchAttentionSummaryFrame.Status.NEEDS_ATTENTION,
                        DubBatchAttentionSummaryFrame.TerminationReason.PRE_LOAD_DEADLINE_ABORTED_4987),
                DubBatchAttentionSummaryFrame.DrawerBadge.ALERT_RED);
    }

    @Test
    public void scrubsRawTranscriptTextFromTelemetry() {
        DubBatchAttentionSummaryFrame.Summary s = new DubBatchAttentionSummaryFrame.Summary(
                "dub-scrub-01",
                "chatterbox",
                DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                10,
                List.of(),
                List.of(),
                List.of(),
                1798286181729L);
        String rawSecret = "Confidential spoken sentence: password is 991122";
        String line = DubBatchAttentionSummaryFrame.formatZeroPiiTelemetryLine(s, rawSecret);
        Assert.assertFalse(line.contains("Confidential"));
        Assert.assertFalse(line.contains("991122"));
        Assert.assertTrue(line.contains("scrubbedTranscriptChars=" + rawSecret.length()));
    }

    @Test
    public void rejectsUnsafeIdentifiersAndOversizedPayloads() {
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new DubBatchAttentionSummaryFrame.Summary(
                        "bad id with transcript spaces",
                        "engine",
                        DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                        1,
                        List.of(),
                        List.of(),
                        List.of(),
                        1L));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new DubBatchAttentionSummaryFrame.Summary(
                        " leading-space",
                        "engine",
                        DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                        1,
                        List.of(),
                        List.of(),
                        List.of(),
                        1L));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new DubBatchAttentionSummaryFrame.Summary(
                        "dub-ok",
                        "engine",
                        DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                        1,
                        List.of(-1),
                        List.of(),
                        List.of(),
                        1L));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new DubBatchAttentionSummaryFrame.Summary(
                        "dub-ok",
                        "engine",
                        DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                        DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                        1,
                        List.of(),
                        List.of(),
                        List.of(),
                        -1L));

        byte[] oversized = new byte[DubBatchAttentionSummaryFrame.MAX_WIRE_BYTES + 1];
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> DubBatchAttentionSummaryFrame.decode(oversized));
    }

    @Test
    public void rejectsBadMagicSchemaUtf8TruncationAndTrailingBytes() {
        DubBatchAttentionSummaryFrame.Summary s = new DubBatchAttentionSummaryFrame.Summary(
                "dub-ok-1",
                "eng-1",
                DubBatchAttentionSummaryFrame.Status.PARKED_VRAM_FREED,
                DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                5,
                List.of(),
                List.of(),
                List.of(),
                12345L);
        byte[] valid = DubBatchAttentionSummaryFrame.encode(s);

        byte[] badMagic = valid.clone();
        badMagic[0] = 0x00;
        Assert.assertThrows(IllegalArgumentException.class, () -> DubBatchAttentionSummaryFrame.decode(badMagic));

        byte[] badSchema = valid.clone();
        badSchema[4] = 99;
        Assert.assertThrows(IllegalArgumentException.class, () -> DubBatchAttentionSummaryFrame.decode(badSchema));

        byte[] invalidUtf8 = valid.clone();
        invalidUtf8[7] = (byte) 0xFF;
        Assert.assertThrows(IllegalArgumentException.class, () -> DubBatchAttentionSummaryFrame.decode(invalidUtf8));

        byte[] truncated = Arrays.copyOf(valid, valid.length - 1);
        Assert.assertThrows(IllegalArgumentException.class, () -> DubBatchAttentionSummaryFrame.decode(truncated));

        byte[] trailing = new byte[valid.length + 1];
        System.arraycopy(valid, 0, trailing, 0, valid.length);
        Assert.assertThrows(IllegalArgumentException.class, () -> DubBatchAttentionSummaryFrame.decode(trailing));
    }

    @Test
    public void maxSizedFrameFitsWithinMaxWireBytes() {
        String maxId = "a".repeat(DubBatchAttentionSummaryFrame.MAX_ID_UTF8_BYTES);
        List<Integer> full = new ArrayList<>(DubBatchAttentionSummaryFrame.MAX_INDEX_LIST_SIZE);
        for (int i = 0; i < DubBatchAttentionSummaryFrame.MAX_INDEX_LIST_SIZE; i++) {
            full.add(i);
        }
        DubBatchAttentionSummaryFrame.Summary maxSummary = new DubBatchAttentionSummaryFrame.Summary(
                maxId,
                maxId,
                DubBatchAttentionSummaryFrame.Status.READY_CLEAN,
                DubBatchAttentionSummaryFrame.TerminationReason.NONE,
                1000,
                full,
                full,
                full,
                1798286181729L);
        byte[] wire = DubBatchAttentionSummaryFrame.encode(maxSummary);
        Assert.assertTrue(wire.length <= DubBatchAttentionSummaryFrame.MAX_WIRE_BYTES);
        Assert.assertEquals(DubBatchAttentionSummaryFrame.decode(wire), maxSummary);
    }
}
