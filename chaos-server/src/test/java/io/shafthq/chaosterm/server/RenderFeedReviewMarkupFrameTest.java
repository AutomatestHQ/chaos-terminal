/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.RenderFeedReviewMarkupFrame.FramePin;
import io.shafthq.chaosterm.server.RenderFeedReviewMarkupFrame.GateCheckpoint;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class RenderFeedReviewMarkupFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";

    @Test
    public void testRejectsSapphireInvalidStageAndOutOfBoundsCoordinates() {
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GateCheckpoint("done", false, 2, FORBIDDEN_SAPPHIRE));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GateCheckpoint("done", false, 0, "#123456"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GateCheckpoint("done", false, 0, "#00335C"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GateCheckpoint("ship", true, 0, "#162033"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GateCheckpoint("edit", false, -1, "#C4162A"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new FramePin(-1, 0.5, 0.5, "card", "negative frame"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new FramePin(10, 1.2, 0.5, "card", "out of range"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new FramePin(10, 0.5, -0.01, "card", "y negative"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new FramePin(10, Double.POSITIVE_INFINITY, 0.5, "card", "inf"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new FramePin(10, Double.NaN, 0.5, "card", "nan"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> RenderFeedReviewMarkupFrame.sanitizeReviewNote("ok", -1));
    }

    @Test
    public void testSanitizesAnsiOsc52ControlsAndBoundsFrameUnder48KiB() {
        GateCheckpoint editGate = new GateCheckpoint("edit", true, 0, "#162033");
        GateCheckpoint doneGate = new GateCheckpoint("done", false, 1, "#c4162a");
        Assertions.assertThat(doneGate.badgeHex()).isEqualTo("#C4162A");

        String secretPayload = "c2VjcmV0";
        String dirtyNote = "\u001B[31mFix contrast\u001B[0m "
                + "\u001B]52;c;" + secretPayload + "\u0007"
                + "\u001B]52;c;" + secretPayload + "\u001B\\"
                + "\u001B[\u001B]52;c;" + secretPayload + "\u0007"
                + "\u001B[31\u009D52;c;" + secretPayload + "\u009C"
                + "\u001BP" + secretPayload + "\u001B\\"
                + "\u001B_" + secretPayload + "\u001B\\"
                + "\u009B32m\u009D52;c;" + secretPayload + "\u009C"
                + "\u202E" + "line1\r\nline2\t\"quoted\"\\path\uD800";

        List<FramePin> huge = new ArrayList<>();
        String pad = "A".repeat(480);
        for (int i = 0; i < 160; i++) {
            huge.add(new FramePin(i, -0.0, 0.5, "node-" + i, dirtyNote + " " + pad));
        }

        String json = RenderFeedReviewMarkupFrame.encodeBoundedJson(
                "sess-host-1", "sha256:deadbeef", List.of(editGate, doneGate), huge);
        Assertions.assertThat(json.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(RenderFeedReviewMarkupFrame.MAX_FRAME_UTF8_BYTES);
        Assertions.assertThat(json).contains("\"truncated\":true").endsWith("]}");
        Assertions.assertThat(json).contains("\"x\":0.0000");
        Assertions.assertThat(json).doesNotContain("\u001B", "\u009B", "\u009D", "\u202E", secretPayload);
        Assertions.assertThat(json.toUpperCase(Locale.ROOT)).doesNotContain(FORBIDDEN_SAPPHIRE);
        Assertions.assertThat(json).contains("line1\\r\\nline2\\t\\\"quoted\\\"\\\\path\\ufffd");

        String untruncated = RenderFeedReviewMarkupFrame.encodeBoundedJson(
                "sess-host-1", "sha256:deadbeef", List.of(editGate), List.of(new FramePin(0, 0.25, 0.75, "n", "ok")));
        Assertions.assertThat(untruncated).contains("\"truncated\":false").endsWith("]}");
    }

    @Test
    public void testCodepointSafeTruncationAndHeaderOverflow() {
        String note = "AB\uD83D\uDE80CD";
        Assertions.assertThat(RenderFeedReviewMarkupFrame.sanitizeReviewNote(note, 3)).isEqualTo("AB");
        Assertions.assertThat(RenderFeedReviewMarkupFrame.sanitizeReviewNote(note, 4)).isEqualTo("AB\uD83D\uDE80");
        Assertions.assertThat(RenderFeedReviewMarkupFrame.sanitizeReviewNote("AB   \uD83D\uDE80", 4)).isEqualTo("AB");
        Assertions.assertThat(RenderFeedReviewMarkupFrame.sanitizeReviewNote(note, 0)).isEmpty();

        List<GateCheckpoint> oversizedGates = new ArrayList<>();
        for (int i = 0; i < 800; i++) {
            oversizedGates.add(new GateCheckpoint("edit", true, i, "#162033"));
        }
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> RenderFeedReviewMarkupFrame.encodeBoundedJson("s", "d", oversizedGates, List.of()));

        List<GateCheckpoint> nearCapGates = new ArrayList<>();
        for (int i = 0; i < 680; i++) {
            nearCapGates.add(new GateCheckpoint("edit", true, i, "#162033"));
        }
        String singlePinTrunc = RenderFeedReviewMarkupFrame.encodeBoundedJson(
                "s", "d", nearCapGates, List.of(new FramePin(0, 0.1, 0.1, "card", "A".repeat(400))));
        Assertions.assertThat(singlePinTrunc).contains("\"truncated\":true", "\"pins\":[]");
    }
}
