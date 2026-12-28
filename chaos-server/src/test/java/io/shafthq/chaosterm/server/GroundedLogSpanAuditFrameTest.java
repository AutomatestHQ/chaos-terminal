/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.GroundedLogSpanAuditFrame.GroundedTerminalSpan;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class GroundedLogSpanAuditFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";

    @Test
    public void testAnsiStrippingSpanGroundingAndBoundedMtlsFrame() {
        String secretPayload = "c2VjcmV0";
        String pty = "\u001B[31mERROR\u001B[0m at ChaosDaemonMain.java:142 -> exit=1\r\n"
                + "\u001B]52;c;" + secretPayload + "\u0007"
                + "\u001B]52;c;" + secretPayload + "\u001B\\"
                + "\u001B[\u001B]52;c;" + secretPayload + "\u0007"
                + "\u001B[31\u009D52;c;" + secretPayload + "\u009C"
                + "\u001BP" + secretPayload + "\u001B\\"
                + "\u001B_" + secretPayload + "\u001B\\"
                + "\u009D52;c;" + secretPayload + "\u009C"
                + "\u202E" + "TestSuite:   FAILED (2 assertions)";
        String clean = GroundedLogSpanAuditFrame.stripAnsiControlSequences(pty);
        Assertions.assertThat(clean).doesNotContain("\r", "\u202E", secretPayload);

        List<GroundedTerminalSpan> spans = GroundedLogSpanAuditFrame.groundDiagnosticSpans(
                pty,
                List.of(
                        new String[] {"stack_loc", "ChaosDaemonMain.java:142"},
                        new String[] {"suite_state", "testsuite: failed"},
                        new String[] {"hallucinated_fix", "ChaosDaemonMain.java:999"}
                ));

        Assertions.assertThat(spans).hasSize(3);
        Assertions.assertThat(spans.get(0).status()).isEqualTo("match_exact");
        Assertions.assertThat(spans.get(0).badgeHex()).isEqualTo("#00335C");
        Assertions.assertThat(clean.substring(spans.get(0).startPos(), spans.get(0).endPos()))
                .isEqualTo("ChaosDaemonMain.java:142");
        Assertions.assertThat(spans.get(1).status()).isEqualTo("match_fuzzy");
        Assertions.assertThat(spans.get(1).badgeHex()).isEqualTo("#162033");
        Assertions.assertThat(spans.get(1).matchedText()).isEqualTo("TestSuite:   FAILED");
        Assertions.assertThat(clean.substring(spans.get(1).startPos(), spans.get(1).endPos()))
                .isEqualTo("TestSuite:   FAILED");
        Assertions.assertThat(spans.get(2).status()).isEqualTo("quarantined");
        Assertions.assertThat(spans.get(2).badgeHex()).isEqualTo("#C4162A");
        Assertions.assertThat(spans.get(2).startPos()).isEqualTo(-1);
        Assertions.assertThat(spans.get(2).endPos()).isEqualTo(-1);

        List<GroundedTerminalSpan> flood = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            flood.add(new GroundedTerminalSpan("err", "ChaosDaemonMain.java:" + i, i, i + 10, "match_exact", "#00335C"));
        }
        // Even manually constructed span with OSC-52 payload must never leak over wire.
        flood.add(0, new GroundedTerminalSpan(
                "err", "line\u001B]52;c;" + secretPayload + "\u0007ok", 0, 6, "match_exact", "#00335C"));

        byte[] frame = GroundedLogSpanAuditFrame.encodeWireFrame("sess-host-01", flood);
        Assertions.assertThat(frame.length).isLessThanOrEqualTo(GroundedLogSpanAuditFrame.MAX_WIRE_FRAME_BYTES);
        String wireJson = new String(frame, StandardCharsets.UTF_8);
        Assertions.assertThat(wireJson).contains("\"t\":\"lineok\"").endsWith("]}");
        Assertions.assertThat(wireJson.toUpperCase(Locale.ROOT)).doesNotContain(FORBIDDEN_SAPPHIRE);
        Assertions.assertThat(wireJson).doesNotContain(secretPayload, "\u001B");
    }

    @Test
    public void testRejectsSapphireInvalidOffsetsEmptySessionAndCaseExpansion() {
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", 0, 1, "match_exact", FORBIDDEN_SAPPHIRE));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", 0, 1, "match_exact", "#123456"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", 5, 2, "match_exact", "#00335C"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", -1, 0, "match_exact", "#00335C"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", -2, -2, "quarantined", "#C4162A"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new GroundedTerminalSpan("err", "x", 0, 1, "quarantined", "#C4162A"));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> GroundedLogSpanAuditFrame.encodeWireFrame("   ", List.of()));
        Assertions.assertThatIllegalStateException()
                .isThrownBy(() -> GroundedLogSpanAuditFrame.encodeWireFrame("s".repeat(5000), List.of()));

        String pty = "\u0130stanbul  test";
        List<GroundedTerminalSpan> spans = GroundedLogSpanAuditFrame.groundDiagnosticSpans(
                pty, List.<String[]>of(
                        new String[] {"loc", "i\u0307stanbul test"},
                        new String[] {"partial_i", "i"},
                        new String[] {"unicode_ws", "\u3000"}));
        Assertions.assertThat(spans).hasSize(2);
        Assertions.assertThat(spans.get(0).status()).isEqualTo("match_fuzzy");
        Assertions.assertThat(spans.get(0).matchedText()).isEqualTo("\u0130stanbul  test");
        Assertions.assertThat(spans.get(1).status()).isEqualTo("quarantined");

        List<String[]> noisyPairs = new ArrayList<>();
        noisyPairs.add(null);
        noisyPairs.add(new String[] {"only_one"});
        noisyPairs.add(new String[] {"first", "DUP"});
        noisyPairs.add(new String[] {"second", "DUP"});
        noisyPairs.add(new String[] {"split_surr", "\uDE80"});
        List<GroundedTerminalSpan> dupSpans = GroundedLogSpanAuditFrame.groundDiagnosticSpans(
                "DUP mid DUP a\uD83D\uDE80b", noisyPairs);
        Assertions.assertThat(dupSpans).hasSize(3);
        Assertions.assertThat(dupSpans.get(0).startPos()).isEqualTo(0);
        Assertions.assertThat(dupSpans.get(1).startPos()).isEqualTo(8);
        Assertions.assertThat(dupSpans.get(2).status()).isEqualTo("quarantined");

        String longEmoji = "A".repeat(95) + "\uD83D\uDE80\t\"q\"\\\n\uD800";
        byte[] escaped = GroundedLogSpanAuditFrame.encodeWireFrame(
                "sess-1", List.of(new GroundedTerminalSpan("c", longEmoji, 0, 10, "match_exact", "#00335C")));
        String json = new String(escaped, StandardCharsets.UTF_8);
        Assertions.assertThat(json).contains("A".repeat(95) + "\uD83D\uDE80").doesNotContain("\\t", "\\\"q\\\"");

        byte[] escapedCtrl = GroundedLogSpanAuditFrame.encodeWireFrame(
                "sess-1", List.of(new GroundedTerminalSpan("c", "a\tb\n\"c\"\\d\uD800", 0, 10, "match_exact", "#00335C")));
        Assertions.assertThat(new String(escapedCtrl, StandardCharsets.UTF_8))
                .contains("\"t\":\"a\\tb\\n\\\"c\\\"\\\\d\\ufffd\"");
    }
}
