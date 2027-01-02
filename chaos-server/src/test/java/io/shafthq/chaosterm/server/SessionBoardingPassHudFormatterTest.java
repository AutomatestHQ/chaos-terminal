// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.SessionBoardingPassHudFormatter.BoardingPass;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

// assert-justified: replacing deprecated org.testng.Assert with AssertJ Assertions for TestNG 7.13.0 -Werror
public class SessionBoardingPassHudFormatterTest {

    private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;

    @Test
    public void formatsValidBoardingPassWithDec2026AndCaliberTokens() {
        BoardingPass pass = new BoardingPass(
                "shared_gpu_workstation",
                "TLSv1.3 PINNED",
                "origin->workspace",
                32.0,
                24.0,
                16.0,
                14.2,
                SessionBoardingPassHudFormatter.TOKEN_GREEN
        );
        String frame = SessionBoardingPassHudFormatter.formatDec2026Frame(pass, 48);
        Assertions.assertThat(frame)
                .startsWith(SessionBoardingPassHudFormatter.DEC_2026_BEGIN)
                .endsWith(SessionBoardingPassHudFormatter.DEC_2026_END)
                .contains("shared_gpu_workstation")
                .contains("TLSv1.3 PINNED")
                .contains("32px/24px touch=16px")
                .contains("14.2 ms");
        Assertions.assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(SessionBoardingPassHudFormatter.MAX_HUD_BYTES);
    }

    @Test
    public void rejectsLegacyBlueUnsupportedAndMalformedTokens() {
        String legacyBlue = String.format(Locale.ROOT, "#%06X", LEGACY_BLUE_RGB);
        String[] badTokens = {null, "", "3C8527", "#123", "#ZZZZZZ", "#112233", legacyBlue};
        for (String badHex : badTokens) {
            BoardingPass badPass = new BoardingPass(
                    "shared_gpu_workstation",
                    "TLSv1.3 PINNED",
                    "origin->workspace",
                    32.0,
                    24.0,
                    16.0,
                    14.2,
                    badHex
            );
            Assertions.assertThatThrownBy(
                            () -> SessionBoardingPassHudFormatter.formatDec2026Frame(badPass, 48))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    public void validatesNullPassAndGeometryLatencyBounds() {
        BoardingPass[] badPasses = {
            null,
            new BoardingPass("ws", "PIN", "a->b", -1.0, 0.0, 16.0, 1.0,
                    SessionBoardingPassHudFormatter.TOKEN_INK),
            new BoardingPass("ws", "PIN", "a->b", 24.0, 32.0, 16.0, 1.0,
                    SessionBoardingPassHudFormatter.TOKEN_INK),
            new BoardingPass("ws", "PIN", "a->b", 32.0, 24.0, Double.NaN, 1.0,
                    SessionBoardingPassHudFormatter.TOKEN_INK),
            new BoardingPass("ws", "PIN", "a->b", 32.0, 24.0, 16.0, Double.POSITIVE_INFINITY,
                    SessionBoardingPassHudFormatter.TOKEN_INK)
        };
        for (BoardingPass bad : badPasses) {
            Assertions.assertThatThrownBy(
                            () -> SessionBoardingPassHudFormatter.formatDec2026Frame(bad, 48))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    public void stripsSparklesAnsiOscDcsBidiAndSeparators() {
        BoardingPass dirtyPass = new BoardingPass(
                "workstation\u2728\u2726\u2727\u2B50node",
                "PIN\u001B[31m\u009B1m\u001B]0;t\u0007\u009D0;t\u009CNED",
                "a\u001BPd\u001B\\\u001B_a\u001B\\\u001B^p\u001B\\\u001BXs\u001B\\"
                        + "\u0090d\u009C\u0098s\u009C\u009Ep\u009C\u009Fa\u009C"
                        + "\u202E\u2066\u061C\u2028\u2029->b",
                32.0,
                24.0,
                16.0,
                9.5,
                SessionBoardingPassHudFormatter.TOKEN_PULSE
        );
        String stripped = SessionBoardingPassHudFormatter.formatDec2026Frame(dirtyPass, 40);
        Assertions.assertThat(stripped)
                .contains("NODE: workstationnode")
                .contains("SPKI: PINNED")
                .contains("ROUTE: a->b")
                .doesNotContain("\u2728")
                .doesNotContain("\u202E");
    }

    @Test
    public void guardsExtremeColumnsAndSurrogateZwjTruncation() {
        // "NODE: " (6) + 15 'A' + surrogate pair (2) + ZWJ (1) = 24 so ZWJ lands directly on MIN_COLUMNS cut.
        BoardingPass emojiPass = new BoardingPass(
                "A".repeat(15) + "\uD83D\uDE00\u200D\uD83D\uDE01" + "Z".repeat(20),
                "PINNED\u200D",
                "origin->workspace",
                32.0,
                24.0,
                16.0,
                5.0,
                SessionBoardingPassHudFormatter.TOKEN_ALERT
        );
        String minFrame = SessionBoardingPassHudFormatter.formatDec2026Frame(emojiPass, Integer.MIN_VALUE);
        String[] lines = minFrame.split("\n");
        String nodeLine = lines[1];
        Assertions.assertThat(nodeLine).isEqualTo("NODE: " + "A".repeat(15) + "\uD83D\uDE00");
        Assertions.assertThat(nodeLine).doesNotEndWith("\u200D");
        Assertions.assertThat(Character.isHighSurrogate(nodeLine.charAt(nodeLine.length() - 1))).isFalse();
        Assertions.assertThat(nodeLine.length())
                .isLessThanOrEqualTo(SessionBoardingPassHudFormatter.MIN_COLUMNS);
        Assertions.assertThat(lines[2]).isEqualTo("SPKI: PINNED").doesNotEndWith("\u200D");

        String maxFrame = SessionBoardingPassHudFormatter.formatDec2026Frame(emojiPass, Integer.MAX_VALUE);
        Assertions.assertThat(maxFrame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(SessionBoardingPassHudFormatter.MAX_HUD_BYTES);
    }
}
