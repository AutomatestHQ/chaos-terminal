// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

// assert-justified: replacing deprecated org.testng.Assert with AssertJ Assertions for TestNG 7.13.0 -Werror
public class KineticStreamAndStatusHudRendererTest {

    @Test
    public void copyReceiptPillMaintainsFixedWidth() {
        String copyIdle = KineticStreamAndStatusHudRenderer.renderCopyReceiptPill(false);
        String copyDone = KineticStreamAndStatusHudRenderer.renderCopyReceiptPill(true);
        Assertions.assertThat(copyIdle).hasSize(10).hasSameSizeAs(copyDone);
        Assertions.assertThat(copyDone).isEqualTo("[ COPIED ]");
    }

    @Test
    public void streamLineWrapsDec2026AndRespectsReducedMotion() {
        String live = KineticStreamAndStatusHudRenderer.renderStreamLine("HERE", true, false, 54);
        Assertions.assertThat(live)
                .startsWith(KineticStreamAndStatusHudRenderer.DEC_2026_BEGIN)
                .endsWith(KineticStreamAndStatusHudRenderer.DEC_2026_END)
                .contains("\u2022")
                .doesNotContain("\n")
                .doesNotContain("\r");

        String reduced = KineticStreamAndStatusHudRenderer.renderStreamLine("HERE", true, true, 54);
        Assertions.assertThat(reduced).contains("*").doesNotContain("\u2022");
    }

    @Test
    public void sanitizesSingleLineAndStripsControlBidiAndSparkles() {
        Assertions.assertThat(KineticStreamAndStatusHudRenderer.sanitizeSingleLine("A\nB")).isEqualTo("A B");
        String dirty = "OK\u001B[31m\u009B1m\u001B]52;c;bad\u0007\u009D52;c;x\u009C"
                + "\u001BPd\u001B\\\u001B_a\u001B\\\u001B^p\u001B\\\u001BXs\u001B\\"
                + "\u0090d\u009C\u0098s\u009C\u009Ep\u009C\u009Fa\u009C"
                + "\u202E\u2066\u061C\u2028\u2029\u2728\u2726\u2727\u2B50\u007F!";
        Assertions.assertThat(KineticStreamAndStatusHudRenderer.sanitizeSingleLine(dirty)).isEqualTo("OK!");
    }

    @Test
    public void clampsVisibleColumnsSafelyWithSurrogatesAndZwj() {
        String clamped54 = KineticStreamAndStatusHudRenderer.clampVisibleColumns("A".repeat(90), 54);
        Assertions.assertThat(clamped54).hasSize(54).endsWith("...");

        // 18 'A' + surrogate pair (2) + ZWJ (1) = 21 = 24 - 3 so ZWJ lands directly on the ellipsis boundary.
        String emoji = "A".repeat(18) + "\uD83D\uDE00\u200D\uD83D\uDE01" + "Z".repeat(20);
        String cut = KineticStreamAndStatusHudRenderer.clampVisibleColumns(emoji, 24);
        Assertions.assertThat(cut).isEqualTo("A".repeat(18) + "\uD83D\uDE00...");
        String body = cut.substring(0, cut.length() - 3);
        Assertions.assertThat(body).doesNotEndWith("\u200D");
        Assertions.assertThat(Character.isHighSurrogate(body.charAt(body.length() - 1))).isFalse();

        Assertions.assertThat(KineticStreamAndStatusHudRenderer.clampVisibleColumns("short\u200D", 24))
                .isEqualTo("short");
    }

    @Test
    public void guardsIntegerMinAndMaxColumnsAcrossRenderers() {
        String minStream = KineticStreamAndStatusHudRenderer.renderStreamLine(
                "X".repeat(80), true, false, Integer.MIN_VALUE);
        Assertions.assertThat(minStream)
                .startsWith(KineticStreamAndStatusHudRenderer.DEC_2026_BEGIN)
                .endsWith(KineticStreamAndStatusHudRenderer.DEC_2026_END);
        String visibleMin = minStream.replaceAll("\\u001B\\[[?0-9;]*[A-Za-z]", "");
        Assertions.assertThat(visibleMin).hasSize(KineticStreamAndStatusHudRenderer.MIN_COLUMNS);
        Assertions.assertThat(minStream.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(KineticStreamAndStatusHudRenderer.MAX_HUD_BYTES);

        String maxStreamStreaming = KineticStreamAndStatusHudRenderer.renderStreamLine(
                "X".repeat(400), true, false, Integer.MAX_VALUE);
        String visibleMaxStreaming = maxStreamStreaming.replaceAll("\\u001B\\[[?0-9;]*[A-Za-z]", "");
        Assertions.assertThat(visibleMaxStreaming).hasSize(KineticStreamAndStatusHudRenderer.MAX_COLUMNS);

        String maxStream = KineticStreamAndStatusHudRenderer.renderStreamLine(
                "X".repeat(400), false, false, Integer.MAX_VALUE);
        String stripped = maxStream.replace(KineticStreamAndStatusHudRenderer.DEC_2026_BEGIN, "")
                .replace(KineticStreamAndStatusHudRenderer.DEC_2026_END, "");
        Assertions.assertThat(stripped).hasSize(KineticStreamAndStatusHudRenderer.MAX_COLUMNS);

        Assertions.assertThat(KineticStreamAndStatusHudRenderer.renderSkeletonBar(Integer.MIN_VALUE))
                .contains("====");
        Assertions.assertThat(KineticStreamAndStatusHudRenderer.renderSkeletonBar(Integer.MAX_VALUE))
                .contains("====");
    }

    @Test
    public void epochTurnCapsuleValidatesNonBlankAfterSanitization() {
        String capsule = KineticStreamAndStatusHudRenderer.renderEpochTurnCapsule(
                "CE-EPOCH-a1b2c3d4", "thinking", false, 54);
        Assertions.assertThat(capsule).contains("CE-EPOCH-a1b2c3d4").contains("[... ]");

        Assertions.assertThatThrownBy(
                        () -> KineticStreamAndStatusHudRenderer.renderEpochTurnCapsule(
                                "\u001B[31m\u202E\u2728", "thinking", false, 54))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(
                        () -> KineticStreamAndStatusHudRenderer.renderEpochTurnCapsule(
                                "epoch-1", "\u001B]0;t\u0007   ", false, 54))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void findHighlightHandlesMatchMissAndSanitizedEmptyQuery() {
        String found = KineticStreamAndStatusHudRenderer.renderFindHighlight("DESIGN SYSTEM", "SIGN", 54);
        Assertions.assertThat(found)
                .contains("SIGN")
                .contains(KineticStreamAndStatusHudRenderer.ANSI_GARNET);

        Assertions.assertThat(
                        KineticStreamAndStatusHudRenderer.renderFindHighlight("DESIGN SYSTEM", "MISS", 54))
                .isEqualTo("DESIGN SYSTEM");
        Assertions.assertThat(
                        KineticStreamAndStatusHudRenderer.renderFindHighlight("DESIGN SYSTEM", "\u001B[31m", 54))
                .isEqualTo("DESIGN SYSTEM");
    }
}
