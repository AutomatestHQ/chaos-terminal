package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ArchitectureDriftReceiptHudTest {

    @Test
    public void rendersFourColorStatusBadgeAndPortraitRowsWithoutSigwinch() {
        String sha = "a".repeat(64);
        List<ArchitectureDriftReceiptHud.GateRow> gates = Arrays.asList(
                new ArchitectureDriftReceiptHud.GateRow("single_svg", true),
                new ArchitectureDriftReceiptHud.GateRow("finite_svg", true),
                new ArchitectureDriftReceiptHud.GateRow("orthogonal_arrows", true)
        );
        ArchitectureDriftReceiptHud.ReceiptSummary summary =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 0, 0, true, gates);
        ArchitectureDriftReceiptHud.HudCardPayload card =
                ArchitectureDriftReceiptHud.renderHudCard(summary, 48);

        Assertions.assertThat(card.statusKey()).isEqualTo(ArchitectureDriftReceiptHud.StatusColorKey.PASS_GREEN);
        Assertions.assertThat(card.singleLineBadge()).isEqualTo("cycles:0 | drift:+0 | gates:3/3 | rtl:ok");
        Assertions.assertThat(card.sigwinchTriggered()).isFalse();
        for (String line : card.portraitLines()) {
            Assertions.assertThat(line.codePointCount(0, line.length()) <= 48).as("%s", "Line exceeded 48 cols: " + line).isTrue();
        }

        ArchitectureDriftReceiptHud.ReceiptSummary warnSummary =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 2, 0, true, gates);
        Assertions.assertThat(ArchitectureDriftReceiptHud.renderHudCard(warnSummary, 48).statusKey()).isEqualTo(ArchitectureDriftReceiptHud.StatusColorKey.WARN_AMBER);

        ArchitectureDriftReceiptHud.ReceiptSummary failSummary =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 0, 1, true, gates);
        Assertions.assertThat(ArchitectureDriftReceiptHud.renderHudCard(failSummary, 48).statusKey()).isEqualTo(ArchitectureDriftReceiptHud.StatusColorKey.FAIL_CRIMSON);

        ArchitectureDriftReceiptHud.ReceiptSummary emptyGates =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 0, 0, true, Collections.emptyList());
        Assertions.assertThat(ArchitectureDriftReceiptHud.renderHudCard(emptyGates, 48).statusKey()).isEqualTo(ArchitectureDriftReceiptHud.StatusColorKey.FAIL_CRIMSON);
    }

    @Test
    public void softWrapsOverlongTokensWithoutSplittingSurrogatePairs() {
        String longToken = "a".repeat(35) + "\uD83D\uDE80" + "b".repeat(20);
        List<String> wrapped = ArchitectureDriftReceiptHud.softWrapWords(longToken, 36);
        Assertions.assertThat(wrapped.size()).isEqualTo(2);
        Assertions.assertThat(wrapped.get(0).codePointCount(0, wrapped.get(0).length())).isEqualTo(36);
        Assertions.assertThat(wrapped.get(0).endsWith("\uD83D\uDE80")).isTrue();
        Assertions.assertThat(wrapped.get(0).endsWith("\uD83D")).isFalse();
        Assertions.assertThat(wrapped.get(1)).isEqualTo("b".repeat(20));
    }

    @Test
    public void rejectsOversizedFrameAndEmbeddedSvgOrSourceBlobs() {
        byte[] oversized = new byte[ArchitectureDriftReceiptHud.MAX_MTLS_FRAME_BYTES + 1];
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(oversized));
        byte[] leaked = "{\"raw_source\":\"secret\"}".getBytes(StandardCharsets.UTF_8);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(leaked));
        byte[] svgLeak = "<SVG viewBox=\"0 0 10 10\"/>".getBytes(StandardCharsets.UTF_8);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(svgLeak));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "{\"\\u0072aw_source\":\"x\"}".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "{\"x\":\"\\u003csvg>\"}".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#x3c;svg>".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&amp;lt;svg>".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&amp;quot;raw_source&amp;quot;".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#0000060;svg>".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#x000003c;svg>".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "<\u200bsvg>".getBytes(StandardCharsets.UTF_8)));
        // Bounded O(n) check on repeated malformed numeric entity prefixes (no O(n^2) indexOf scan)
        ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                "&#".repeat(24_000).getBytes(StandardCharsets.UTF_8));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(new byte[]{(byte) 0xC3, (byte) 0x28}));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new ArchitectureDriftReceiptHud.GateRow("\u001b[1A[OK] forged", true));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new ArchitectureDriftReceiptHud.GateRow("bad\u202ename", true));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new ArchitectureDriftReceiptHud.GateRow("bad<svg>", true));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new ArchitectureDriftReceiptHud.ReceiptSummary(
                        "arch.html", "not-a-sha", 0, 0, true, Collections.emptyList()));
    }
}
