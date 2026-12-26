package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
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

        Assert.assertEquals(card.statusKey(), ArchitectureDriftReceiptHud.StatusColorKey.PASS_GREEN);
        Assert.assertEquals(card.singleLineBadge(), "cycles:0 | drift:+0 | gates:3/3 | rtl:ok");
        Assert.assertFalse(card.sigwinchTriggered());
        for (String line : card.portraitLines()) {
            Assert.assertTrue(line.codePointCount(0, line.length()) <= 48, "Line exceeded 48 cols: " + line);
        }

        ArchitectureDriftReceiptHud.ReceiptSummary warnSummary =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 2, 0, true, gates);
        Assert.assertEquals(
                ArchitectureDriftReceiptHud.renderHudCard(warnSummary, 48).statusKey(),
                ArchitectureDriftReceiptHud.StatusColorKey.WARN_AMBER);

        ArchitectureDriftReceiptHud.ReceiptSummary failSummary =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 0, 1, true, gates);
        Assert.assertEquals(
                ArchitectureDriftReceiptHud.renderHudCard(failSummary, 48).statusKey(),
                ArchitectureDriftReceiptHud.StatusColorKey.FAIL_CRIMSON);

        ArchitectureDriftReceiptHud.ReceiptSummary emptyGates =
                new ArchitectureDriftReceiptHud.ReceiptSummary("arch.html", sha, 0, 0, true, Collections.emptyList());
        Assert.assertEquals(
                ArchitectureDriftReceiptHud.renderHudCard(emptyGates, 48).statusKey(),
                ArchitectureDriftReceiptHud.StatusColorKey.FAIL_CRIMSON);
    }

    @Test
    public void softWrapsOverlongTokensWithoutSplittingSurrogatePairs() {
        String longToken = "a".repeat(35) + "\uD83D\uDE80" + "b".repeat(20);
        List<String> wrapped = ArchitectureDriftReceiptHud.softWrapWords(longToken, 36);
        Assert.assertEquals(wrapped.size(), 2);
        Assert.assertEquals(wrapped.get(0).codePointCount(0, wrapped.get(0).length()), 36);
        Assert.assertTrue(wrapped.get(0).endsWith("\uD83D\uDE80"));
        Assert.assertFalse(wrapped.get(0).endsWith("\uD83D"));
        Assert.assertEquals(wrapped.get(1), "b".repeat(20));
    }

    @Test
    public void rejectsOversizedFrameAndEmbeddedSvgOrSourceBlobs() {
        byte[] oversized = new byte[ArchitectureDriftReceiptHud.MAX_MTLS_FRAME_BYTES + 1];
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(oversized)
        );
        byte[] leaked = "{\"raw_source\":\"secret\"}".getBytes(StandardCharsets.UTF_8);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(leaked)
        );
        byte[] svgLeak = "<SVG viewBox=\"0 0 10 10\"/>".getBytes(StandardCharsets.UTF_8);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(svgLeak)
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "{\"\\u0072aw_source\":\"x\"}".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "{\"x\":\"\\u003csvg>\"}".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#x3c;svg>".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&amp;lt;svg>".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&amp;quot;raw_source&amp;quot;".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#0000060;svg>".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "&#x000003c;svg>".getBytes(StandardCharsets.UTF_8))
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                        "<\u200bsvg>".getBytes(StandardCharsets.UTF_8))
        );
        // Bounded O(n) check on repeated malformed numeric entity prefixes (no O(n^2) indexOf scan)
        ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(
                "&#".repeat(24_000).getBytes(StandardCharsets.UTF_8));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> ArchitectureDriftReceiptHud.assertWithinMtlsFrameCap(new byte[]{(byte) 0xC3, (byte) 0x28})
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new ArchitectureDriftReceiptHud.GateRow("\u001b[1A[OK] forged", true)
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new ArchitectureDriftReceiptHud.GateRow("bad\u202ename", true)
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new ArchitectureDriftReceiptHud.GateRow("bad<svg>", true)
        );
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> new ArchitectureDriftReceiptHud.ReceiptSummary(
                        "arch.html", "not-a-sha", 0, 0, true, Collections.emptyList())
        );
    }
}
