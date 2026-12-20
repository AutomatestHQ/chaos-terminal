package io.shafthq.chaosterm.core;

import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class TerminalHyperlinkSupportTest {

    @Test
    public void osc8AndPlainUrlsAllowOnlyHttpSchemes() {
        Assert.assertEquals(
                TerminalHyperlinkSupport.sanitizeOsc8Uri("https://example.test/a"),
                "https://example.test/a");
        Assert.assertEquals(TerminalHyperlinkSupport.sanitizeOsc8Uri("javascript:alert(1)"), "");
        Assert.assertEquals(TerminalHyperlinkSupport.sanitizeOsc8Uri("file:///etc/passwd"), "");
        Assert.assertFalse(TerminalHyperlinkSupport.isAllowedHttpUri("intent://scan"));
        TerminalHyperlinkSupport.UrlHit hit =
                TerminalHyperlinkSupport.findHttpUrlAt("see https://example.test/docs).", 8);
        Assert.assertNotNull(hit);
        Assert.assertEquals(hit.uri(), "https://example.test/docs");
        Assert.assertNull(TerminalHyperlinkSupport.findHttpUrlAt("javascript:alert(1)", 3));
    }

    @Test
    public void wrappedHttpsUrlJoinsTheNextLine() {
        TerminalHyperlinkSupport.UrlHit hit =
                TerminalHyperlinkSupport.findHttpUrlAcrossWrap(
                        List.of("open https://example.test/very", "long/path now"), 1, 10);
        Assert.assertNotNull(hit);
        Assert.assertEquals(hit.uri(), "https://example.test/verylong/path");
        TerminalHyperlinkSupport.UrlHit secondLine =
                TerminalHyperlinkSupport.findHttpUrlAcrossWrap(
                        List.of("open https://example.test/very", "long/path now"), 2, 3);
        Assert.assertNotNull(secondLine);
        Assert.assertEquals(secondLine.uri(), "https://example.test/verylong/path");
    }

    @Test
    public void ansiBufferRecordsOsc8HyperlinkAndResets() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 6, 16);
        buf.appendAnsi("\u001B]8;;https://example.test/osc8\u0007link\u001B]8;;\u0007 plain");
        Assert.assertEquals(buf.hyperlinkUriAt(1, 1), "https://example.test/osc8");
        Assert.assertEquals(buf.hyperlinkUriAt(1, 6), "");
        buf.appendAnsi("\u001B]8;;javascript:alert(1)\u0007bad");
        Assert.assertEquals(buf.currentHyperlinkUri(), "");
    }

    @Test
    public void mouseWheelEncodingUsesSgrButtons64And65() {
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseWheel(4, 9, true, true), "\033[<64;4;9M");
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseWheel(4, 9, false, true), "\033[<65;4;9M");
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseWheel(0, 1, true, true), "");
    }

    @Test
    public void grokChromeFallsBackWhenMouseTrackingIsOff() {
        List<String> lines = List.of("Resume  [Dashboard]", "Ctrl+x:stop", "[unified]");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines,
                                1,
                                12,
                                TerminalAgentStateDetector.AgentKind.GROK,
                                TuiClickableItemResolver.PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes(),
                "\u001c");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                lines,
                                2,
                                3,
                                TerminalAgentStateDetector.AgentKind.GROK,
                                TuiClickableItemResolver.PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes(),
                "\u0003");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines,
                                3,
                                2,
                                TerminalAgentStateDetector.AgentKind.GROK,
                                TuiClickableItemResolver.PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
    }
}
