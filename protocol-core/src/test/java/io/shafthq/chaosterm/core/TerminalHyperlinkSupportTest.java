package io.shafthq.chaosterm.core;

import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class TerminalHyperlinkSupportTest {

    @Test
    public void osc8AndPlainUrlsAllowOnlyHttpSchemes() {
        Assertions.assertThat(TerminalHyperlinkSupport.sanitizeOsc8Uri("https://example.test/a")).isEqualTo("https://example.test/a");
        Assertions.assertThat(TerminalHyperlinkSupport.sanitizeOsc8Uri("javascript:alert(1)")).isEqualTo("");
        Assertions.assertThat(TerminalHyperlinkSupport.sanitizeOsc8Uri("file:///etc/passwd")).isEqualTo("");
        Assertions.assertThat(TerminalHyperlinkSupport.isAllowedHttpUri("intent://scan")).isFalse();
        TerminalHyperlinkSupport.UrlHit hit =
                TerminalHyperlinkSupport.findHttpUrlAt("see https://example.test/docs).", 8);
        Assertions.assertThat(hit).isNotNull();
        Assertions.assertThat(hit.uri()).isEqualTo("https://example.test/docs");
        Assertions.assertThat(TerminalHyperlinkSupport.findHttpUrlAt("javascript:alert(1)", 3)).isNull();
    }

    @Test
    public void wrappedHttpsUrlJoinsTheNextLine() {
        TerminalHyperlinkSupport.UrlHit hit =
                TerminalHyperlinkSupport.findHttpUrlAcrossWrap(
                        List.of("open https://example.test/very", "long/path now"), 1, 10);
        Assertions.assertThat(hit).isNotNull();
        Assertions.assertThat(hit.uri()).isEqualTo("https://example.test/verylong/path");
        TerminalHyperlinkSupport.UrlHit secondLine =
                TerminalHyperlinkSupport.findHttpUrlAcrossWrap(
                        List.of("open https://example.test/very", "long/path now"), 2, 3);
        Assertions.assertThat(secondLine).isNotNull();
        Assertions.assertThat(secondLine.uri()).isEqualTo("https://example.test/verylong/path");
    }

    @Test
    public void ansiBufferRecordsOsc8HyperlinkAndResets() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 6, 16);
        buf.appendAnsi("\u001B]8;;https://example.test/osc8\u0007link\u001B]8;;\u0007 plain");
        Assertions.assertThat(buf.hyperlinkUriAt(1, 1)).isEqualTo("https://example.test/osc8");
        Assertions.assertThat(buf.hyperlinkUriAt(1, 6)).isEqualTo("");
        buf.appendAnsi("\u001B]8;;javascript:alert(1)\u0007bad");
        Assertions.assertThat(buf.currentHyperlinkUri()).isEqualTo("");
    }

    @Test
    public void mouseWheelEncodingUsesSgrButtons64And65() {
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseWheel(4, 9, true, true)).isEqualTo("\033[<64;4;9M");
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseWheel(4, 9, false, true)).isEqualTo("\033[<65;4;9M");
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseWheel(0, 1, true, true)).isEqualTo("");
    }

    @Test
    public void grokChromeFallsBackWhenMouseTrackingIsOff() {
        List<String> lines = List.of("Resume  [Dashboard]", "Ctrl+x:stop", "[unified]");
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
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
                        .wireBytes()).isEqualTo("\u001c");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes()).isEqualTo("\u0003");
        Assertions.assertThat(TuiClickableItemResolver.resolveSingleTapDirectTarget(
                                lines,
                                3,
                                2,
                                TerminalAgentStateDetector.AgentKind.GROK,
                                TuiClickableItemResolver.PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
    }

    @Test
    public void wrappedPosixPathsResolveSafelyAndStayFailClosedForOpen() {
        List<String> wrapped =
                List.of(
                        "report /tmp/sample-ws/.chaos-engine-state/failure-",
                        "report-20261222T120000Z-abcdef.txt, done");
        TerminalHyperlinkSupport.PathHit fromFirst =
                TerminalHyperlinkSupport.findPosixPathAcrossWrap(wrapped, 1, 15);
        TerminalHyperlinkSupport.PathHit fromSecond =
                TerminalHyperlinkSupport.findPosixPathAcrossWrap(wrapped, 2, 5);
        String expected = "/tmp/sample-ws/.chaos-engine-state/failure-report-20261222T120000Z-abcdef.txt";
        Assertions.assertThat(fromFirst).isNotNull();
        Assertions.assertThat(fromSecond).isNotNull();
        Assertions.assertThat(fromFirst.posixPath()).isEqualTo(expected);
        Assertions.assertThat(fromSecond.posixPath()).isEqualTo(expected);
        Assertions.assertThat(TerminalHyperlinkSupport.classifyForOpen(expected)).isEqualTo(TerminalHyperlinkSupport.OpenDecision.BLOCK_RELATIVE);

        TerminalHyperlinkSupport.PathHit prefixed =
                TerminalHyperlinkSupport.findPosixPathAt("see error:/tmp/sample-ws/a.log.", 12);
        Assertions.assertThat(prefixed.posixPath()).isEqualTo("/tmp/sample-ws/a.log");
        Assertions.assertThat(prefixed.startCol0()).isEqualTo(10);
        Assertions.assertThat(prefixed.endCol0()).isEqualTo(30);
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("open ~/logs/out.txt", 8).posixPath()).isEqualTo("~/logs/out.txt");
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("run ./scripts/check.sh", 8).posixPath()).isEqualTo("./scripts/check.sh");
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("log /tmp/report..v2.log", 8).posixPath()).isEqualTo("/tmp/report..v2.log");

        // 3-line wrapped path resolves cleanly from every row.
        List<String> threeLines = List.of("/tmp/sample-ws/", "nested-dir/failure-", "report-v3.log, ok");
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAcrossWrap(threeLines, 1, 2).posixPath()).isEqualTo("/tmp/sample-ws/nested-dir/failure-report-v3.log");
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAcrossWrap(threeLines, 3, 2).posixPath()).isEqualTo("/tmp/sample-ws/nested-dir/failure-report-v3.log");

        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("/tmp/sample-ws/../etc/passwd", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("file:///etc/passwd", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("file:/etc/passwd", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("http:/etc/passwd", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("C:/Windows/System32", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("user@host:/etc/passwd", 12)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("foo:file:/etc/passwd", 12)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("https://example.test/a/b", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("http://example.test/a/b", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("//evil.test/share", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("/tmp/safe\u202Etxt.sh", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("/tmp/safe\u200B/a.log", 5)).isNull();
        Assertions.assertThat(TerminalHyperlinkSupport.findPosixPathAt("/a", 1)).isNull();
    }
}
