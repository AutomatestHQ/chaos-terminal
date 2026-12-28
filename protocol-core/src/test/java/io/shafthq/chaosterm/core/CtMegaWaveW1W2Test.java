package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class CtMegaWaveW1W2Test {

    @Test
    public void decset2026HoldsFrameAndForceFlushesAtOneSecond() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        AtomicLong nanos = new AtomicLong(1_000_000_000L);
        buf.setNanoClock(nanos::get);
        buf.appendAnsi("BEFORE");
        buf.appendAnsi("\u001b[?2026h");
        buf.appendAnsi("\rAFTER-SYNC");
        String held = buf.snapshotPlainText();
        Assertions.assertThat(held.contains("BEFORE")).as("%s", held).isTrue();
        Assertions.assertThat(held.contains("AFTER-SYNC")).as("%s", held).isFalse();
        nanos.addAndGet(AnsiTerminalBuffer.SYNC_OUTPUT_TIMEOUT_NANOS);
        buf.expirePendingFreezeIfDue(nanos.get());
        String flushed = buf.snapshotPlainText();
        Assertions.assertThat(flushed.contains("AFTER-SYNC")).as("%s", flushed).isTrue();
        buf.appendAnsi("\u001b[?2026l");
    }

    @Test
    public void decset2027SurvivesRisAndDecrqmAdvertisesModes() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        Assertions.assertThat(buf.graphemeClusteringMode()).isTrue();
        buf.appendAnsi("\u001b[?2027l");
        Assertions.assertThat(buf.graphemeClusteringMode()).isFalse();
        buf.appendAnsi("\u001bc");
        Assertions.assertThat(buf.graphemeClusteringMode()).isFalse();
        buf.appendAnsi("\u001b[?2027h");
        buf.appendAnsi("\u001bc");
        Assertions.assertThat(buf.graphemeClusteringMode()).isTrue();
        buf.appendAnsi("\u001b[?2026$p");
        buf.appendAnsi("\u001b[?2027$p");
        List<String> replies = buf.drainHostReplies();
        Assertions.assertThat(replies.toString().contains("2026")).isTrue();
        Assertions.assertThat(replies.toString().contains("2027")).isTrue();
    }

    @Test
    public void pairedOsc133CopiesLastCommandOutputAndExit() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b]133;C\u0007");
        buf.appendAnsi("hello-out\r\n");
        buf.appendAnsi("\u001b]133;D;7\u0007");
        Assertions.assertThat(buf.lastCommandOutput().contains("hello-out")).as("%s", buf.lastCommandOutput()).isTrue();
        Assertions.assertThat(buf.lastCommandExitCode()).isEqualTo(7);
        Assertions.assertThat(TerminalCopyFormatter.copyLastCommandOutput(buf).contains("hello-out")).isTrue();
        buf.appendAnsi("\u001b]133;D;1\u0007");
        Assertions.assertThat(buf.lastCommandExitCode()).isEqualTo(7);
    }

    @Test
    public void osc133ClearsPromptBeforeReflowAndPopsChildModesOnCommandEnd() {
        AnsiTerminalBuffer prompt = new AnsiTerminalBuffer(40, 8, 32);
        prompt.appendAnsi("keep-history\r\n");
        prompt.appendAnsi("\u001b]133;A\u0007");
        StringBuilder wrapped = new StringBuilder("PROMPT-");
        for (int i = 0; i < 50; i++) {
            wrapped.append('P');
        }
        prompt.appendAnsi(wrapped.toString());
        prompt.resize(20, 8);
        String after = prompt.snapshotPlainText();
        Assertions.assertThat(after.contains("keep-history")).as("%s", after).isTrue();
        Assertions.assertThat(after.contains("PROMPT-")).as("%s", after).isFalse();

        AnsiTerminalBuffer midline = new AnsiTerminalBuffer(40, 8, 32);
        midline.appendAnsi("partial-output");
        midline.appendAnsi("\u001b]133;A\u0007");
        midline.appendAnsi("PROMPT>");
        midline.resize(20, 8);
        String kept = midline.snapshotPlainText();
        Assertions.assertThat(kept.contains("partial-output")).as("%s", kept).isTrue();
        Assertions.assertThat(kept.contains("PROMPT>")).as("%s", kept).isFalse();
        Assertions.assertThat(midline.cursorCol()).isEqualTo("partial-output".length());

        AnsiTerminalBuffer modes = new AnsiTerminalBuffer(40, 8, 32);
        modes.appendAnsi("\u001b[>5u\u001b[?1000h\u001b[?1006h");
        Assertions.assertThat(modes.kittyKeyboardFlags()).isEqualTo(5);
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(1000);
        modes.appendAnsi("\u001b]133;C\u0007");
        modes.appendAnsi("\u001b[>1u\u001b[?1002h");
        Assertions.assertThat(modes.kittyKeyboardFlags()).isEqualTo(1);
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(1002);
        modes.appendAnsi("child-out\r\n");
        modes.appendAnsi("\u001b]133;D;0\u0007");
        Assertions.assertThat(modes.kittyKeyboardFlags()).isEqualTo(5);
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(1000);
        Assertions.assertThat(modes.lastCommandOutput().contains("child-out")).as("%s", modes.lastCommandOutput()).isTrue();
    }

    @Test
    public void osc52ReadIsDeniedAndTmuxDcsWriteIsAccepted() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b]52;c;?\u0007");
        Assertions.assertThat(buf.drainOsc52Writes().isEmpty()).isTrue();
        String b64 = Base64.getEncoder().encodeToString("clip-ok".getBytes(StandardCharsets.UTF_8));
        buf.appendAnsi("\u001b]52;c;" + b64 + "\u0007");
        List<Osc52ClipboardArbiter.ClipboardWrite> writes = buf.drainOsc52Writes();
        Assertions.assertThat(writes.size()).isEqualTo(1);
        Assertions.assertThat(writes.get(0).text()).isEqualTo("clip-ok");
        String tmuxB64 =
                Base64.getEncoder().encodeToString("clip-tmux".getBytes(StandardCharsets.UTF_8));
        String dcs = "\u001bPtmux;\u001b\u001b]52;c;" + tmuxB64 + "\u0007\u001b\\";
        buf.appendAnsi(dcs);
        List<Osc52ClipboardArbiter.ClipboardWrite> tmuxWrites = buf.drainOsc52Writes();
        Assertions.assertThat(tmuxWrites.size()).isEqualTo(1);
        Assertions.assertThat(tmuxWrites.get(0).text()).isEqualTo("clip-tmux");
        buf.appendAnsi("\u001b]52;c;" + tmuxB64 + "\u0007");
        Assertions.assertThat(buf.drainOsc52Writes().isEmpty()).isTrue();
    }

    @Test
    public void oneByteChunksMatchBulkCsiAndOscParsing() {
        String payload = "\u001b[31mRED\u001b[0m\u001b]0;Title\u0007Z";
        AnsiTerminalBuffer bulk = new AnsiTerminalBuffer(40, 8, 32);
        bulk.appendAnsi(payload);
        AnsiTerminalBuffer split = new AnsiTerminalBuffer(40, 8, 32);
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            split.feedBytes(bytes, i, 1);
        }
        Assertions.assertThat(split.snapshotPlainText()).isEqualTo(bulk.snapshotPlainText());
        Assertions.assertThat(split.latestTitle()).isEqualTo(bulk.latestTitle());
    }

    @Test
    public void unbracketedPasteConvertsCrAndSanitizerKeepsJavaAnnotations() {
        Assertions.assertThat(TerminalKeyEncoder.encodePaste("a\rb", false)).isEqualTo("a\nb");
        Assertions.assertThat(TerminalKeyEncoder.encodePaste("a\r\nb", false)).isEqualTo("a\nb");
        Assertions.assertThat(PasteSanitizer.requiresPasteConfirmation("a\rb")).isTrue();
        Assertions.assertThat(PasteSanitizer.requiresPasteConfirmation("a\u0003b")).isTrue();
        Assertions.assertThat(PasteSanitizer.requiresPasteConfirmation("a\u001bb")).isTrue();
        Assertions.assertThat(PasteSanitizer.requiresPasteConfirmation("plain paste")).isFalse();
        Assertions.assertThat(PasteSanitizer.requiresPasteConfirmation("tab\tok")).isFalse();
        Assertions.assertThat(PasteSanitizer.neutralizeAtPathTokens("see @Test and @/etc/passwd")).isEqualTo("see @Test and @ /etc/passwd");
        Assertions.assertThat(PasteSanitizer.sanitizeForAgent("@../secret", AgentKind.CLI_AGENT).contains("@ ")).isEqualTo(true);
        Assertions.assertThat(PasteSanitizer.sanitizeForAgent("@../secret", AgentKind.CLAUDE)).isEqualTo("@../secret");
    }

    @Test
    public void crushOpenCodeCliAgentCodexDetectorsAndSecurityScan() {
        Assertions.assertThat(AgentKind.fromWireName("crush")).isEqualTo(AgentKind.CRUSH);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(List.of("Crush ready"), "crush")).isEqualTo(AgentKind.CRUSH);
        Assertions.assertThat(TerminalSecurityWarningDetector.scan("opencode serve listening on 0.0.0.0:4096").kind()).isEqualTo(TerminalSecurityWarningDetector.WarningKind.UNAUTH_OPENCODE_LISTENER);
        Assertions.assertThat(TerminalSecurityWarningDetector.scan("share https://opencode.ai/s/abc123").kind()).isEqualTo(TerminalSecurityWarningDetector.WarningKind.PUBLIC_SHARE_URL);
        Assertions.assertThat(TerminalSecurityWarningDetector.scan("dev server localhost:3000").kind()).isEqualTo(TerminalSecurityWarningDetector.WarningKind.NONE);
    }

    @Test
    public void bannerStabilizerDpopWatchStateAndHyperlinkPreview() {
        AgentQuestionBannerStabilizer stab = new AgentQuestionBannerStabilizer();
        Assertions.assertThat(stab.onPrompt("Allow once?", 1_000L)).isFalse();
        Assertions.assertThat(stab.onPrompt("Allow once?", 1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS)).isTrue();
        stab.dismiss("Allow once?", 2_000L);
        Assertions.assertThat(stab.visible()).isFalse();
        DpopProofBuilder dpop = new DpopProofBuilder();
        String jti = dpop.newJti();
        Assertions.assertThat(dpop.acceptJti(jti, 10L)).isTrue();
        Assertions.assertThat(dpop.acceptJti(jti, 11L)).isFalse();
        WsEnvelope watch = WsEnvelope.sessionWatchState("sess-1", true, 42L);
        WsEnvelope decoded = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(watch));
        Assertions.assertThat(decoded.type()).isEqualTo(WsEnvelope.TYPE_SESSION_WATCH_STATE);
        Assertions.assertThat(decoded.sessionId()).isEqualTo("sess-1");
        Assertions.assertThat(decoded.data()).isEqualTo("true");
        TerminalHyperlinkSupport.LinkPreview preview =
                TerminalHyperlinkSupport.previewForConfirmation("https://example.test/a");
        Assertions.assertThat(preview.openable()).isTrue();
        Assertions.assertThat(preview.host()).isEqualTo("example.test");
        Assertions.assertThat(TerminalHyperlinkSupport.previewForConfirmation("file:///etc/passwd").openable()).isFalse();
        Assertions.assertThat(TerminalHyperlinkSupport.mayPrefetch("https://cdn.example.test/x.png")).isFalse();
        Assertions.assertThat(AguiInterruptEnvelope.ApprovalReach.fromWireName("this_conversation").label()).isEqualTo("Allow for this session");
        SessionSummary summary =
                new SessionSummary(
                        "s1", "agent", "/", 80, 24, "pty", true, 0, "", 1L,
                        SessionSummary.STATE_NEEDS_INPUT, "", 0L, 0L, false, 0, 0,
                        java.util.Collections.emptyList(), null, "crush");
        Assertions.assertThat(summary.stackedHeader().contains("NEEDS_INPUT")).isTrue();
    }

    @Test
    public void kittyKeyboardOmittedFlagsDefaultToZero() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b[>u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);
        Assertions.assertThat(new ModifierStateMachine.Chord(true, false, false).kittyModParam()).isEqualTo(5);
    }
}
