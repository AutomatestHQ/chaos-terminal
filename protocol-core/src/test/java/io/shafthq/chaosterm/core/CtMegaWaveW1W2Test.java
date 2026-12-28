package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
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
        Assert.assertTrue(held.contains("BEFORE"), held);
        Assert.assertFalse(held.contains("AFTER-SYNC"), held);
        nanos.addAndGet(AnsiTerminalBuffer.SYNC_OUTPUT_TIMEOUT_NANOS);
        buf.expirePendingFreezeIfDue(nanos.get());
        String flushed = buf.snapshotPlainText();
        Assert.assertTrue(flushed.contains("AFTER-SYNC"), flushed);
        buf.appendAnsi("\u001b[?2026l");
    }

    @Test
    public void decset2027SurvivesRisAndDecrqmAdvertisesModes() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        Assert.assertTrue(buf.graphemeClusteringMode());
        buf.appendAnsi("\u001b[?2027l");
        Assert.assertFalse(buf.graphemeClusteringMode());
        buf.appendAnsi("\u001bc");
        Assert.assertFalse(buf.graphemeClusteringMode());
        buf.appendAnsi("\u001b[?2027h");
        buf.appendAnsi("\u001bc");
        Assert.assertTrue(buf.graphemeClusteringMode());
        buf.appendAnsi("\u001b[?2026$p");
        buf.appendAnsi("\u001b[?2027$p");
        List<String> replies = buf.drainHostReplies();
        Assert.assertTrue(replies.toString().contains("2026"));
        Assert.assertTrue(replies.toString().contains("2027"));
    }

    @Test
    public void pairedOsc133CopiesLastCommandOutputAndExit() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b]133;C\u0007");
        buf.appendAnsi("hello-out\r\n");
        buf.appendAnsi("\u001b]133;D;7\u0007");
        Assert.assertTrue(buf.lastCommandOutput().contains("hello-out"), buf.lastCommandOutput());
        Assert.assertEquals(buf.lastCommandExitCode(), 7);
        Assert.assertTrue(TerminalCopyFormatter.copyLastCommandOutput(buf).contains("hello-out"));
        buf.appendAnsi("\u001b]133;D;1\u0007");
        Assert.assertEquals(buf.lastCommandExitCode(), 7);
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
        Assert.assertTrue(after.contains("keep-history"), after);
        Assert.assertFalse(after.contains("PROMPT-"), after);

        AnsiTerminalBuffer midline = new AnsiTerminalBuffer(40, 8, 32);
        midline.appendAnsi("partial-output");
        midline.appendAnsi("\u001b]133;A\u0007");
        midline.appendAnsi("PROMPT>");
        midline.resize(20, 8);
        String kept = midline.snapshotPlainText();
        Assert.assertTrue(kept.contains("partial-output"), kept);
        Assert.assertFalse(kept.contains("PROMPT>"), kept);
        Assert.assertEquals(midline.cursorCol(), "partial-output".length());

        AnsiTerminalBuffer modes = new AnsiTerminalBuffer(40, 8, 32);
        modes.appendAnsi("\u001b[>5u\u001b[?1000h\u001b[?1006h");
        Assert.assertEquals(modes.kittyKeyboardFlags(), 5);
        Assert.assertEquals(modes.mouseTrackingMode(), 1000);
        modes.appendAnsi("\u001b]133;C\u0007");
        modes.appendAnsi("\u001b[>1u\u001b[?1002h");
        Assert.assertEquals(modes.kittyKeyboardFlags(), 1);
        Assert.assertEquals(modes.mouseTrackingMode(), 1002);
        modes.appendAnsi("child-out\r\n");
        modes.appendAnsi("\u001b]133;D;0\u0007");
        Assert.assertEquals(modes.kittyKeyboardFlags(), 5);
        Assert.assertEquals(modes.mouseTrackingMode(), 1000);
        Assert.assertTrue(modes.lastCommandOutput().contains("child-out"), modes.lastCommandOutput());
    }

    @Test
    public void osc52ReadIsDeniedAndTmuxDcsWriteIsAccepted() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b]52;c;?\u0007");
        Assert.assertTrue(buf.drainOsc52Writes().isEmpty());
        String b64 = Base64.getEncoder().encodeToString("clip-ok".getBytes(StandardCharsets.UTF_8));
        buf.appendAnsi("\u001b]52;c;" + b64 + "\u0007");
        List<Osc52ClipboardArbiter.ClipboardWrite> writes = buf.drainOsc52Writes();
        Assert.assertEquals(writes.size(), 1);
        Assert.assertEquals(writes.get(0).text(), "clip-ok");
        String tmuxB64 =
                Base64.getEncoder().encodeToString("clip-tmux".getBytes(StandardCharsets.UTF_8));
        String dcs = "\u001bPtmux;\u001b\u001b]52;c;" + tmuxB64 + "\u0007\u001b\\";
        buf.appendAnsi(dcs);
        List<Osc52ClipboardArbiter.ClipboardWrite> tmuxWrites = buf.drainOsc52Writes();
        Assert.assertEquals(tmuxWrites.size(), 1);
        Assert.assertEquals(tmuxWrites.get(0).text(), "clip-tmux");
        buf.appendAnsi("\u001b]52;c;" + tmuxB64 + "\u0007");
        Assert.assertTrue(buf.drainOsc52Writes().isEmpty());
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
        Assert.assertEquals(split.snapshotPlainText(), bulk.snapshotPlainText());
        Assert.assertEquals(split.latestTitle(), bulk.latestTitle());
    }

    @Test
    public void unbracketedPasteConvertsCrAndSanitizerKeepsJavaAnnotations() {
        Assert.assertEquals(TerminalKeyEncoder.encodePaste("a\rb", false), "a\nb");
        Assert.assertEquals(TerminalKeyEncoder.encodePaste("a\r\nb", false), "a\nb");
        Assert.assertTrue(PasteSanitizer.requiresPasteConfirmation("a\rb"));
        Assert.assertTrue(PasteSanitizer.requiresPasteConfirmation("a\u0003b"));
        Assert.assertTrue(PasteSanitizer.requiresPasteConfirmation("a\u001bb"));
        Assert.assertFalse(PasteSanitizer.requiresPasteConfirmation("plain paste"));
        Assert.assertFalse(PasteSanitizer.requiresPasteConfirmation("tab\tok"));
        Assert.assertEquals(
                PasteSanitizer.neutralizeAtPathTokens("see @Test and @/etc/passwd"),
                "see @Test and @ /etc/passwd");
        Assert.assertEquals(
                PasteSanitizer.sanitizeForAgent("@../secret", AgentKind.CLI_AGENT).contains("@ "),
                true);
        Assert.assertEquals(PasteSanitizer.sanitizeForAgent("@../secret", AgentKind.CLAUDE), "@../secret");
    }

    @Test
    public void crushOpenCodeCliAgentCodexDetectorsAndSecurityScan() {
        Assert.assertEquals(AgentKind.fromWireName("crush"), AgentKind.CRUSH);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(List.of("Crush ready"), "crush"),
                AgentKind.CRUSH);
        Assert.assertEquals(
                TerminalSecurityWarningDetector.scan("opencode serve listening on 0.0.0.0:4096").kind(),
                TerminalSecurityWarningDetector.WarningKind.UNAUTH_OPENCODE_LISTENER);
        Assert.assertEquals(
                TerminalSecurityWarningDetector.scan("share https://opencode.ai/s/abc123").kind(),
                TerminalSecurityWarningDetector.WarningKind.PUBLIC_SHARE_URL);
        Assert.assertEquals(
                TerminalSecurityWarningDetector.scan("dev server localhost:3000").kind(),
                TerminalSecurityWarningDetector.WarningKind.NONE);
    }

    @Test
    public void bannerStabilizerDpopWatchStateAndHyperlinkPreview() {
        AgentQuestionBannerStabilizer stab = new AgentQuestionBannerStabilizer();
        Assert.assertFalse(stab.onPrompt("Allow once?", 1_000L));
        Assert.assertTrue(stab.onPrompt("Allow once?", 1_000L + AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS));
        stab.dismiss("Allow once?", 2_000L);
        Assert.assertFalse(stab.visible());
        DpopProofBuilder dpop = new DpopProofBuilder();
        String jti = dpop.newJti();
        Assert.assertTrue(dpop.acceptJti(jti, 10L));
        Assert.assertFalse(dpop.acceptJti(jti, 11L));
        WsEnvelope watch = WsEnvelope.sessionWatchState("sess-1", true, 42L);
        WsEnvelope decoded = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(watch));
        Assert.assertEquals(decoded.type(), WsEnvelope.TYPE_SESSION_WATCH_STATE);
        Assert.assertEquals(decoded.sessionId(), "sess-1");
        Assert.assertEquals(decoded.data(), "true");
        TerminalHyperlinkSupport.LinkPreview preview =
                TerminalHyperlinkSupport.previewForConfirmation("https://example.test/a");
        Assert.assertTrue(preview.openable());
        Assert.assertEquals(preview.host(), "example.test");
        Assert.assertFalse(TerminalHyperlinkSupport.previewForConfirmation("file:///etc/passwd").openable());
        Assert.assertFalse(TerminalHyperlinkSupport.mayPrefetch("https://cdn.example.test/x.png"));
        Assert.assertEquals(
                AguiInterruptEnvelope.ApprovalReach.fromWireName("this_conversation").label(),
                "Allow for this session");
        SessionSummary summary =
                new SessionSummary(
                        "s1", "agent", "/", 80, 24, "pty", true, 0, "", 1L,
                        SessionSummary.STATE_NEEDS_INPUT, "", 0L, 0L, false, 0, 0,
                        java.util.Collections.emptyList(), null, "crush");
        Assert.assertTrue(summary.stackedHeader().contains("NEEDS_INPUT"));
    }

    @Test
    public void kittyKeyboardOmittedFlagsDefaultToZero() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 32);
        buf.appendAnsi("\u001b[>u");
        Assert.assertEquals(buf.kittyKeyboardFlags(), 0);
        Assert.assertEquals(new ModifierStateMachine.Chord(true, false, false).kittyModParam(), 5);
    }
}
