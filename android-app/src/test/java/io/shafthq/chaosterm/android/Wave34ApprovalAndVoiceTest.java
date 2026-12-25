package io.shafthq.chaosterm.android;

import android.view.MotionEvent;
import io.shafthq.chaosterm.core.VoicePttFrames;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class Wave34ApprovalAndVoiceTest {

    @Test
    public void obscuredTouchesAreRejectedAndPalettesStayPaired() {
        Assert.assertTrue(PhysicalTouchApprovalGuard.acceptTouchFlags(0));
        Assert.assertFalse(
                PhysicalTouchApprovalGuard.acceptTouchFlags(MotionEvent.FLAG_WINDOW_IS_OBSCURED));
        Assert.assertFalse(PhysicalTouchApprovalGuard.acceptTouchFlags(0x2));
        Assert.assertTrue(AguiInterruptApprovalSheet.usesSecureFlag());
        Assert.assertFalse(AguiInterruptApprovalSheet.paletteFor(false).isLight);
        Assert.assertTrue(AguiInterruptApprovalSheet.paletteFor(true).isLight);
        Assert.assertEquals(ReviewConfirmSheet.remainingMs(1_000L, 1_000L), ReviewConfirmSheet.COUNTDOWN_MS);
        Assert.assertEquals(ReviewConfirmSheet.remainingMs(1_000L, 1_000L + ReviewConfirmSheet.COUNTDOWN_MS), 0L);
        Assert.assertTrue(
                ViewportMetricsCalculator.computeFixedRowHeightPx(36f, 3f, true)
                        < ViewportMetricsCalculator.computeFixedRowHeightPx(36f, 3f, false));
        Assert.assertTrue(ViewportMetricsCalculator.computeRowsForFixedHeight(720, 24f) >= 5);
    }

    @Test
    public void voicePttIdleVadAndBargeInUseFakeClock() {
        final long[] now = new long[] {1_000L};
        VoicePttController denied = new VoicePttController(() -> false, () -> now[0]);
        Assert.assertFalse(denied.press("sid"));
        Assert.assertEquals(denied.audioChunkCount(), 0);

        VoicePttController ptt = new VoicePttController(() -> true, () -> now[0]);
        Assert.assertTrue(ptt.press("sid"));
        Assert.assertTrue(ptt.offerOpus("sid", new byte[] {9, 9}));
        Assert.assertEquals(ptt.audioChunkCount(), 1);
        ptt.release("sid");
        Assert.assertFalse(ptt.offerOpus("sid", new byte[] {1}));
        Assert.assertEquals(ptt.audioChunkCount(), 1);

        Assert.assertTrue(ptt.press("sid"));
        now[0] += VoicePttController.VAD_SILENCE_CUTOFF_MS;
        ptt.tick();
        Assert.assertEquals(ptt.state(), VoicePttController.State.CUTOFF);
        Assert.assertFalse(ptt.offerOpus("sid", new byte[] {2, 2}));

        VoicePttController barge = new VoicePttController(() -> true, () -> now[0]);
        Assert.assertTrue(barge.press("sid"));
        Assert.assertTrue(barge.bargeIn("sid"));
        Assert.assertEquals(barge.state(), VoicePttController.State.IDLE);

        // Fail-close abort on ACTION_CANCEL and onPause: emits VOICE_BARGE_IN_ABORT & clears staged transcript
        VoicePttController staged = new VoicePttController(() -> true, () -> now[0]);
        Assert.assertTrue(staged.press("sid-a"));
        staged.stageTranscriptPreview("sid-a", "git status\r\nwhoami");
        staged.cancel("sid-a");
        Assert.assertEquals(staged.state(), VoicePttController.State.IDLE);
        Assert.assertEquals(staged.stagedTranscript(), "");
        Assert.assertEquals(
                VoicePttFrames.decode(staged.lastEmittedFrame()).type(),
                VoicePttFrames.TYPE_BARGE_IN);

        Assert.assertTrue(staged.press("sid-a"));
        staged.stageTranscriptPreview("sid-a", "echo staged");
        staged.onPause("sid-a");
        Assert.assertEquals(staged.state(), VoicePttController.State.IDLE);
        Assert.assertEquals(staged.stagedTranscript(), "");
        Assert.assertEquals(
                VoicePttFrames.decode(staged.lastEmittedFrame()).type(),
                VoicePttFrames.TYPE_BARGE_IN);

        // Session-bound preview staging rejects cross-session consumption and prevents auto-Enter
        String preview = staged.stageTranscriptPreview("sid-a", "git status\r\nwhoami");
        Assert.assertEquals(preview, "git status whoami");
        Assert.assertFalse(preview.contains("\n"));
        Assert.assertEquals(staged.consumeStagedTranscript("sid-other", true), "");
        Assert.assertEquals(staged.stagedTranscript(), "");

        staged.stageTranscriptPreview("sid-a", "git status");
        Assert.assertEquals(staged.consumeStagedTranscript("sid-a", false), "git status");
        Assert.assertEquals(staged.stagedTranscript(), "");
        staged.stageTranscriptPreview("sid-a", "mvn test");
        Assert.assertEquals(staged.consumeStagedTranscript("sid-a", true), "mvn test\n");
        // Unbound empty sessionId must NOT be consumed by a non-empty target session
        staged.stageTranscriptPreview("", "echo unbound");
        Assert.assertEquals(staged.consumeStagedTranscript("sid-a", true), "");
        Assert.assertEquals(staged.stagedTranscript(), "");

        // Emitted frame history stays bounded at MAX_EMITTED_FRAMES while emittedCount increments monotonically
        VoicePttController bounded = new VoicePttController(() -> true, () -> now[0]);
        Assert.assertTrue(bounded.press("sid-b"));
        for (int i = 0; i < VoicePttController.MAX_EMITTED_FRAMES + 10; i++) {
            Assert.assertTrue(bounded.offerOpus("sid-b", new byte[] {1, 2}));
        }
        Assert.assertEquals(bounded.emittedFrames().size(), VoicePttController.MAX_EMITTED_FRAMES);
        Assert.assertEquals(bounded.emittedCount(), VoicePttController.MAX_EMITTED_FRAMES + 11L);
    }

    @Test
    public void statusPillRedactsSecretsAndNeverEmitsSigwinch() {
        Assert.assertFalse(StatusPillOverlay.formatLabel("Authorization: Bearer tok_live_123").contains("tok_live_123"));
        Assert.assertEquals(StatusPillOverlay.formatLabel(null), "");
        Assert.assertEquals(StatusPillOverlay.formatQuotaBadge(-32003), "QUOTA-32003");
        Assert.assertEquals(StatusPillOverlay.formatQuotaBadge(0), "");
        Assert.assertFalse(AguiInterruptApprovalSheet.emitsSigwinch());
    }
}
