package io.shafthq.chaosterm.android;

import android.view.MotionEvent;
import io.shafthq.chaosterm.core.VoicePttFrames;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class Wave34ApprovalAndVoiceTest {

    @Test
    public void obscuredTouchesAreRejectedAndPalettesStayPaired() {
        Assertions.assertThat(PhysicalTouchApprovalGuard.acceptTouchFlags(0)).isTrue();
        Assertions.assertThat(PhysicalTouchApprovalGuard.acceptTouchFlags(MotionEvent.FLAG_WINDOW_IS_OBSCURED)).isFalse();
        Assertions.assertThat(PhysicalTouchApprovalGuard.acceptTouchFlags(0x2)).isFalse();
        Assertions.assertThat(AguiInterruptApprovalSheet.usesSecureFlag()).isTrue();
        Assertions.assertThat(AguiInterruptApprovalSheet.paletteFor(false).isLight).isFalse();
        Assertions.assertThat(AguiInterruptApprovalSheet.paletteFor(true).isLight).isTrue();
        Assertions.assertThat(ReviewConfirmSheet.remainingMs(1_000L, 1_000L)).isEqualTo(ReviewConfirmSheet.COUNTDOWN_MS);
        Assertions.assertThat(ReviewConfirmSheet.remainingMs(1_000L, 1_000L + ReviewConfirmSheet.COUNTDOWN_MS)).isEqualTo(0L);
        Assertions.assertThat(ViewportMetricsCalculator.computeFixedRowHeightPx(36f, 3f, true)
                        < ViewportMetricsCalculator.computeFixedRowHeightPx(36f, 3f, false)).isTrue();
        Assertions.assertThat(ViewportMetricsCalculator.computeRowsForFixedHeight(720, 24f) >= 5).isTrue();
    }

    @Test
    public void voicePttIdleVadAndBargeInUseFakeClock() {
        final long[] now = new long[] {1_000L};
        VoicePttController denied = new VoicePttController(() -> false, () -> now[0]);
        Assertions.assertThat(denied.press("sid")).isFalse();
        Assertions.assertThat(denied.audioChunkCount()).isEqualTo(0);

        VoicePttController ptt = new VoicePttController(() -> true, () -> now[0]);
        Assertions.assertThat(ptt.press("sid")).isTrue();
        Assertions.assertThat(ptt.offerOpus("sid", new byte[] {9, 9})).isTrue();
        Assertions.assertThat(ptt.audioChunkCount()).isEqualTo(1);
        ptt.release("sid");
        Assertions.assertThat(ptt.offerOpus("sid", new byte[] {1})).isFalse();
        Assertions.assertThat(ptt.audioChunkCount()).isEqualTo(1);

        Assertions.assertThat(ptt.press("sid")).isTrue();
        now[0] += VoicePttController.VAD_SILENCE_CUTOFF_MS;
        ptt.tick();
        Assertions.assertThat(ptt.state()).isEqualTo(VoicePttController.State.CUTOFF);
        Assertions.assertThat(ptt.offerOpus("sid", new byte[] {2, 2})).isFalse();

        VoicePttController barge = new VoicePttController(() -> true, () -> now[0]);
        Assertions.assertThat(barge.press("sid")).isTrue();
        Assertions.assertThat(barge.bargeIn("sid")).isTrue();
        Assertions.assertThat(barge.state()).isEqualTo(VoicePttController.State.IDLE);

        // Fail-close abort on ACTION_CANCEL and onPause: emits VOICE_BARGE_IN_ABORT & clears staged transcript
        VoicePttController staged = new VoicePttController(() -> true, () -> now[0]);
        Assertions.assertThat(staged.press("sid-a")).isTrue();
        staged.stageTranscriptPreview("sid-a", "git status\r\nwhoami");
        staged.cancel("sid-a");
        Assertions.assertThat(staged.state()).isEqualTo(VoicePttController.State.IDLE);
        Assertions.assertThat(staged.stagedTranscript()).isEqualTo("");
        Assertions.assertThat(VoicePttFrames.decode(staged.lastEmittedFrame()).type()).isEqualTo(VoicePttFrames.TYPE_BARGE_IN);

        Assertions.assertThat(staged.press("sid-a")).isTrue();
        staged.stageTranscriptPreview("sid-a", "echo staged");
        staged.onPause("sid-a");
        Assertions.assertThat(staged.state()).isEqualTo(VoicePttController.State.IDLE);
        Assertions.assertThat(staged.stagedTranscript()).isEqualTo("");
        Assertions.assertThat(VoicePttFrames.decode(staged.lastEmittedFrame()).type()).isEqualTo(VoicePttFrames.TYPE_BARGE_IN);

        // Session-bound preview staging rejects cross-session consumption and prevents auto-Enter
        String preview = staged.stageTranscriptPreview("sid-a", "git status\r\nwhoami");
        Assertions.assertThat(preview).isEqualTo("git status whoami");
        Assertions.assertThat(preview.contains("\n")).isFalse();
        Assertions.assertThat(staged.consumeStagedTranscript("sid-other", true)).isEqualTo("");
        Assertions.assertThat(staged.stagedTranscript()).isEqualTo("");

        staged.stageTranscriptPreview("sid-a", "git status");
        Assertions.assertThat(staged.consumeStagedTranscript("sid-a", false)).isEqualTo("git status");
        Assertions.assertThat(staged.stagedTranscript()).isEqualTo("");
        staged.stageTranscriptPreview("sid-a", "mvn test");
        Assertions.assertThat(staged.consumeStagedTranscript("sid-a", true)).isEqualTo("mvn test\n");
        // Unbound empty sessionId must NOT be consumed by a non-empty target session
        staged.stageTranscriptPreview("", "echo unbound");
        Assertions.assertThat(staged.consumeStagedTranscript("sid-a", true)).isEqualTo("");
        Assertions.assertThat(staged.stagedTranscript()).isEqualTo("");

        // Emitted frame history stays bounded at MAX_EMITTED_FRAMES while emittedCount increments monotonically
        VoicePttController bounded = new VoicePttController(() -> true, () -> now[0]);
        Assertions.assertThat(bounded.press("sid-b")).isTrue();
        for (int i = 0; i < VoicePttController.MAX_EMITTED_FRAMES + 10; i++) {
            Assertions.assertThat(bounded.offerOpus("sid-b", new byte[] {1, 2})).isTrue();
        }
        Assertions.assertThat(bounded.emittedFrames().size()).isEqualTo(VoicePttController.MAX_EMITTED_FRAMES);
        Assertions.assertThat(bounded.emittedCount()).isEqualTo(VoicePttController.MAX_EMITTED_FRAMES + 11L);
    }

    @Test
    public void statusPillRedactsSecretsAndNeverEmitsSigwinch() {
        Assertions.assertThat(StatusPillOverlay.formatLabel("Authorization: Bearer tok_live_123").contains("tok_live_123")).isFalse();
        Assertions.assertThat(StatusPillOverlay.formatLabel(null)).isEqualTo("");
        Assertions.assertThat(StatusPillOverlay.formatQuotaBadge(-32003)).isEqualTo("QUOTA-32003");
        Assertions.assertThat(StatusPillOverlay.formatQuotaBadge(0)).isEqualTo("");
        Assertions.assertThat(AguiInterruptApprovalSheet.emitsSigwinch()).isFalse();
    }
}
