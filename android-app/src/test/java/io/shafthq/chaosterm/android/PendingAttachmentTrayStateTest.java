package io.shafthq.chaosterm.android;

import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class PendingAttachmentTrayStateTest {

    @Test
    public void uploadProgressCommitRemoveAndSendWithEmptyDraft() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment img =
                state.addUploading(
                        "fp_b1_0", "sess-1", "shot.png", "image/png", 2048L, "content://media/1", false);

        Assertions.assertThat(img.status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        Assertions.assertThat(img.progressPct()).isEqualTo(0);
        Assertions.assertThat(state.hasUploadingForSession("sess-1")).isTrue();
        Assertions.assertThat(state.totalCountForSession("sess-1")).isEqualTo(1);
        Assertions.assertThat(state.readyCountForSession("sess-1")).isEqualTo(0);

        Assertions.assertThat(state.updateProgress("fp_b1_0", 45)).isTrue();
        Assertions.assertThat(state.updateProgress("fp_b1_0", 45)).isFalse();
        Assertions.assertThat(state.updateProgress("fp_b1_0", 140)).isTrue();
        Assertions.assertThat(state.findById(img.id()).progressPct()).isEqualTo(100);
        Assertions.assertThat(state.updateProgress("fp_b1_0", -5)).isTrue();
        Assertions.assertThat(state.findById(img.id()).progressPct()).isEqualTo(0);

        Assertions.assertThat(
                        state.markCommitted(
                                "fp_b1_0",
                                "/tmp/stage/shot.png",
                                "'/tmp/stage/shot.png'",
                                false,
                                false))
                .isTrue();
        Assertions.assertThat(state.hasUploadingForSession("sess-1")).isFalse();
        Assertions.assertThat(state.readyCountForSession("sess-1")).isEqualTo(1);
        // Late progress or failure after commit must be ignored
        Assertions.assertThat(state.updateProgress("fp_b1_0", 50)).isFalse();
        Assertions.assertThat(state.markFailed("fp_b1_0", "TIMEOUT")).isFalse();

        // Send with empty draft still dispatches attached token
        Assertions.assertThat(state.composeSubmissionDraft("sess-1", "")).isEqualTo("'/tmp/stage/shot.png'");
        Assertions.assertThat(state.composeSubmissionDraft("sess-1", "   ")).isEqualTo("'/tmp/stage/shot.png'");
        Assertions.assertThat(state.composeSubmissionDraft("sess-1", "explain this"))
                .isEqualTo("'/tmp/stage/shot.png' explain this");

        PendingAttachmentTrayState.SendBatch batch = state.consumeReadyAttachmentsForSend("sess-1", "");
        Assertions.assertThat(batch.hasPayload()).isTrue();
        Assertions.assertThat(batch.composedDraft()).isEqualTo("'/tmp/stage/shot.png'");
        Assertions.assertThat(batch.consumedItems()).hasSize(1);
        Assertions.assertThat(batch.skippedStageOnlyCount()).isEqualTo(0);
        Assertions.assertThat(state.totalCountForSession("sess-1")).isEqualTo(0);
        Assertions.assertThat(state.containsTransferId("fp_b1_0")).isFalse();
    }

    @Test
    public void shellAgentAtAndStageOnlyCompositionPreservesNonSendableItems() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment shell =
                state.addUploading("fp_1", "s1", "a.txt", "text/plain", 12L, "file:///tmp/a.txt", false);
        PendingAttachmentTrayState.PendingAttachment agentAt =
                state.addUploading("fp_2", "s1", "b.json", "application/json", 24L, "file:///tmp/b.json", false);
        PendingAttachmentTrayState.PendingAttachment stageOnly =
                state.addUploading("fp_3", "s1", "c.pdf", "application/pdf", 36L, "file:///tmp/c.pdf", true);
        PendingAttachmentTrayState.PendingAttachment failed =
                state.addUploading("fp_4", "s1", "d.zip", "application/zip", 48L, "file:///tmp/d.zip", false);

        state.markCommitted("fp_1", "/tmp/a.txt", "/tmp/a.txt", false, false);
        state.markCommitted("fp_2", "/tmp/b.json", "@/tmp/b.json", true, false);
        state.markCommitted("fp_3", "/tmp/c.pdf", "", true, true);
        state.markFailed("fp_4", "IO_ERROR");

        Assertions.assertThat(state.readyCountForSession("s1")).isEqualTo(3);
        Assertions.assertThat(state.composeSubmissionDraft("s1", "summarize"))
                .isEqualTo("/tmp/a.txt @/tmp/b.json summarize");
        Assertions.assertThat(state.composeSubmissionDraft("s1", "\nline2"))
                .isEqualTo("/tmp/a.txt @/tmp/b.json\nline2");

        PendingAttachmentTrayState.SendBatch batch = state.consumeReadyAttachmentsForSend("s1", "go");
        Assertions.assertThat(batch.composedDraft()).isEqualTo("/tmp/a.txt @/tmp/b.json go");
        Assertions.assertThat(batch.consumedItems())
                .extracting(PendingAttachmentTrayState.PendingAttachment::id)
                .containsExactly(shell.id(), agentAt.id());
        Assertions.assertThat(batch.skippedStageOnlyCount()).isEqualTo(1);

        // STAGE_ONLY and FAILED remain in tray
        Assertions.assertThat(state.itemsForSession("s1"))
                .extracting(PendingAttachmentTrayState.PendingAttachment::id)
                .containsExactly(stageOnly.id(), failed.id());
        Assertions.assertThat(state.consumeReadyAttachmentsForSend("s1", "").hasPayload()).isFalse();
        Assertions.assertThat(state.consumeReadyAttachmentsForSend("s1", "").skippedStageOnlyCount()).isEqualTo(1);
    }

    @Test
    public void removeCancelDisconnectAndSessionIsolation() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment a1 =
                state.addUploading("fp_a1", "sess-A", "a1.png", "image/png", 100L, "content://a/1", false);
        PendingAttachmentTrayState.PendingAttachment a2 =
                state.addUploading("fp_a2", "sess-A", "a2.png", "image/png", 200L, "content://a/2", false);
        PendingAttachmentTrayState.PendingAttachment b1 =
                state.addUploading("fp_b1", "sess-B", "b1.txt", "text/plain", 300L, "content://b/1", false);

        state.markCommitted("fp_b1", "/tmp/b1.txt", "/tmp/b1.txt", false, false);

        // Session A uploading does not block Session B
        Assertions.assertThat(state.hasUploadingForSession("sess-A")).isTrue();
        Assertions.assertThat(state.hasUploadingForSession("sess-B")).isFalse();
        Assertions.assertThat(state.itemsForSession("sess-B")).hasSize(1);

        // Removing an uploading item prevents stale commit/progress from re-adding it
        PendingAttachmentTrayState.PendingAttachment removed = state.removeById(a1.id());
        Assertions.assertThat(removed).isNotNull();
        Assertions.assertThat(removed.status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        Assertions.assertThat(state.markCommitted("fp_a1", "/tmp/a1.png", "/tmp/a1.png", false, false)).isFalse();
        Assertions.assertThat(state.updateProgress("fp_a1", 80)).isFalse();

        // Disconnect marks only uploading items failed; READY items stay ready
        Assertions.assertThat(state.markAllUploadingFailed(null, "DISCONNECTED")).isEqualTo(1);
        Assertions.assertThat(state.findById(a2.id()).status()).isEqualTo(PendingAttachmentTrayState.Status.FAILED);
        Assertions.assertThat(state.findById(a2.id()).errorCode()).isEqualTo("DISCONNECTED");
        Assertions.assertThat(state.findById(b1.id()).status()).isEqualTo(PendingAttachmentTrayState.Status.READY);

        // clearSession removes only targeted session
        List<PendingAttachmentTrayState.PendingAttachment> clearedA = state.clearSession("sess-A");
        Assertions.assertThat(clearedA).hasSize(1);
        Assertions.assertThat(state.totalCountForSession("sess-A")).isEqualTo(0);
        Assertions.assertThat(state.totalCountForSession("sess-B")).isEqualTo(1);

        // Snapshot returned by itemsForSession is immutable
        Assertions.assertThatThrownBy(() -> state.itemsForSession("sess-B").clear())
                .isInstanceOf(UnsupportedOperationException.class);

        state.clearAll();
        Assertions.assertThat(state.totalCountForSession("sess-B")).isEqualTo(0);
    }

    @Test
    public void formatBytesBadgesAndPreviewPredicates() {
        Assertions.assertThat(PendingAttachmentTrayState.formatBytes(-1L)).isEqualTo("Unknown size");
        Assertions.assertThat(PendingAttachmentTrayState.formatBytes(512L)).isEqualTo("512 B");
        Assertions.assertThat(PendingAttachmentTrayState.formatBytes(1536L)).isEqualTo("1.5 KB");
        Assertions.assertThat(PendingAttachmentTrayState.formatBytes(2L * 1024L * 1024L)).isEqualTo("2.0 MB");
        Assertions.assertThat(PendingAttachmentTrayState.formatBytes(3L * 1024L * 1024L * 1024L)).isEqualTo("3.00 GB");

        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("image/png", "photo.bin")).isEqualTo("IMG");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("application/octet-stream", "shot.JPEG")).isEqualTo("IMG");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("application/pdf", "report")).isEqualTo("PDF");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("application/zip", "archive")).isEqualTo("ZIP");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("application/json", "data")).isEqualTo("JSON");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("text/plain; charset=utf-8", "notes")).isEqualTo("TXT");
        Assertions.assertThat(PendingAttachmentTrayState.badgeLabelFor("application/octet-stream", "app.bin")).isEqualTo("FILE");

        Assertions.assertThat(PendingAttachmentTrayState.isImageAttachment("image/webp", "x")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isImageAttachment("image/svg+xml", "x.svg")).isFalse();
        Assertions.assertThat(PendingAttachmentTrayState.isImageAttachment("application/octet-stream", "x.png")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("text/markdown", "a.md")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/json", "a.json")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/octet-stream", "notes.md")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/octet-stream", "cfg.yaml")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/octet-stream", "data.json")).isTrue();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/octet-stream", "app.bin")).isFalse();
        Assertions.assertThat(PendingAttachmentTrayState.isTextPreviewable("application/pdf", "a.pdf")).isFalse();
    }

    @Test
    public void commitWithEmptyShellArgFailsAndDuplicateTransferIdReplaces() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment first =
                state.addUploading("fp_dup", "s1", "old.txt", "text/plain", 10L, "content://1", false);
        PendingAttachmentTrayState.PendingAttachment second =
                state.addUploading("fp_dup", "s1", "new.txt", "text/plain", 20L, "content://2", false);
        Assertions.assertThat(state.totalCountForSession("s1")).isEqualTo(1);
        Assertions.assertThat(state.findById(first.id())).isNull();
        Assertions.assertThat(state.findById(second.id()).displayName()).isEqualTo("new.txt");

        // Non-stageOnly commit without formattedShellArg must fail instead of looking sendable
        Assertions.assertThat(state.markCommitted("fp_dup", "/tmp/new.txt", "   ", false, false)).isTrue();
        PendingAttachmentTrayState.PendingAttachment after = state.findById(second.id());
        Assertions.assertThat(after.status()).isEqualTo(PendingAttachmentTrayState.Status.FAILED);
        Assertions.assertThat(after.errorCode()).isEqualTo("MISSING_SHELL_ARG");
        Assertions.assertThat(after.isSendable()).isFalse();

        // Scoped markAllUploadingFailed leaves other session uploading intact
        PendingAttachmentTrayState.PendingAttachment u1 =
                state.addUploading("fp_u1", "s1", "a.bin", "application/octet-stream", 5L, "content://a", false);
        PendingAttachmentTrayState.PendingAttachment u2 =
                state.addUploading("fp_u2", "s2", "b.bin", "application/octet-stream", 5L, "content://b", false);
        Assertions.assertThat(state.markAllUploadingFailed("s1", "TIMEOUT")).isEqualTo(1);
        Assertions.assertThat(state.findById(u1.id()).status()).isEqualTo(PendingAttachmentTrayState.Status.FAILED);
        Assertions.assertThat(state.findById(u1.id()).errorCode()).isEqualTo("TIMEOUT");
        Assertions.assertThat(state.findById(u2.id()).status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
    }

    @Test
    public void trimUtf8TailAndComputeInSampleSizePreserveValidBoundaries() {
        byte[] ascii = "hello".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(ascii, 5)).isEqualTo(5);

        byte[] twoByte = new byte[] {(byte) 0xC3, (byte) 0xA9}; // é
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(twoByte, 2)).isEqualTo(2);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(twoByte, 1)).isEqualTo(0);

        byte[] threeByte = new byte[] {'a', (byte) 0xE4, (byte) 0xB8, (byte) 0xAD}; // a中
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(threeByte, 4)).isEqualTo(4);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(threeByte, 3)).isEqualTo(1);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(threeByte, 2)).isEqualTo(1);

        byte[] fourByte = new byte[] {(byte) 0xF0, (byte) 0x9F, (byte) 0x98, (byte) 0x80}; // 😀
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(fourByte, 4)).isEqualTo(4);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(fourByte, 3)).isEqualTo(0);
        Assertions.assertThat(AndroidRichFilePasteController.trimUtf8Tail(null, 10)).isEqualTo(0);

        Assertions.assertThat(AndroidRichFilePasteController.computeInSampleSize(96, 96, 96)).isEqualTo(1);
        Assertions.assertThat(AndroidRichFilePasteController.computeInSampleSize(192, 96, 96)).isEqualTo(2);
        Assertions.assertThat(AndroidRichFilePasteController.computeInSampleSize(4000, 3000, 1280)).isEqualTo(4);
        Assertions.assertThat(AndroidRichFilePasteController.computeInSampleSize(0, 0, 96)).isEqualTo(1);
    }

    @Test
    public void requeueFailedForRetryPreservesSlotAndEnforcesStateGuards() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment first =
                state.addUploading("fp_1", "s1", "a.png", "image/png", 1024L, "content://a/1", false);
        PendingAttachmentTrayState.PendingAttachment second =
                state.addUploading("fp_2", "s1", "b.png", "image/png", 2048L, "content://a/2", false);
        state.markCommitted("fp_2", "/tmp/b.png", "/tmp/b.png", false, false);

        // Cannot retry UPLOADING or READY items
        Assertions.assertThat(state.requeueFailedForRetry(first.id(), "fp_retry_u", "a.png", 1024L, "image/png", false))
                .isNull();
        Assertions.assertThat(state.requeueFailedForRetry(second.id(), "fp_retry_r", "b.png", 2048L, "image/png", false))
                .isNull();

        state.updateProgress("fp_1", 63);
        state.markFailed("fp_1", "DISCONNECTED");

        // Rejects blank transferId and transferId owned by another item
        Assertions.assertThatThrownBy(
                        () -> state.requeueFailedForRetry(first.id(), "  ", "a.png", 1024L, "image/png", false))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(
                        () -> state.requeueFailedForRetry(first.id(), "fp_2", "a.png", 1024L, "image/png", false))
                .isInstanceOf(IllegalArgumentException.class);

        PendingAttachmentTrayState.PendingAttachment requeued =
                state.requeueFailedForRetry(first.id(), "fp_retry_1", "a-orig.png", 3000L, "IMAGE/PNG; charset=utf-8", true);
        Assertions.assertThat(requeued).isNotNull();
        Assertions.assertThat(requeued.id()).isEqualTo(first.id());
        Assertions.assertThat(requeued.displayName()).isEqualTo("a-orig.png");
        Assertions.assertThat(requeued.transferId()).isEqualTo("fp_retry_1");
        Assertions.assertThat(requeued.status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        Assertions.assertThat(requeued.progressPct()).isEqualTo(0);
        Assertions.assertThat(requeued.errorCode()).isEmpty();
        Assertions.assertThat(requeued.sizeBytes()).isEqualTo(3000L);
        Assertions.assertThat(requeued.mimeType()).isEqualTo("image/png");
        Assertions.assertThat(requeued.stageOnly()).isTrue();
        Assertions.assertThat(state.containsTransferId("fp_1")).isFalse();
        Assertions.assertThat(state.containsTransferId("fp_retry_1")).isTrue();
        Assertions.assertThat(state.itemsForSession("s1"))
                .extracting(PendingAttachmentTrayState.PendingAttachment::id)
                .containsExactly(first.id(), second.id());

        // Stale error/commit on old transferId is ignored; updateUploadMetadata syncs downscaled metadata while UPLOADING
        Assertions.assertThat(state.markFailed("fp_1", "TIMEOUT")).isFalse();
        Assertions.assertThat(state.updateUploadMetadata("fp_retry_1", "a.jpg", "IMAGE/JPEG; charset=utf-8", 412L))
                .isTrue();
        Assertions.assertThat(state.updateUploadMetadata("fp_retry_1", "a.jpg", "  ", 412L))
                .isFalse();
        Assertions.assertThat(state.updateUploadMetadata("fp_retry_1", "a.jpg", "image/jpeg", 412L))
                .isFalse();
        PendingAttachmentTrayState.PendingAttachment synced = state.findById(first.id());
        Assertions.assertThat(synced.displayName()).isEqualTo("a.jpg");
        Assertions.assertThat(synced.mimeType()).isEqualTo("image/jpeg");
        Assertions.assertThat(synced.sizeBytes()).isEqualTo(412L);
        Assertions.assertThat(synced.localUriString()).isEqualTo("content://a/1");
        // Retrying after a downscaled failure restores original displayName/mime/size
        state.markFailed("fp_retry_1", "DISCONNECTED");
        PendingAttachmentTrayState.PendingAttachment retriedAgain =
                state.requeueFailedForRetry(first.id(), "fp_retry_2", "a-orig.png", 3000L, "image/png", false);
        Assertions.assertThat(retriedAgain).isNotNull();
        Assertions.assertThat(retriedAgain.displayName()).isEqualTo("a-orig.png");
        Assertions.assertThat(retriedAgain.mimeType()).isEqualTo("image/png");
        Assertions.assertThat(retriedAgain.sizeBytes()).isEqualTo(3000L);
        Assertions.assertThat(state.markCommitted("fp_retry_2", "/tmp/a-orig.png", "", false, true)).isTrue();
        Assertions.assertThat(state.updateUploadMetadata("fp_retry_2", "late.jpg", "image/jpeg", 10L)).isFalse();
        Assertions.assertThat(state.findById(first.id()).status()).isEqualTo(PendingAttachmentTrayState.Status.READY);
        Assertions.assertThat(state.requeueFailedForRetry("missing", "fp_x", "x.png", 10L, "image/png", false)).isNull();
    }

    @Test
    public void cellularFastPredicatesSampleSizesAndPermissionRevocationClassification() {
        long twoMb = 2L * 1024L * 1024L;
        Assertions.assertThat(AndroidRichFilePasteController.normalizeImageQuality(null))
                .isEqualTo(AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL);
        Assertions.assertThat(AndroidRichFilePasteController.normalizeImageQuality("unknown"))
                .isEqualTo(AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL);
        Assertions.assertThat(AndroidRichFilePasteController.normalizeImageQuality(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST))
                .isEqualTo(AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST);

        // Original Quality default never downscales
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL, "image/png", "shot.png", twoMb + 1L))
                .isFalse();
        // Cellular Fast downscales only >2 MB non-SVG, non-GIF images
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "image/png", "shot.png", twoMb + 1L))
                .isTrue();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "image/png", "shot.png", twoMb))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "image/png", "shot.png", -1L))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "image/svg+xml", "vec.svg", twoMb + 500L))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "image/gif", "anim.gif", twoMb + 500L))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "application/pdf", "doc.pdf", twoMb + 500L))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "application/octet-stream", "anim.GIF", twoMb + 500L))
                .isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.shouldDownscaleForCellularFast(
                        AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST, "application/octet-stream", "shot.jpeg", twoMb + 1L))
                .isTrue();

        // Cellular sample size avoids overshooting 1080x2400 screenshots down to 540x1200 and caps huge rasters
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(1080, 2400, 1600)).isEqualTo(1);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(4000, 3000, 1600)).isEqualTo(2);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(8000, 6000, 1600)).isEqualTo(4);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(800, 600, 1600)).isEqualTo(1);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(20000, 20000, 1600)).isEqualTo(8);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(10000, 10000, 5000)).isEqualTo(4);
        Assertions.assertThat(AndroidRichFilePasteController.computeCellularInSampleSize(0, 100, 1600)).isEqualTo(1);

        Assertions.assertThat(AndroidRichFilePasteController.replaceExtensionForJpeg("shot.png")).isEqualTo("shot.jpg");
        Assertions.assertThat(AndroidRichFilePasteController.replaceExtensionForJpeg("photo.HEIC")).isEqualTo("photo.jpg");
        Assertions.assertThat(AndroidRichFilePasteController.replaceExtensionForJpeg("capture")).isEqualTo("capture.jpg");

        Assertions.assertThat(AndroidRichFilePasteController.isPermissionRevokedException(
                        new SecurityException("Permission Denial: reading com.example provider"))).isTrue();
        Assertions.assertThat(AndroidRichFilePasteController.isPermissionRevokedException(
                        new SecurityException("Self content provider URIs are forbidden"))).isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.isPermissionRevokedException(
                        new SecurityException("Refusing forbidden /data file URI path"))).isFalse();
        Assertions.assertThat(AndroidRichFilePasteController.isPermissionRevokedException(
                        new java.io.IOException("Permission denied"))).isFalse();
    }

    @Test
    public void monotonicProgressVerifyingLabelParityAndLateTimeoutRescue() {
        PendingAttachmentTrayState state = new PendingAttachmentTrayState();
        long totalBytes = 530_944L; // 518.5 KiB screenshot
        PendingAttachmentTrayState.PendingAttachment att =
                state.addUploading("fp_340_0", "sess-5g", "Screenshot.png", "image/png", totalBytes, "content://media/340", false);

        // Local-buffered progress is strictly capped <= 90% even if all bytes hit TCP buffer locally.
        int local1 = AndroidRichFilePasteController.computeLocalBufferedPct(65_536L, totalBytes);
        int localFull = AndroidRichFilePasteController.computeLocalBufferedPct(totalBytes, totalBytes);
        Assertions.assertThat(local1).isBetween(1, 90);
        Assertions.assertThat(localFull).isEqualTo(90);

        Assertions.assertThat(state.advanceProgressMonotonic("fp_340_0", local1)).isTrue();
        PendingAttachmentTrayState.PendingAttachment afterLocal1 = state.findById(att.id());
        Assertions.assertThat(afterLocal1.progressPct()).isEqualTo(local1);
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(afterLocal1))
                .isEqualTo("\u2191 " + local1 + "%");
        Assertions.assertThat(
                        AndroidRichFilePasteController.formatUploadPillLabel(
                                "Screenshot.png", 1, 1, afterLocal1.progressPct(), 65_536L, totalBytes, afterLocal1.verifying()))
                .contains(local1 + "%");

        // Regression attempts must be ignored by advanceProgressMonotonic.
        Assertions.assertThat(state.advanceProgressMonotonic("fp_340_0", local1 - 5)).isFalse();
        Assertions.assertThat(state.findById(att.id()).progressPct()).isEqualTo(local1);

        // Daemon-confirmed PHASE_PROGRESS advances monotonically up to 99%.
        int daemonMid = AndroidRichFilePasteController.computeDaemonConfirmedPct(327_680L, totalBytes);
        Assertions.assertThat(daemonMid).isGreaterThan(local1).isLessThan(99);
        Assertions.assertThat(state.advanceProgressMonotonic("fp_340_0", daemonMid)).isTrue();
        PendingAttachmentTrayState.PendingAttachment afterDaemonMid = state.findById(att.id());
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(afterDaemonMid))
                .isEqualTo("\u2191 " + daemonMid + "%");
        Assertions.assertThat(
                        AndroidRichFilePasteController.formatUploadPillLabel(
                                "Screenshot.png", 1, 1, afterDaemonMid.progressPct(), 327_680L, totalBytes, false))
                .contains(daemonMid + "%");

        // END transitions both card and top pill to Verifying... 99% until PHASE_COMMITTED.
        Assertions.assertThat(state.markVerifying("fp_340_0")).isTrue();
        Assertions.assertThat(state.advanceProgressMonotonic("fp_340_0", 95)).isFalse();
        PendingAttachmentTrayState.PendingAttachment verifying = state.findById(att.id());
        Assertions.assertThat(verifying.verifying()).isTrue();
        Assertions.assertThat(verifying.progressPct()).isEqualTo(99);
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(verifying))
                .isEqualTo("Verifying\u2026 99%");
        Assertions.assertThat(
                        AndroidRichFilePasteController.formatUploadPillLabel(
                                "Screenshot.png", 1, 1, verifying.progressPct(), totalBytes, totalBytes, verifying.verifying()))
                .contains("Verifying\u2026 99%");

        // Transient TIMEOUT fails the card, but late PHASE_COMMITTED for same session rescues it to READY (100%).
        Assertions.assertThat(state.markFailed("fp_340_0", "TIMEOUT")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(state.findById(att.id())))
                .isEqualTo("\u2715 Failed");
        // Wrong session must NOT rescue.
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_340_0", "other-session", "/stage/Screenshot.png", "'/stage/Screenshot.png'", false))
                .isNull();
        // Blank shell arg for non-stageOnly must NOT rescue.
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_340_0", "sess-5g", "/stage/Screenshot.png", "   ", false))
                .isNull();
        // Matching session rescues cleanly to READY (100%).
        PendingAttachmentTrayState.PendingAttachment rescued =
                state.rescueTimedOutCommit("fp_340_0", "sess-5g", "/stage/Screenshot.png", "'/stage/Screenshot.png'", false);
        Assertions.assertThat(rescued).isNotNull();
        Assertions.assertThat(rescued.status()).isEqualTo(PendingAttachmentTrayState.Status.READY);
        Assertions.assertThat(rescued.progressPct()).isEqualTo(100);
        Assertions.assertThat(rescued.verifying()).isFalse();
        Assertions.assertThat(rescued.errorCode()).isEmpty();
        Assertions.assertThat(rescued.isSendable()).isTrue();
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(rescued))
                .isEqualTo("\u2713 Ready");

        // User-cancelled, disconnected, or removed cards must NEVER be rescued by late PHASE_COMMITTED.
        PendingAttachmentTrayState.PendingAttachment cancelled =
                state.addUploading("fp_cancel", "sess-5g", "c.png", "image/png", 1024L, "content://c", false);
        state.markFailed("fp_cancel", "CANCELLED");
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_cancel", "sess-5g", "/stage/c.png", "'/stage/c.png'", false))
                .isNull();
        Assertions.assertThat(state.findById(cancelled.id()).status())
                .isEqualTo(PendingAttachmentTrayState.Status.FAILED);

        PendingAttachmentTrayState.PendingAttachment removed =
                state.addUploading("fp_rem", "sess-5g", "r.png", "image/png", 1024L, "content://r", false);
        state.markFailed("fp_rem", "TIMEOUT");
        state.removeById(removed.id());
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_rem", "sess-5g", "/stage/r.png", "'/stage/r.png'", false))
                .isNull();

        // Disconnected or invalidated-after-disconnect timed-out cards must NOT be rescued.
        PendingAttachmentTrayState.PendingAttachment disc =
                state.addUploading("fp_disc", "sess-5g", "d.png", "image/png", 1024L, "content://d", false);
        state.markFailed("fp_disc", "DISCONNECTED");
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_disc", "sess-5g", "/stage/d.png", "'/stage/d.png'", false))
                .isNull();
        PendingAttachmentTrayState.PendingAttachment timedOutThenDisc =
                state.addUploading("fp_td", "sess-5g", "td.png", "image/png", 1024L, "content://td", false);
        state.markFailed("fp_td", "TIMEOUT");
        Assertions.assertThat(state.invalidateTimedOutRescue()).isEqualTo(1);
        Assertions.assertThat(state.findById(timedOutThenDisc.id()).errorCode()).isEqualTo("DISCONNECTED");
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_td", "sess-5g", "/stage/td.png", "'/stage/td.png'", false))
                .isNull();

        // Retried card binds a new transferId; late commit for old transferId must NOT rescue.
        PendingAttachmentTrayState.PendingAttachment retriedCard =
                state.addUploading("fp_old_to", "sess-5g", "retry.png", "image/png", 1024L, "content://rt", false);
        state.markFailed("fp_old_to", "TIMEOUT");
        Assertions.assertThat(
                        state.requeueFailedForRetry(retriedCard.id(), "fp_new_try", "retry.png", 1024L, "image/png", false))
                .isNotNull();
        Assertions.assertThat(
                        state.rescueTimedOutCommit("fp_old_to", "sess-5g", "/stage/retry.png", "'/stage/retry.png'", false))
                .isNull();

        // STAGE_ONLY timed-out card rescues cleanly even with empty formattedShellArg.
        PendingAttachmentTrayState.PendingAttachment stageOnlyCard =
                state.addUploading("fp_so", "sess-5g", "stage.bin", "application/octet-stream", 2048L, "content://so", true);
        state.markFailed("fp_so", "TIMEOUT");
        PendingAttachmentTrayState.PendingAttachment rescuedStageOnly =
                state.rescueTimedOutCommit("fp_so", "sess-5g", "/stage/stage.bin", "", true);
        Assertions.assertThat(rescuedStageOnly).isNotNull();
        Assertions.assertThat(rescuedStageOnly.status()).isEqualTo(PendingAttachmentTrayState.Status.READY);
        Assertions.assertThat(rescuedStageOnly.stageOnly()).isTrue();
        Assertions.assertThat(TerminalKeyDockController.attachmentStatusLabel(rescuedStageOnly))
                .isEqualTo("\u2713 Staged");
    }

    @Test
    public void slidingWindowBackpressureLegacyFallbackAndImmediateCancelWakeup() throws Exception {
        // 1. Modern daemon: window strictly gates at MAX_INFLIGHT_CHUNKS = 3 until onProgressAck arrives.
        AndroidRichFilePasteController.ChunkFlowWindow modern =
                new AndroidRichFilePasteController.ChunkFlowWindow(
                        AndroidRichFilePasteController.MAX_INFLIGHT_CHUNKS, 150L, 500L, 20L, 2_000L);
        java.util.concurrent.CountDownLatch fourthAttempted = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch fourthGranted = new java.util.concurrent.CountDownLatch(1);
        Thread sender = new Thread(() -> {
            modern.awaitReady();
            for (int seq = 0; seq < 3; seq++) {
                Assertions.assertThat(modern.awaitSendSlot()).isTrue();
                modern.recordChunkSent(seq);
            }
            fourthAttempted.countDown();
            if (modern.awaitSendSlot()) {
                modern.recordChunkSent(3);
                fourthGranted.countDown();
            }
        });
        sender.start();
        modern.onReadyAck();
        Assertions.assertThat(fourthAttempted.await(1, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        // While 3 chunks are un-ACKed, 4th chunk must stay blocked.
        Assertions.assertThat(fourthGranted.await(120, java.util.concurrent.TimeUnit.MILLISECONDS)).isFalse();
        Assertions.assertThat(modern.inFlightCount()).isEqualTo(3);

        // Delivering PHASE_PROGRESS for chunk 0 releases slot and opens 4th chunk immediately.
        modern.onProgressAck(0);
        Assertions.assertThat(fourthGranted.await(1, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        Assertions.assertThat(modern.isProgressObserved()).isTrue();
        Assertions.assertThat(modern.isLegacyFallbackActive()).isFalse();
        sender.join(1_000L);

        // 2. Legacy daemon (never emits PHASE_PROGRESS): falls back cleanly after probe timeout without deadlocking.
        AndroidRichFilePasteController.ChunkFlowWindow legacy =
                new AndroidRichFilePasteController.ChunkFlowWindow(3, 30L, 60L, 10L, 500L);
        legacy.onReadyAck();
        for (int seq = 0; seq < 6; seq++) {
            Assertions.assertThat(legacy.awaitSendSlot()).isTrue();
            legacy.recordChunkSent(seq);
        }
        Assertions.assertThat(legacy.isLegacyFallbackActive()).isTrue();
        Assertions.assertThat(legacy.isProgressObserved()).isFalse();

        // Late PHASE_PROGRESS during legacy fallback re-engages strict sliding-window mode.
        legacy.onProgressAck(0);
        Assertions.assertThat(legacy.isProgressObserved()).isTrue();
        Assertions.assertThat(legacy.isLegacyFallbackActive()).isFalse();

        // 3. Cancellation immediately unblocks any thread waiting on window.
        AndroidRichFilePasteController.ChunkFlowWindow cancelled =
                new AndroidRichFilePasteController.ChunkFlowWindow(3, 5_000L, 5_000L, 50L, 5_000L);
        java.util.concurrent.atomic.AtomicBoolean readyOutcome = new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.CountDownLatch started = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch unblocked = new java.util.concurrent.CountDownLatch(1);
        Thread waiter = new Thread(() -> {
            started.countDown();
            readyOutcome.set(cancelled.awaitReady());
            unblocked.countDown();
        });
        waiter.start();
        Assertions.assertThat(started.await(500, java.util.concurrent.TimeUnit.MILLISECONDS)).isTrue();
        cancelled.cancel();
        Assertions.assertThat(unblocked.await(500, java.util.concurrent.TimeUnit.MILLISECONDS)).isTrue();
        Assertions.assertThat(readyOutcome.get()).isFalse();
        waiter.join(500L);

        // 4. Atomic acquireSendSlot reports SLOT_ACQUIRED, SLOT_ACQUIRED_LEGACY, and SLOT_UNAVAILABLE cleanly.
        AndroidRichFilePasteController.ChunkFlowWindow stalled =
                new AndroidRichFilePasteController.ChunkFlowWindow(3, 20L, 50L, 10L, 80L);
        stalled.onReadyAck();
        for (int seq = 0; seq < 3; seq++) {
            Assertions.assertThat(stalled.acquireSendSlot(seq))
                    .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);
        }
        stalled.onProgressAck(0);
        Assertions.assertThat(stalled.acquireSendSlot(3))
                .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);
        Assertions.assertThat(stalled.inFlightCount()).isEqualTo(3);
        // No more PHASE_PROGRESS arrives -> acquireSendSlot must time out and return SLOT_UNAVAILABLE.
        Assertions.assertThat(stalled.acquireSendSlot(4))
                .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_UNAVAILABLE);

        AndroidRichFilePasteController.ChunkFlowWindow legacyAtomic =
                new AndroidRichFilePasteController.ChunkFlowWindow(3, 20L, 40L, 5L, 500L);
        legacyAtomic.onReadyAck();
        for (int seq = 0; seq < 3; seq++) {
            Assertions.assertThat(legacyAtomic.acquireSendSlot(seq))
                    .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);
        }
        Assertions.assertThat(legacyAtomic.acquireSendSlot(3))
                .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED_LEGACY);

        // 5. Legacy pacing invariant: max 256 MiB file (4,096 x 64 KiB) never self-exceeds ACK_TIMEOUT_MAX_MS.
        long maxFileChunks =
                io.shafthq.chaosterm.core.FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES
                        / io.shafthq.chaosterm.core.FilePasteWireProtocol.DEFAULT_CHUNK_BYTES;
        long worstLegacyPaceMs =
                AndroidRichFilePasteController.PROGRESS_PROBE_TIMEOUT_MS
                        + maxFileChunks * AndroidRichFilePasteController.LEGACY_CHUNK_PACE_MS;
        Assertions.assertThat(worstLegacyPaceMs)
                .isLessThan(AndroidRichFilePasteController.ACK_TIMEOUT_MAX_MS);
    }

    @Test(timeOut = 15_000L)
    public void chunkFlowWindowOutOfOrderAckAndMidFlightCancelStressNeverDeadlocks() throws Exception {
        // Stress ReentrantLock atomic slot acquisition under out-of-order acks, duplicate acks, and mid-flight cancel.
        final int totalChunks = 24;
        AndroidRichFilePasteController.ChunkFlowWindow window =
                new AndroidRichFilePasteController.ChunkFlowWindow(3, 2_000L, 2_000L, 10L, 4_000L);
        window.onReadyAck();

        java.util.concurrent.atomic.AtomicInteger sentCount = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicInteger maxObservedInFlight = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicReference<Throwable> producerErr = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.CountDownLatch initialWindowFull = new java.util.concurrent.CountDownLatch(1);

        Thread producer = new Thread(() -> {
            try {
                for (int seq = 0; seq < totalChunks; seq++) {
                    int outcome = window.acquireSendSlot(seq);
                    Assertions.assertThat(outcome)
                            .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);
                    int inFlight = window.inFlightCount();
                    maxObservedInFlight.accumulateAndGet(inFlight, Math::max);
                    Assertions.assertThat(inFlight).isLessThanOrEqualTo(3);
                    if (sentCount.incrementAndGet() == 3) {
                        initialWindowFull.countDown();
                    }
                }
            } catch (Throwable t) {
                producerErr.set(t);
            }
        }, "chunk-stress-producer");

        // Deliberately deliver out-of-order & duplicate acks (e.g. ack 2 before 0, duplicate 1, etc.)
        Thread acker = new Thread(() -> {
            try {
                initialWindowFull.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS);
                int[] schedule = {2, 0, 1, 1, 5, 3, 4, 8, 6, 7, 11, 9, 10, 14, 12, 13, 17, 15, 16, 20, 18, 19, 23, 21, 22};
                for (int ackSeq : schedule) {
                    long waitDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(1_000L);
                    while (sentCount.get() < Math.min(totalChunks, ackSeq + 1) && System.nanoTime() < waitDeadline) {
                        Thread.yield();
                    }
                    window.onProgressAck(ackSeq);
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }, "chunk-stress-acker");

        producer.start();
        acker.start();
        producer.join(8_000L);
        acker.join(8_000L);
        Assertions.assertThat(producerErr.get()).isNull();
        Assertions.assertThat(sentCount.get()).isEqualTo(totalChunks);
        Assertions.assertThat(maxObservedInFlight.get()).isLessThanOrEqualTo(3);

        // Concurrent cancel storm while multiple waiters block on full window
        AndroidRichFilePasteController.ChunkFlowWindow cancelStress =
                new AndroidRichFilePasteController.ChunkFlowWindow(2, 5_000L, 5_000L, 25L, 5_000L);
        cancelStress.onReadyAck();
        Assertions.assertThat(cancelStress.acquireSendSlot(0))
                .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);
        Assertions.assertThat(cancelStress.acquireSendSlot(1))
                .isEqualTo(AndroidRichFilePasteController.ChunkFlowWindow.SLOT_ACQUIRED);

        java.util.concurrent.CountDownLatch allStarted = new java.util.concurrent.CountDownLatch(3);
        java.util.concurrent.CountDownLatch allExited = new java.util.concurrent.CountDownLatch(3);
        java.util.concurrent.atomic.AtomicInteger unavailableCount = new java.util.concurrent.atomic.AtomicInteger(0);
        Thread[] waiters = new Thread[3];
        for (int i = 0; i < 3; i++) {
            final int seq = 2 + i;
            waiters[i] = new Thread(() -> {
                allStarted.countDown();
                if (cancelStress.acquireSendSlot(seq)
                        == AndroidRichFilePasteController.ChunkFlowWindow.SLOT_UNAVAILABLE) {
                    unavailableCount.incrementAndGet();
                }
                allExited.countDown();
            }, "chunk-cancel-waiter-" + i);
            waiters[i].start();
        }
        Assertions.assertThat(allStarted.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)).isTrue();
        long parkDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(2L);
        while (System.nanoTime() < parkDeadline) {
            boolean allParked = true;
            for (Thread w : waiters) {
                Thread.State st = w.getState();
                if (st != Thread.State.WAITING && st != Thread.State.TIMED_WAITING && st != Thread.State.BLOCKED) {
                    allParked = false;
                    break;
                }
            }
            if (allParked) {
                break;
            }
            Thread.yield();
        }
        cancelStress.cancel();
        Assertions.assertThat(allExited.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)).isTrue();
        Assertions.assertThat(unavailableCount.get()).isEqualTo(3);
        Assertions.assertThat(java.lang.management.ManagementFactory.getThreadMXBean().findDeadlockedThreads()).isNull();
    }

    @Test
    public void multiAttachmentCancelSendWithOptionalTextConfirmPulseAndMatchedCalVerFooter() throws Exception {
        PendingAttachmentTrayState tray = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment a1 =
                tray.addUploading("t1", "s1", "crash.log", "text/plain", 4096L, "content://doc/1", false);
        PendingAttachmentTrayState.PendingAttachment a2 =
                tray.addUploading("t2", "s1", "cancel_me.bin", "application/octet-stream", 8192L, "content://doc/2", false);
        PendingAttachmentTrayState.PendingAttachment a3 =
                tray.addUploading("t3", "s1", "screen.png", "image/png", 16384L, "content://doc/3", false);
        Assertions.assertThat(tray.totalCountForSession("s1")).isEqualTo(3);

        // ConfirmPulse transition tracking: UPLOADING -> READY pulses once; UPLOADING -> FAILED does not.
        java.util.Set<String> trackedUploading = new java.util.HashSet<>();
        Assertions.assertThat(TerminalKeyDockController.shouldTriggerAttachmentConfirmPulse(trackedUploading, a1)).isFalse();
        Assertions.assertThat(TerminalKeyDockController.shouldTriggerAttachmentConfirmPulse(trackedUploading, a2)).isFalse();
        Assertions.assertThat(TerminalKeyDockController.shouldTriggerAttachmentConfirmPulse(trackedUploading, a3)).isFalse();

        // Mid-flight per-item 'x' cancel removes a2 without disturbing a1/a3
        Assertions.assertThat(tray.removeById(a2.id())).isNotNull();
        Assertions.assertThat(tray.totalCountForSession("s1")).isEqualTo(2);

        tray.markCommitted("t1", "/tmp/crash.log", "'/tmp/crash.log'", false, false);
        tray.markCommitted("t3", "/tmp/screen.png", "'/tmp/screen.png'", false, false);
        PendingAttachmentTrayState.PendingAttachment ready1 = tray.findById(a1.id());
        Assertions.assertThat(TerminalKeyDockController.shouldTriggerAttachmentConfirmPulse(trackedUploading, ready1)).isTrue();
        Assertions.assertThat(TerminalKeyDockController.shouldTriggerAttachmentConfirmPulse(trackedUploading, ready1)).isFalse();

        // Send-with-optional-text (empty prompt vs explicit user prompt)
        Assertions.assertThat(tray.composeSubmissionDraft("s1", "")).isEqualTo("'/tmp/crash.log' '/tmp/screen.png'");
        PendingAttachmentTrayState.SendBatch batch = tray.consumeReadyAttachmentsForSend("s1", "analyze logs");
        Assertions.assertThat(batch.composedDraft()).isEqualTo("'/tmp/crash.log' '/tmp/screen.png' analyze logs");
        Assertions.assertThat(batch.consumedItems()).hasSize(2);
        Assertions.assertThat(tray.totalCountForSession("s1")).isEqualTo(0);

        // Caliber v2.1 attachment chip & Settings matched CalVer footer contract verification
        Assertions.assertThat(ThemePalette.DARK.bgElevated).isEqualTo(0xFF162033);
        Assertions.assertThat(ThemePalette.DARK.border).isEqualTo(0xFF64748B);
        Assertions.assertThat(DiagnosticRetrospectiveStore.formatMatchedVersionFooter("3.20261230.0", 300363000L, "3.20261230.0"))
                .isEqualTo("Client 3.20261230.0 (300363000) \u00B7 Daemon v3.20261230.0");
        Assertions.assertThat(DiagnosticRetrospectiveStore.formatMatchedVersionFooter("3.20261230.0", 300363000L, ""))
                .isEqualTo("Client 3.20261230.0 (300363000) \u00B7 Daemon offline");
    }
}
