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
}
