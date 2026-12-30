package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Regression tests for #327 (split UTF-8 backspace clearing pending bytes, local session
 * attachment tray cleanup) and #316 (high-RTT adaptive ACK timeout and pending attachment tray
 * drop/retry/cancel/optional-text lifecycle).
 */
public final class LocalShellAndHighRttTrayRegressionTest {

    private static final class StubProcess extends Process {
        private final ByteArrayOutputStream stdin = new ByteArrayOutputStream();
        private final java.io.PipedOutputStream stdoutWriter = new java.io.PipedOutputStream();
        private final java.io.PipedInputStream stdout;
        private final java.util.concurrent.CountDownLatch exitLatch =
                new java.util.concurrent.CountDownLatch(1);
        private volatile boolean alive = true;

        StubProcess() {
            try {
                this.stdout = new java.io.PipedInputStream(stdoutWriter);
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public OutputStream getOutputStream() {
            return stdin;
        }

        @Override
        public InputStream getInputStream() {
            return stdout;
        }

        @Override
        public InputStream getErrorStream() {
            return new ByteArrayInputStream(new byte[0]);
        }

        @Override
        public int waitFor() throws InterruptedException {
            exitLatch.await();
            return 0;
        }

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            return exitLatch.await(timeout, unit);
        }

        @Override
        public int exitValue() {
            if (alive) {
                throw new IllegalThreadStateException("still running");
            }
            return 0;
        }

        @Override
        public void destroy() {
            alive = false;
            try {
                stdoutWriter.close();
            } catch (java.io.IOException ignored) {
            }
            exitLatch.countDown();
        }

        @Override
        public boolean isAlive() {
            return alive;
        }
    }

    private static LocalDeviceShellSession newStubLocalSession() throws Exception {
        LocalDeviceShellSession.ShizukuProbe noShizuku =
                new LocalDeviceShellSession.ShizukuProbe() {
                    @Override
                    public boolean isShizukuShellAvailable() {
                        return false;
                    }

                    @Override
                    public List<String> shizukuShellCommand() {
                        return Collections.emptyList();
                    }
                };
        LocalDeviceShellSession session =
                new LocalDeviceShellSession(
                        "UTF8 Test",
                        "/tmp",
                        80,
                        24,
                        null,
                        noShizuku,
                        (argv, cwd, cols, rows) -> new StubProcess(),
                        0L,
                        0L);
        session.start();
        return session;
    }

    private static String bufferText(LocalDeviceShellSession session) {
        StringBuilder sb = new StringBuilder();
        for (AnsiTerminalBuffer.StyledLine line : session.model().buffer().snapshotLines(true)) {
            sb.append(line.plainText()).append('\n');
        }
        return sb.toString();
    }

    @Test
    public void partialSplitUtf8BackspaceCtrlUAndCtrlCClearPendingUtf8Bytes() throws Exception {
        // 3-byte UTF-8 euro sign is 0xE2 0x82 0xAC; feed only the first 2 bytes.
        byte[] splitEuroPrefix = new byte[] {(byte) 0xE2, (byte) 0x82};

        LocalDeviceShellSession session = newStubLocalSession();
        try {
            // Case 1: Backspace (0x7F) clears incomplete UTF-8 tail so next char is clean.
            session.sendInputBytes(splitEuroPrefix);
            session.sendInputBytes(new byte[] {0x7F});
            session.sendInputBytes("X".getBytes(StandardCharsets.UTF_8));
            String afterBs = bufferText(session);
            Assertions.assertThat(afterBs).contains("X");
            Assertions.assertThat(afterBs).doesNotContain("\uFFFD");

            // Case 2: Ctrl+U (0x15) erases draft and clears pending UTF-8 buffer.
            session.sendInputBytes(splitEuroPrefix);
            session.sendInputBytes(new byte[] {0x15});
            session.sendInputBytes("Y".getBytes(StandardCharsets.UTF_8));
            String afterCtrlU = bufferText(session);
            Assertions.assertThat(afterCtrlU).contains("Y");
            Assertions.assertThat(afterCtrlU).doesNotContain("\uFFFD");

            // Case 3: Ctrl+C (0x03) clears pending UTF-8 buffer cleanly.
            session.sendInputBytes(splitEuroPrefix);
            session.sendInputBytes(new byte[] {0x03});
            session.sendInputBytes("Z".getBytes(StandardCharsets.UTF_8));
            String afterCtrlC = bufferText(session);
            Assertions.assertThat(afterCtrlC).contains("Z");
            Assertions.assertThat(afterCtrlC).doesNotContain("\uFFFD");
        } finally {
            session.close();
        }
    }

    @Test
    public void adaptiveAckTimeoutScalesForHighRttPayloadBytesAndClampsWithinBounds() {
        // Legacy 2-arg overload delegates with totalBatchBytes = 0L and enforces 30s..180s bounds.
        Assertions.assertThat(AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(-50L, 1))
                .isEqualTo(30_000L);
        Assertions.assertThat(AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(0L, 1))
                .isEqualTo(30_000L);
        Assertions.assertThat(AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(500L, 1))
                .isEqualTo(36_000L);
        Assertions.assertThat(AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(500L, 3))
                .isEqualTo(42_000L);
        Assertions.assertThat(AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(5_000L, 5))
                .isEqualTo(102_000L);
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(
                                Long.MAX_VALUE, Integer.MAX_VALUE))
                .isEqualTo(180_000L);

        // 3-arg payload-aware overload adds totalBatchBytes / 32_768L * 1_000L allowance.
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(300L, 1, 518_500L))
                .isEqualTo(48_600L);
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(300L, 3, 2_000_000L))
                .isEqualTo(100_600L);
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(500L, 1, -1024L))
                .isEqualTo(36_000L);
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(
                                500L, 2, 10_000_000L))
                .isEqualTo(180_000L);
        Assertions.assertThat(
                        AndroidRichFilePasteController.computeAdaptiveAckTimeoutMs(
                                Long.MAX_VALUE, Integer.MAX_VALUE, Long.MAX_VALUE))
                .isEqualTo(180_000L);
    }

    @Test
    public void highRttTrayDropRetryCancelOptionalSendAndLocalSessionCleanup() {
        PendingAttachmentTrayState tray = new PendingAttachmentTrayState();

        PendingAttachmentTrayState.PendingAttachment ready =
                tray.addUploading(
                        "fp_r1", "sess-remote", "log.txt", "text/plain", 512L, "content://1", false);
        tray.markCommitted("fp_r1", "/stage/log.txt", "'/stage/log.txt'", false, false);

        PendingAttachmentTrayState.PendingAttachment uploading =
                tray.addUploading(
                        "fp_r2", "sess-remote", "shot.png", "image/png", 4096L, "content://2", false);
        tray.updateProgress("fp_r2", 62);
        Assertions.assertThat(tray.findById(uploading.id()).progressPct()).isEqualTo(62);

        PendingAttachmentTrayState.PendingAttachment localItem =
                tray.addUploading(
                        "fp_loc", "local:1", "notes.md", "text/markdown", 128L, "file:///tmp/n.md", false);
        tray.markCommitted("fp_loc", "/tmp/n.md", "'/tmp/n.md'", false, false);

        // Mid-upload transport drop marks only UPLOADING items FAILED; READY stays intact.
        int failedCount = tray.markAllUploadingFailed(null, "DISCONNECTED");
        Assertions.assertThat(failedCount).isEqualTo(1);
        Assertions.assertThat(tray.findById(uploading.id()).status())
                .isEqualTo(PendingAttachmentTrayState.Status.FAILED);
        Assertions.assertThat(tray.findById(uploading.id()).errorCode()).isEqualTo("DISCONNECTED");
        Assertions.assertThat(tray.findById(ready.id()).status())
                .isEqualTo(PendingAttachmentTrayState.Status.READY);

        // Retry requeues failed item to UPLOADING and commits to READY.
        PendingAttachmentTrayState.PendingAttachment retried =
                tray.requeueFailedForRetry(
                        uploading.id(), "fp_r2_retry", "shot.png", 4096L, "image/png", false);
        Assertions.assertThat(retried).isNotNull();
        Assertions.assertThat(retried.status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        tray.updateProgress("fp_r2_retry", 100);
        Assertions.assertThat(
                        tray.markCommitted(
                                "fp_r2_retry", "/stage/shot.png", "'/stage/shot.png'", false, false))
                .isTrue();

        // Per-item remove removes only the targeted item.
        PendingAttachmentTrayState.PendingAttachment extra =
                tray.addUploading(
                        "fp_r3", "sess-remote", "drop.bin", "application/octet-stream", 99L, "content://3", false);
        Assertions.assertThat(tray.removeById(extra.id())).isNotNull();
        Assertions.assertThat(tray.totalCountForSession("sess-remote")).isEqualTo(2);

        // Optional-text send with empty draft emits ready attachment paths.
        PendingAttachmentTrayState.SendBatch batch =
                tray.consumeReadyAttachmentsForSend("sess-remote", "");
        Assertions.assertThat(batch.hasPayload()).isTrue();
        Assertions.assertThat(batch.composedDraft())
                .isEqualTo("'/stage/log.txt' '/stage/shot.png'");
        Assertions.assertThat(tray.totalCountForSession("sess-remote")).isZero();

        // Local session terminate clears in-memory pending tray entries for that session.
        Assertions.assertThat(tray.totalCountForSession("local:1")).isEqualTo(1);
        List<PendingAttachmentTrayState.PendingAttachment> cleared = tray.clearSession("local:1");
        Assertions.assertThat(cleared)
                .extracting(PendingAttachmentTrayState.PendingAttachment::id)
                .containsExactly(localItem.id());
        Assertions.assertThat(tray.totalCountForSession("local:1")).isZero();
    }
}
