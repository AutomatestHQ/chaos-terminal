package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class AndroidRichFilePastePolicyTest {
  @Test
  public void manifestAndFiveRichPasteSurfacesAndConfusedDeputyGuardsAreWired() throws Exception {
    String manifest = read("src/main/AndroidManifest.xml");
    String facts = readRepoFile("docs/governance/canonical-facts.json");
    java.util.regex.Matcher vcM = java.util.regex.Pattern.compile("\"android_version_code\"\\s*:\\s*(\\d+)").matcher(facts);
    Assertions.assertThat(vcM.find()).isTrue();
    Assertions.assertThat(manifest.contains("android:versionCode=\"" + vcM.group(1) + "\"")).isTrue();
    Assertions.assertThat(manifest.contains("android.intent.action.SEND")).isTrue();
    Assertions.assertThat(manifest.contains("android.intent.action.SEND_MULTIPLE")).isTrue();
    String ctl = read("src/main/java/io/shafthq/chaosterm/android/AndroidRichFilePasteController.java");
    for (String tok : new String[] {
      "requestPermission()", "releasePermission()", "requestDragAndDropPermissions",
      "ACTION_OPEN_DOCUMENT", "resolveContentProvider", "Os.fstat", "Os.lstat", "Process.myUid()", "SHA-256",
      "O_NOFOLLOW", "O_NONBLOCK", "S_ISREG", "sendFilePasteFrameSync", "startsWith(\"/data/\")",
      "lastIndexOf('@')", "shutdownCleanup", "onConnectionLostOrReset",
      "LocalDeviceShellSession.isLocalSessionId(sid)", "isRawInputMode()",
      "if (ctx == null)", "if (rm == null && !trayState.containsTransferId(tid))",
      "MISSING_SHELL_ARG", "retryAttachment(", "requeueFailedForRetry",
      "PREF_IMAGE_QUALITY", "IMAGE_QUALITY_ORIGINAL", "IMAGE_QUALITY_CELLULAR_FAST",
      "maybeDownscaleForCellularFast", "ExifInterface", "isPermissionRevokedException",
      "activeUploadBatchId", "MAX_INFLIGHT_CHUNKS", "PHASE_PROGRESS", "rescueTimedOutCommit",
      "finishBatchIfNoPendingAcks", "invalidateTimedOutRescue"
    }) Assertions.assertThat(ctl.contains(tok)).as("%s", "Missing " + tok).isTrue();
    Assertions.assertThat(ctl.contains("canon.startsWith(\"/data\")")).as("%s", "Partial path traversal guard must include trailing slash").isFalse();
    String ed = read("src/main/java/io/shafthq/chaosterm/android/RawTerminalEditText.java");
    Assertions.assertThat(ed.contains("outAttrs.contentMimeTypes") && ed.contains("commitContent(") && ed.contains("setOnReceiveContentListener")).isTrue();
    Assertions.assertThat(read("src/main/java/io/shafthq/chaosterm/android/TerminalWatchController.java").contains("onFilePasteResult")).isTrue();
    String main = read("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
    Assertions.assertThat(main.contains("richFilePasteController.shutdownCleanup()")).isTrue();
    Assertions.assertThat(main.contains("richFilePasteController.onConnectionLostOrReset(true)")).isTrue();
    Assertions.assertThat(main.contains("richFilePasteController.onConnectionLostOrReset(false)")).isTrue();
    Assertions.assertThat(main.contains("retryAttachmentUpload(")).isTrue();
    String dock = read("src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
    Assertions.assertThat(dock.contains("\"Retry Upload\"")).isTrue();
    Assertions.assertThat(dock.contains("host.retryAttachmentUpload(")).isTrue();
    Assertions.assertThat(dock.contains("\"Image Quality: Original Quality\"")).isTrue();
    Assertions.assertThat(dock.contains("\"Image Quality: Cellular Fast (>2 MB)\"")).isTrue();
    Assertions.assertThat(dock.contains("PREF_IMAGE_QUALITY")).isTrue();
    Assertions.assertThat(WsEnvelope.TYPE_FILE_PASTE).isEqualTo("FILE_PASTE");
    Assertions.assertThat(FilePasteWireProtocol.DEFAULT_CHUNK_BYTES).isEqualTo(64 * 1024);
    Assertions.assertThat(FilePasteWireProtocol.MAX_CHUNK_BYTES).isEqualTo(512 * 1024);
    Assertions.assertThat(FilePasteWireProtocol.PHASE_PROGRESS).isEqualTo("PROGRESS");
  }

  @Test
  public void onReceiveContentMimeTypesSatisfyAospNonWildcardPrefixPrecondition() {
    String[] validated =
        RawTerminalEditText.validateOnReceiveContentMimeTypes(
            RawTerminalEditText.SUPPORTED_RICH_PASTE_MIME_TYPES);
    Assertions.assertThat(validated.length >= 5).isTrue();
    for (String mime : validated) {
      Assertions.assertThat(mime).isNotNull();
      Assertions.assertThat(mime.startsWith("*")).as("%s", "AOSP View.setOnReceiveContentListener rejects *-prefixed MIME type: " + mime).isFalse();
      Assertions.assertThat(mime.indexOf('/') > 0).as("%s", "Invalid MIME pattern: " + mime).isTrue();
    }
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> RawTerminalEditText.validateOnReceiveContentMimeTypes(new String[] {"image/*", "*/*"}));
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> RawTerminalEditText.validateOnReceiveContentMimeTypes(new String[0]));
  }

  @Test
  public void lockHashEngineEncodeHexLowerHandlesEmptyNormalAndNull() {
    Assertions.assertThat(LockHashEngine.encodeHex(new byte[0])).isEqualTo("");
    Assertions.assertThat(LockHashEngine.encodeHex(new byte[] {0x00, 0x0f, (byte) 0xab, (byte) 0xff})).isEqualTo("000fabff");
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> LockHashEngine.encodeHex(null));
  }

  @Test
  public void lineComposerDispatchesDirectlyWithoutBusyModalPrompt() throws Exception {
    String dock = read("src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
    Assertions.assertThat(dock.contains("Foreground command running")).isFalse();
    Assertions.assertThat(dock.contains("confirmOrQueueBusyComposerSend")).isFalse();
    Assertions.assertThat(dock.contains("dispatchApprovedLineComposerDraft(sid, rawDraft, activeSession);")).isTrue();
  }

  @Test
  public void normalizesTargetModeAndFormatsCommittedPillLabel() {
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode(null)).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode("")).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode("UNKNOWN")).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode("cwd")).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode("stage")).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode(FilePasteWireProtocol.TARGET_STAGE)).isEqualTo(FilePasteWireProtocol.TARGET_STAGE);
    Assertions.assertThat(TerminalKeyDockController.normalizeTargetMode(FilePasteWireProtocol.TARGET_CWD)).isEqualTo(FilePasteWireProtocol.TARGET_CWD);

    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("/tmp/staging/clip.png", false, true)).isEqualTo("✓ Staged clip.png");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("/tmp/staging/clip.png", true, true)).isEqualTo("✓ Staged clip.png (staging cache)");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("/home/user/doc.pdf", false, false)).isEqualTo("✓ Pasted doc.pdf");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("/tmp/staging/doc.pdf", true, false)).isEqualTo("✓ Pasted doc.pdf (staged)");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("C:\\Users\\a\\shot.jpg", false, true)).isEqualTo("✓ Staged shot.jpg");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel("C:\\Users\\a\\shot.jpg", true, false)).isEqualTo("✓ Pasted shot.jpg (staged)");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel(null, false, true)).isEqualTo("✓ Staged ");
    Assertions.assertThat(AndroidRichFilePasteController.formatCommittedPillLabel(null, true, false)).isEqualTo("✓ Pasted  (staged)");
  }

  private static String read(String rel) throws Exception {
    Path p = Path.of("").toAbsolutePath().resolve(rel);
    if (!Files.isRegularFile(p)) p = Path.of("").toAbsolutePath().resolve("android-app").resolve(rel);
    return Files.readString(p, StandardCharsets.UTF_8);
  }

  private static String readRepoFile(String rel) throws Exception {
    Path p = Path.of("").toAbsolutePath().resolve(rel);
    if (!Files.isRegularFile(p)) p = Path.of("").toAbsolutePath().resolve("..").resolve(rel);
    return Files.readString(p, StandardCharsets.UTF_8);
  }
}
