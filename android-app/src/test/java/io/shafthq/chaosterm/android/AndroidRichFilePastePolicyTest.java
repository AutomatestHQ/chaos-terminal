package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class AndroidRichFilePastePolicyTest {
  @Test
  public void manifestAndFiveRichPasteSurfacesAndConfusedDeputyGuardsAreWired() throws Exception {
    String manifest = read("src/main/AndroidManifest.xml");
    String facts = readRepoFile("docs/governance/canonical-facts.json");
    java.util.regex.Matcher vcM = java.util.regex.Pattern.compile("\"android_version_code\"\\s*:\\s*(\\d+)").matcher(facts);
    Assert.assertTrue(vcM.find());
    Assert.assertTrue(manifest.contains("android:versionCode=\"" + vcM.group(1) + "\""));
    Assert.assertTrue(manifest.contains("android.intent.action.SEND"));
    Assert.assertTrue(manifest.contains("android.intent.action.SEND_MULTIPLE"));
    String ctl = read("src/main/java/io/shafthq/chaosterm/android/AndroidRichFilePasteController.java");
    for (String tok : new String[] {
      "requestPermission()", "releasePermission()", "requestDragAndDropPermissions",
      "ACTION_OPEN_DOCUMENT", "resolveContentProvider", "Os.fstat", "Os.lstat", "Process.myUid()", "SHA-256",
      "O_NOFOLLOW", "O_NONBLOCK", "S_ISREG", "sendFilePasteFrameSync", "startsWith(\"/data/\")",
      "lastIndexOf('@')", "shutdownCleanup", "onConnectionLostOrReset"
    }) Assert.assertTrue(ctl.contains(tok), "Missing " + tok);
    Assert.assertFalse(ctl.contains("canon.startsWith(\"/data\")"), "Partial path traversal guard must include trailing slash");
    String ed = read("src/main/java/io/shafthq/chaosterm/android/RawTerminalEditText.java");
    Assert.assertTrue(ed.contains("outAttrs.contentMimeTypes") && ed.contains("commitContent(") && ed.contains("setOnReceiveContentListener"));
    Assert.assertTrue(read("src/main/java/io/shafthq/chaosterm/android/TerminalWatchController.java").contains("onFilePasteResult"));
    String main = read("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
    Assert.assertTrue(main.contains("richFilePasteController.shutdownCleanup()"));
    Assert.assertTrue(main.contains("richFilePasteController.onConnectionLostOrReset(true)"));
    Assert.assertTrue(main.contains("richFilePasteController.onConnectionLostOrReset(false)"));
    Assert.assertEquals(WsEnvelope.TYPE_FILE_PASTE, "FILE_PASTE");
    Assert.assertEquals(FilePasteWireProtocol.DEFAULT_CHUNK_BYTES, 192 * 1024);
  }

  @Test
  public void onReceiveContentMimeTypesSatisfyAospNonWildcardPrefixPrecondition() {
    String[] validated =
        RawTerminalEditText.validateOnReceiveContentMimeTypes(
            RawTerminalEditText.SUPPORTED_RICH_PASTE_MIME_TYPES);
    Assert.assertTrue(validated.length >= 5);
    for (String mime : validated) {
      Assert.assertNotNull(mime);
      Assert.assertFalse(
          mime.startsWith("*"),
          "AOSP View.setOnReceiveContentListener rejects *-prefixed MIME type: " + mime);
      Assert.assertTrue(mime.indexOf('/') > 0, "Invalid MIME pattern: " + mime);
    }
    Assert.assertThrows(
        IllegalArgumentException.class,
        () -> RawTerminalEditText.validateOnReceiveContentMimeTypes(new String[] {"image/*", "*/*"}));
    Assert.assertThrows(
        IllegalArgumentException.class,
        () -> RawTerminalEditText.validateOnReceiveContentMimeTypes(new String[0]));
  }

  @Test
  public void lockHashEngineEncodeHexLowerHandlesEmptyNormalAndNull() {
    Assert.assertEquals(LockHashEngine.encodeHex(new byte[0]), "");
    Assert.assertEquals(
        LockHashEngine.encodeHex(new byte[] {0x00, 0x0f, (byte) 0xab, (byte) 0xff}),
        "000fabff");
    Assert.assertThrows(IllegalArgumentException.class, () -> LockHashEngine.encodeHex(null));
  }

  @Test
  public void lineComposerDispatchesDirectlyWithoutBusyModalPrompt() throws Exception {
    String dock = read("src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
    Assert.assertFalse(dock.contains("Foreground command running"));
    Assert.assertFalse(dock.contains("confirmOrQueueBusyComposerSend"));
    Assert.assertTrue(dock.contains("dispatchApprovedLineComposerDraft(sid, rawDraft, activeSession);"));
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
