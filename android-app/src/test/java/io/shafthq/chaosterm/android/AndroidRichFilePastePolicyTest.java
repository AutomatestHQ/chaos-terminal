package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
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
    Assert.assertTrue(manifest.contains("android:versionCode=\"27\""));
    Assert.assertTrue(manifest.contains("android.intent.action.SEND"));
    Assert.assertTrue(manifest.contains("android.intent.action.SEND_MULTIPLE"));
    String ctl = read("src/main/java/io/shafthq/chaosterm/android/AndroidRichFilePasteController.java");
    for (String tok : new String[] {
      "requestPermission()", "releasePermission()", "requestDragAndDropPermissions",
      "ACTION_OPEN_DOCUMENT", "resolveContentProvider", "Os.fstat", "Os.lstat", "Process.myUid()", "SHA-256"
    }) Assert.assertTrue(ctl.contains(tok), "Missing " + tok);
    String ed = read("src/main/java/io/shafthq/chaosterm/android/RawTerminalEditText.java");
    Assert.assertTrue(ed.contains("outAttrs.contentMimeTypes") && ed.contains("commitContent(") && ed.contains("setOnReceiveContentListener"));
    Assert.assertTrue(read("src/main/java/io/shafthq/chaosterm/android/TerminalWatchController.java").contains("onFilePasteResult"));
    Assert.assertEquals(WsEnvelope.TYPE_FILE_PASTE, "FILE_PASTE");
    Assert.assertEquals(FilePasteWireProtocol.DEFAULT_CHUNK_BYTES, 192 * 1024);
  }

  private static String read(String rel) throws Exception {
    Path p = Path.of("").toAbsolutePath().resolve(rel);
    if (!Files.isRegularFile(p)) p = Path.of("").toAbsolutePath().resolve("android-app").resolve(rel);
    return Files.readString(p, StandardCharsets.UTF_8);
  }
}
