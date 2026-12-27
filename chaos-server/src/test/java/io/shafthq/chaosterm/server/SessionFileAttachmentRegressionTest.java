package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class SessionFileAttachmentRegressionTest {

  private static final class FakeGw implements RemoteFilePasteStore.SessionGateway {
    final Path cwd;
    final ByteArrayOutputStream injected = new ByteArrayOutputStream();
    FakeGw(Path cwd) { this.cwd = cwd; }
    @Override public boolean sessionExists(String s) { return "s1".equals(s) || "s2".equals(s); }
    @Override public Path resolveActiveCwd(String s) { return cwd; }
    @Override public boolean isBracketedPasteActive(String s) { return false; }
    @Override public boolean isWindowsShell(String s) { return false; }
    @Override public void injectInput(String s, byte[] b) { injected.writeBytes(b); }
  }

  @Test
  public void injectFormatCodecAndAtPathFormatting() {
    Assert.assertEquals(FilePasteWireProtocol.normalizeInjectFormat(null), FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assert.assertEquals(FilePasteWireProtocol.normalizeInjectFormat("UNKNOWN"), FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assert.assertEquals(FilePasteWireProtocol.normalizeInjectFormat("agent_at"), FilePasteWireProtocol.FORMAT_AGENT_AT_PATH);
    Assert.assertEquals(FilePasteWireProtocol.normalizeInjectFormat("stage_only"), FilePasteWireProtocol.FORMAT_STAGE_ONLY);

    String legacyJson = FilePasteWireProtocol.encodeBegin("t1", "b1", 0, 1, "a.txt", "text/plain", 4L, FilePasteWireProtocol.TARGET_STAGE, true);
    Map<String, Object> decLegacy = FilePasteWireProtocol.decodeControl(legacyJson);
    Assert.assertEquals(FilePasteWireProtocol.str(decLegacy, "injectFormat"), FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assert.assertTrue(FilePasteWireProtocol.bool(decLegacy, "injectToPty"));

    String stageJson = FilePasteWireProtocol.encodeBegin("t2", "b1", 0, 1, "a.txt", "text/plain", 4L,
        FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_STAGE_ONLY);
    Map<String, Object> decStage = FilePasteWireProtocol.decodeControl(stageJson);
    Assert.assertEquals(FilePasteWireProtocol.str(decStage, "injectFormat"), FilePasteWireProtocol.FORMAT_STAGE_ONLY);
    Assert.assertFalse(FilePasteWireProtocol.bool(decStage, "injectToPty"));

    Assert.assertEquals(FilePasteWireProtocol.formatAgentAtPathToken("/tmp/a.png", false), "@/tmp/a.png");
    Assert.assertEquals(FilePasteWireProtocol.formatAgentAtPathToken("/tmp/my file's.png", false), "@'/tmp/my file'\\''s.png'");
    Assert.assertEquals(FilePasteWireProtocol.formatAgentAtPathToken("C:\\tmp\\my file's.png", true), "'@C:\\tmp\\my file''s.png'");

    Assert.assertEquals(
        FilePasteWireProtocol.formatBatchInjectionPayload(List.of("/tmp/a.png", "/tmp/b c.txt"), false, false, FilePasteWireProtocol.FORMAT_AGENT_AT_PATH),
        "@/tmp/a.png @'/tmp/b c.txt' ");
    Assert.assertEquals(
        FilePasteWireProtocol.formatBatchInjectionPayload(List.of("/tmp/a.png"), true, false, FilePasteWireProtocol.FORMAT_STAGE_ONLY),
        "");
  }

  @Test
  public void xdgStagingRootAndCwe023TraversalGuard() throws Exception {
    Path tmp = Files.createTempDirectory("ct-xdg-test");
    Path xdg = tmp.resolve("xdg-cache");
    Path resolved = RemoteFilePasteStore.resolveDefaultStagingRoot(Map.of("XDG_CACHE_HOME", xdg.toString()), false, true);
    Assert.assertEquals(resolved, xdg.resolve("chaos-terminal").resolve("attachments").toAbsolutePath().normalize());
    Assert.assertTrue(Files.isDirectory(resolved));

    Path localApp = tmp.resolve("localappdata");
    Path winResolved = RemoteFilePasteStore.resolveDefaultStagingRoot(
        Map.of("XDG_CACHE_HOME", xdg.toString(), "LOCALAPPDATA", localApp.toString()), true, false);
    Assert.assertEquals(winResolved, localApp.resolve("ChaosTerminal").resolve("paste").toAbsolutePath().normalize());

    // Malformed XDG_CACHE_HOME (NUL byte) must fall back cleanly without uncaught InvalidPathException.
    Path fallbackResolved = RemoteFilePasteStore.resolveDefaultStagingRoot(Map.of("XDG_CACHE_HOME", "/bad\0path"), false, true);
    Assert.assertTrue(Files.isDirectory(fallbackResolved));

    // safeTok must not collide distinct non-alnum session IDs like "s:1" vs "s/1" and must bound length <= NAME_MAX.
    Assert.assertNotEquals(RemoteFilePasteStore.safeTok("s:1"), RemoteFilePasteStore.safeTok("s/1"));
    Assert.assertEquals(RemoteFilePasteStore.safeTok("s1"), "s1");
    Assert.assertTrue(RemoteFilePasteStore.safeTok("a".repeat(250) + ":").length() <= 100);

    Path inside = resolved.resolve("s1").resolve("file.txt");
    Assert.assertEquals(
        RemoteFilePasteStore.requireWithinRoot(resolved, inside),
        Path.of(inside.toFile().getCanonicalPath()));
    Assert.assertThrows(IOException.class, () ->
        RemoteFilePasteStore.requireWithinRoot(resolved, resolved.resolve("..").resolve("escape.txt")));
    Assert.assertThrows(IOException.class, () ->
        RemoteFilePasteStore.requireWithinRoot(resolved, Path.of(resolved.toString() + "-sibling").resolve("x.txt")));
  }

  @Test
  public void storeHonorsAgentAtAndStageOnlyAndPurgesPerSession() throws Exception {
    Path root = Files.createTempDirectory("ct-attach-store");
    FakeGw gw = new FakeGw(root);
    RemoteFilePasteStore store = new RemoteFilePasteStore(root.resolve("stage"), 1024L * 1024L, gw);
    byte[] data = "hello".getBytes(StandardCharsets.UTF_8);
    String sha = LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(data));

    store.handleFrame("c1", WsEnvelope.filePaste("r1", "s1",
        FilePasteWireProtocol.encodeBegin("tx1", "b1", 0, 1, "note.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_AGENT_AT_PATH), null));
    store.handleFrame("c1", WsEnvelope.filePaste("r2", "s1",
        FilePasteWireProtocol.encodeChunk("tx1", 0, data.length), Base64.getEncoder().encodeToString(data)));
    WsEnvelope ack1 = store.handleFrame("c1", WsEnvelope.filePaste("r3", "s1",
        FilePasteWireProtocol.encodeEnd("tx1", 1, data.length, sha), null));
    Map<String, Object> m1 = FilePasteWireProtocol.decodeControl(ack1.data());
    Assert.assertTrue(FilePasteWireProtocol.bool(m1, "injectedToPty"));
    Assert.assertTrue(FilePasteWireProtocol.str(m1, "formattedShellArg").startsWith("@"));
    Assert.assertTrue(gw.injected.toString(StandardCharsets.UTF_8).startsWith("@"));

    gw.injected.reset();
    store.handleFrame("c1", WsEnvelope.filePaste("r4", "s2",
        FilePasteWireProtocol.encodeBegin("tx2", "b2", 0, 1, "stage.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_STAGE_ONLY), null));
    store.handleFrame("c1", WsEnvelope.filePaste("r5", "s2",
        FilePasteWireProtocol.encodeChunk("tx2", 0, data.length), Base64.getEncoder().encodeToString(data)));
    WsEnvelope ack2 = store.handleFrame("c1", WsEnvelope.filePaste("r6", "s2",
        FilePasteWireProtocol.encodeEnd("tx2", 1, data.length, sha), null));
    Map<String, Object> m2 = FilePasteWireProtocol.decodeControl(ack2.data());
    Assert.assertFalse(FilePasteWireProtocol.bool(m2, "injectedToPty"));
    Assert.assertEquals(gw.injected.size(), 0);

    Assert.assertTrue(Files.exists(root.resolve("stage").resolve("s1")));
    Assert.assertTrue(Files.exists(root.resolve("stage").resolve("s2")));
    store.purgeSessionStaging("s1");
    Assert.assertFalse(Files.exists(root.resolve("stage").resolve("s1")));
    Assert.assertTrue(Files.exists(root.resolve("stage").resolve("s2")));

    // Mixed injectFormat within the same batchId must fail closed with BATCH_CONFLICT.
    store.handleFrame("c1", WsEnvelope.filePaste("m1", "s2",
        FilePasteWireProtocol.encodeBegin("txm0", "bmix", 0, 2, "a.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_SHELL_PATH), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m2", "s2",
        FilePasteWireProtocol.encodeChunk("txm0", 0, data.length), Base64.getEncoder().encodeToString(data)));
    store.handleFrame("c1", WsEnvelope.filePaste("m3", "s2",
        FilePasteWireProtocol.encodeEnd("txm0", 1, data.length, sha), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m4", "s2",
        FilePasteWireProtocol.encodeBegin("txm1", "bmix", 1, 2, "b.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_AGENT_AT_PATH), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m5", "s2",
        FilePasteWireProtocol.encodeChunk("txm1", 0, data.length), Base64.getEncoder().encodeToString(data)));
    WsEnvelope conflict = store.handleFrame("c1", WsEnvelope.filePaste("m6", "s2",
        FilePasteWireProtocol.encodeEnd("txm1", 1, data.length, sha), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(conflict.data()), "code"), "BATCH_CONFLICT");

    // STAGE_ONLY slot 0 followed by SHELL slot 1 in same batchId must also fail closed with BATCH_CONFLICT.
    store.handleFrame("c1", WsEnvelope.filePaste("m7", "s2",
        FilePasteWireProtocol.encodeBegin("txs0", "bmix2", 0, 2, "c.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_STAGE_ONLY), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m8", "s2",
        FilePasteWireProtocol.encodeChunk("txs0", 0, data.length), Base64.getEncoder().encodeToString(data)));
    store.handleFrame("c1", WsEnvelope.filePaste("m9", "s2",
        FilePasteWireProtocol.encodeEnd("txs0", 1, data.length, sha), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m10", "s2",
        FilePasteWireProtocol.encodeBegin("txs1", "bmix2", 1, 2, "d.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_SHELL_PATH), null));
    store.handleFrame("c1", WsEnvelope.filePaste("m11", "s2",
        FilePasteWireProtocol.encodeChunk("txs1", 0, data.length), Base64.getEncoder().encodeToString(data)));
    WsEnvelope conflict2 = store.handleFrame("c1", WsEnvelope.filePaste("m12", "s2",
        FilePasteWireProtocol.encodeEnd("txs1", 1, data.length, sha), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(conflict2.data()), "code"), "BATCH_CONFLICT");
  }

  @Test
  public void androidAttachButtonSourceInvariants() throws Exception {
    Path cwd = Path.of(".").toAbsolutePath().normalize();
    Path repoRoot = Files.isDirectory(cwd.resolve("android-app")) ? cwd : cwd.getParent();
    Path dock = repoRoot.resolve("android-app/src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
    Path paste = repoRoot.resolve("android-app/src/main/java/io/shafthq/chaosterm/android/AndroidRichFilePasteController.java");
    String dockSrc = Files.readString(dock, StandardCharsets.UTF_8);
    String pasteSrc = Files.readString(paste, StandardCharsets.UTF_8);
    Assert.assertTrue(dockSrc.contains("lineAttachBtn"));
    Assert.assertTrue(dockSrc.contains("rawAttachChip"));
    Assert.assertTrue(dockSrc.contains("Attach files to session"));
    Assert.assertTrue(dockSrc.contains("showFileAttachmentOptionsDialog"));
    Assert.assertTrue(pasteSrc.contains("PREF_INJECT_FORMAT"));
    Assert.assertFalse(dockSrc.toLowerCase(Locale.ROOT).contains("#005596"));
    Assert.assertFalse(pasteSrc.toLowerCase(Locale.ROOT).contains("#005596"));
    Assert.assertFalse(dockSrc.contains("\u2014"));
    Assert.assertFalse(pasteSrc.contains("\u2014"));
  }
}
