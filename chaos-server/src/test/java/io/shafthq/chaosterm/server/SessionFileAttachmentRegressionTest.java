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
import org.assertj.core.api.Assertions;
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
    Assertions.assertThat(FilePasteWireProtocol.normalizeInjectFormat(null)).isEqualTo(FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assertions.assertThat(FilePasteWireProtocol.normalizeInjectFormat("UNKNOWN")).isEqualTo(FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assertions.assertThat(FilePasteWireProtocol.normalizeInjectFormat("agent_at")).isEqualTo(FilePasteWireProtocol.FORMAT_AGENT_AT_PATH);
    Assertions.assertThat(FilePasteWireProtocol.normalizeInjectFormat("stage_only")).isEqualTo(FilePasteWireProtocol.FORMAT_STAGE_ONLY);

    String legacyJson = FilePasteWireProtocol.encodeBegin("t1", "b1", 0, 1, "a.txt", "text/plain", 4L, FilePasteWireProtocol.TARGET_STAGE, true);
    Map<String, Object> decLegacy = FilePasteWireProtocol.decodeControl(legacyJson);
    Assertions.assertThat(FilePasteWireProtocol.str(decLegacy, "injectFormat")).isEqualTo(FilePasteWireProtocol.FORMAT_SHELL_PATH);
    Assertions.assertThat(FilePasteWireProtocol.bool(decLegacy, "injectToPty")).isTrue();

    String stageJson = FilePasteWireProtocol.encodeBegin("t2", "b1", 0, 1, "a.txt", "text/plain", 4L,
        FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_STAGE_ONLY);
    Map<String, Object> decStage = FilePasteWireProtocol.decodeControl(stageJson);
    Assertions.assertThat(FilePasteWireProtocol.str(decStage, "injectFormat")).isEqualTo(FilePasteWireProtocol.FORMAT_STAGE_ONLY);
    Assertions.assertThat(FilePasteWireProtocol.bool(decStage, "injectToPty")).isFalse();

    Assertions.assertThat(FilePasteWireProtocol.formatAgentAtPathToken("/tmp/a.png", false)).isEqualTo("@/tmp/a.png");
    Assertions.assertThat(FilePasteWireProtocol.formatAgentAtPathToken("/tmp/my file's.png", false)).isEqualTo("@'/tmp/my file'\\''s.png'");
    Assertions.assertThat(FilePasteWireProtocol.formatAgentAtPathToken("C:\\tmp\\my file's.png", true)).isEqualTo("'@C:\\tmp\\my file''s.png'");

    Assertions.assertThat(FilePasteWireProtocol.formatBatchInjectionPayload(List.of("/tmp/a.png", "/tmp/b c.txt"), false, false, FilePasteWireProtocol.FORMAT_AGENT_AT_PATH)).isEqualTo("@/tmp/a.png @'/tmp/b c.txt' ");
    Assertions.assertThat(FilePasteWireProtocol.formatBatchInjectionPayload(List.of("/tmp/a.png"), true, false, FilePasteWireProtocol.FORMAT_STAGE_ONLY)).isEqualTo("");
  }

  @Test
  public void xdgStagingRootAndCwe023TraversalGuard() throws Exception {
    Path tmp = Files.createTempDirectory("ct-xdg-test");
    Path xdg = tmp.resolve("xdg-cache");
    Path resolved = RemoteFilePasteStore.resolveDefaultStagingRoot(Map.of("XDG_CACHE_HOME", xdg.toString()), false, true);
    Assertions.assertThat(resolved).isEqualTo(xdg.resolve("chaos-terminal").resolve("attachments").toAbsolutePath().normalize());
    Assertions.assertThat(Files.isDirectory(resolved)).isTrue();

    Path localApp = tmp.resolve("localappdata");
    Path winResolved = RemoteFilePasteStore.resolveDefaultStagingRoot(
        Map.of("XDG_CACHE_HOME", xdg.toString(), "LOCALAPPDATA", localApp.toString()), true, false);
    Assertions.assertThat(winResolved).isEqualTo(localApp.resolve("ChaosTerminal").resolve("paste").toAbsolutePath().normalize());

    // Malformed XDG_CACHE_HOME (NUL byte) must fall back cleanly without uncaught InvalidPathException.
    Path fallbackResolved = RemoteFilePasteStore.resolveDefaultStagingRoot(Map.of("XDG_CACHE_HOME", "/bad\0path"), false, true);
    Assertions.assertThat(Files.isDirectory(fallbackResolved)).isTrue();

    // safeTok must not collide distinct non-alnum session IDs like "s:1" vs "s/1" and must bound length <= NAME_MAX.
    Assertions.assertThat(RemoteFilePasteStore.safeTok("s:1")).isNotEqualTo(RemoteFilePasteStore.safeTok("s/1"));
    Assertions.assertThat(RemoteFilePasteStore.safeTok("s1")).isEqualTo("s1");
    Assertions.assertThat(RemoteFilePasteStore.safeTok("a".repeat(250) + ":").length() <= 100).isTrue();

    Path inside = resolved.resolve("s1").resolve("file.txt");
    Assertions.assertThat(RemoteFilePasteStore.requireWithinRoot(resolved, inside)).isEqualTo(Path.of(inside.toFile().getCanonicalPath()));
    Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
        RemoteFilePasteStore.requireWithinRoot(resolved, resolved.resolve("..").resolve("escape.txt")));
    Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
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
    Assertions.assertThat(FilePasteWireProtocol.bool(m1, "injectedToPty")).isTrue();
    Assertions.assertThat(FilePasteWireProtocol.str(m1, "formattedShellArg").startsWith("@")).isTrue();
    Assertions.assertThat(gw.injected.toString(StandardCharsets.UTF_8).startsWith("@")).isTrue();

    gw.injected.reset();
    store.handleFrame("c1", WsEnvelope.filePaste("r4", "s2",
        FilePasteWireProtocol.encodeBegin("tx2", "b2", 0, 1, "stage.txt", "text/plain", data.length,
            FilePasteWireProtocol.TARGET_STAGE, true, FilePasteWireProtocol.FORMAT_STAGE_ONLY), null));
    store.handleFrame("c1", WsEnvelope.filePaste("r5", "s2",
        FilePasteWireProtocol.encodeChunk("tx2", 0, data.length), Base64.getEncoder().encodeToString(data)));
    WsEnvelope ack2 = store.handleFrame("c1", WsEnvelope.filePaste("r6", "s2",
        FilePasteWireProtocol.encodeEnd("tx2", 1, data.length, sha), null));
    Map<String, Object> m2 = FilePasteWireProtocol.decodeControl(ack2.data());
    Assertions.assertThat(FilePasteWireProtocol.bool(m2, "injectedToPty")).isFalse();
    Assertions.assertThat(gw.injected.size()).isEqualTo(0);

    Assertions.assertThat(Files.exists(root.resolve("stage").resolve("s1"))).isTrue();
    Assertions.assertThat(Files.exists(root.resolve("stage").resolve("s2"))).isTrue();
    store.purgeSessionStaging("s1");
    Assertions.assertThat(Files.exists(root.resolve("stage").resolve("s1"))).isFalse();
    Assertions.assertThat(Files.exists(root.resolve("stage").resolve("s2"))).isTrue();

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
    Assertions.assertThat(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(conflict.data()), "code")).isEqualTo("BATCH_CONFLICT");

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
    Assertions.assertThat(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(conflict2.data()), "code")).isEqualTo("BATCH_CONFLICT");
  }

  @Test
  public void androidAttachButtonSourceInvariants() throws Exception {
    Path cwd = Path.of(".").toAbsolutePath().normalize();
    Path repoRoot = Files.isDirectory(cwd.resolve("android-app")) ? cwd : cwd.getParent();
    Path dock = repoRoot.resolve("android-app/src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
    Path paste = repoRoot.resolve("android-app/src/main/java/io/shafthq/chaosterm/android/AndroidRichFilePasteController.java");
    String dockSrc = Files.readString(dock, StandardCharsets.UTF_8);
    String pasteSrc = Files.readString(paste, StandardCharsets.UTF_8);
    Assertions.assertThat(dockSrc.contains("lineAttachBtn")).isTrue();
    Assertions.assertThat(dockSrc.contains("rawAttachChip")).isTrue();
    Assertions.assertThat(dockSrc.contains("Attach files to session")).isTrue();
    Assertions.assertThat(dockSrc.contains("showFileAttachmentOptionsDialog")).isTrue();
    Assertions.assertThat(pasteSrc.contains("PREF_INJECT_FORMAT")).isTrue();
    Assertions.assertThat(dockSrc.toLowerCase(Locale.ROOT).contains("#005596")).isFalse();
    Assertions.assertThat(pasteSrc.toLowerCase(Locale.ROOT).contains("#005596")).isFalse();
    Assertions.assertThat(dockSrc.contains("\u2014")).isFalse();
    Assertions.assertThat(pasteSrc.contains("\u2014")).isFalse();
  }
}
