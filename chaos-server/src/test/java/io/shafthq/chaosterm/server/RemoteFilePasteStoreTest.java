package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Random;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class RemoteFilePasteStoreTest {
  private static final class FakeGw implements RemoteFilePasteStore.SessionGateway {
    final Path cwd; final ByteArrayOutputStream injected = new ByteArrayOutputStream();
    FakeGw(Path cwd) { this.cwd = cwd; }
    @Override public boolean sessionExists(String s) { return "s1".equals(s); }
    @Override public Path resolveActiveCwd(String s) { return cwd; }
    @Override public boolean isBracketedPasteActive(String s) { return true; }
    @Override public boolean isWindowsShell(String s) { return false; }
    @Override public void injectInput(String s, byte[] b) { injected.writeBytes(b); }
  }

  @Test
  public void streamsMultiChunkBinaryAsIsAndFailsClosedOnBadChecksum() throws Exception {
    Path root = Files.createTempDirectory("ct-paste-s");
    FakeGw gw = new FakeGw(root);
    RemoteFilePasteStore store = new RemoteFilePasteStore(root.resolve("paste"), 16L * 1024 * 1024, gw);
    byte[] png = new byte[410_000];
    new Random(42L).nextBytes(png);
    String sha = LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(png));
    WsEnvelope rdy = store.handleFrame("c1", WsEnvelope.filePaste("r1", "s1",
        FilePasteWireProtocol.encodeBegin("tx1", "b01", 0, 1, "Screenshot.png", "image/png", -1L, FilePasteWireProtocol.TARGET_STAGE, true), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(rdy.data()), "phase"), FilePasteWireProtocol.PHASE_READY);
    int seq = 0;
    for (int off = 0; off < png.length; off += FilePasteWireProtocol.DEFAULT_CHUNK_BYTES) {
      byte[] sl = Arrays.copyOfRange(png, off, Math.min(png.length, off + FilePasteWireProtocol.DEFAULT_CHUNK_BYTES));
      Assert.assertNull(store.handleFrame("c1", WsEnvelope.filePaste("rc", "s1",
          FilePasteWireProtocol.encodeChunk("tx1", seq++, sl.length), Base64.getEncoder().encodeToString(sl))));
    }
    WsEnvelope commit = store.handleFrame("c1", WsEnvelope.filePaste("re", "s1", FilePasteWireProtocol.encodeEnd("tx1", seq, png.length, sha), null));
    Map<String, Object> ack = FilePasteWireProtocol.decodeControl(commit.data());
    Assert.assertTrue(FilePasteWireProtocol.bool(ack, "injectedToPty"));
    Path committed = Path.of(FilePasteWireProtocol.str(ack, "remotePath"));
    Assert.assertEquals(Files.readAllBytes(committed), png);
    Assert.assertEquals(gw.injected.toString(StandardCharsets.UTF_8), "\u001B[200~" + FilePasteWireProtocol.formatTerminalPathToken(committed.toAbsolutePath().toString(), false) + " \u001B[201~");

    gw.injected.reset();
    byte[] bad = "corrupt".getBytes(StandardCharsets.UTF_8);
    store.handleFrame("c1", WsEnvelope.filePaste("b1", "s1", FilePasteWireProtocol.encodeBegin("tx_b", "b2", 0, 1, "x.bin", "application/octet-stream", bad.length, "STAGE", true), null));
    store.handleFrame("c1", WsEnvelope.filePaste("b2", "s1", FilePasteWireProtocol.encodeChunk("tx_b", 0, bad.length), Base64.getEncoder().encodeToString(bad)));
    WsEnvelope err = store.handleFrame("c1", WsEnvelope.filePaste("b3", "s1", FilePasteWireProtocol.encodeEnd("tx_b", 1, bad.length, "0".repeat(64)), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(err.data()), "code"), "CHECKSUM_MISMATCH");
    Assert.assertEquals(gw.injected.size(), 0);
  }

  @Test
  public void cwdDropAvoidsOverwriteAndOrdersMultiFileBatch() throws Exception {
    Path root = Files.createTempDirectory("ct-paste-b"), cwd = Files.createTempDirectory("ct-paste-cwd");
    Files.writeString(cwd.resolve("report.pdf"), "keep-existing");
    FakeGw gw = new FakeGw(cwd);
    RemoteFilePasteStore store = new RemoteFilePasteStore(root.resolve("paste"), 4L * 1024 * 1024, gw);
    byte[] f0 = "pdf-0".getBytes(StandardCharsets.UTF_8), f1 = "txt-1".getBytes(StandardCharsets.UTF_8);
    String s0 = LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(f0));
    String s1 = LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(f1));
    for (int idx : new int[] {1, 0}) {
      byte[] p = idx == 0 ? f0 : f1;
      String tid = "tx_" + idx;
      store.handleFrame("c1", WsEnvelope.filePaste("r", "s1", FilePasteWireProtocol.encodeBegin(tid, "m9", idx, 2, idx == 0 ? "report.pdf" : "notes 2.txt", "application/octet-stream", p.length, "CWD", true), null));
      store.handleFrame("c1", WsEnvelope.filePaste("r", "s1", FilePasteWireProtocol.encodeChunk(tid, 0, p.length), Base64.getEncoder().encodeToString(p)));
      store.handleFrame("c1", WsEnvelope.filePaste("r", "s1", FilePasteWireProtocol.encodeEnd(tid, 1, p.length, idx == 0 ? s0 : s1), null));
    }
    Assert.assertEquals(Files.readString(cwd.resolve("report.pdf")), "keep-existing");
    Assert.assertEquals(Files.readAllBytes(cwd.resolve("report-1.pdf")), f0);
    Assert.assertEquals(gw.injected.toString(StandardCharsets.UTF_8), "\u001B[200~./report-1.pdf './notes 2.txt' \u001B[201~");
  }

  @Test
  public void rejectsMissingBase64HandlesMaxLengthNamePrunesDotPartFilesAndIsolatesConnections() throws Exception {
    Path root = Files.createTempDirectory("ct-paste-p1");
    FakeGw gw = new FakeGw(root);
    RemoteFilePasteStore store = new RemoteFilePasteStore(root.resolve("paste"), 4L * 1024 * 1024, gw);

    // 1. Long 200-byte filename + 64-char transferId must not fail NAME_MAX (255 bytes).
    String longName = "x".repeat(196) + ".png";
    String longTid = "t".repeat(64);
    byte[] payload = "ok-bytes".getBytes(StandardCharsets.UTF_8);
    String sha = LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(payload));
    WsEnvelope rdy = store.handleFrame("dev#conn-2", WsEnvelope.filePaste("r1", "s1",
        FilePasteWireProtocol.encodeBegin(longTid, "b_long", 0, 1, longName, "image/png", payload.length, "STAGE", false), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(rdy.data()), "phase"), FilePasteWireProtocol.PHASE_READY);

    // 2. Old connection disconnect (dev#conn-1) must not abort active dev#conn-2 transfer.
    store.abortClientTransfers("dev#conn-1");
    Assert.assertNull(store.handleFrame("dev#conn-2", WsEnvelope.filePaste("r2", "s1",
        FilePasteWireProtocol.encodeChunk(longTid, 0, payload.length), Base64.getEncoder().encodeToString(payload))));
    WsEnvelope end = store.handleFrame("dev#conn-2", WsEnvelope.filePaste("r3", "s1",
        FilePasteWireProtocol.encodeEnd(longTid, 1, payload.length, sha), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(end.data()), "phase"), FilePasteWireProtocol.PHASE_COMMITTED);

    // 3. Missing dataBase64 in CHUNK must fail closed with BAD_BASE64 (not fall back to control JSON).
    store.handleFrame("c2", WsEnvelope.filePaste("b1", "s1",
        FilePasteWireProtocol.encodeBegin("tx_nb", "b_nb", 0, 1, "a.bin", "application/octet-stream", 10, "STAGE", false), null));
    WsEnvelope badChunk = store.handleFrame("c2", WsEnvelope.filePaste("b2", "s1",
        FilePasteWireProtocol.encodeChunk("tx_nb", 0, 10), null));
    Assert.assertEquals(FilePasteWireProtocol.str(FilePasteWireProtocol.decodeControl(badChunk.data()), "code"), "BAD_BASE64");

    // 4. Committed file containing ".part." must still expire under TTL pruning, and empty subdir removed.
    Path oldDir = store.stagingRoot().resolve("s1").resolve("oldbatch");
    Files.createDirectories(oldDir);
    Path dotPartCommitted = oldDir.resolve("backup.part.1.bin");
    Files.writeString(dotPartCommitted, "stale");
    Files.setLastModifiedTime(dotPartCommitted, java.nio.file.attribute.FileTime.fromMillis(
        System.currentTimeMillis() - RemoteFilePasteStore.STAGING_RETENTION_TTL_MS - 60_000L));
    store.pruneExpiredQuietly();
    Assert.assertFalse(Files.exists(dotPartCommitted));
    Assert.assertFalse(Files.exists(oldDir));
  }
}
