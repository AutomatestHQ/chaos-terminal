package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/** Streams byte-exact client pastes to zero-dot 0700 staging or active CWD, verifies SHA-256, and injects PTY paths. */
public final class RemoteFilePasteStore {
  public static final String ENV_PASTE_DIR = "CHAOSTERM_PASTE_DIR", ENV_MAX_FILE_MB = "CHAOSTERM_PASTE_MAX_FILE_MB";
  public static final int MAX_CONCURRENT_TRANSFERS_PER_CLIENT = 2;
  public static final long IDLE_TRANSFER_TIMEOUT_MS = 60_000L;
  public static final long STAGING_RETENTION_TTL_MS = 24L * 60L * 60L * 1000L;
  public static final long STAGING_MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;
  public static final long MIN_FREE_DISK_HEADROOM_BYTES = 64L * 1024L * 1024L;

  private static final DateTimeFormatter TS_TAG = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC);
  private static final Set<PosixFilePermission> DIR_0700 = PosixFilePermissions.fromString("rwx------");
  private static final Set<PosixFilePermission> FILE_0600 = PosixFilePermissions.fromString("rw-------");

  public interface SessionGateway {
    boolean sessionExists(String sessionId);
    Path resolveActiveCwd(String sessionId);
    boolean isBracketedPasteActive(String sessionId);
    boolean isWindowsShell(String sessionId);
    void injectInput(String sessionId, byte[] utf8Bytes) throws IOException;
  }

  private final Path stagingRoot;
  private final long maxBytes;
  private final SessionGateway gw;
  private final ConcurrentHashMap<String, InFlight> transfers = new ConcurrentHashMap<>();
  private final ConcurrentHashMap<String, BatchAgg> batches = new ConcurrentHashMap<>();

  public RemoteFilePasteStore(PtySessionManager pty) throws IOException {
    this(resolveDefaultStagingRoot(System.getenv()), resolveMaxBytes(System.getenv()), new PtyGateway(Objects.requireNonNull(pty)));
  }

  public RemoteFilePasteStore(Path stagingRoot, long maxBytes, SessionGateway gw) throws IOException {
    this.stagingRoot = ensureSecureDir(Objects.requireNonNull(stagingRoot));
    this.maxBytes = maxBytes > 0L ? maxBytes : FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES;
    this.gw = Objects.requireNonNull(gw);
  }

  public Path stagingRoot() { return stagingRoot; }

  public WsEnvelope handleFrame(String clientIdentity, WsEnvelope frame) {
    String cKey = (clientIdentity == null || clientIdentity.trim().isEmpty()) ? "anon" : clientIdentity;
    String req = frame.requestId(), sid = frame.sessionId();
    Map<String, Object> c;
    try { c = FilePasteWireProtocol.decodeControl(frame.data()); }
    catch (IllegalArgumentException ex) { return err(req, sid, "", "BAD_REQUEST", ex.getMessage()); }
    String tid = FilePasteWireProtocol.str(c, "transferId"), key = cKey + "|" + tid;
    String op = FilePasteWireProtocol.str(c, "op");
    return switch (op) {
      case FilePasteWireProtocol.OP_BEGIN -> begin(cKey, key, req, sid, tid, c);
      case FilePasteWireProtocol.OP_CHUNK -> chunk(key, req, sid, tid, c, frame);
      case FilePasteWireProtocol.OP_END -> end(cKey, key, req, sid, tid, c);
      case FilePasteWireProtocol.OP_CANCEL -> { abort(key); yield err(req, sid, tid, "CANCELLED", "Cancelled"); }
      default -> err(req, sid, tid, "UNSUPPORTED_OP", op);
    };
  }

  private WsEnvelope begin(String cKey, String key, String req, String sid, String tid, Map<String, Object> c) {
    if (sid == null || sid.trim().isEmpty() || !gw.sessionExists(sid)) return err(req, sid, tid, "SESSION_NOT_FOUND", "Unknown session");
    long decl = FilePasteWireProtocol.lnum(c, "declaredBytes", -1L);
    if (decl > maxBytes) return err(req, sid, tid, "QUOTA_EXCEEDED", "File exceeds cap");
    if (transfers.values().stream().filter(t -> t.cKey.equals(cKey)).count() >= MAX_CONCURRENT_TRANSFERS_PER_CLIENT && !transfers.containsKey(key))
      return err(req, sid, tid, "TOO_MANY_TRANSFERS", "Busy");
    abort(key);
    pruneExpiredQuietly();
    String bid = FilePasteWireProtocol.str(c, "batchId");
    int bIdx = FilePasteWireProtocol.num(c, "batchIndex", 0), bCnt = FilePasteWireProtocol.num(c, "batchCount", 1);
    String base = FilePasteWireProtocol.sanitizeBasename(FilePasteWireProtocol.str(c, "fileName"),
        FilePasteWireProtocol.str(c, "mimeType"), bIdx, TS_TAG.format(Instant.now()));
    boolean wantCwd = FilePasteWireProtocol.TARGET_CWD.equals(FilePasteWireProtocol.str(c, "targetMode")), fellBack = false;
    Path dir = null;
    if (wantCwd) {
      Path cwd = gw.resolveActiveCwd(sid);
      if (cwd != null && isWritableDir(cwd)) dir = cwd; else fellBack = true;
    }
    try {
      if (dir == null) dir = ensureSecureDir(ensureSecureDir(stagingRoot.resolve(safeTok(sid))).resolve(bid));
      if (Files.getFileStore(dir).getUsableSpace() < Math.max(0L, decl) + MIN_FREE_DISK_HEADROOM_BYTES)
        throw new IOException("Insufficient disk space");
      Path part = dir.resolve("." + base + ".part." + tid);
      transfers.put(key, new InFlight(cKey, sid, tid, bid, bIdx, bCnt, base, decl, wantCwd && !fellBack,
          fellBack, FilePasteWireProtocol.bool(c, "injectToPty"), dir, part, open0600(part)));
      return WsEnvelope.filePaste(req, sid, FilePasteWireProtocol.encodeAck(
          tid, bid, FilePasteWireProtocol.PHASE_READY, "", "", 0L, "", false, fellBack), null);
    } catch (IOException ex) {
      return err(req, sid, tid, "IO_ERROR", ex.getMessage());
    }
  }

  private WsEnvelope chunk(String key, String req, String sid, String tid, Map<String, Object> c, WsEnvelope frame) {
    InFlight t = transfers.get(key);
    if (t == null) return err(req, sid, tid, "TRANSFER_NOT_FOUND", "Unknown transferId");
    byte[] bytes;
    try { bytes = frame.decodeDataBytes(); }
    catch (IllegalArgumentException ex) { abort(key); return err(req, sid, tid, "BAD_BASE64", "Bad base64"); }
    if (bytes.length != FilePasteWireProtocol.num(c, "byteLength", -1)) {
      abort(key); return err(req, sid, tid, "CHUNK_LENGTH_MISMATCH", "Size mismatch");
    }
    synchronized (t) {
      if (FilePasteWireProtocol.num(c, "chunkSeq", -1) != t.seq) {
        abort(key); return err(req, sid, tid, "OUT_OF_ORDER_CHUNK", "Sequence error");
      }
      long next = t.written + bytes.length;
      if (next > maxBytes || (t.declared >= 0L && next > t.declared)) {
        abort(key); return err(req, sid, tid, "QUOTA_EXCEEDED", "Cap exceeded");
      }
      try {
        ByteBuffer buf = ByteBuffer.wrap(bytes);
        while (buf.hasRemaining()) t.ch.write(buf);
        t.sha.update(bytes); t.written = next; t.seq++; t.lastMs = System.currentTimeMillis();
        return null;
      } catch (IOException ex) { abort(key); return err(req, sid, tid, "IO_ERROR", ex.getMessage()); }
    }
  }

  private WsEnvelope end(String cKey, String key, String req, String sid, String tid, Map<String, Object> c) {
    InFlight t = transfers.remove(key);
    if (t == null) return err(req, sid, tid, "TRANSFER_NOT_FOUND", "Unknown transferId");
    synchronized (t) {
      try {
        if (t.seq != FilePasteWireProtocol.num(c, "chunkCount", -1)
            || t.written != FilePasteWireProtocol.lnum(c, "totalBytes", -1L)
            || (t.declared >= 0L && t.written != t.declared)) {
          t.cleanup(); return err(req, sid, tid, "SIZE_MISMATCH", "Count mismatch");
        }
        String sha = LockHashEngine.encodeHex(t.sha.digest());
        if (!sha.equals(FilePasteWireProtocol.str(c, "sha256Hex"))) {
          t.cleanup(); return err(req, sid, tid, "CHECKSUM_MISMATCH", "SHA-256 mismatch");
        }
        t.ch.force(true); t.ch.close();
        Path dst = promoteNoOverwrite(t);
        boolean win = gw.isWindowsShell(t.sid);
        String disp = t.inCwd ? ((win ? ".\\" : "./") + dst.getFileName()) : dst.toAbsolutePath().toString();
        String tok = FilePasteWireProtocol.formatTerminalPathToken(disp, win);
        boolean injected = t.inject && maybeInjectBatch(cKey, t, disp, win);
        return WsEnvelope.filePaste(req, t.sid, FilePasteWireProtocol.encodeAck(
            t.tid, t.bid, FilePasteWireProtocol.PHASE_COMMITTED, dst.toAbsolutePath().toString(),
            tok, t.written, sha, injected, t.fellBack), null);
      } catch (IOException ex) { t.cleanup(); return err(req, sid, tid, "IO_ERROR", ex.getMessage()); }
    }
  }

  private boolean maybeInjectBatch(String cKey, InFlight t, String disp, boolean win) throws IOException {
    List<String> paths;
    if (t.bCnt <= 1) {
      paths = List.of(disp);
    } else {
      String bKey = cKey + "|" + t.sid + "|" + t.bid;
      paths = batches.computeIfAbsent(bKey, k -> new BatchAgg(t.bCnt)).put(t.bIdx, disp);
      if (paths == null) return false;
      batches.remove(bKey);
    }
    gw.injectInput(t.sid, FilePasteWireProtocol.formatBatchInjectionPayload(paths, gw.isBracketedPasteActive(t.sid), win).getBytes(StandardCharsets.UTF_8));
    return true;
  }

  private static Path promoteNoOverwrite(InFlight t) throws IOException {
    int dot = t.base.lastIndexOf('.');
    String stem = dot > 0 ? t.base.substring(0, dot) : t.base, ext = dot > 0 ? t.base.substring(dot) : "";
    boolean posix = t.dir.getFileSystem().supportedFileAttributeViews().contains("posix");
    for (int i = 0; i < 1_000; i++) {
      Path cand = t.dir.resolve(i == 0 ? t.base : (stem + "-" + i + ext));
      if (Files.exists(cand, LinkOption.NOFOLLOW_LINKS)) continue;
      Path lock;
      try { lock = posix ? Files.createFile(cand, PosixFilePermissions.asFileAttribute(FILE_0600)) : Files.createFile(cand); }
      catch (FileAlreadyExistsException ex) { continue; }
      try {
        if (Files.isSymbolicLink(lock)) { Files.deleteIfExists(lock); throw new IOException("Symlink target"); }
        try { Files.move(t.part, lock, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
        catch (AtomicMoveNotSupportedException ex) { Files.move(t.part, lock, StandardCopyOption.REPLACE_EXISTING); }
        if (posix) Files.setPosixFilePermissions(lock, FILE_0600);
        return lock;
      } catch (IOException ex) { Files.deleteIfExists(lock); throw ex; }
    }
    throw new IOException("Filename collision exhaustion");
  }

  public void abortClientTransfers(String id) {
    String pre = ((id == null || id.trim().isEmpty()) ? "anon" : id) + "|";
    for (String k : new ArrayList<>(transfers.keySet())) if (k.startsWith(pre)) abort(k);
    batches.keySet().removeIf(k -> k.startsWith(pre));
  }

  public void sweepIdleTransfers() {
    long now = System.currentTimeMillis();
    for (Map.Entry<String, InFlight> e : transfers.entrySet()) if ((now - e.getValue().lastMs) > IDLE_TRANSFER_TIMEOUT_MS) abort(e.getKey());
    batches.entrySet().removeIf(e -> (now - e.getValue().bornMs) > IDLE_TRANSFER_TIMEOUT_MS * 2L);
  }

  private void abort(String key) { InFlight r = transfers.remove(key); if (r != null) synchronized (r) { r.cleanup(); } }

  public void pruneExpiredQuietly() {
    long now = System.currentTimeMillis(), total = 0L;
    try (Stream<Path> walk = Files.walk(stagingRoot, 4)) {
      record Item(Path p, long mt, long sz) {}
      List<Item> kept = new ArrayList<>();
      for (Path p : walk.toList()) {
        if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) || p.getFileName().toString().contains(".part.")) continue;
        long mt = Files.getLastModifiedTime(p, LinkOption.NOFOLLOW_LINKS).toMillis();
        if ((now - mt) > STAGING_RETENTION_TTL_MS) Files.deleteIfExists(p);
        else { long sz = Files.size(p); kept.add(new Item(p, mt, sz)); total += sz; }
      }
      if (total > STAGING_MAX_TOTAL_BYTES) {
        kept.sort(Comparator.comparingLong(Item::mt));
        for (Item it : kept) { if (total <= STAGING_MAX_TOTAL_BYTES) break; if (Files.deleteIfExists(it.p())) total -= it.sz(); }
      }
    } catch (IOException ignored) {}
  }

  private static WsEnvelope err(String req, String sid, String tid, String code, String msg) {
    return WsEnvelope.filePaste(req, sid, FilePasteWireProtocol.encodeError(tid, code, msg), null);
  }

  private static String safeTok(String raw) { String s = raw.replaceAll("[^A-Za-z0-9_-]", "_"); return s.isEmpty() ? "session" : s; }

  static Path resolveDefaultStagingRoot(Map<String, String> env) throws IOException {
    String ov = env == null ? null : env.get(ENV_PASTE_DIR);
    if (ov != null && !ov.trim().isEmpty()) return ensureSecureDir(Path.of(ov.trim()).toAbsolutePath().normalize());
    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
    if (os.contains("win")) {
      String ad = env == null ? null : env.get("LOCALAPPDATA");
      Path b = (ad != null && !ad.trim().isEmpty()) ? Path.of(ad) : Path.of(System.getProperty("user.home", "."), "AppData", "Local");
      return ensureSecureDir(b.resolve("ChaosTerminal").resolve("paste"));
    }
    String tag = "chaosterm-paste-" + safeTok(System.getProperty("user.name", "user"));
    String[] roots = os.contains("linux")
        ? new String[] {"/var/tmp", System.getProperty("java.io.tmpdir", "/tmp")}
        : new String[] {System.getProperty("java.io.tmpdir", "/tmp")};
    for (String r : roots) {
      Path p = Path.of(r);
      if (isWritableDir(p)) { try { return ensureSecureDir(p.resolve(tag)); } catch (IOException ignored) {} }
    }
    return ensureSecureDir(Path.of(System.getProperty("user.home", ".")).resolve("chaosterm-paste"));
  }

  static long resolveMaxBytes(Map<String, String> env) {
    String raw = env == null ? null : env.get(ENV_MAX_FILE_MB);
    if (raw != null && !raw.trim().isEmpty()) {
      try { long mb = Long.parseLong(raw.trim()); if (mb >= 1L && mb <= 2_048L) return mb * 1024L * 1024L; }
      catch (NumberFormatException ignored) {}
    }
    return FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES;
  }

  private static boolean isWritableDir(Path d) {
    try { return d != null && !Files.isSymbolicLink(d) && Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS) && Files.isWritable(d); }
    catch (RuntimeException ex) { return false; }
  }

  static Path ensureSecureDir(Path dir) throws IOException {
    Path norm = dir.toAbsolutePath().normalize();
    if (Files.isSymbolicLink(norm)) throw new IOException("Refusing symlink staging dir");
    boolean posix = norm.getFileSystem().supportedFileAttributeViews().contains("posix");
    if (!Files.exists(norm, LinkOption.NOFOLLOW_LINKS)) {
      if (posix) Files.createDirectories(norm, PosixFilePermissions.asFileAttribute(DIR_0700));
      else Files.createDirectories(norm);
    }
    if (Files.isSymbolicLink(norm) || !Files.isDirectory(norm, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid staging dir");
    if (posix) {
      PosixFileAttributeView v = Files.getFileAttributeView(norm, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
      if (v != null) {
        UserPrincipal owner = v.readAttributes().owner();
        String me = System.getProperty("user.name", "");
        if (owner != null && !me.isEmpty() && !owner.getName().equals(me)) throw new IOException("Staging owner mismatch");
        v.setPermissions(DIR_0700);
      }
    }
    return norm;
  }

  private static FileChannel open0600(Path part) throws IOException {
    if (Files.isSymbolicLink(part)) throw new IOException("Refusing symlink part");
    return part.getFileSystem().supportedFileAttributeViews().contains("posix")
        ? FileChannel.open(part, EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), PosixFilePermissions.asFileAttribute(FILE_0600))
        : FileChannel.open(part, EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE));
  }

  private static final class BatchAgg {
    final String[] slots; final long bornMs = System.currentTimeMillis(); int rem;
    BatchAgg(int n) { this.slots = new String[n]; this.rem = n; }
    synchronized List<String> put(int i, String p) { if (i >= 0 && i < slots.length && slots[i] == null) { slots[i] = p; rem--; } return rem == 0 ? List.of(slots) : null; }
  }

  private static final class InFlight {
    final String cKey, sid, tid, bid, base; final int bIdx, bCnt; final long declared;
    final boolean inCwd, fellBack, inject; final Path dir, part; final FileChannel ch; final MessageDigest sha;
    int seq = 0; long written = 0L; volatile long lastMs = System.currentTimeMillis();
    InFlight(String cKey, String sid, String tid, String bid, int bIdx, int bCnt, String base,
        long declared, boolean inCwd, boolean fellBack, boolean inject, Path dir, Path part, FileChannel ch) {
      this.cKey = cKey; this.sid = sid; this.tid = tid; this.bid = bid; this.bIdx = bIdx; this.bCnt = bCnt;
      this.base = base; this.declared = declared; this.inCwd = inCwd; this.fellBack = fellBack;
      this.inject = inject; this.dir = dir; this.part = part; this.ch = ch;
      try { this.sha = MessageDigest.getInstance("SHA-256"); } catch (NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
    }
    void cleanup() { try { ch.close(); } catch (IOException ignored) {} try { Files.deleteIfExists(part); } catch (IOException ignored) {} }
  }

  private record PtyGateway(PtySessionManager pty) implements SessionGateway {
    @Override public boolean sessionExists(String s) { return pty.listSessions().stream().anyMatch(x -> x != null && s.equals(x.sessionId())); }
    @Override public Path resolveActiveCwd(String s) { return pty.resolveActiveSessionCwd(s); }
    @Override public boolean isBracketedPasteActive(String s) { return pty.isSessionBracketedPasteActive(s); }
    @Override public boolean isWindowsShell(String s) { return pty.isSessionWindowsFallback(s); }
    @Override public void injectInput(String s, byte[] b) throws IOException { pty.sendInput(s, b); }
  }
}
