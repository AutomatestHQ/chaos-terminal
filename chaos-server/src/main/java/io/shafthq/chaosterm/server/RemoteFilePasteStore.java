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
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

/** Streams byte-exact client pastes to zero-dot 0700 staging or active CWD, verifies SHA-256, and injects PTY paths. */
public final class RemoteFilePasteStore {
  public static final String ENV_PASTE_DIR = "CHAOSTERM_PASTE_DIR", ENV_MAX_FILE_MB = "CHAOSTERM_PASTE_MAX_FILE_MB";
  public static final int MAX_CONCURRENT_TRANSFERS_PER_CLIENT = 2;
  public static final int MAX_ACTIVE_BATCHES_PER_CLIENT = 16;
  public static final int MAX_ACTIVE_BATCHES_GLOBAL = 64;
  public static final long IDLE_TRANSFER_TIMEOUT_MS = 60_000L;
  public static final long STAGING_RETENTION_TTL_MS = 24L * 60L * 60L * 1000L;
  public static final long STAGING_MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;
  public static final long MIN_FREE_DISK_HEADROOM_BYTES = 64L * 1024L * 1024L;
  private static final long DISK_HEADROOM_RECHECK_BYTES = 4L * 1024L * 1024L;
  private static final String PART_PREFIX = ".ct-paste-";
  private static final String PART_SUFFIX = ".part";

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
  private final Object admissionLock = new Object();
  private final java.util.concurrent.atomic.AtomicLong partSeq = new java.util.concurrent.atomic.AtomicLong(0L);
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
    synchronized (admissionLock) {
      long activeForClient = transfers.values().stream().filter(t -> t.cKey.equals(cKey)).count();
      if (activeForClient >= MAX_CONCURRENT_TRANSFERS_PER_CLIENT && !transfers.containsKey(key)) {
        return err(req, sid, tid, "TOO_MANY_TRANSFERS", "Busy");
      }
    }
    pruneExpiredQuietly();
    String bid = FilePasteWireProtocol.str(c, "batchId");
    int bIdx = FilePasteWireProtocol.num(c, "batchIndex", 0), bCnt = FilePasteWireProtocol.num(c, "batchCount", 1);
    String base = FilePasteWireProtocol.sanitizeBasename(FilePasteWireProtocol.str(c, "fileName"),
        FilePasteWireProtocol.str(c, "mimeType"), bIdx, TS_TAG.format(Instant.now()));
    boolean wantCwd = FilePasteWireProtocol.TARGET_CWD.equals(FilePasteWireProtocol.str(c, "targetMode")), fellBack = false;
    Path dir = null;
    if (wantCwd) {
      Path cwd;
      try { cwd = gw.resolveActiveCwd(sid); }
      catch (NoSuchElementException ex) { return err(req, sid, tid, "SESSION_NOT_FOUND", "Session ended"); }
      if (cwd != null && isWritableDir(cwd)) dir = cwd; else fellBack = true;
    }
    String injectFormat = FilePasteWireProtocol.normalizeInjectFormat(FilePasteWireProtocol.str(c, "injectFormat"));
    boolean injectToPty = FilePasteWireProtocol.bool(c, "injectToPty")
        && !FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat);
    try {
      if (dir == null) {
        Path sessDir = requireWithinRoot(stagingRoot, stagingRoot.resolve(safeTok(sid)));
        dir = ensureSecureDir(requireWithinRoot(stagingRoot, ensureSecureDir(sessDir).resolve(bid)));
      }
      if (Files.getFileStore(dir).getUsableSpace() < Math.max(0L, decl) + MIN_FREE_DISK_HEADROOM_BYTES)
        throw new IOException("Insufficient disk space");
      Path part = requireWithinRoot(dir, dir.resolve(PART_PREFIX + tid + "-" + Long.toHexString(partSeq.incrementAndGet()) + PART_SUFFIX));
      InFlight prev = null;
      InFlight displaced = null;
      synchronized (admissionLock) {
        if (!gw.sessionExists(sid)) {
          return err(req, sid, tid, "SESSION_NOT_FOUND", "Session ended");
        }
        long activeForClient = transfers.values().stream().filter(t -> t.cKey.equals(cKey)).count();
        if (activeForClient >= MAX_CONCURRENT_TRANSFERS_PER_CLIENT && !transfers.containsKey(key)) {
          return err(req, sid, tid, "TOO_MANY_TRANSFERS", "Busy");
        }
        prev = transfers.remove(key);
        FileChannel ch = open0600(part);
        InFlight fresh = new InFlight(cKey, sid, tid, bid, bIdx, bCnt, base, decl, wantCwd && !fellBack,
            fellBack, injectToPty, injectFormat, dir, part, ch);
        displaced = transfers.put(key, fresh);
      }
      if (prev != null) { synchronized (prev) { prev.cleanup(); } }
      if (displaced != null) { synchronized (displaced) { displaced.cleanup(); } }
      return WsEnvelope.filePaste(req, sid, FilePasteWireProtocol.encodeAck(
          tid, bid, FilePasteWireProtocol.PHASE_READY, "", "", 0L, "", false, fellBack), null);
    } catch (IOException ex) {
      return err(req, sid, tid, "IO_ERROR", ex.getMessage());
    }
  }

  private WsEnvelope chunk(String key, String req, String sid, String tid, Map<String, Object> c, WsEnvelope frame) {
    InFlight t = transfers.get(key);
    if (t == null) return err(req, sid, tid, "TRANSFER_NOT_FOUND", "Unknown transferId");
    String b64 = frame.dataBase64();
    if (b64 == null || b64.isEmpty()) {
      abort(key); return err(req, sid, tid, "BAD_BASE64", "Missing chunk dataBase64");
    }
    byte[] bytes;
    try { bytes = Base64.getDecoder().decode(b64); }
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
        if (t.declared < 0L && (t.written == 0L || (next - t.lastSpaceCheckWritten) >= DISK_HEADROOM_RECHECK_BYTES)) {
          if (Files.getFileStore(t.dir).getUsableSpace() < bytes.length + MIN_FREE_DISK_HEADROOM_BYTES) {
            abort(key); return err(req, sid, tid, "IO_ERROR", "Insufficient disk space");
          }
          t.lastSpaceCheckWritten = next;
        }
        ByteBuffer buf = ByteBuffer.wrap(bytes);
        while (buf.hasRemaining()) t.ch.write(buf);
        t.sha.update(bytes); t.written = next; t.seq++; t.lastMs = System.currentTimeMillis();
        return WsEnvelope.filePaste(req, t.sid, FilePasteWireProtocol.encodeAck(
            t.tid, t.bid, FilePasteWireProtocol.PHASE_PROGRESS, "", "",
            t.written, "", false, t.fellBack, t.seq - 1), null);
      } catch (IOException ex) { abort(key); return err(req, sid, tid, "IO_ERROR", ex.getMessage()); }
    }
  }

  private WsEnvelope end(String cKey, String key, String req, String sid, String tid, Map<String, Object> c) {
    InFlight t = transfers.get(key);
    if (t == null) return err(req, sid, tid, "TRANSFER_NOT_FOUND", "Unknown transferId");
    synchronized (t) {
      try {
        if (transfers.get(key) != t) {
          t.cleanup(); return err(req, sid, tid, "TRANSFER_NOT_FOUND", "Unknown transferId");
        }
        long tot = FilePasteWireProtocol.lnum(c, "totalBytes", -1L);
        if (tot > maxBytes) {
          transfers.remove(key, t); t.cleanup(); return err(req, sid, tid, "QUOTA_EXCEEDED", "Cap exceeded");
        }
        if (t.seq != FilePasteWireProtocol.num(c, "chunkCount", -1)
            || t.written != tot
            || (t.declared >= 0L && t.written != t.declared)) {
          transfers.remove(key, t); t.cleanup(); return err(req, sid, tid, "SIZE_MISMATCH", "Count mismatch");
        }
        String sha = LockHashEngine.encodeHex(t.sha.digest());
        if (!sha.equals(FilePasteWireProtocol.str(c, "sha256Hex"))) {
          transfers.remove(key, t); t.cleanup(); return err(req, sid, tid, "CHECKSUM_MISMATCH", "SHA-256 mismatch");
        }
        if (t.bCnt > 1) {
          BatchAgg existing = batches.get(cKey + "|" + t.sid + "|" + t.bid);
          boolean wantInject = t.inject && !FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(t.injectFormat);
          if (existing != null
              && (existing.slots.length != t.bCnt
                  || !existing.injectFormat.equals(t.injectFormat)
                  || existing.inject != wantInject)) {
            transfers.remove(key, t); t.cleanup();
            return err(req, sid, tid, "BATCH_CONFLICT", "Conflicting batchCount or injectFormat for batchId");
          }
        }
        boolean win;
        try { win = gw.isWindowsShell(t.sid); }
        catch (NoSuchElementException ex) {
          transfers.remove(key, t); t.cleanup(); return err(req, sid, tid, "SESSION_NOT_FOUND", "Session ended");
        }
        t.ch.force(true); t.ch.close();
        Path dst;
        synchronized (admissionLock) {
          if (!transfers.remove(key, t) || !gw.sessionExists(t.sid)) {
            t.cleanup(); return err(req, sid, tid, "SESSION_NOT_FOUND", "Session ended");
          }
          dst = promoteNoOverwrite(t);
        }
        String disp = t.inCwd ? ((win ? ".\\" : "./") + dst.getFileName()) : dst.toAbsolutePath().toString();
        String tok = FilePasteWireProtocol.FORMAT_AGENT_AT_PATH.equals(t.injectFormat)
            ? FilePasteWireProtocol.formatAgentAtPathToken(disp, win)
            : FilePasteWireProtocol.formatTerminalPathToken(disp, win);
        boolean wantInject = t.inject && !FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(t.injectFormat);
        boolean injected = false;
        if (wantInject || t.bCnt > 1) {
          try { injected = maybeInjectBatch(cKey, t, disp, win, wantInject); }
          catch (NoSuchElementException ex) {
            Files.deleteIfExists(dst); return err(req, sid, tid, "SESSION_NOT_FOUND", "Session ended");
          }
          catch (IllegalStateException ex) {
            Files.deleteIfExists(dst); return err(req, sid, tid, "BATCH_CONFLICT", ex.getMessage());
          }
        }
        String absPath = dst.toAbsolutePath().toString();
        String ackJson = FilePasteWireProtocol.encodeAck(
            t.tid, t.bid, FilePasteWireProtocol.PHASE_COMMITTED, absPath,
            tok, t.written, sha, injected, t.fellBack);
        if (ackJson.length() > FilePasteWireProtocol.MAX_CONTROL_JSON_CHARS) {
          String shortName = dst.getFileName() != null ? dst.getFileName().toString() : t.base;
          String shortDisp = t.inCwd ? ((win ? ".\\" : "./") + shortName) : shortName;
          String shortTok = FilePasteWireProtocol.FORMAT_AGENT_AT_PATH.equals(t.injectFormat)
              ? FilePasteWireProtocol.formatAgentAtPathToken(shortDisp, win)
              : FilePasteWireProtocol.formatTerminalPathToken(shortDisp, win);
          ackJson = FilePasteWireProtocol.encodeAck(
              t.tid, t.bid, FilePasteWireProtocol.PHASE_COMMITTED, shortName,
              shortTok, t.written, sha, injected, t.fellBack);
        }
        return WsEnvelope.filePaste(req, t.sid, ackJson, null);
      } catch (IOException ex) {
        transfers.remove(key, t); t.cleanup(); return err(req, sid, tid, "IO_ERROR", ex.getMessage());
      }
    }
  }

  private boolean maybeInjectBatch(String cKey, InFlight t, String disp, boolean win, boolean wantInject) throws IOException {
    List<String> paths;
    if (t.bCnt <= 1) {
      if (!wantInject) return false;
      paths = List.of(disp);
    } else {
      String bKey = cKey + "|" + t.sid + "|" + t.bid;
      AtomicReference<List<String>> ready = new AtomicReference<>();
      AtomicBoolean mismatch = new AtomicBoolean(false);
      AtomicBoolean capped = new AtomicBoolean(false);
      batches.compute(bKey, (k, existing) -> {
        BatchAgg agg = existing;
        if (agg == null) {
          long clientBatches = batches.keySet().stream().filter(bk -> bk.startsWith(cKey + "|")).count();
          if (batches.size() >= MAX_ACTIVE_BATCHES_GLOBAL || clientBatches >= MAX_ACTIVE_BATCHES_PER_CLIENT) {
            capped.set(true);
            return null;
          }
          agg = new BatchAgg(t.sid, t.bCnt, t.injectFormat, wantInject);
        } else if (agg.slots.length != t.bCnt || !agg.injectFormat.equals(t.injectFormat) || agg.inject != wantInject) {
          mismatch.set(true);
          return agg;
        }
        List<String> done = agg.putOnce(t.bIdx, disp);
        if (done != null) {
          ready.set(done);
          return null;
        }
        return agg;
      });
      if (mismatch.get()) throw new IllegalStateException("Conflicting batchCount or injectFormat for batchId");
      if (capped.get()) throw new IllegalStateException("Too many concurrent pending batches");
      paths = ready.get();
      if (paths == null || !wantInject) return false;
    }
    String payload = FilePasteWireProtocol.formatBatchInjectionPayload(paths, gw.isBracketedPasteActive(t.sid), win, t.injectFormat);
    if (payload.isEmpty()) return false;
    gw.injectInput(t.sid, payload.getBytes(StandardCharsets.UTF_8));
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
        // t.part was created with FILE_0600 in open0600(); atomic rename preserves mode 0600 without symlink-following chmod.
        try { Files.move(t.part, lock, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
        catch (AtomicMoveNotSupportedException ex) { Files.move(t.part, lock, StandardCopyOption.REPLACE_EXISTING); }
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

  public void abortAllTransfers() {
    for (String k : new ArrayList<>(transfers.keySet())) abort(k);
    batches.clear();
  }

  public void sweepIdleTransfers() {
    long now = System.currentTimeMillis();
    for (Map.Entry<String, InFlight> e : transfers.entrySet()) if ((now - e.getValue().lastMs) > IDLE_TRANSFER_TIMEOUT_MS) abort(e.getKey());
    batches.entrySet().removeIf(e -> (now - e.getValue().bornMs) > IDLE_TRANSFER_TIMEOUT_MS * 2L);
  }

  private void abort(String key) { InFlight r = transfers.remove(key); if (r != null) synchronized (r) { r.cleanup(); } }

  public void pruneExpiredQuietly() {
    long now = System.currentTimeMillis(), total = 0L;
    Set<Path> activeParts = Collections.newSetFromMap(new ConcurrentHashMap<>());
    for (InFlight inflight : transfers.values()) activeParts.add(inflight.part);
    try (Stream<Path> walk = Files.walk(stagingRoot, 4)) {
      record Item(Path p, long mt, long sz) {}
      List<Item> kept = new ArrayList<>();
      List<Path> subdirs = new ArrayList<>();
      for (Path p : walk.toList()) {
        if (p.equals(stagingRoot)) continue;
        try {
          if (Files.isSymbolicLink(p)) continue;
          if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) { subdirs.add(p); continue; }
          if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) continue;
          String fn = p.getFileName() != null ? p.getFileName().toString() : "";
          if (activeParts.contains(p) || (fn.startsWith(PART_PREFIX) && fn.endsWith(PART_SUFFIX))) continue;
          long mt = Files.getLastModifiedTime(p, LinkOption.NOFOLLOW_LINKS).toMillis();
          if ((now - mt) > STAGING_RETENTION_TTL_MS) {
            Files.deleteIfExists(p);
          } else {
            long sz = Files.size(p);
            kept.add(new Item(p, mt, sz));
            total += sz;
          }
        } catch (IOException ignoredPerFile) {}
      }
      if (total > STAGING_MAX_TOTAL_BYTES) {
        kept.sort(Comparator.comparingLong(Item::mt));
        for (Item it : kept) {
          if (total <= STAGING_MAX_TOTAL_BYTES) break;
          try { if (Files.deleteIfExists(it.p())) total -= it.sz(); } catch (IOException ignoredPerFile) {}
        }
      }
      subdirs.sort(Comparator.comparingInt(Path::getNameCount).reversed());
      for (Path d : subdirs) {
        try (Stream<Path> kids = Files.list(d)) {
          if (kids.findAny().isEmpty()) Files.deleteIfExists(d);
        } catch (IOException ignoredPerDir) {}
      }
    } catch (IOException ignored) {}
  }

  private static WsEnvelope err(String req, String sid, String tid, String code, String msg) {
    return WsEnvelope.filePaste(req, sid, FilePasteWireProtocol.encodeError(tid, code, msg), null);
  }

  public void purgeSessionStaging(String sessionId) {
    if (sessionId == null || sessionId.trim().isEmpty()) return;
    String sidTok = safeTok(sessionId);
    List<InFlight> doomed = new ArrayList<>();
    synchronized (admissionLock) {
      transfers.entrySet().removeIf(e -> {
        if (sessionId.equals(e.getValue().sid)) {
          doomed.add(e.getValue());
          return true;
        }
        return false;
      });
      batches.entrySet().removeIf(e -> sessionId.equals(e.getValue().sid));
      Path sessDir;
      try {
        sessDir = requireWithinRoot(stagingRoot, stagingRoot.resolve(sidTok));
      } catch (IOException ex) {
        sessDir = null;
      }
      if (sessDir != null && Files.exists(sessDir, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(sessDir)) {
        try (Stream<Path> walk = Files.walk(sessDir)) {
          List<Path> items = walk.sorted(Comparator.reverseOrder()).toList();
          for (Path p : items) {
            try {
              if (Files.isSymbolicLink(p)) {
                Path parent = p.getParent();
                if (parent != null) {
                  requireWithinRoot(sessDir, parent);
                  Files.deleteIfExists(p);
                }
                continue;
              }
              Path canon = requireWithinRoot(sessDir, p);
              if (!canon.equals(Path.of(stagingRoot.toFile().getCanonicalPath()))) {
                Files.deleteIfExists(canon);
              }
            } catch (IOException ignoredPerEntry) {}
          }
        } catch (IOException ignored) {}
      }
    }
    for (InFlight d : doomed) {
      synchronized (d) { d.cleanup(); }
    }
  }

  static Path requireWithinRoot(Path root, Path candidate) throws IOException {
    Path canonRoot = Path.of(root.toFile().getCanonicalPath());
    Path canonCand = Path.of(candidate.toFile().getCanonicalPath());
    if (!canonCand.startsWith(canonRoot)) {
      throw new IOException("Path escapes staging root");
    }
    return canonCand;
  }

  static String safeTok(String raw) {
    if (raw == null || raw.isEmpty()) return "session";
    String s = raw.replaceAll("[^A-Za-z0-9_-]", "_");
    if (s.equals(raw) && s.length() <= 64) return s;
    String prefix = s.isEmpty() ? "session" : (s.length() > 64 ? s.substring(0, 64) : s);
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
      return prefix + "-x" + LockHashEngine.encodeHex(digest).substring(0, 12);
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  static Path resolveDefaultStagingRoot(Map<String, String> env) throws IOException {
    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
    return resolveDefaultStagingRoot(env, os.contains("win"), os.contains("linux"));
  }

  static Path resolveDefaultStagingRoot(Map<String, String> env, boolean isWindows, boolean isLinux) throws IOException {
    String ov = env == null ? null : env.get(ENV_PASTE_DIR);
    if (ov != null && !ov.trim().isEmpty()) return ensureSecureDir(Path.of(ov.trim()).toAbsolutePath().normalize());
    if (isWindows) {
      String ad = env == null ? null : env.get("LOCALAPPDATA");
      Path b = (ad != null && !ad.trim().isEmpty()) ? Path.of(ad) : Path.of(System.getProperty("user.home", "."), "AppData", "Local");
      return ensureSecureDir(b.resolve("ChaosTerminal").resolve("paste"));
    }
    String xdgCache = env == null ? null : env.get("XDG_CACHE_HOME");
    if (xdgCache != null && !xdgCache.trim().isEmpty()) {
      try {
        Path xp = Path.of(xdgCache.trim());
        if (xp.isAbsolute()) {
          return ensureSecureDir(xp.resolve("chaos-terminal").resolve("attachments"));
        }
      } catch (IOException | java.nio.file.InvalidPathException ignored) {}
    }
    String home = System.getProperty("user.home", "");
    if (!home.trim().isEmpty()) {
      try {
        Path hp = Path.of(home.trim());
        if (hp.isAbsolute()) {
          return ensureSecureDir(hp.resolve(".cache").resolve("chaos-terminal").resolve("attachments"));
        }
      } catch (IOException | java.nio.file.InvalidPathException ignored) {}
    }
    String tag = "chaosterm-paste-" + safeTok(System.getProperty("user.name", "user"));
    String[] roots = isLinux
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
    } else if (norm.getFileSystem().supportedFileAttributeViews().contains("acl")) {
      DesktopConsoleMirrorServer.enforceOwnerOnlyPermissions(norm, true);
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
    final String sid, injectFormat; final boolean inject; final String[] slots; final long bornMs = System.currentTimeMillis(); int rem; boolean completed = false;
    BatchAgg(String sid, int n, String injectFormat, boolean inject) {
      this.sid = sid; this.injectFormat = injectFormat; this.inject = inject; this.slots = new String[n]; this.rem = n;
    }
    synchronized List<String> putOnce(int i, String p) {
      if (completed) return null;
      if (i >= 0 && i < slots.length && slots[i] == null) { slots[i] = p; rem--; }
      if (rem == 0) { completed = true; return List.of(slots); }
      return null;
    }
  }

  private static final class InFlight {
    final String cKey, sid, tid, bid, base, injectFormat; final int bIdx, bCnt; final long declared;
    final boolean inCwd, fellBack, inject; final Path dir, part; final FileChannel ch; final MessageDigest sha;
    int seq = 0; long written = 0L; long lastSpaceCheckWritten = 0L; volatile long lastMs = System.currentTimeMillis();
    InFlight(String cKey, String sid, String tid, String bid, int bIdx, int bCnt, String base,
        long declared, boolean inCwd, boolean fellBack, boolean inject, String injectFormat,
        Path dir, Path part, FileChannel ch) {
      this.cKey = cKey; this.sid = sid; this.tid = tid; this.bid = bid; this.bIdx = bIdx; this.bCnt = bCnt;
      this.base = base; this.declared = declared; this.inCwd = inCwd; this.fellBack = fellBack;
      this.inject = inject; this.injectFormat = injectFormat; this.dir = dir; this.part = part; this.ch = ch;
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
