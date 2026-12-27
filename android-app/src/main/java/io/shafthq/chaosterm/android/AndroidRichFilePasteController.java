package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ProviderInfo;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.OpenableColumns;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Base64;
import android.view.ContentInfo;
import android.view.DragAndDropPermissions;
import android.view.DragEvent;
import android.view.View;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputContentInfo;
import android.webkit.MimeTypeMap;
import android.widget.Toast;
import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.LockHashEngine;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Pure Android Framework (API 29–35, zero AndroidX) 5-surface rich image & file paste controller with CWE-610 firewall. */
final class AndroidRichFilePasteController {
  static final int REQUEST_OPEN_PASTE_DOCUMENTS = 0x5261;
  static final String PREFS = "chaosterm_file_paste_prefs";
  static final String PREF_MODE = "target_mode";
  static final String PREF_INJECT_FORMAT = "inject_format";
  private static final long PILL_HOLD_MS = 2_600L;
  private static final long ACK_TIMEOUT_MS = 15_000L;

  interface Host {
    String activeSessionId();
    boolean isConnectedAndAuthenticated();
    boolean isComposerDraftInsertionPreferred();
    void insertFormattedPathIntoComposer(String formattedShellArg);
    void onPastePillStateChanged();
    void onFallbackPlainTextShared(String sharedText);
  }

  private final Activity activity;
  private final MtlsWsClient wsClient;
  private final Handler mainHandler;
  private final Host host;
  private final SecureRandom random = new SecureRandom();
  private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
    Thread t = new Thread(r, "chaosterm-file-paste"); t.setDaemon(true); return t;
  });
  private final Map<String, PendingAck> pendingAcks = new ConcurrentHashMap<>();
  private final List<Uri> queuedShareUris = new ArrayList<>();
  private String queuedSharePlainText = null;
  private volatile ActiveJob activeJob = null;
  private volatile String pillLabel = "";
  private final Runnable clearPill;

  AndroidRichFilePasteController(Activity activity, MtlsWsClient wsClient, Handler mainHandler, Host host) {
    this.activity = Objects.requireNonNull(activity);
    this.wsClient = Objects.requireNonNull(wsClient);
    this.mainHandler = Objects.requireNonNull(mainHandler);
    this.host = Objects.requireNonNull(host);
    this.clearPill = () -> { if (activeJob == null) { pillLabel = ""; this.host.onPastePillStateChanged(); } };
  }

  static boolean emitsSigwinch() { return false; }
  boolean hasActiveStatusPill() { return !pillLabel.isEmpty(); }
  String activeStatusPillLabel() { return pillLabel; }
  boolean isUploadInFlight() { return activeJob != null; }

  String currentTargetMode() {
    String s = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PREF_MODE, FilePasteWireProtocol.TARGET_STAGE);
    return FilePasteWireProtocol.TARGET_CWD.equals(s) ? FilePasteWireProtocol.TARGET_CWD : FilePasteWireProtocol.TARGET_STAGE;
  }

  void setTargetMode(String mode) {
    activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putString(PREF_MODE, FilePasteWireProtocol.TARGET_CWD.equals(mode) ? FilePasteWireProtocol.TARGET_CWD : FilePasteWireProtocol.TARGET_STAGE).apply();
  }

  String currentInjectFormat() {
    String s = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PREF_INJECT_FORMAT, FilePasteWireProtocol.FORMAT_SHELL_PATH);
    return FilePasteWireProtocol.normalizeInjectFormat(s);
  }

  void setInjectFormat(String format) {
    activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putString(PREF_INJECT_FORMAT, FilePasteWireProtocol.normalizeInjectFormat(format)).apply();
  }

  void cancelActiveUpload() {
    ActiveJob cur = this.activeJob;
    if (cur == null) return;
    cur.cancelled.set(true);
    String tid = cur.tid;
    if (!tid.isEmpty()) {
      pendingAcks.remove(tid);
      wsClient.sendFilePasteFrame("c-" + tid, cur.sid, FilePasteWireProtocol.encodeCancel(tid, "user_cancelled"), null);
    }
    removePendingAcksForBatch(cur.bid);
    this.activeJob = null;
    showTransientPill("✕ File paste cancelled");
  }

  void onConnectionLostOrReset(boolean clearQueuedShares) {
    ActiveJob cur = this.activeJob;
    if (cur != null) {
      cur.cancelled.set(true);
      this.activeJob = null;
    }
    pendingAcks.clear();
    if (clearQueuedShares) {
      synchronized (queuedShareUris) {
        queuedShareUris.clear();
        queuedSharePlainText = null;
      }
    }
    mainHandler.removeCallbacks(clearPill);
    if (!pillLabel.isEmpty()) {
      pillLabel = "";
      host.onPastePillStateChanged();
    }
  }

  void shutdownCleanup() {
    onConnectionLostOrReset(true);
    executor.shutdownNow();
  }

  boolean handleImeCommitContent(InputContentInfo info, int flags) {
    if (info == null || info.getContentUri() == null) return false;
    boolean grant = (flags & InputConnection.INPUT_CONTENT_GRANT_READ_URI_PERMISSION) != 0;
    if (grant) {
      try { info.requestPermission(); } catch (RuntimeException ex) { toast("Keyboard image permission denied"); return false; }
    }
    Runnable rel = grant ? () -> { try { info.releasePermission(); } catch (RuntimeException ignored) {} } : null;
    return enqueueUris(Collections.singletonList(info.getContentUri()), host.isComposerDraftInsertionPreferred(), rel);
  }

  ContentInfo handleOnReceiveContent(ContentInfo payload) {
    if (payload == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return payload;
    ClipData clip = payload.getClip();
    if (clip == null || clip.getItemCount() == 0) return payload;
    List<Uri> bins = new ArrayList<>();
    List<ClipData.Item> rest = new ArrayList<>();
    for (int i = 0, n = clip.getItemCount(); i < n; i++) {
      ClipData.Item it = clip.getItemAt(i);
      if (it == null) continue;
      if (isBinaryUriItem(it, it.getUri())) bins.add(it.getUri()); else rest.add(it);
    }
    if (bins.isEmpty()) return payload;
    final ContentInfo held = payload;
    enqueueUris(bins, host.isComposerDraftInsertionPreferred(), () -> Objects.requireNonNull(held));
    if (rest.isEmpty()) return null;
    ClipData rc = new ClipData(clip.getDescription(), rest.get(0));
    for (int i = 1; i < rest.size(); i++) rc.addItem(rest.get(i));
    return new ContentInfo.Builder(payload).setClip(rc).build();
  }

  boolean tryPasteBinaryClipboardIfPresent(boolean preferComposer) {
    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
    if (cm == null || !cm.hasPrimaryClip()) return false;
    ClipData clip;
    try { clip = cm.getPrimaryClip(); } catch (RuntimeException ex) { return false; }
    if (clip == null) return false;
    List<Uri> uris = new ArrayList<>();
    for (int i = 0, n = clip.getItemCount(); i < n; i++) {
      ClipData.Item it = clip.getItemAt(i);
      if (it != null && isBinaryUriItem(it, it.getUri())) uris.add(it.getUri());
    }
    if (uris.isEmpty()) return false;
    enqueueUris(uris, preferComposer, null);
    return true;
  }

  void installDragAndDropTarget(View target) {
    if (target == null) return;
    target.setOnDragListener((v, ev) -> {
      if (ev == null) return false;
      if (ev.getAction() == DragEvent.ACTION_DRAG_STARTED) return ev.getClipDescription() != null;
      if (ev.getAction() != DragEvent.ACTION_DROP) return true;
      ClipData cd = ev.getClipData();
      if (cd == null || cd.getItemCount() <= 0) return false;
      final DragAndDropPermissions perms = activity.requestDragAndDropPermissions(ev);
      List<Uri> uris = new ArrayList<>();
      for (int i = 0, n = cd.getItemCount(); i < n; i++) {
        ClipData.Item it = cd.getItemAt(i);
        if (it != null && isSupportedLocalUriScheme(it.getUri())) uris.add(it.getUri());
      }
      if (uris.isEmpty()) { if (perms != null) perms.release(); return false; }
      Runnable rel = perms != null ? () -> { try { perms.release(); } catch (RuntimeException ignored) {} } : null;
      return enqueueUris(uris, host.isComposerDraftInsertionPreferred(), rel);
    });
  }

  void captureIncomingShareIntent(Intent intent) {
    if (intent == null) return;
    String act = intent.getAction();
    if (!Intent.ACTION_SEND.equals(act) && !Intent.ACTION_SEND_MULTIPLE.equals(act)) return;
    List<Uri> uris = extractShareUris(intent);
    CharSequence txt = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
    intent.setAction(Intent.ACTION_MAIN);
    synchronized (queuedShareUris) {
      queuedShareUris.clear();
      queuedSharePlainText = null;
      if (!uris.isEmpty()) {
        queuedShareUris.addAll(uris.subList(0, Math.min(uris.size(), FilePasteWireProtocol.MAX_BATCH_FILES)));
      } else if (txt != null && txt.length() > 0) {
        queuedSharePlainText = txt.toString();
      }
    }
  }

  void flushPendingSharedFilesIfConnected() {
    if (!host.isConnectedAndAuthenticated() || host.activeSessionId() == null) return;
    List<Uri> pending;
    String pendingText;
    synchronized (queuedShareUris) {
      pending = queuedShareUris.isEmpty() ? Collections.emptyList() : new ArrayList<>(queuedShareUris);
      queuedShareUris.clear();
      pendingText = queuedSharePlainText;
      queuedSharePlainText = null;
    }
    if (!pending.isEmpty()) {
      enqueueUris(pending, host.isComposerDraftInsertionPreferred(), null);
    } else if (pendingText != null && !pendingText.isEmpty()) {
      host.onFallbackPlainTextShared(pendingText);
    }
  }

  void launchSystemFilePicker() {
    Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
    try { activity.startActivityForResult(pick, REQUEST_OPEN_PASTE_DOCUMENTS); }
    catch (RuntimeException ex) { toast("Unable to open system file picker"); }
  }

  boolean handleActivityResult(int req, int res, Intent data) {
    if (req != REQUEST_OPEN_PASTE_DOCUMENTS) return false;
    if (res != Activity.RESULT_OK || data == null) return true;
    List<Uri> picked = new ArrayList<>();
    ClipData cd = data.getClipData();
    if (cd != null && cd.getItemCount() > 0) {
      for (int i = 0, n = cd.getItemCount(); i < n; i++) {
        ClipData.Item it = cd.getItemAt(i);
        if (it != null && it.getUri() != null) picked.add(it.getUri());
      }
    } else if (data.getData() != null) picked.add(data.getData());
    if (!picked.isEmpty()) enqueueUris(picked, host.isComposerDraftInsertionPreferred(), null);
    return true;
  }

  void handleServerFilePasteResult(String sid, String json) {
    if (json == null || json.isEmpty()) return;
    Map<String, Object> m;
    try { m = FilePasteWireProtocol.decodeControl(json); } catch (IllegalArgumentException ex) { return; }
    String op = FilePasteWireProtocol.str(m, "op"), tid = FilePasteWireProtocol.str(m, "transferId");
    if (FilePasteWireProtocol.OP_ERROR.equals(op)) {
      PendingAck rm = pendingAcks.remove(tid);
      ActiveJob cur = this.activeJob;
      if (rm != null && cur != null && cur.bid.equals(rm.bid)) {
        cur.cancelled.set(true);
        removePendingAcksForBatch(cur.bid);
        this.activeJob = null;
      }
      showTransientPill("✕ Paste failed: " + FilePasteWireProtocol.str(m, "code"));
      return;
    }
    if (!FilePasteWireProtocol.OP_ACK.equals(op) || !FilePasteWireProtocol.PHASE_COMMITTED.equals(FilePasteWireProtocol.str(m, "phase"))) return;
    PendingAck ctx = pendingAcks.remove(tid);
    String shellArg = FilePasteWireProtocol.str(m, "formattedShellArg");
    boolean stageOnly = ctx != null && ctx.stageOnly;
    if (ctx != null && ctx.toComposer && !ctx.stageOnly && !shellArg.isEmpty()
        && Objects.equals(ctx.sid, host.activeSessionId())) {
      host.insertFormattedPathIntoComposer(shellArg + " ");
    }
    showTransientPill(formatCommittedPillLabel(
        FilePasteWireProtocol.str(m, "remotePath"),
        FilePasteWireProtocol.bool(m, "fellBackFromCwd"),
        stageOnly));
  }

  static String formatCommittedPillLabel(String remotePath, boolean fellBackFromCwd, boolean stageOnly) {
    String p = remotePath == null ? "" : remotePath;
    int sl = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
    String fileName = sl >= 0 ? p.substring(sl + 1) : p;
    if (stageOnly) {
      return "✓ Staged " + fileName + (fellBackFromCwd ? " (staging cache)" : "");
    }
    return "✓ Pasted " + fileName + (fellBackFromCwd ? " (staged)" : "");
  }

  private static boolean isSupportedLocalUriScheme(Uri u) {
    if (u == null || u.getScheme() == null) return false;
    String sc = u.getScheme().toLowerCase(Locale.ROOT);
    return ContentResolver.SCHEME_CONTENT.equals(sc) || ContentResolver.SCHEME_FILE.equals(sc);
  }

  private boolean isBinaryUriItem(ClipData.Item it, Uri u) {
    if (it == null || !isSupportedLocalUriScheme(u)) return false;
    if (it.getText() != null && it.getText().length() > 0) {
      String mime = safeMime(u);
      return mime != null && !mime.startsWith("text/") && !mime.equals("application/xhtml+xml");
    }
    return true;
  }

  private boolean enqueueUris(List<Uri> uris, boolean toComposer, Runnable onRelease) {
    String sid = host.activeSessionId();
    if (!host.isConnectedAndAuthenticated() || sid == null || sid.isEmpty()) {
      if (onRelease != null) onRelease.run();
      toast("Connect to a terminal session before pasting files"); return false;
    }
    if (this.activeJob != null) {
      if (onRelease != null) onRelease.run();
      toast("File paste in progress (tap top pill to cancel)"); return false;
    }
    int cap = Math.min(uris.size(), FilePasteWireProtocol.MAX_BATCH_FILES);
    List<Opened> opened = new ArrayList<>(cap);
    try {
      for (int i = 0; i < cap; i++) if (uris.get(i) != null) opened.add(openValidated(uris.get(i), i));
    } catch (RuntimeException | IOException ex) {
      for (Opened s : opened) s.close();
      if (onRelease != null) onRelease.run();
      toast("Blocked or unreadable file: " + ex.getMessage()); return false;
    }
    if (opened.isEmpty()) { if (onRelease != null) onRelease.run(); return false; }
    byte[] rnd = new byte[6]; random.nextBytes(rnd);
    final ActiveJob job = new ActiveJob(sid, LockHashEngine.encodeHex(rnd));
    final String mode = currentTargetMode();
    final String injectFormat = currentInjectFormat();
    final boolean stageOnly = FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat);
    this.activeJob = job;
    setLivePill(job, "↑ Preparing " + opened.size() + " file(s) · Tap to cancel");
    try {
      executor.execute(() -> {
        try { streamAll(job, opened, mode, !toComposer && !stageOnly, toComposer && !stageOnly, injectFormat); }
        finally {
          for (Opened s : opened) s.close();
          if (onRelease != null) mainHandler.post(onRelease);
          if (this.activeJob == job) this.activeJob = null;
          scheduleBatchAckTimeoutIfPending(job.bid);
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      for (Opened s : opened) s.close();
      if (onRelease != null) onRelease.run();
      if (this.activeJob == job) this.activeJob = null;
      return false;
    }
    return true;
  }

  private void streamAll(ActiveJob job, List<Opened> list, String mode, boolean toPty, boolean toComp, String injectFormat) {
    byte[] buf = new byte[FilePasteWireProtocol.DEFAULT_CHUNK_BYTES];
    for (int i = 0; i < list.size() && !job.cancelled.get(); i++) {
      Opened it = list.get(i);
      String tid = "fp_" + job.bid + "_" + i;
      job.tid = tid;
      pendingAcks.put(tid, new PendingAck(
          job.bid, job.sid, toComp, FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat)));
      if (!wsClient.sendFilePasteFrameSync("b-" + tid, job.sid, FilePasteWireProtocol.encodeBegin(
          tid, job.bid, i, list.size(), it.name, it.mime, it.bytes, mode, toPty, injectFormat), null)) {
        pendingAcks.remove(tid); postFail(job, "✕ Disconnected during file paste"); return;
      }
      MessageDigest sha;
      try { sha = MessageDigest.getInstance("SHA-256"); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
      int seq = 0; long sent = 0L;
      try (InputStream in = it.stream()) {
        while (!job.cancelled.get()) {
          int n = fill(in, buf);
          if (n <= 0) break;
          sent += n;
          if (sent > FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES) {
            wsClient.sendFilePasteFrameSync("c-" + tid, job.sid, FilePasteWireProtocol.encodeCancel(tid, "cap"), null);
            pendingAcks.remove(tid); postFail(job, "✕ File exceeds 256 MB cap"); return;
          }
          sha.update(buf, 0, n);
          if (!wsClient.sendFilePasteFrameSync("k-" + tid + "-" + seq, job.sid,
              FilePasteWireProtocol.encodeChunk(tid, seq, n), Base64.encodeToString(buf, 0, n, Base64.NO_WRAP))) {
            pendingAcks.remove(tid); postFail(job, "✕ Disconnected during upload"); return;
          }
          seq++;
          setLivePill(job, fmtProg(it.name, i + 1, list.size(), sent, it.bytes));
        }
      } catch (IOException ex) {
        wsClient.sendFilePasteFrameSync("c-" + tid, job.sid, FilePasteWireProtocol.encodeCancel(tid, "io"), null);
        pendingAcks.remove(tid); postFail(job, "✕ Local file read error"); return;
      }
      if (job.cancelled.get()) { pendingAcks.remove(tid); return; }
      if (!wsClient.sendFilePasteFrameSync("e-" + tid, job.sid,
          FilePasteWireProtocol.encodeEnd(tid, seq, sent, LockHashEngine.encodeHex(sha.digest())), null)) {
        pendingAcks.remove(tid); postFail(job, "✕ Disconnected finalizing paste"); return;
      }
    }
  }

  private static int fill(InputStream in, byte[] buf) throws IOException {
    int off = 0;
    while (off < buf.length) { int r = in.read(buf, off, buf.length - off); if (r < 0) break; off += r; }
    return off;
  }

  private Opened openValidated(Uri uri, int idx) throws IOException {
    String sc = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    ContentResolver cr = activity.getContentResolver();
    if (ContentResolver.SCHEME_CONTENT.equals(sc)) {
      String auth = uri.getAuthority();
      if (auth == null || auth.isEmpty()) {
        throw new SecurityException("Content URI missing authority");
      }
      int at = auth.lastIndexOf('@');
      String bareAuth = at >= 0 ? auth.substring(at + 1) : auth;
      if (bareAuth.isEmpty()) {
        throw new SecurityException("Content URI missing authority");
      }
      ProviderInfo pi = activity.getPackageManager().resolveContentProvider(bareAuth, 0);
      if (pi != null && activity.getPackageName().equals(pi.packageName))
        throw new SecurityException("Self content provider URIs are forbidden");
      String rawPath = uri.getPath();
      if (rawPath == null || rawPath.isEmpty()) {
        throw new SecurityException("Empty content URI path");
      }
      Path normContentPath = Paths.get(rawPath).normalize();
      if (normContentPath.startsWith("/data/data")
          || normContentPath.startsWith("/data/user")
          || normContentPath.startsWith("/data/user_de")
          || normContentPath.startsWith("/data/misc")) {
        throw new SecurityException("Refusing private /data content URI path");
      }
      if (isForbiddenPath(normContentPath.toString())) {
        throw new SecurityException("Refusing forbidden content URI path");
      }
      AssetFileDescriptor afd = cr.openAssetFileDescriptor(uri, "r");
      if (afd == null) throw new IOException("Null AssetFileDescriptor");
      boolean transferred = false;
      try {
        ParcelFileDescriptor pfd = afd.getParcelFileDescriptor();
        if (pfd == null || Os.fstat(pfd.getFileDescriptor()).st_uid == Process.myUid()) {
          throw new SecurityException("Refusing app-owned descriptor");
        }
        Opened opened = queryMeta(cr, uri, afd, idx);
        transferred = true;
        return opened;
      } catch (ErrnoException ex) {
        throw new IOException("fstat failed", ex);
      } finally {
        if (!transferred) {
          try { afd.close(); } catch (IOException ignored) {}
        }
      }
    }
    if (ContentResolver.SCHEME_FILE.equals(sc)) {
      String path = uri.getPath();
      if (path == null || path.isEmpty()) throw new IOException("Empty file URI");
      Path normPath = Paths.get(path).normalize();
      if (normPath.startsWith("/data")) {
        throw new SecurityException("Refusing /data file URI path");
      }
      File f = normPath.toFile();
      try {
        if (OsConstants.S_ISLNK(Os.lstat(f.getPath()).st_mode)) {
          throw new SecurityException("Refusing symlink file URI");
        }
      } catch (ErrnoException ex) {
        throw new IOException("lstat failed", ex);
      }
      String canon = f.getCanonicalPath();
      if (canon.equals("/data") || canon.startsWith("/data/") || isForbiddenPath(canon)) {
        throw new SecurityException("Refusing forbidden file URI path");
      }
      FileDescriptor rawFd;
      try {
        rawFd = Os.open(canon, OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW | OsConstants.O_NONBLOCK, 0);
      } catch (ErrnoException ex) {
        throw new IOException("open failed", ex);
      }
      ParcelFileDescriptor pfd;
      try {
        pfd = ParcelFileDescriptor.dup(rawFd);
      } finally {
        try { Os.close(rawFd); } catch (ErrnoException ignored) {}
      }
      boolean transferred = false;
      try {
        StructStat fdSt = Os.fstat(pfd.getFileDescriptor()), lSt = Os.lstat(canon);
        if (OsConstants.S_ISLNK(lSt.st_mode)
            || !OsConstants.S_ISREG(fdSt.st_mode)
            || fdSt.st_dev != lSt.st_dev
            || fdSt.st_ino != lSt.st_ino
            || fdSt.st_uid == Process.myUid()) {
          throw new SecurityException("Refusing symlink, non-regular, or app-owned file URI");
        }
        if (fdSt.st_size > FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES) {
          throw new SecurityException("File exceeds 256 MB cap");
        }
        String ext = MimeTypeMap.getFileExtensionFromUrl(Uri.fromFile(f).toString());
        String mime = (ext != null && !ext.isEmpty())
            ? MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext.toLowerCase(Locale.ROOT)) : null;
        if (mime == null || mime.isEmpty()) mime = "application/octet-stream";
        Opened opened = new Opened(null, pfd, FilePasteWireProtocol.sanitizeBasename(f.getName(), mime, idx, "clip"),
            mime, fdSt.st_size >= 0L ? fdSt.st_size : -1L);
        transferred = true;
        return opened;
      } catch (ErrnoException ex) {
        throw new IOException("fstat failed", ex);
      } finally {
        if (!transferred) {
          try { pfd.close(); } catch (IOException ignored) {}
        }
      }
    }
    throw new SecurityException("Unsupported URI scheme");
  }

  private boolean isForbiddenPath(String canon) {
    String d1 = activity.getApplicationInfo().dataDir, d2 = activity.getApplicationInfo().deviceProtectedDataDir;
    return canon.equals("/proc") || canon.startsWith("/proc/")
        || canon.equals("/sys") || canon.startsWith("/sys/")
        || canon.equals("/dev") || canon.startsWith("/dev/")
        || canon.equals("/data/misc") || canon.startsWith("/data/misc/")
        || (d1 != null && !d1.isEmpty() && (canon.equals(d1) || canon.startsWith(d1.endsWith("/") ? d1 : d1 + "/")))
        || (d2 != null && !d2.isEmpty() && (canon.equals(d2) || canon.startsWith(d2.endsWith("/") ? d2 : d2 + "/")))
        || canon.contains("/" + activity.getPackageName() + "/");
  }

  private Opened queryMeta(ContentResolver cr, Uri uri, AssetFileDescriptor afd, int idx) {
    String rawMime = safeMime(uri);
    String mime = sanitizeMime(rawMime);
    String name = null; long sz = -1L;
    try (Cursor c = cr.query(uri, new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}, null, null, null)) {
      if (c != null && c.moveToFirst()) {
        int ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME), si = c.getColumnIndex(OpenableColumns.SIZE);
        if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni);
        if (si >= 0 && !c.isNull(si)) sz = c.getLong(si);
      }
    } catch (RuntimeException ignored) {}
    if (name == null || name.trim().isEmpty()) name = uri.getLastPathSegment();
    if (name != null && name.indexOf('.') <= 0) {
      String ext = MimeTypeMap.getSingleton().getExtensionFromMimeType(mime);
      if (ext != null && !ext.trim().isEmpty()) name = name + "." + ext;
    }
    long known = afd.getLength() >= 0L ? afd.getLength() : (sz >= 0L ? sz : -1L);
    if (known > FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES) {
      try { afd.close(); } catch (IOException ignored) {}
      throw new SecurityException("File exceeds 256 MB cap");
    }
    return new Opened(afd, null, FilePasteWireProtocol.sanitizeBasename(name, mime, idx, "clip"), mime, known);
  }

  private static String sanitizeMime(String raw) {
    if (raw == null) return "application/octet-stream";
    String t = raw.trim();
    if (t.isEmpty()) return "application/octet-stream";
    int end = Math.min(t.length(), 128);
    StringBuilder sb = new StringBuilder(end);
    for (int i = 0; i < end; i++) {
      char c = t.charAt(i);
      if (c >= 0x20 && c < 0x7F) sb.append(c);
    }
    String clean = sb.toString().trim();
    return clean.isEmpty() ? "application/octet-stream" : clean;
  }

  private String safeMime(Uri u) { try { return activity.getContentResolver().getType(u); } catch (RuntimeException ex) { return null; } }

  @SuppressWarnings("deprecation")
  private static List<Uri> extractShareUris(Intent intent) {
    List<Uri> out = new ArrayList<>();
    if (Intent.ACTION_SEND.equals(intent.getAction())) {
      Uri u = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
          ? intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class) : intent.getParcelableExtra(Intent.EXTRA_STREAM);
      if (u != null) out.add(u);
    } else if (Intent.ACTION_SEND_MULTIPLE.equals(intent.getAction())) {
      List<Uri> l = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
          ? intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri.class) : intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
      if (l != null) for (Uri u : l) if (u != null) out.add(u);
    }
    if (out.isEmpty() && intent.getClipData() != null) {
      ClipData cd = intent.getClipData();
      for (int i = 0, n = cd.getItemCount(); i < n; i++) {
        ClipData.Item it = cd.getItemAt(i);
        if (it != null && it.getUri() != null) out.add(it.getUri());
      }
    }
    return out;
  }

  private void removePendingAcksForBatch(String bid) {
    pendingAcks.entrySet().removeIf(e -> bid.equals(e.getValue().bid));
  }

  private void scheduleBatchAckTimeoutIfPending(String bid) {
    boolean anyPending = false;
    for (PendingAck ack : pendingAcks.values()) {
      if (bid.equals(ack.bid)) { anyPending = true; break; }
    }
    if (!anyPending) return;
    mainHandler.postDelayed(() -> {
      boolean removed = pendingAcks.entrySet().removeIf(e -> bid.equals(e.getValue().bid));
      if (removed && this.activeJob == null && pillLabel.startsWith("↑")) {
        showTransientPill("✕ Paste timed out waiting for daemon");
      }
    }, ACK_TIMEOUT_MS);
  }

  private void toast(String msg) { Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show(); }
  private void setLivePill(ActiveJob job, String l) {
    mainHandler.post(() -> {
      if (this.activeJob != job || job.cancelled.get()) return;
      mainHandler.removeCallbacks(clearPill);
      pillLabel = l;
      host.onPastePillStateChanged();
    });
  }
  private void postFail(ActiveJob job, String l) {
    mainHandler.post(() -> {
      if (job.cancelled.get()) return;
      if (this.activeJob == job) this.activeJob = null;
      showTransientPill(l);
    });
  }
  private void showTransientPill(String l) {
    mainHandler.removeCallbacks(clearPill); pillLabel = l; host.onPastePillStateChanged();
    mainHandler.postDelayed(clearPill, PILL_HOLD_MS);
  }

  private static String fmtProg(String name, int num, int tot, long sent, long max) {
    String pre = tot > 1 ? ("[" + num + "/" + tot + "] ") : "";
    String h = sent < 1024L ? (sent + " B") : (sent < 1048576L
        ? String.format(Locale.US, "%.1f KB", sent / 1024.0) : String.format(Locale.US, "%.1f MB", sent / 1048576.0));
    return max > 0L
        ? ("↑ " + pre + name + " · " + Math.min(100L, (sent * 100L) / max) + "% (" + h + ") · Tap to cancel")
        : ("↑ " + pre + name + " · " + h + " · Tap to cancel");
  }

  private record PendingAck(String bid, String sid, boolean toComposer, boolean stageOnly) {}
  private static final class ActiveJob {
    final String sid, bid; final AtomicBoolean cancelled = new AtomicBoolean(false); volatile String tid = "";
    ActiveJob(String sid, String bid) { this.sid = sid; this.bid = bid; }
  }
  private record Opened(AssetFileDescriptor afd, ParcelFileDescriptor pfd, String name, String mime, long bytes) {
    InputStream stream() throws IOException { return afd != null ? afd.createInputStream() : new FileInputStream(pfd.getFileDescriptor()); }
    void close() {
      if (afd != null) try { afd.close(); } catch (IOException ignored) {}
      if (pfd != null) try { pfd.close(); } catch (IOException ignored) {}
    }
  }
}
