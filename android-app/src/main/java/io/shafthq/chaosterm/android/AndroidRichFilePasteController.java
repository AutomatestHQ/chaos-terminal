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
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Matrix;
import android.media.ExifInterface;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Base64;
import android.util.LruCache;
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
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/** Pure Android Framework (API 29–35, zero AndroidX) 5-surface rich image & file paste controller with CWE-610 firewall. */
final class AndroidRichFilePasteController {
  static final int REQUEST_OPEN_PASTE_DOCUMENTS = 0x5261;
  static final String PREFS = "chaosterm_file_paste_prefs";
  static final String PREF_MODE = "target_mode";
  static final String PREF_INJECT_FORMAT = "inject_format";
  static final String PREF_IMAGE_QUALITY = "image_quality";
  static final String IMAGE_QUALITY_ORIGINAL = "original";
  static final String IMAGE_QUALITY_CELLULAR_FAST = "cellular_fast";
  static final long CELLULAR_DOWNSCALE_THRESHOLD_BYTES = 2L * 1024L * 1024L;
  static final int CELLULAR_DOWNSCALE_MAX_DIM_PX = 1600;
  static final int CELLULAR_JPEG_QUALITY = 82;
  static final int CELLULAR_MAX_DECODE_PIXELS = 8_000_000;
  private static final long PILL_HOLD_MS = 2_600L;
  static final long ACK_TIMEOUT_MIN_MS = 30_000L;
  static final long ACK_TIMEOUT_MAX_MS = 180_000L;
  static final long ACK_TIMEOUT_BANDWIDTH_FLOOR_BPS = 32_768L;
  static final int MAX_INFLIGHT_CHUNKS = 3;
  static final int LOCAL_BUFFERED_PROGRESS_CAP_PCT =
      PendingAttachmentTrayState.LOCAL_BUFFERED_PROGRESS_CAP_PCT;
  static final int DAEMON_PROGRESS_CAP_PCT =
      PendingAttachmentTrayState.DAEMON_PROGRESS_CAP_PCT;
  static final int VERIFYING_PROGRESS_PCT =
      PendingAttachmentTrayState.VERIFYING_PROGRESS_PCT;
  static final long READY_WAIT_TIMEOUT_MS = 2_000L;
  static final long PROGRESS_PROBE_TIMEOUT_MS = 4_000L;
  static final long LEGACY_CHUNK_PACE_MS = 25L;
  private static final int LEGACY_TIMEOUT_REFRESH_CHUNK_STRIDE = 16;

  static long computeAdaptiveAckTimeoutMs(long observedPingRttMs, int batchFileCount) {
    return computeAdaptiveAckTimeoutMs(observedPingRttMs, batchFileCount, 0L);
  }

  static long computeAdaptiveAckTimeoutMs(
      long observedPingRttMs, int batchFileCount, long totalBatchBytes) {
    long safeRtt = Math.max(0L, Math.min(observedPingRttMs, 10_000L));
    long extraFiles = Math.max(0L, Math.min((long) batchFileCount - 1L, 16L));
    long safeBytes = Math.max(0L, Math.min(totalBatchBytes, FilePasteWireProtocol.MAX_CONFIGURABLE_FILE_BYTES));
    long bytesAllowanceMs = (safeBytes / ACK_TIMEOUT_BANDWIDTH_FLOOR_BPS) * 1_000L;
    long scaled = ACK_TIMEOUT_MIN_MS + safeRtt * 12L + extraFiles * 3_000L + bytesAllowanceMs;
    return Math.max(ACK_TIMEOUT_MIN_MS, Math.min(ACK_TIMEOUT_MAX_MS, scaled));
  }

  static int computeLocalBufferedPct(long localSentBytes, long totalBytes) {
    if (totalBytes <= 0L || localSentBytes <= 0L) return 0;
    long clamped = Math.min(localSentBytes, totalBytes);
    return (int) Math.min(
        LOCAL_BUFFERED_PROGRESS_CAP_PCT,
        (clamped * LOCAL_BUFFERED_PROGRESS_CAP_PCT) / totalBytes);
  }

  static int computeDaemonConfirmedPct(long daemonBytes, long totalBytes) {
    if (totalBytes <= 0L || daemonBytes <= 0L) return 0;
    long clamped = Math.min(daemonBytes, totalBytes);
    return (int) Math.min(
        DAEMON_PROGRESS_CAP_PCT,
        (clamped * DAEMON_PROGRESS_CAP_PCT) / totalBytes);
  }
  private static final long PROGRESS_NOTIFY_THROTTLE_MS = 80L;
  private static final int THUMBNAIL_MAX_DIM_PX = 96;
  private static final int PREVIEW_IMAGE_MAX_DIM_PX = 1280;
  private static final int MAX_PREVIEW_TEXT_BYTES = 16 * 1024;
  private static final int THUMBNAIL_CACHE_MAX_BYTES = 4 * 1024 * 1024;

  record PreviewResult(Bitmap bitmap, String textSnippet, String note) {}

  interface PreviewCallback {
    void onPreviewReady(PreviewResult result);
  }

  interface Host {
    String activeSessionId();
    boolean isConnectedAndAuthenticated();
    boolean isComposerDraftInsertionPreferred();
    void insertFormattedPathIntoComposer(String formattedShellArg);
    void onPastePillStateChanged();
    void onFallbackPlainTextShared(String sharedText);
    default boolean isRawInputMode() { return false; }
    default void onAttachmentTrayChanged() {}
    default void onSendSingleAttachmentNow(String formattedShellArg) {}
  }

  private final Activity activity;
  private final MtlsWsClient wsClient;
  private final Handler mainHandler;
  private final Host host;
  private final PendingAttachmentTrayState trayState;
  private final SecureRandom random = new SecureRandom();
  private final AtomicBoolean shuttingDown = new AtomicBoolean(false);
  private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
    Thread t = new Thread(r, "chaosterm-file-paste"); t.setDaemon(true); return t;
  });
  private final ExecutorService previewExecutor = Executors.newSingleThreadExecutor(r -> {
    Thread t = new Thread(r, "chaosterm-att-preview"); t.setDaemon(true); return t;
  });
  private final LruCache<String, Bitmap> thumbnailCache = new LruCache<>(THUMBNAIL_CACHE_MAX_BYTES) {
    @Override
    protected int sizeOf(String key, Bitmap value) {
      return value == null ? 0 : Math.max(1, value.getAllocationByteCount());
    }
  };
  private final Set<String> thumbnailInFlight = ConcurrentHashMap.newKeySet();
  private final Set<String> thumbnailFailed = ConcurrentHashMap.newKeySet();
  private final Map<String, PendingAck> pendingAcks = new ConcurrentHashMap<>();
  private final Object batchTimeoutLock = new Object();
  private final Map<String, Runnable> batchTimeoutTasks = new ConcurrentHashMap<>();
  private final List<Uri> queuedShareUris = new ArrayList<>();
  private String queuedSharePlainText = null;
  private volatile ActiveJob activeJob = null;
  private volatile String activeUploadBatchId = null;
  private volatile String pillLabel = "";
  private volatile long lastProgressNotifyUptimeMs = 0L;
  private final Runnable clearPill;

  AndroidRichFilePasteController(Activity activity, MtlsWsClient wsClient, Handler mainHandler, Host host) {
    this(activity, wsClient, mainHandler, host, new PendingAttachmentTrayState());
  }

  AndroidRichFilePasteController(
      Activity activity,
      MtlsWsClient wsClient,
      Handler mainHandler,
      Host host,
      PendingAttachmentTrayState trayState) {
    this.activity = Objects.requireNonNull(activity);
    this.wsClient = Objects.requireNonNull(wsClient);
    this.mainHandler = Objects.requireNonNull(mainHandler);
    this.host = Objects.requireNonNull(host);
    this.trayState = Objects.requireNonNull(trayState);
    this.clearPill = () -> {
      if (activeJob == null && activeUploadBatchId == null) {
        pillLabel = "";
        this.host.onPastePillStateChanged();
      }
    };
  }

  static boolean emitsSigwinch() { return false; }
  boolean hasActiveStatusPill() { return !pillLabel.isEmpty(); }
  String activeStatusPillLabel() { return pillLabel; }
  boolean isUploadInFlight() { return activeJob != null || activeUploadBatchId != null; }

  List<PendingAttachmentTrayState.PendingAttachment> attachmentsForSession(String sessionId) {
    return trayState.itemsForSession(sessionId);
  }

  boolean hasUploadingForSession(String sessionId) {
    return trayState.hasUploadingForSession(sessionId);
  }

  PendingAttachmentTrayState.SendBatch consumeReadyAttachmentsForSend(
      String sessionId, String rawDraft) {
    PendingAttachmentTrayState.SendBatch batch =
        trayState.consumeReadyAttachmentsForSend(sessionId, rawDraft);
    if (!batch.consumedItems().isEmpty()) {
      for (PendingAttachmentTrayState.PendingAttachment item : batch.consumedItems()) {
        evictThumbnail(item.id());
      }
      notifyTrayChangedOnMain();
    }
    return batch;
  }

  Bitmap cachedThumbnail(String attachmentId) {
    if (attachmentId == null || attachmentId.isEmpty()) return null;
    return thumbnailCache.get(attachmentId);
  }

  void requestThumbnail(PendingAttachmentTrayState.PendingAttachment item) {
    if (item == null
        || !PendingAttachmentTrayState.isImageAttachment(item.mimeType(), item.displayName())
        || item.localUriString().isEmpty()) {
      return;
    }
    if (thumbnailCache.get(item.id()) != null
        || thumbnailFailed.contains(item.id())
        || !thumbnailInFlight.add(item.id())) {
      return;
    }
    try {
      previewExecutor.execute(() -> {
        try {
          Bitmap thumb = decodeBoundedImage(Uri.parse(item.localUriString()), THUMBNAIL_MAX_DIM_PX);
          if (thumb != null) {
            if (putThumbnailIfStillPresent(item.id(), thumb)) {
              notifyTrayChangedOnMain();
            }
          } else {
            thumbnailFailed.add(item.id());
          }
        } catch (OutOfMemoryError | RuntimeException | IOException ex) {
          thumbnailFailed.add(item.id());
        } finally {
          thumbnailInFlight.remove(item.id());
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      thumbnailInFlight.remove(item.id());
    }
  }

  void loadAttachmentPreview(
      PendingAttachmentTrayState.PendingAttachment item, PreviewCallback callback) {
    if (callback == null) return;
    if (item == null || item.localUriString().isEmpty()) {
      mainHandler.post(() -> callback.onPreviewReady(new PreviewResult(null, null, "Local preview unavailable")));
      return;
    }
    try {
      previewExecutor.execute(() -> {
        PreviewResult res;
        try {
          Uri uri = Uri.parse(item.localUriString());
          if (PendingAttachmentTrayState.isImageAttachment(item.mimeType(), item.displayName())) {
            Bitmap bmp = decodeBoundedImage(uri, PREVIEW_IMAGE_MAX_DIM_PX);
            if (bmp != null) {
              res = new PreviewResult(bmp, null, null);
            } else {
              Bitmap fallback = thumbnailCache.get(item.id());
              res = new PreviewResult(
                  fallback,
                  null,
                  fallback != null ? "Showing cached thumbnail (full image unavailable)" : "Image preview unavailable");
            }
          } else if (PendingAttachmentTrayState.isTextPreviewable(item.mimeType(), item.displayName())) {
            String snippet = readBoundedTextSnippet(uri);
            res = new PreviewResult(
                null,
                snippet,
                snippet == null ? "Text preview unavailable" : null);
          } else {
            res = new PreviewResult(null, null, "No inline preview for " + item.mimeType());
          }
        } catch (OutOfMemoryError | RuntimeException | IOException ex) {
          Bitmap fallback = thumbnailCache.get(item.id());
          res = new PreviewResult(
              fallback,
              null,
              fallback != null ? "Showing cached thumbnail (local permission expired)" : "Local preview unavailable");
        }
        final PreviewResult out = res;
        mainHandler.post(() -> callback.onPreviewReady(out));
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      mainHandler.post(() -> callback.onPreviewReady(new PreviewResult(null, null, "Preview unavailable")));
    }
  }

  void removeAttachment(String id) {
    PendingAttachmentTrayState.PendingAttachment removed = trayState.removeById(id);
    if (removed == null) return;
    evictThumbnail(removed.id());
    if (removed.status() == PendingAttachmentTrayState.Status.UPLOADING) {
      cancelSingleTransferIfActive(removed);
    }
    notifyTrayChangedOnMain();
  }

  boolean retryAttachment(String id) {
    PendingAttachmentTrayState.PendingAttachment item = trayState.findById(id);
    if (item == null || item.status() != PendingAttachmentTrayState.Status.FAILED) return false;
    String sid = host.activeSessionId();
    if (LocalDeviceShellSession.isLocalSessionId(sid)) {
      if (!Objects.equals(item.sessionId(), sid)) {
        toast("Switched session; reopen attachment in original session"); return false;
      }
      if (item.localUriString().isEmpty()) {
        toast("Cached file link missing; please re-attach file"); return false;
      }
      Uri localRetryUri = Uri.parse(item.localUriString());
      if (!isSupportedLocalUriScheme(localRetryUri)) {
        toast("Unsupported cached file link; please re-attach file"); return false;
      }
      return enqueueLocalShellUris(sid, Collections.singletonList(localRetryUri), true, null, item.id());
    }
    if (!host.isConnectedAndAuthenticated() || sid == null || sid.isEmpty()) {
      toast("Connect to a terminal session before retrying upload"); return false;
    }
    if (!Objects.equals(item.sessionId(), sid)) {
      toast("Switched session; reopen attachment in original session"); return false;
    }
    if (isUploadInFlight()) {
      toast("File paste in progress (tap top pill to cancel)"); return false;
    }
    if (item.localUriString().isEmpty()) {
      toast("Cached file link missing; please re-attach file"); return false;
    }
    Uri uri = Uri.parse(item.localUriString());
    if (!isSupportedLocalUriScheme(uri)) {
      toast("Unsupported cached file link; please re-attach file"); return false;
    }
    Opened opened;
    try {
      opened = openValidated(uri, 0);
    } catch (RuntimeException | IOException ex) {
      String detail = ex.getMessage();
      toast(isPermissionRevokedException(ex)
          ? "File read permission expired; please re-attach file"
          : "Cannot retry file: " + (detail != null && !detail.isEmpty() ? detail : ex.getClass().getSimpleName()));
      return false;
    }
    byte[] rnd = new byte[6]; random.nextBytes(rnd);
    final String bid = LockHashEngine.encodeHex(rnd);
    final String tid = "fp_" + bid + "_0";
    final String injectFormat = currentInjectFormat();
    final boolean stageOnly = FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat);
    PendingAttachmentTrayState.PendingAttachment requeued;
    try {
      requeued = trayState.requeueFailedForRetry(item.id(), tid, opened.name, opened.bytes, opened.mime, stageOnly);
    } catch (RuntimeException ex) {
      opened.close();
      toast("Cannot retry file right now; please re-attach");
      return false;
    }
    if (requeued == null) {
      opened.close();
      return false;
    }
    thumbnailFailed.remove(item.id());
    notifyTrayChangedOnMain();
    return launchUploadJob(
        sid,
        bid,
        Collections.singletonList(tid),
        Collections.singletonList(opened),
        currentTargetMode(),
        injectFormat,
        currentImageQuality(),
        false,
        false,
        true,
        Collections.singletonList(requeued),
        true,
        null);
  }

  void clearSessionAttachments(String sessionId) {
    List<PendingAttachmentTrayState.PendingAttachment> removed = trayState.clearSession(sessionId);
    if (removed.isEmpty()) return;
    for (PendingAttachmentTrayState.PendingAttachment item : removed) {
      evictThumbnail(item.id());
      if (item.status() == PendingAttachmentTrayState.Status.UPLOADING) {
        cancelSingleTransferIfActive(item);
      }
    }
    notifyTrayChangedOnMain();
  }

  void sendSingleAttachmentNow(String id) {
    PendingAttachmentTrayState.PendingAttachment item = trayState.findById(id);
    if (item == null || !item.isSendable()) return;
    if (!Objects.equals(item.sessionId(), host.activeSessionId())) {
      toast("Switched session; reopen attachment preview");
      return;
    }
    trayState.removeById(id);
    evictThumbnail(id);
    notifyTrayChangedOnMain();
    host.onSendSingleAttachmentNow(item.formattedShellArg());
  }

  private void cancelSingleTransferIfActive(PendingAttachmentTrayState.PendingAttachment item) {
    String tid = item.transferId();
    PendingAck removedAck = pendingAcks.remove(tid);
    if (removedAck != null) {
      removedAck.window.cancel();
    }
    ActiveJob cur = this.activeJob;
    if (cur != null && cur.tids.contains(tid)) {
      cur.cancelledTransferIds.add(tid);
      if (!LocalDeviceShellSession.isLocalSessionId(cur.sid)) {
        wsClient.sendFilePasteFrame(
            "c-" + tid, cur.sid, FilePasteWireProtocol.encodeCancel(tid, "user_removed"), null);
      }
    } else if (wsClient.isAuthenticated()
        && !LocalDeviceShellSession.isLocalSessionId(item.sessionId())) {
      wsClient.sendFilePasteFrame(
          "c-" + tid, item.sessionId(), FilePasteWireProtocol.encodeCancel(tid, "user_removed"), null);
    }
    if (removedAck != null) {
      finishBatchIfNoPendingAcks(removedAck.bid);
    }
    if (this.activeJob == null && this.activeUploadBatchId == null && pendingAcks.isEmpty()
        && pillLabel.startsWith("↑")) {
      mainHandler.removeCallbacks(clearPill);
      pillLabel = "";
      host.onPastePillStateChanged();
    }
  }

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

  String currentImageQuality() {
    String s = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PREF_IMAGE_QUALITY, IMAGE_QUALITY_ORIGINAL);
    return normalizeImageQuality(s);
  }

  void setImageQuality(String quality) {
    activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putString(PREF_IMAGE_QUALITY, normalizeImageQuality(quality)).apply();
  }

  static String normalizeImageQuality(String raw) {
    return IMAGE_QUALITY_CELLULAR_FAST.equals(raw) ? IMAGE_QUALITY_CELLULAR_FAST : IMAGE_QUALITY_ORIGINAL;
  }

  static boolean shouldDownscaleForCellularFast(
      String imageQuality, String mimeType, String displayName, long sizeBytes) {
    if (!IMAGE_QUALITY_CELLULAR_FAST.equals(normalizeImageQuality(imageQuality))) return false;
    if (sizeBytes <= CELLULAR_DOWNSCALE_THRESHOLD_BYTES) return false;
    if (!PendingAttachmentTrayState.isImageAttachment(mimeType, displayName)) return false;
    String normMime = mimeType == null ? "" : mimeType.trim().toLowerCase(Locale.ROOT);
    int sc = normMime.indexOf(';');
    if (sc >= 0) normMime = normMime.substring(0, sc).trim();
    if ("image/gif".equals(normMime)) return false;
    String lowerName = displayName == null ? "" : displayName.trim().toLowerCase(Locale.ROOT);
    return !lowerName.endsWith(".gif") && !lowerName.endsWith(".svg");
  }

  static boolean isPermissionRevokedException(Throwable ex) {
    for (Throwable cur = ex; cur != null; cur = cur.getCause()) {
      if (cur instanceof ErrnoException ee) {
        if (ee.errno == OsConstants.EACCES || ee.errno == OsConstants.EPERM) {
          return true;
        }
      }
      if (cur instanceof SecurityException) {
        String msg = cur.getMessage();
        if (msg == null) continue;
        String lower = msg.toLowerCase(Locale.ROOT);
        if (lower.contains("permission") || lower.contains("denial") || lower.contains("denied")) {
          return true;
        }
      }
    }
    return false;
  }

  static String replaceExtensionForJpeg(String displayName) {
    return replaceImageExtension(displayName, ".jpg");
  }

  private static String replaceImageExtension(String displayName, String targetExt) {
    String name = (displayName == null || displayName.trim().isEmpty()) ? "image" : displayName.trim();
    int dot = name.lastIndexOf('.');
    if (dot > 0) {
      String ext = name.substring(dot + 1).toLowerCase(Locale.ROOT);
      if (ext.equals("png") || ext.equals("jpg") || ext.equals("jpeg")
          || ext.equals("webp") || ext.equals("bmp") || ext.equals("heic") || ext.equals("heif")) {
        return name.substring(0, dot) + targetExt;
      }
    }
    return name + targetExt;
  }

  void cancelActiveUpload() {
    ActiveJob cur = this.activeJob;
    String batchToCancel = cur != null ? cur.bid : this.activeUploadBatchId;
    if (cur == null && batchToCancel == null) return;
    if (cur != null) {
      cur.cancelled.set(true);
      String tid = cur.tid;
      if (!tid.isEmpty()) {
        PendingAck rm = pendingAcks.remove(tid);
        if (rm != null) rm.window.cancel();
        trayState.markFailed(tid, "CANCELLED");
        wsClient.sendFilePasteFrame("c-" + tid, cur.sid, FilePasteWireProtocol.encodeCancel(tid, "user_cancelled"), null);
      }
      failAndRemovePendingAcksForBatch(cur.bid, "CANCELLED", true);
      for (String batchTid : cur.tids) {
        trayState.markFailed(batchTid, "CANCELLED");
      }
      this.activeJob = null;
    } else {
      failAndRemovePendingAcksForBatch(batchToCancel, "CANCELLED", true);
    }
    cancelBatchIdleTimeout(batchToCancel);
    if (Objects.equals(this.activeUploadBatchId, batchToCancel)) {
      this.activeUploadBatchId = null;
    }
    notifyTrayChangedOnMain();
    showTransientPill("✕ File paste cancelled");
  }

  void onTransportDisconnected() {
    onConnectionLostOrReset(false);
  }

  void onConnectionLostOrReset(boolean clearQueuedShares) {
    ActiveJob cur = this.activeJob;
    if (cur != null) {
      cur.cancelled.set(true);
      this.activeJob = null;
    }
    this.activeUploadBatchId = null;
    cancelAllBatchIdleTimeouts();
    for (PendingAck ack : new ArrayList<>(pendingAcks.values())) {
      ack.window.cancel();
    }
    pendingAcks.clear();
    if (clearQueuedShares) {
      synchronized (queuedShareUris) {
        queuedShareUris.clear();
        queuedSharePlainText = null;
      }
      trayState.clearAll();
      synchronized (thumbnailCache) {
        thumbnailCache.evictAll();
        thumbnailInFlight.clear();
        thumbnailFailed.clear();
      }
    } else {
      trayState.markAllUploadingFailed(null, "DISCONNECTED");
      trayState.invalidateTimedOutRescue();
    }
    mainHandler.removeCallbacks(clearPill);
    if (!pillLabel.isEmpty()) {
      pillLabel = "";
      host.onPastePillStateChanged();
    }
    notifyTrayChangedOnMain();
  }

  void shutdownCleanup() {
    shuttingDown.set(true);
    cancelAllBatchIdleTimeouts();
    onConnectionLostOrReset(true);
    executor.shutdownNow();
    previewExecutor.shutdownNow();
    try {
      executor.awaitTermination(500L, TimeUnit.MILLISECONDS);
    } catch (InterruptedException ie) {
      Thread.currentThread().interrupt();
    }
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
      String errCode = FilePasteWireProtocol.str(m, "code");
      if (errCode.isEmpty()) errCode = "ERROR";
      PendingAck rm = pendingAcks.remove(tid);
      if (rm != null) {
        rm.window.cancel();
      }
      ActiveJob cur = this.activeJob;
      if (cur != null && cur.isTransferCancelled(tid)) {
        if (rm != null) finishBatchIfNoPendingAcks(rm.bid);
        return;
      }
      if (rm == null && !trayState.containsTransferId(tid)) {
        return;
      }
      trayState.markFailed(tid, errCode);
      if (rm != null && cur != null && cur.bid.equals(rm.bid)) {
        cur.cancelled.set(true);
        failAndRemovePendingAcksForBatch(cur.bid, errCode, false);
        for (String batchTid : cur.tids) {
          trayState.markFailed(batchTid, errCode);
        }
        this.activeJob = null;
        cancelBatchIdleTimeout(cur.bid);
        if (Objects.equals(this.activeUploadBatchId, cur.bid)) {
          this.activeUploadBatchId = null;
        }
      } else if (rm != null) {
        finishBatchIfNoPendingAcks(rm.bid);
      }
      notifyTrayChangedOnMain();
      showTransientPill("✕ Paste failed: " + errCode);
      return;
    }
    if (!FilePasteWireProtocol.OP_ACK.equals(op)) return;
    String phase = FilePasteWireProtocol.str(m, "phase");
    if (FilePasteWireProtocol.PHASE_READY.equals(phase)) {
      PendingAck ctx = pendingAcks.get(tid);
      if (ctx == null) return;
      if (sid != null && !sid.isEmpty() && !Objects.equals(ctx.sid, sid)) return;
      ActiveJob curReady = this.activeJob;
      if (curReady != null && curReady.isTransferCancelled(tid)) return;
      ctx.window.onReadyAck();
      rescheduleBatchIdleTimeout(ctx.bid);
      return;
    }
    if (FilePasteWireProtocol.PHASE_PROGRESS.equals(phase)) {
      PendingAck ctx = pendingAcks.get(tid);
      if (ctx == null) return;
      if (sid != null && !sid.isEmpty() && !Objects.equals(ctx.sid, sid)) return;
      ActiveJob curProg = this.activeJob;
      if (curProg != null && curProg.isTransferCancelled(tid)) return;
      long daemonBytes = FilePasteWireProtocol.lnum(m, "totalBytes", -1L);
      int chunkSeq = FilePasteWireProtocol.num(m, "chunkSeq", -1);
      ctx.window.onProgressAck(chunkSeq);
      rescheduleBatchIdleTimeout(ctx.bid);
      int pct;
      long dispBytes;
      long maxBytes;
      boolean verifying;
      synchronized (ctx) {
        ctx.daemonProgressObserved = true;
        if (daemonBytes > ctx.daemonConfirmedBytes) {
          ctx.daemonConfirmedBytes = daemonBytes;
        }
        if (ctx.daemonConfirmedBytes > ctx.displayedBytes) {
          ctx.displayedBytes = ctx.daemonConfirmedBytes;
        }
        if (!ctx.verifying && ctx.totalBytes > 0L) {
          int candidate = computeDaemonConfirmedPct(ctx.daemonConfirmedBytes, ctx.totalBytes);
          if (candidate > ctx.monotonicPct) {
            ctx.monotonicPct = candidate;
          }
        }
        pct = ctx.monotonicPct;
        dispBytes = ctx.displayedBytes;
        maxBytes = ctx.totalBytes;
        verifying = ctx.verifying;
      }
      if (ctx.trayItem && trayState.advanceProgressMonotonic(tid, pct)) {
        notifyTrayProgressThrottled(pct >= DAEMON_PROGRESS_CAP_PCT);
      }
      if (curProg == null || tid.equals(curProg.tid)) {
        setLivePillForTransfer(
            ctx.bid,
            tid,
            pct,
            verifying,
            formatUploadPillLabel(
                ctx.fileName, ctx.batchIndex + 1, ctx.batchCount, pct, dispBytes, maxBytes, verifying));
      }
      return;
    }
    if (!FilePasteWireProtocol.PHASE_COMMITTED.equals(phase)) return;
    String remotePath = FilePasteWireProtocol.str(m, "remotePath");
    String shellArg = FilePasteWireProtocol.str(m, "formattedShellArg");
    boolean fellBackFromCwd = FilePasteWireProtocol.bool(m, "fellBackFromCwd");
    PendingAck ctx = pendingAcks.get(tid);
    if (ctx == null) {
      PendingAttachmentTrayState.PendingAttachment rescued =
          trayState.rescueTimedOutCommit(tid, sid, remotePath, shellArg, fellBackFromCwd);
      if (rescued != null) {
        notifyTrayChangedOnMain();
        if (this.activeUploadBatchId == null && this.activeJob == null) {
          showTransientPill(formatCommittedPillLabel(remotePath, fellBackFromCwd, rescued.stageOnly()));
        }
      }
      return;
    }
    if (sid != null && !sid.isEmpty() && !Objects.equals(ctx.sid, sid)) {
      return;
    }
    if (!pendingAcks.remove(tid, ctx)) {
      return;
    }
    ctx.window.onCommitted();
    ActiveJob curAck = this.activeJob;
    if (curAck != null && curAck.isTransferCancelled(tid)) {
      finishBatchIfNoPendingAcks(ctx.bid);
      return;
    }
    boolean stageOnly = ctx.stageOnly;
    if (ctx.trayItem) {
      boolean missingShellArg = !stageOnly && shellArg.trim().isEmpty();
      trayState.markCommitted(tid, remotePath, shellArg, fellBackFromCwd, stageOnly);
      notifyTrayChangedOnMain();
      finishBatchIfNoPendingAcks(ctx.bid);
      if (missingShellArg) {
        if (this.activeUploadBatchId == null) {
          showTransientPill("✕ Paste failed: MISSING_SHELL_ARG");
        }
        return;
      }
    } else {
      if (ctx.toComposer && !ctx.stageOnly && !shellArg.isEmpty()
          && Objects.equals(ctx.sid, host.activeSessionId())) {
        host.insertFormattedPathIntoComposer(shellArg + " ");
      }
      finishBatchIfNoPendingAcks(ctx.bid);
    }
    if (this.activeUploadBatchId == null) {
      showTransientPill(formatCommittedPillLabel(remotePath, fellBackFromCwd, stageOnly));
    }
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
    if (LocalDeviceShellSession.isLocalSessionId(sid)) {
      return enqueueLocalShellUris(sid, uris, toComposer, onRelease, null);
    }
    if (!host.isConnectedAndAuthenticated() || sid == null || sid.isEmpty()) {
      if (onRelease != null) onRelease.run();
      toast("Connect to a terminal session before pasting files"); return false;
    }
    if (isUploadInFlight()) {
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
    final String bid = LockHashEngine.encodeHex(rnd);
    final List<String> tids = new ArrayList<>(opened.size());
    for (int i = 0; i < opened.size(); i++) tids.add("fp_" + bid + "_" + i);
    final String mode = currentTargetMode();
    final String injectFormat = currentInjectFormat();
    final String imageQuality = currentImageQuality();
    final boolean stageOnly = FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat);
    final boolean trayMode = !host.isRawInputMode();
    final List<PendingAttachmentTrayState.PendingAttachment> addedItems =
        trayMode ? new ArrayList<>(opened.size()) : Collections.emptyList();
    if (trayMode) {
      for (int i = 0; i < opened.size(); i++) {
        Opened it = opened.get(i);
        addedItems.add(trayState.addUploading(
            tids.get(i), sid, it.name, it.mime, it.bytes, it.uri.toString(), stageOnly));
      }
      notifyTrayChangedOnMain();
    }
    final boolean toPty = !trayMode && !toComposer && !stageOnly;
    final boolean toComp = !trayMode && toComposer && !stageOnly;
    return launchUploadJob(
        sid, bid, tids, opened, mode, injectFormat, imageQuality, toPty, toComp, trayMode, addedItems, false, onRelease);
  }

  private boolean launchUploadJob(
      String sid,
      String bid,
      List<String> tids,
      List<Opened> opened,
      String mode,
      String injectFormat,
      String imageQuality,
      boolean toPty,
      boolean toComp,
      boolean trayMode,
      List<PendingAttachmentTrayState.PendingAttachment> addedItems,
      boolean isRetry,
      Runnable onRelease) {
    final ActiveJob job = new ActiveJob(sid, bid, tids);
    this.activeJob = job;
    this.activeUploadBatchId = bid;
    setLivePillForBatch(bid, "↑ Preparing " + opened.size() + " file(s) · Tap to cancel");
    final AtomicInteger releaseRefs = onRelease != null ? new AtomicInteger(1) : null;
    final Runnable decRelease =
        (onRelease != null && releaseRefs != null)
            ? () -> {
              if (releaseRefs.decrementAndGet() == 0) {
                mainHandler.post(onRelease);
              }
            }
            : null;
    boolean preloadRefTaken = false;
    if (trayMode && decRelease != null && hasAnyImage(addedItems)) {
      releaseRefs.incrementAndGet();
      preloadRefTaken = true;
    }
    try {
      executor.execute(() -> {
        try { streamAll(job, opened, mode, toPty, toComp, trayMode, injectFormat, imageQuality); }
        finally {
          for (Opened s : opened) s.close();
          if (decRelease != null) decRelease.run();
          if (this.activeJob == job) this.activeJob = null;
          boolean anyPending = rescheduleBatchIdleTimeout(job.bid);
          if (!anyPending) {
            finishBatchIfNoPendingAcks(job.bid);
            clearLivePillIfStillUploading();
          }
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      for (Opened s : opened) s.close();
      if (isRetry) {
        for (String tid : tids) {
          trayState.markFailed(tid, "RETRY_FAILED");
        }
      } else {
        for (PendingAttachmentTrayState.PendingAttachment item : addedItems) {
          trayState.removeById(item.id());
          evictThumbnail(item.id());
        }
      }
      if (!addedItems.isEmpty()) notifyTrayChangedOnMain();
      if (this.activeJob == job) this.activeJob = null;
      if (Objects.equals(this.activeUploadBatchId, bid)) this.activeUploadBatchId = null;
      if (preloadRefTaken) decRelease.run();
      if (decRelease != null) decRelease.run();
      return false;
    }
    if (trayMode && hasAnyImage(addedItems)) {
      preloadBatchThumbnails(addedItems, preloadRefTaken ? decRelease : null);
    }
    return true;
  }

  private void streamAll(
      ActiveJob job,
      List<Opened> list,
      String mode,
      boolean toPty,
      boolean toComp,
      boolean trayMode,
      String injectFormat,
      String imageQuality) {
    byte[] buf = new byte[FilePasteWireProtocol.DEFAULT_CHUNK_BYTES];
    boolean stageOnly = FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(injectFormat);
    for (int i = 0; i < list.size() && !job.cancelled.get(); i++) {
      Opened it = list.get(i);
      String tid = job.tids.get(i);
      if (job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
        continue;
      }
      job.tid = tid;
      PreparedUpload prepared = maybeDownscaleForCellularFast(job, tid, trayMode, it, imageQuality, i);
      if (job.cancelled.get() || job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
        continue;
      }
      String uploadName = prepared != null ? prepared.name : it.name;
      String uploadMime = prepared != null ? prepared.mime : it.mime;
      long uploadBytes = prepared != null ? prepared.bytes : it.bytes;
      if (prepared != null && trayMode
          && trayState.updateUploadMetadata(tid, uploadName, uploadMime, uploadBytes)) {
        notifyTrayChangedOnMain();
      }
      long windowStallCeilMs =
          computeAdaptiveAckTimeoutMs(wsClient.lastPingRttMs(), list.size(), Math.max(0L, uploadBytes));
      ChunkFlowWindow window =
          new ChunkFlowWindow(
              MAX_INFLIGHT_CHUNKS,
              READY_WAIT_TIMEOUT_MS,
              PROGRESS_PROBE_TIMEOUT_MS,
              LEGACY_CHUNK_PACE_MS,
              windowStallCeilMs);
      PendingAck ack =
          new PendingAck(
              job.bid, job.sid, uploadName, i, list.size(), uploadBytes, toComp, trayMode, stageOnly, window);
      pendingAcks.put(tid, ack);
      if (job.cancelled.get() || job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
        pendingAcks.remove(tid, ack);
        window.cancel();
        continue;
      }
      rescheduleBatchIdleTimeout(job.bid);
      if (!wsClient.sendFilePasteFrameSync("b-" + tid, job.sid, FilePasteWireProtocol.encodeBegin(
          tid, job.bid, i, list.size(), uploadName, uploadMime, uploadBytes, mode, toPty, injectFormat), null)) {
        pendingAcks.remove(tid, ack);
        window.cancel();
        failBatchFromIndex(job, i, "DISCONNECTED");
        postFail(job, "✕ Disconnected during file paste");
        return;
      }
      if (!window.awaitReady()) {
        pendingAcks.remove(tid, ack);
        if (job.cancelled.get()) return;
        continue;
      }
      if (job.cancelled.get() || job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
        if (!job.cancelled.get()) {
          wsClient.sendFilePasteFrameSync("c-" + tid, job.sid, FilePasteWireProtocol.encodeCancel(tid, "user_removed"), null);
        }
        pendingAcks.remove(tid, ack);
        window.cancel();
        continue;
      }
      MessageDigest sha;
      try { sha = MessageDigest.getInstance("SHA-256"); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
      int seq = 0; long sent = 0L;
      boolean stalledWaitingWindow = false;
      try (InputStream in = prepared != null ? new ByteArrayInputStream(prepared.data) : it.stream()) {
        while (!job.cancelled.get() && !job.isTransferCancelled(tid)) {
          int n = fill(in, buf);
          if (n <= 0) break;
          if (sent + n > FilePasteWireProtocol.MAX_SINGLE_FILE_BYTES) {
            wsClient.sendFilePasteFrameSync("c-" + tid, job.sid, FilePasteWireProtocol.encodeCancel(tid, "cap"), null);
            pendingAcks.remove(tid, ack);
            window.cancel();
            failBatchFromIndex(job, i, "SIZE_LIMIT");
            postFail(job, "✕ File exceeds 256 MB cap");
            return;
          }
          int slotOutcome = window.acquireSendSlot(seq);
          if (slotOutcome == ChunkFlowWindow.SLOT_UNAVAILABLE) {
            stalledWaitingWindow = true;
            break;
          }
          if (job.cancelled.get() || job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
            break;
          }
          sent += n;
          sha.update(buf, 0, n);
          if (!wsClient.sendFilePasteFrameSync("k-" + tid + "-" + seq, job.sid,
              FilePasteWireProtocol.encodeChunk(tid, seq, n), Base64.encodeToString(buf, 0, n, Base64.NO_WRAP))) {
            pendingAcks.remove(tid, ack);
            window.cancel();
            failBatchFromIndex(job, i, "DISCONNECTED");
            postFail(job, "✕ Disconnected during upload");
            return;
          }
          seq++;
          if (slotOutcome == ChunkFlowWindow.SLOT_ACQUIRED_LEGACY
              && (seq % LEGACY_TIMEOUT_REFRESH_CHUNK_STRIDE == 0)) {
            rescheduleBatchIdleTimeout(job.bid);
          }
          int pct;
          long dispBytes;
          long maxBytes;
          boolean verifying;
          synchronized (ack) {
            ack.localSentBytes = sent;
            if (!ack.daemonProgressObserved && sent > ack.displayedBytes) {
              ack.displayedBytes = sent;
            }
            if (!ack.daemonProgressObserved && !ack.verifying && ack.totalBytes > 0L) {
              int candidate = computeLocalBufferedPct(sent, ack.totalBytes);
              if (candidate > ack.monotonicPct) {
                ack.monotonicPct = candidate;
              }
            }
            pct = ack.monotonicPct;
            dispBytes = ack.displayedBytes;
            maxBytes = ack.totalBytes;
            verifying = ack.verifying;
          }
          if (trayMode && trayState.advanceProgressMonotonic(tid, pct)) {
            notifyTrayProgressThrottled(false);
          }
          setLivePillForTransfer(
              job.bid,
              tid,
              pct,
              verifying,
              formatUploadPillLabel(uploadName, i + 1, list.size(), pct, dispBytes, maxBytes, verifying));
        }
      } catch (IOException ex) {
        wsClient.sendFilePasteFrameSync("c-" + tid, job.sid, FilePasteWireProtocol.encodeCancel(tid, "io"), null);
        pendingAcks.remove(tid, ack);
        window.cancel();
        failBatchFromIndex(job, i, "IO_ERROR");
        postFail(job, "✕ Local file read error");
        return;
      }
      if (job.cancelled.get()) { pendingAcks.remove(tid, ack); window.cancel(); return; }
      if (job.isTransferCancelled(tid) || (trayMode && !trayState.containsTransferId(tid))) {
        pendingAcks.remove(tid, ack);
        window.cancel();
        continue;
      }
      if (stalledWaitingWindow) {
        pendingAcks.remove(tid, ack);
        window.cancel();
        failBatchFromIndex(job, i, "TIMEOUT");
        postFail(job, "✕ Paste timed out waiting for daemon");
        return;
      }
      if (!wsClient.sendFilePasteFrameSync("e-" + tid, job.sid,
          FilePasteWireProtocol.encodeEnd(tid, seq, sent, LockHashEngine.encodeHex(sha.digest())), null)) {
        pendingAcks.remove(tid, ack);
        window.cancel();
        failBatchFromIndex(job, i, "DISCONNECTED");
        postFail(job, "✕ Disconnected finalizing paste");
        return;
      }
      long verifiedTotalBytes;
      synchronized (ack) {
        if (ack.totalBytes <= 0L && sent > 0L) {
          ack.totalBytes = sent;
        }
        ack.verifying = true;
        if (VERIFYING_PROGRESS_PCT > ack.monotonicPct) {
          ack.monotonicPct = VERIFYING_PROGRESS_PCT;
        }
        verifiedTotalBytes = ack.totalBytes;
      }
      if (pendingAcks.get(tid) == ack) {
        if (trayMode && trayState.markVerifying(tid)) {
          notifyTrayChangedOnMain();
        }
        setLivePillForTransfer(
            job.bid,
            tid,
            VERIFYING_PROGRESS_PCT,
            true,
            formatUploadPillLabel(
                uploadName, i + 1, list.size(), VERIFYING_PROGRESS_PCT, sent, verifiedTotalBytes, true));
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
        Opened opened = new Opened(uri, null, pfd, FilePasteWireProtocol.sanitizeBasename(f.getName(), mime, idx, "clip"),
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
    return new Opened(uri, afd, null, FilePasteWireProtocol.sanitizeBasename(name, mime, idx, "clip"), mime, known);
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

  private void failAndRemovePendingAcksForBatch(String bid, String errorCode, boolean sendCancelFrames) {
    if (bid == null || bid.isEmpty()) return;
    for (Map.Entry<String, PendingAck> e : new ArrayList<>(pendingAcks.entrySet())) {
      if (bid.equals(e.getValue().bid)) {
        if (pendingAcks.remove(e.getKey(), e.getValue())) {
          e.getValue().window.cancel();
          if (sendCancelFrames && wsClient.isAuthenticated()
              && !LocalDeviceShellSession.isLocalSessionId(e.getValue().sid)) {
            wsClient.sendFilePasteFrame(
                "c-" + e.getKey(),
                e.getValue().sid,
                FilePasteWireProtocol.encodeCancel(e.getKey(), "user_cancelled"),
                null);
          }
          trayState.markFailed(e.getKey(), errorCode);
        }
      }
    }
  }

  private void failBatchFromIndex(ActiveJob job, int startIdx, String errorCode) {
    boolean changed = false;
    for (int j = startIdx; j < job.tids.size(); j++) {
      if (trayState.markFailed(job.tids.get(j), errorCode)) {
        changed = true;
      }
    }
    if (changed) notifyTrayChangedOnMain();
  }

  private boolean hasPendingAcksForBatch(String bid) {
    if (bid == null || bid.isEmpty()) return false;
    for (PendingAck ack : pendingAcks.values()) {
      if (bid.equals(ack.bid)) return true;
    }
    return false;
  }

  private void finishBatchIfNoPendingAcks(String bid) {
    if (bid == null || bid.isEmpty()) return;
    ActiveJob cur = this.activeJob;
    if (cur != null && bid.equals(cur.bid) && !cur.cancelled.get()) {
      return;
    }
    if (hasPendingAcksForBatch(bid)) {
      return;
    }
    cancelBatchIdleTimeout(bid);
    if (Objects.equals(this.activeUploadBatchId, bid)) {
      this.activeUploadBatchId = null;
    }
  }

  private void cancelBatchIdleTimeout(String bid) {
    if (bid == null || bid.isEmpty()) return;
    synchronized (batchTimeoutLock) {
      Runnable prev = batchTimeoutTasks.remove(bid);
      if (prev != null) {
        mainHandler.removeCallbacks(prev);
      }
    }
  }

  private void cancelAllBatchIdleTimeouts() {
    synchronized (batchTimeoutLock) {
      for (Runnable task : new ArrayList<>(batchTimeoutTasks.values())) {
        mainHandler.removeCallbacks(task);
      }
      batchTimeoutTasks.clear();
    }
  }

  private boolean rescheduleBatchIdleTimeout(String bid) {
    if (bid == null || bid.isEmpty() || shuttingDown.get()) {
      cancelBatchIdleTimeout(bid);
      return false;
    }
    int pendingCount = 0;
    long totalBatchBytes = 0L;
    for (PendingAck ack : pendingAcks.values()) {
      if (bid.equals(ack.bid)) {
        pendingCount++;
        long sz;
        synchronized (ack) {
          sz = ack.totalBytes > 0L ? ack.totalBytes : Math.max(0L, ack.localSentBytes);
        }
        totalBatchBytes = Math.min(FilePasteWireProtocol.MAX_CONFIGURABLE_FILE_BYTES, totalBatchBytes + sz);
      }
    }
    if (pendingCount == 0) {
      cancelBatchIdleTimeout(bid);
      return false;
    }
    long timeoutMs = computeAdaptiveAckTimeoutMs(wsClient.lastPingRttMs(), pendingCount, totalBatchBytes);
    final Runnable[] timeoutRef = new Runnable[1];
    Runnable timeoutTask = () -> {
      boolean isCurrent;
      synchronized (batchTimeoutLock) {
        isCurrent = batchTimeoutTasks.remove(bid, timeoutRef[0]);
      }
      if (!isCurrent || shuttingDown.get()) {
        return;
      }
      boolean removed = false;
      ActiveJob cur = this.activeJob;
      if (cur != null && bid.equals(cur.bid)) {
        cur.cancelled.set(true);
        this.activeJob = null;
        for (String batchTid : cur.tids) {
          if (trayState.markFailed(batchTid, "TIMEOUT")) {
            removed = true;
          }
        }
      }
      for (Map.Entry<String, PendingAck> e : new ArrayList<>(pendingAcks.entrySet())) {
        if (bid.equals(e.getValue().bid) && pendingAcks.remove(e.getKey(), e.getValue())) {
          e.getValue().window.cancel();
          trayState.markFailed(e.getKey(), "TIMEOUT");
          removed = true;
        }
      }
      if (Objects.equals(this.activeUploadBatchId, bid)) {
        this.activeUploadBatchId = null;
      }
      if (removed) {
        notifyTrayChangedOnMain();
        if (this.activeJob == null && this.activeUploadBatchId == null && pillLabel.startsWith("↑")) {
          showTransientPill("✕ Paste timed out waiting for daemon");
        }
      }
    };
    timeoutRef[0] = timeoutTask;
    synchronized (batchTimeoutLock) {
      Runnable prev = batchTimeoutTasks.put(bid, timeoutTask);
      if (prev != null) {
        mainHandler.removeCallbacks(prev);
      }
      mainHandler.postDelayed(timeoutTask, timeoutMs);
    }
    return true;
  }

  private void clearLivePillIfStillUploading() {
    mainHandler.post(() -> {
      if (this.activeJob == null && this.activeUploadBatchId == null && pillLabel.startsWith("↑")) {
        mainHandler.removeCallbacks(clearPill);
        pillLabel = "";
        host.onPastePillStateChanged();
      }
    });
  }

  private static boolean hasAnyImage(List<PendingAttachmentTrayState.PendingAttachment> items) {
    for (PendingAttachmentTrayState.PendingAttachment item : items) {
      if (PendingAttachmentTrayState.isImageAttachment(item.mimeType(), item.displayName())) {
        return true;
      }
    }
    return false;
  }

  private void preloadBatchThumbnails(
      List<PendingAttachmentTrayState.PendingAttachment> items, Runnable onDone) {
    try {
      previewExecutor.execute(() -> {
        try {
          boolean loadedAny = false;
          for (PendingAttachmentTrayState.PendingAttachment item : items) {
            if (!PendingAttachmentTrayState.isImageAttachment(item.mimeType(), item.displayName())
                || item.localUriString().isEmpty()
                || thumbnailCache.get(item.id()) != null) {
              continue;
            }
            if (!thumbnailInFlight.add(item.id())) continue;
            try {
              Bitmap bmp = decodeBoundedImage(Uri.parse(item.localUriString()), THUMBNAIL_MAX_DIM_PX);
              if (bmp != null) {
                if (putThumbnailIfStillPresent(item.id(), bmp)) {
                  loadedAny = true;
                }
              } else {
                thumbnailFailed.add(item.id());
              }
            } catch (OutOfMemoryError | RuntimeException | IOException ex) {
              thumbnailFailed.add(item.id());
            } finally {
              thumbnailInFlight.remove(item.id());
            }
          }
          if (loadedAny) notifyTrayChangedOnMain();
        } finally {
          if (onDone != null) onDone.run();
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      if (onDone != null) onDone.run();
    }
  }

  private Bitmap decodeBoundedImage(Uri uri, int maxDimPx) throws IOException {
    BitmapFactory.Options bounds = new BitmapFactory.Options();
    bounds.inJustDecodeBounds = true;
    Opened first = openValidated(uri, 0);
    try (InputStream in = first.stream()) {
      BitmapFactory.decodeStream(in, null, bounds);
    } finally {
      first.close();
    }
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
      return null;
    }
    BitmapFactory.Options decodeOpts = new BitmapFactory.Options();
    decodeOpts.inSampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxDimPx);
    decodeOpts.inPreferredConfig = Bitmap.Config.ARGB_8888;
    Bitmap decoded;
    Opened second = openValidated(uri, 0);
    try (InputStream in = second.stream()) {
      decoded = BitmapFactory.decodeStream(in, null, decodeOpts);
    } finally {
      second.close();
    }
    if (decoded == null) return null;
    int w = decoded.getWidth();
    int h = decoded.getHeight();
    if (w <= maxDimPx && h <= maxDimPx) {
      return decoded;
    }
    float scale = Math.min((float) maxDimPx / w, (float) maxDimPx / h);
    int dstW = Math.max(1, Math.round(w * scale));
    int dstH = Math.max(1, Math.round(h * scale));
    Bitmap scaled = Bitmap.createScaledBitmap(decoded, dstW, dstH, true);
    if (scaled != decoded) {
      decoded.recycle();
    }
    return scaled;
  }

  private String readBoundedTextSnippet(Uri uri) throws IOException {
    Opened op = openValidated(uri, 0);
    try (InputStream in = op.stream()) {
      byte[] buf = new byte[MAX_PREVIEW_TEXT_BYTES + 1];
      int off = 0;
      while (off < buf.length) {
        int r = in.read(buf, off, buf.length - off);
        if (r < 0) break;
        off += r;
      }
      boolean truncated = off > MAX_PREVIEW_TEXT_BYTES;
      int len = truncated ? trimUtf8Tail(buf, MAX_PREVIEW_TEXT_BYTES) : off;
      String text = new String(buf, 0, len, StandardCharsets.UTF_8);
      return truncated ? (text + "\n… (truncated to 16 KB preview)") : text;
    } finally {
      op.close();
    }
  }

  private PreparedUpload maybeDownscaleForCellularFast(
      ActiveJob job, String tid, boolean trayMode, Opened it, String imageQuality, int idx) {
    if (!shouldDownscaleForCellularFast(imageQuality, it.mime, it.name, it.bytes)) return null;
    if (isJobOrTransferCancelled(job, tid, trayMode)) return null;
    Bitmap bmp = null;
    try {
      BitmapFactory.Options bounds = new BitmapFactory.Options();
      bounds.inJustDecodeBounds = true;
      Opened bOpen = openValidated(it.uri, idx);
      try (InputStream in = bOpen.stream()) {
        BitmapFactory.decodeStream(in, null, bounds);
      } finally {
        bOpen.close();
      }
      if (bounds.outWidth <= 0 || bounds.outHeight <= 0 || isJobOrTransferCancelled(job, tid, trayMode)) return null;
      int orientation = readExifOrientation(it.uri, idx);
      if (isJobOrTransferCancelled(job, tid, trayMode)) return null;
      BitmapFactory.Options decodeOpts = new BitmapFactory.Options();
      decodeOpts.inSampleSize =
          computeCellularInSampleSize(bounds.outWidth, bounds.outHeight, CELLULAR_DOWNSCALE_MAX_DIM_PX);
      decodeOpts.inPreferredConfig = Bitmap.Config.ARGB_8888;
      Opened dOpen = openValidated(it.uri, idx);
      try (InputStream in = dOpen.stream()) {
        bmp = BitmapFactory.decodeStream(in, null, decodeOpts);
      } finally {
        dOpen.close();
      }
      if (bmp == null || isJobOrTransferCancelled(job, tid, trayMode)) return null;
      Bitmap oriented = applyExifOrientation(bmp, orientation);
      if (oriented != bmp) {
        bmp.recycle();
        bmp = oriented;
      }
      if (isJobOrTransferCancelled(job, tid, trayMode)) return null;
      int w = bmp.getWidth();
      int h = bmp.getHeight();
      if (w > CELLULAR_DOWNSCALE_MAX_DIM_PX || h > CELLULAR_DOWNSCALE_MAX_DIM_PX) {
        float scale = Math.min(
            (float) CELLULAR_DOWNSCALE_MAX_DIM_PX / w,
            (float) CELLULAR_DOWNSCALE_MAX_DIM_PX / h);
        int dstW = Math.max(1, Math.round(w * scale));
        int dstH = Math.max(1, Math.round(h * scale));
        Bitmap scaled = Bitmap.createScaledBitmap(bmp, dstW, dstH, true);
        if (scaled != bmp) {
          bmp.recycle();
          bmp = scaled;
        }
      }
      if (isJobOrTransferCancelled(job, tid, trayMode)) return null;
      boolean useJpeg = !bmp.hasAlpha() || isEffectivelyOpaque(bmp);
      if (isJobOrTransferCancelled(job, tid, trayMode)) return null;
      Bitmap.CompressFormat fmt = useJpeg ? Bitmap.CompressFormat.JPEG : Bitmap.CompressFormat.PNG;
      int quality = useJpeg ? CELLULAR_JPEG_QUALITY : 100;
      String outMime = useJpeg ? "image/jpeg" : "image/png";
      String outName = FilePasteWireProtocol.sanitizeBasename(
          replaceImageExtension(it.name, useJpeg ? ".jpg" : ".png"), outMime, idx, "clip");
      ByteArrayOutputStream baos = new ByteArrayOutputStream(256 * 1024);
      if (!bmp.compress(fmt, quality, baos)) return null;
      byte[] data = baos.toByteArray();
      if (data.length == 0 || data.length >= it.bytes) return null;
      return new PreparedUpload(outName, outMime, data.length, data);
    } catch (OutOfMemoryError | RuntimeException | IOException ex) {
      return null;
    } finally {
      if (bmp != null && !bmp.isRecycled()) {
        bmp.recycle();
      }
    }
  }

  private boolean isJobOrTransferCancelled(ActiveJob job, String tid, boolean trayMode) {
    return job.cancelled.get()
        || job.isTransferCancelled(tid)
        || (trayMode && !trayState.containsTransferId(tid));
  }

  private int readExifOrientation(Uri uri, int idx) {
    try {
      Opened op = openValidated(uri, idx);
      try (InputStream in = op.stream()) {
        return new ExifInterface(in).getAttributeInt(
            ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL);
      } finally {
        op.close();
      }
    } catch (IOException | RuntimeException ex) {
      return ExifInterface.ORIENTATION_NORMAL;
    }
  }

  private static Bitmap applyExifOrientation(Bitmap src, int orientation) {
    Matrix m = new Matrix();
    switch (orientation) {
      case ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> m.setScale(-1f, 1f);
      case ExifInterface.ORIENTATION_ROTATE_180 -> m.setRotate(180f);
      case ExifInterface.ORIENTATION_FLIP_VERTICAL -> { m.setRotate(180f); m.postScale(-1f, 1f); }
      case ExifInterface.ORIENTATION_TRANSPOSE -> { m.setRotate(90f); m.postScale(-1f, 1f); }
      case ExifInterface.ORIENTATION_ROTATE_90 -> m.setRotate(90f);
      case ExifInterface.ORIENTATION_TRANSVERSE -> { m.setRotate(-90f); m.postScale(-1f, 1f); }
      case ExifInterface.ORIENTATION_ROTATE_270 -> m.setRotate(-90f);
      default -> { return src; }
    }
    try {
      return Bitmap.createBitmap(src, 0, 0, src.getWidth(), src.getHeight(), m, true);
    } catch (OutOfMemoryError | RuntimeException ex) {
      return src;
    }
  }

  private static boolean isEffectivelyOpaque(Bitmap bmp) {
    int w = bmp.getWidth();
    int h = bmp.getHeight();
    int[] row = new int[w];
    for (int y = 0; y < h; y++) {
      bmp.getPixels(row, 0, w, 0, y, w, 1);
      for (int x = 0; x < w; x++) {
        if ((row[x] >>> 24) != 0xFF) return false;
      }
    }
    return true;
  }

  static int computeCellularInSampleSize(int rawW, int rawH, int maxDimPx) {
    if (rawW <= 0 || rawH <= 0 || maxDimPx <= 0) return 1;
    int sample = 1;
    while ((rawW / (sample * 2)) >= maxDimPx || (rawH / (sample * 2)) >= maxDimPx) {
      sample *= 2;
    }
    while (((long) rawW * rawH) / ((long) sample * sample) > CELLULAR_MAX_DECODE_PIXELS) {
      sample *= 2;
    }
    return sample;
  }

  static int computeInSampleSize(int rawW, int rawH, int maxDimPx) {
    if (rawW <= 0 || rawH <= 0 || maxDimPx <= 0) return 1;
    int sample = 1;
    while ((rawW / sample) > maxDimPx || (rawH / sample) > maxDimPx) {
      sample *= 2;
    }
    return sample;
  }

  static int trimUtf8Tail(byte[] buf, int maxLen) {
    if (buf == null || maxLen <= 0) return 0;
    int limit = Math.min(maxLen, buf.length);
    int i = limit - 1;
    int cont = 0;
    while (i >= 0 && (buf[i] & 0xC0) == 0x80 && cont < 3) {
      cont++;
      i--;
    }
    if (i < 0) return limit;
    int lead = buf[i] & 0xFF;
    if (lead < 0x80) return limit;
    int expected =
        (lead & 0xE0) == 0xC0 ? 2 : ((lead & 0xF0) == 0xE0 ? 3 : ((lead & 0xF8) == 0xF0 ? 4 : -1));
    if (expected < 0) return limit;
    return (limit - i) < expected ? i : limit;
  }

  private boolean putThumbnailIfStillPresent(String attachmentId, Bitmap bmp) {
    synchronized (thumbnailCache) {
      if (trayState.findById(attachmentId) == null) {
        return false;
      }
      thumbnailCache.put(attachmentId, bmp);
      return true;
    }
  }

  private void evictThumbnail(String attachmentId) {
    if (attachmentId == null) return;
    synchronized (thumbnailCache) {
      thumbnailCache.remove(attachmentId);
      thumbnailInFlight.remove(attachmentId);
      thumbnailFailed.remove(attachmentId);
    }
  }

  private void notifyTrayChangedOnMain() {
    if (Looper.myLooper() == Looper.getMainLooper()) {
      host.onAttachmentTrayChanged();
    } else {
      mainHandler.post(host::onAttachmentTrayChanged);
    }
  }

  private void notifyTrayProgressThrottled(boolean force) {
    long now = SystemClock.uptimeMillis();
    if (!force && now - lastProgressNotifyUptimeMs < PROGRESS_NOTIFY_THROTTLE_MS) {
      return;
    }
    lastProgressNotifyUptimeMs = now;
    notifyTrayChangedOnMain();
  }

  private void toast(String msg) { Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show(); }
  private void setLivePillForBatch(String bid, String l) {
    if (bid == null || bid.isEmpty()) return;
    mainHandler.post(() -> {
      if (!Objects.equals(this.activeUploadBatchId, bid)) return;
      mainHandler.removeCallbacks(clearPill);
      pillLabel = l;
      host.onPastePillStateChanged();
    });
  }
  private void setLivePillForTransfer(String bid, String tid, int pct, boolean verifying, String l) {
    if (bid == null || bid.isEmpty() || tid == null || tid.isEmpty()) return;
    mainHandler.post(() -> {
      PendingAck curAck = pendingAcks.get(tid);
      if (!Objects.equals(this.activeUploadBatchId, bid) || curAck == null) return;
      synchronized (curAck) {
        if ((!verifying && curAck.verifying) || pct < curAck.monotonicPct) return;
      }
      mainHandler.removeCallbacks(clearPill);
      pillLabel = l;
      host.onPastePillStateChanged();
    });
  }
  private void postFail(ActiveJob job, String l) {
    mainHandler.post(() -> {
      if (job.cancelled.get()) return;
      if (this.activeJob == job) this.activeJob = null;
      finishBatchIfNoPendingAcks(job.bid);
      if (this.activeUploadBatchId == null) {
        showTransientPill(l);
      }
    });
  }
  private void showTransientPill(String l) {
    mainHandler.removeCallbacks(clearPill); pillLabel = l; host.onPastePillStateChanged();
    mainHandler.postDelayed(clearPill, PILL_HOLD_MS);
  }

  static final String LOCAL_ATTACHMENTS_PARENT_DIR = "chaos-terminal";
  static final String LOCAL_ATTACHMENTS_LEAF_DIR = "local-attachments";
  static final String LOCAL_ATTACHMENTS_SUBDIR =
      LOCAL_ATTACHMENTS_PARENT_DIR + "/" + LOCAL_ATTACHMENTS_LEAF_DIR;
  static final long DEFAULT_LOCAL_MAX_BYTES = 25L * 1024L * 1024L;

  static String sanitizeLocalSessionDirName(String sessionId) {
    if (sessionId == null) return "local-default";
    StringBuilder out = new StringBuilder();
    int i = 0;
    for (; i < sessionId.length() && out.length() < 64; i++) {
      char c = sessionId.charAt(i);
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '-' || c == '.') {
        out.append(c);
      } else if (c == '_') {
        out.append("__");
      } else {
        out.append("_x").append(Integer.toHexString(c & 0xFFFF)).append('_');
      }
    }
    String clean = out.toString();
    if (clean.isEmpty() || ".".equals(clean) || "..".equals(clean) || clean.contains("..")) {
      return "local-default";
    }
    if (i < sessionId.length()) {
      clean = clean + "_" + Integer.toHexString(sessionId.hashCode());
    }
    return clean;
  }

  static String sanitizeLocalAttachmentName(String rawDisplayName) {
    String base = rawDisplayName == null ? "" : rawDisplayName.replace('\\', '/');
    int slash = base.lastIndexOf('/');
    if (slash >= 0) base = base.substring(slash + 1);
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < base.length() && out.length() < 120; i++) {
      char c = base.charAt(i);
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '-' || c == '_' || c == '.') {
        out.append(c);
      } else if (c >= 0x20 && c != 0x7f) {
        out.append('_');
      }
    }
    String clean = out.toString();
    while (clean.startsWith(".")) clean = clean.substring(1);
    while (clean.contains("..")) clean = clean.replace("..", ".");
    if (clean.isEmpty()) return "attachment.bin";
    return clean;
  }

  private static void rejectSymlinkSegment(File segment, String label) {
    if (segment != null && Files.isSymbolicLink(segment.toPath())) {
      throw new SecurityException("Symlink forbidden at local attachment segment: " + label);
    }
  }

  static File resolveConfinedLocalDir(File cacheRoot, String sessionId) throws IOException {
    if (cacheRoot == null) throw new IOException("Cache directory unavailable");
    File canonCache = cacheRoot.getCanonicalFile();
    File rawParent = new File(canonCache, LOCAL_ATTACHMENTS_PARENT_DIR);
    rejectSymlinkSegment(rawParent, LOCAL_ATTACHMENTS_PARENT_DIR);
    File rawBase = new File(rawParent, LOCAL_ATTACHMENTS_LEAF_DIR);
    rejectSymlinkSegment(rawBase, LOCAL_ATTACHMENTS_SUBDIR);
    File rawSession = new File(rawBase, sanitizeLocalSessionDirName(sessionId));
    rejectSymlinkSegment(rawSession, "session");

    String cachePath = canonCache.getPath();
    String cachePrefix = cachePath.endsWith(File.separator) ? cachePath : (cachePath + File.separator);
    File canonBase = rawBase.getCanonicalFile();
    String basePath = canonBase.getPath();
    if (!basePath.startsWith(cachePrefix)) {
      throw new SecurityException("Local attachment base directory escaped cache root");
    }
    File candidate = rawSession.getCanonicalFile();
    String basePrefix = basePath.endsWith(File.separator) ? basePath : (basePath + File.separator);
    String candPath = candidate.getPath();
    if (!candPath.startsWith(basePrefix)) {
      throw new SecurityException("Local attachment directory escaped cache root");
    }
    return candidate;
  }

  private static void applyOwnerOnlyDirPermissions(File dir) {
    if (dir == null || Files.isSymbolicLink(dir.toPath())) return;
    try {
      Os.chmod(dir.getAbsolutePath(), 0700);
      return;
    } catch (ErrnoException | RuntimeException ignored) {
    }
    try {
      if (!Files.isSymbolicLink(dir.toPath())) {
        Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"));
      }
    } catch (IOException | RuntimeException ignored) {
    }
  }

  private static void applyOwnerOnlyFilePermissions(File file) {
    if (file == null || Files.isSymbolicLink(file.toPath())) return;
    try {
      Os.chmod(file.getAbsolutePath(), 0600);
      return;
    } catch (ErrnoException | RuntimeException ignored) {
    }
    try {
      if (!Files.isSymbolicLink(file.toPath())) {
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"));
      }
    } catch (IOException | RuntimeException ignored) {
    }
  }

  private static SeekableByteChannel openNewConfinedChannel(Path targetPath) throws IOException {
    Set<OpenOption> opts = new HashSet<>(3);
    opts.add(StandardOpenOption.WRITE);
    opts.add(StandardOpenOption.CREATE_NEW);
    opts.add(LinkOption.NOFOLLOW_LINKS);
    try {
      return Files.newByteChannel(
          targetPath,
          opts,
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    } catch (UnsupportedOperationException ex) {
      return Files.newByteChannel(targetPath, opts);
    }
  }

  static File stageLocalShellAttachmentStream(
      File cacheRoot, String sessionId, String rawDisplayName, InputStream in, long maxBytes)
      throws IOException {
    if (in == null) throw new IOException("Attachment stream is null");
    long cap = maxBytes > 0L ? maxBytes : DEFAULT_LOCAL_MAX_BYTES;
    File sessionDir = resolveConfinedLocalDir(cacheRoot, sessionId);
    if (!sessionDir.isDirectory() && !sessionDir.mkdirs() && !sessionDir.isDirectory()) {
      throw new IOException("Unable to create local attachment directory");
    }
    // Re-verify no symlink was raced into place after mkdirs() and harden 0700 on all 3 confined dirs.
    resolveConfinedLocalDir(cacheRoot, sessionId);
    File baseDir = sessionDir.getParentFile();
    File parentDir = baseDir != null ? baseDir.getParentFile() : null;
    applyOwnerOnlyDirPermissions(parentDir);
    applyOwnerOnlyDirPermissions(baseDir);
    applyOwnerOnlyDirPermissions(sessionDir);

    String canonDir = sessionDir.getCanonicalPath();
    String dirPrefix = canonDir.endsWith(File.separator) ? canonDir : (canonDir + File.separator);
    String safeName = sanitizeLocalAttachmentName(rawDisplayName);
    int dot = safeName.lastIndexOf('.');
    String stem = dot > 0 ? safeName.substring(0, dot) : safeName;
    String ext = dot > 0 ? safeName.substring(dot) : "";

    File target = null;
    SeekableByteChannel channel = null;
    for (int suffix = 0; suffix < 10_000; suffix++) {
      String candidateName = suffix == 0 ? safeName : (stem + "_" + suffix + ext);
      File candidate = new File(sessionDir, candidateName);
      rejectSymlinkSegment(candidate, candidateName);
      String canonCandidate = candidate.getCanonicalPath();
      if (!canonCandidate.startsWith(dirPrefix)) {
        throw new SecurityException("Local attachment target escaped session directory");
      }
      try {
        channel = openNewConfinedChannel(candidate.toPath());
        target = candidate;
        break;
      } catch (FileAlreadyExistsException exists) {
        // Collision: try next numeric suffix atomically.
      }
    }
    if (target == null || channel == null) {
      throw new IOException("Too many colliding local attachments for " + safeName);
    }

    applyOwnerOnlyFilePermissions(target);
    long total = 0L;
    byte[] buf = new byte[8192];
    boolean ok = false;
    try (SeekableByteChannel outCh = channel) {
      int n;
      while ((n = in.read(buf)) >= 0) {
        if (n == 0) continue;
        total += n;
        if (total > cap) {
          throw new IOException("Local attachment exceeds " + cap + " byte limit");
        }
        ByteBuffer bb = ByteBuffer.wrap(buf, 0, n);
        while (bb.hasRemaining()) {
          outCh.write(bb);
        }
      }
      ok = true;
    } finally {
      if (!ok) {
        //noinspection ResultOfMethodCallIgnored
        target.delete();
      }
    }
    return target;
  }

  static String formatLocalShellAttachmentToken(String stagedAbsolutePath, String mode) {
    if (stagedAbsolutePath == null || stagedAbsolutePath.isEmpty()) return "";
    String cleanMode = mode == null ? FilePasteWireProtocol.FORMAT_SHELL_PATH : mode.trim();
    if (FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(cleanMode)) {
      return "";
    }
    if (FilePasteWireProtocol.FORMAT_AGENT_AT_PATH.equals(cleanMode)) {
      return "@" + stagedAbsolutePath;
    }
    return "'" + stagedAbsolutePath.replace("'", "'\"'\"'") + "'";
  }

  static int purgeLocalShellSessionAttachments(File cacheRoot, String sessionId) {
    if (cacheRoot == null || sessionId == null || sessionId.isEmpty()) return 0;
    try {
      File canonCache = cacheRoot.getCanonicalFile();
      File rawParent = new File(canonCache, LOCAL_ATTACHMENTS_PARENT_DIR);
      if (Files.isSymbolicLink(rawParent.toPath())) return 0;
      File rawBase = new File(rawParent, LOCAL_ATTACHMENTS_LEAF_DIR);
      if (Files.isSymbolicLink(rawBase.toPath())) return 0;
      File rawDir = new File(rawBase, sanitizeLocalSessionDirName(sessionId));
      if (Files.isSymbolicLink(rawDir.toPath())) {
        return rawDir.delete() ? 1 : 0;
      }
      File dir = resolveConfinedLocalDir(cacheRoot, sessionId);
      return deleteDirectoryTree(dir);
    } catch (IOException | RuntimeException ex) {
      return 0;
    }
  }

  static int purgeAllLocalShellAttachments(File cacheRoot) {
    if (cacheRoot == null) return 0;
    try {
      File canonCache = cacheRoot.getCanonicalFile();
      File rawParent = new File(canonCache, LOCAL_ATTACHMENTS_PARENT_DIR);
      if (Files.isSymbolicLink(rawParent.toPath())) {
        return rawParent.delete() ? 1 : 0;
      }
      File rawRoot = new File(rawParent, LOCAL_ATTACHMENTS_LEAF_DIR);
      if (Files.isSymbolicLink(rawRoot.toPath())) {
        return rawRoot.delete() ? 1 : 0;
      }
      File canonRoot = rawRoot.getCanonicalFile();
      String cachePath = canonCache.getPath();
      String cachePrefix = cachePath.endsWith(File.separator) ? cachePath : (cachePath + File.separator);
      if (!canonRoot.getPath().startsWith(cachePrefix)) {
        return 0;
      }
      return deleteDirectoryTree(canonRoot);
    } catch (IOException | RuntimeException ex) {
      return 0;
    }
  }

  private static int deleteDirectoryTree(File node) {
    if (node == null) return 0;
    Path nodePath = node.toPath();
    boolean isSym = Files.isSymbolicLink(nodePath);
    if (!isSym && !node.exists()) return 0;
    int removed = 0;
    if (!isSym && node.isDirectory()) {
      File[] children = node.listFiles();
      if (children != null) {
        for (File child : children) {
          if (!Files.isSymbolicLink(child.toPath()) && child.isDirectory()) {
            removed += deleteDirectoryTree(child);
          } else if (child.delete()) {
            removed++;
          }
        }
      }
    }
    boolean deletedRoot = node.delete();
    if (isSym && deletedRoot) {
      removed++;
    }
    return removed;
  }

  private boolean enqueueLocalShellUris(
      final String sid,
      List<Uri> uris,
      final boolean toComposer,
      final Runnable onRelease,
      final String retryAttachmentId) {
    if (shuttingDown.get()) {
      if (onRelease != null) onRelease.run();
      return false;
    }
    if (uris == null || uris.isEmpty()) {
      if (onRelease != null) onRelease.run();
      return false;
    }
    final File cacheDir = activity.getCacheDir();
    if (cacheDir == null) {
      if (onRelease != null) onRelease.run();
      toast("App cache unavailable for local attachment staging");
      return false;
    }
    int cap = Math.min(uris.size(), FilePasteWireProtocol.MAX_BATCH_FILES);
    final List<Opened> opened = new ArrayList<>(cap);
    try {
      for (int i = 0; i < cap; i++) {
        if (uris.get(i) != null) opened.add(openValidated(uris.get(i), i));
      }
    } catch (RuntimeException | IOException ex) {
      for (Opened s : opened) s.close();
      if (onRelease != null) onRelease.run();
      toast("Blocked or unreadable file: " + ex.getMessage());
      return false;
    }
    if (opened.isEmpty()) {
      if (onRelease != null) onRelease.run();
      return false;
    }
    final String injectFormat = currentInjectFormat();
    try {
      executor.execute(() -> {
        if (shuttingDown.get()) {
          for (Opened s : opened) s.close();
          if (onRelease != null) mainHandler.post(onRelease);
          return;
        }
        final List<String> tokens = new ArrayList<>(opened.size());
        final List<String> names = new ArrayList<>(opened.size());
        try {
          for (Opened it : opened) {
            if (shuttingDown.get()) {
              purgeLocalShellSessionAttachments(cacheDir, sid);
              return;
            }
            File staged;
            try (InputStream in = it.stream()) {
              staged =
                  stageLocalShellAttachmentStream(
                      cacheDir, sid, it.name, in, DEFAULT_LOCAL_MAX_BYTES);
            }
            names.add(staged.getName());
            String token = formatLocalShellAttachmentToken(staged.getAbsolutePath(), injectFormat);
            if (!token.isEmpty()) tokens.add(token);
          }
          if (shuttingDown.get()) {
            purgeLocalShellSessionAttachments(cacheDir, sid);
            return;
          }
          final String joined = String.join(" ", tokens);
          final String summary =
              names.size() == 1 ? names.get(0) : (names.size() + " files");
          mainHandler.post(() -> {
            if (shuttingDown.get()) return;
            if (retryAttachmentId != null && !retryAttachmentId.isEmpty()) {
              trayState.removeById(retryAttachmentId);
              evictThumbnail(retryAttachmentId);
              host.onAttachmentTrayChanged();
            }
            boolean sameSession = Objects.equals(sid, host.activeSessionId());
            if (!joined.isEmpty() && sameSession) {
              if (host.isRawInputMode() && !toComposer && wsClient != null) {
                wsClient.sendInput(sid, joined + " ");
              } else {
                host.insertFormattedPathIntoComposer(joined);
              }
            }
            toast(
                sameSession
                    ? ("Staged locally: " + summary)
                    : ("Staged locally (background session): " + summary));
          });
        } catch (IOException | RuntimeException ex) {
          final String msg = ex.getMessage();
          mainHandler.post(() ->
              toast("Local attachment failed: " + (msg != null && !msg.isEmpty() ? msg : ex.getClass().getSimpleName())));
        } finally {
          for (Opened s : opened) s.close();
          if (onRelease != null) mainHandler.post(onRelease);
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException ex) {
      for (Opened s : opened) s.close();
      if (onRelease != null) onRelease.run();
      toast("Local attachment unavailable during shutdown");
      return false;
    }
    return true;
  }

  static String formatUploadPillLabel(
      String name, int num, int tot, int pct, long bytes, long maxBytes, boolean verifying) {
    String pre = tot > 1 ? ("[" + num + "/" + tot + "] ") : "";
    int clampedPct = Math.max(0, Math.min(VERIFYING_PROGRESS_PCT, pct));
    if (verifying || clampedPct >= VERIFYING_PROGRESS_PCT) {
      return "↑ " + pre + name + " · Verifying\u2026 99% · Tap to cancel";
    }
    long safeBytes = Math.max(0L, bytes);
    String h = safeBytes < 1024L ? (safeBytes + " B") : (safeBytes < 1048576L
        ? String.format(Locale.US, "%.1f KB", safeBytes / 1024.0)
        : String.format(Locale.US, "%.1f MB", safeBytes / 1048576.0));
    return maxBytes > 0L
        ? ("↑ " + pre + name + " · " + clampedPct + "% (" + h + ") · Tap to cancel")
        : ("↑ " + pre + name + " · " + h + " · Tap to cancel");
  }

  static final class ChunkFlowWindow {
    static final int SLOT_UNAVAILABLE = 0;
    static final int SLOT_ACQUIRED = 1;
    static final int SLOT_ACQUIRED_LEGACY = 2;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition stateChanged = lock.newCondition();
    private final int maxInFlight;
    private final long readyWaitTimeoutMs;
    private final long firstProgressProbeMs;
    private final long legacyChunkPaceMs;
    private final long maxStallWaitMs;
    private boolean readyReceived = false;
    private boolean progressObserved = false;
    private boolean legacyFallback = false;
    private boolean closed = false;
    private int sentChunks = 0;
    private int ackedChunks = 0;

    ChunkFlowWindow(
        int maxInFlight,
        long readyWaitTimeoutMs,
        long firstProgressProbeMs,
        long legacyChunkPaceMs,
        long maxStallWaitMs) {
      this.maxInFlight = Math.max(1, maxInFlight);
      this.readyWaitTimeoutMs = Math.max(0L, readyWaitTimeoutMs);
      this.firstProgressProbeMs = Math.max(1L, firstProgressProbeMs);
      this.legacyChunkPaceMs = Math.max(0L, legacyChunkPaceMs);
      this.maxStallWaitMs = Math.max(1L, maxStallWaitMs);
    }

    boolean awaitReady() {
      lock.lock();
      try {
        if (closed) return false;
        if (readyReceived || readyWaitTimeoutMs <= 0L) return !closed;
        long remainingNanos = TimeUnit.MILLISECONDS.toNanos(readyWaitTimeoutMs);
        while (!closed && !readyReceived && remainingNanos > 0L) {
          try {
            remainingNanos = stateChanged.awaitNanos(remainingNanos);
          } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            closed = true;
            return false;
          }
        }
        return !closed;
      } finally {
        lock.unlock();
      }
    }

    int acquireSendSlot(int seq) {
      lock.lock();
      try {
        if (!awaitSendSlotLocked()) {
          return SLOT_UNAVAILABLE;
        }
        if (seq + 1 > sentChunks) {
          sentChunks = seq + 1;
        }
        return (legacyFallback && !progressObserved) ? SLOT_ACQUIRED_LEGACY : SLOT_ACQUIRED;
      } finally {
        lock.unlock();
      }
    }

    boolean awaitSendSlot() {
      lock.lock();
      try {
        return awaitSendSlotLocked();
      } finally {
        lock.unlock();
      }
    }

    private boolean awaitSendSlotLocked() {
      if (closed) return false;
      if (sentChunks - ackedChunks < maxInFlight) {
        return true;
      }
      if (legacyFallback && !progressObserved) {
        if (legacyChunkPaceMs > 0L) {
          long remainingNanos = TimeUnit.MILLISECONDS.toNanos(legacyChunkPaceMs);
          while (!closed && !progressObserved && remainingNanos > 0L) {
            try {
              remainingNanos = stateChanged.awaitNanos(remainingNanos);
            } catch (InterruptedException ie) {
              Thread.currentThread().interrupt();
              closed = true;
              return false;
            }
          }
        }
        if (closed) return false;
        if (!progressObserved) {
          return true;
        }
      }

      long waitBudgetMs = progressObserved ? maxStallWaitMs : firstProgressProbeMs;
      long remainingNanos = TimeUnit.MILLISECONDS.toNanos(waitBudgetMs);
      int lastSeenAcked = ackedChunks;
      while (!closed && (sentChunks - ackedChunks) >= maxInFlight) {
        if (!progressObserved) {
          if (remainingNanos <= 0L) {
            legacyFallback = true;
            return !closed;
          }
          try {
            remainingNanos = stateChanged.awaitNanos(remainingNanos);
          } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            closed = true;
            return false;
          }
          if (progressObserved) {
            lastSeenAcked = ackedChunks;
            remainingNanos = TimeUnit.MILLISECONDS.toNanos(maxStallWaitMs);
          }
        } else {
          if (ackedChunks > lastSeenAcked) {
            lastSeenAcked = ackedChunks;
            remainingNanos = TimeUnit.MILLISECONDS.toNanos(maxStallWaitMs);
          }
          if (remainingNanos <= 0L) {
            return false;
          }
          try {
            remainingNanos = stateChanged.awaitNanos(remainingNanos);
          } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            closed = true;
            return false;
          }
        }
      }
      return !closed;
    }

    void recordChunkSent(int seq) {
      lock.lock();
      try {
        if (seq + 1 > sentChunks) {
          sentChunks = seq + 1;
        }
      } finally {
        lock.unlock();
      }
    }

    void onReadyAck() {
      lock.lock();
      try {
        readyReceived = true;
        stateChanged.signalAll();
      } finally {
        lock.unlock();
      }
    }

    void onProgressAck(int chunkSeq) {
      lock.lock();
      try {
        progressObserved = true;
        legacyFallback = false;
        if (chunkSeq >= 0) {
          if (chunkSeq + 1 > ackedChunks) {
            ackedChunks = chunkSeq + 1;
          }
        } else if (ackedChunks < sentChunks) {
          ackedChunks++;
        }
        stateChanged.signalAll();
      } finally {
        lock.unlock();
      }
    }

    void onCommitted() {
      lock.lock();
      try {
        closed = true;
        stateChanged.signalAll();
      } finally {
        lock.unlock();
      }
    }

    void cancel() {
      lock.lock();
      try {
        closed = true;
        stateChanged.signalAll();
      } finally {
        lock.unlock();
      }
    }

    int inFlightCount() {
      lock.lock();
      try {
        return Math.max(0, sentChunks - ackedChunks);
      } finally {
        lock.unlock();
      }
    }

    boolean isProgressObserved() {
      lock.lock();
      try {
        return progressObserved;
      } finally {
        lock.unlock();
      }
    }

    boolean isLegacyFallbackActive() {
      lock.lock();
      try {
        return legacyFallback;
      } finally {
        lock.unlock();
      }
    }
  }

  private static final class PendingAck {
    final String bid, sid, fileName;
    final int batchIndex, batchCount;
    final boolean toComposer, trayItem, stageOnly;
    final ChunkFlowWindow window;
    long totalBytes;
    long localSentBytes = 0L;
    long daemonConfirmedBytes = 0L;
    long displayedBytes = 0L;
    int monotonicPct = 0;
    boolean daemonProgressObserved = false;
    boolean verifying = false;

    PendingAck(
        String bid,
        String sid,
        String fileName,
        int batchIndex,
        int batchCount,
        long totalBytes,
        boolean toComposer,
        boolean trayItem,
        boolean stageOnly,
        ChunkFlowWindow window) {
      this.bid = bid;
      this.sid = sid;
      this.fileName = fileName;
      this.batchIndex = batchIndex;
      this.batchCount = batchCount;
      this.totalBytes = totalBytes;
      this.toComposer = toComposer;
      this.trayItem = trayItem;
      this.stageOnly = stageOnly;
      this.window = window;
    }
  }
  private static final class ActiveJob {
    final String sid, bid;
    final List<String> tids;
    final AtomicBoolean cancelled = new AtomicBoolean(false);
    final Set<String> cancelledTransferIds = ConcurrentHashMap.newKeySet();
    volatile String tid = "";
    ActiveJob(String sid, String bid, List<String> tids) {
      this.sid = sid;
      this.bid = bid;
      this.tids = Collections.unmodifiableList(tids);
    }
    boolean isTransferCancelled(String transferId) {
      return transferId != null && cancelledTransferIds.contains(transferId);
    }
  }
  private record PreparedUpload(String name, String mime, long bytes, byte[] data) {}
  private record Opened(Uri uri, AssetFileDescriptor afd, ParcelFileDescriptor pfd, String name, String mime, long bytes) {
    InputStream stream() throws IOException { return afd != null ? afd.createInputStream() : new FileInputStream(pfd.getFileDescriptor()); }
    void close() {
      if (afd != null) try { afd.close(); } catch (IOException ignored) {}
      if (pfd != null) try { pfd.close(); } catch (IOException ignored) {}
    }
  }
}
