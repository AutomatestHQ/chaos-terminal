package io.shafthq.chaosterm.android;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import io.shafthq.chaosterm.core.SensitiveTokenRedactor;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Persistent zero-PII rolling diagnostic & retrospective store ({@code chaosterm_diagnostics_v1.jsonl})
 * with {@link ApplicationExitInfo} history, latest {@code SERVER_HEALTH} telemetry snapshot, and
 * targeted {@code CACHE_RESTORE_IN_PROGRESS} poison-pill quarantine ({@code RETRO-CARBON-14}).
 *
 * <p>Never wipes {@code getCacheDir()}, {@code getCodeCacheDir()}, or {@code session_cache_v3.json}
 * on general runtime exceptions; quarantines {@code session_cache_v3.json} exclusively when an
 * uncaught crash occurs while cache deserialization/restoration is actively armed.
 */
public final class DiagnosticRetrospectiveStore {

    public static final String DIAGNOSTICS_FILENAME = "chaosterm_diagnostics_v1.jsonl";
    public static final String CACHE_RESTORE_MARKER_FILENAME = "chaosterm_cache_restore_armed.marker";
    public static final int MAX_ROLLING_ENTRIES = 200;
    private static final int MAX_MESSAGE_CHARS = 512;
    private static final int MAX_STACK_FRAMES = 8;
    private static final long MAX_DIAGNOSTICS_FILE_BYTES = 512L * 1024L;

    private static final int MAX_TOMBSTONE_HEADER_LINES = 16;
    private static final int MAX_TOMBSTONE_HEADER_CHARS = 1536;

    public record DiagnosticEntry(
            long timestampMs,
            String category,
            String summary,
            String detail) {}

    private static final AtomicBoolean CRASH_HANDLER_INSTALLED = new AtomicBoolean(false);
    private static volatile DiagnosticRetrospectiveStore singleton;
    private static volatile WsEnvelope.ServerHealthSnapshot latestServerHealth;
    private static volatile long latestServerHealthReceivedAtMs = 0L;

    private final File storageDir;
    private final File logFile;
    private final File restoreMarkerFile;
    private final Object lock = new Object();
    private final Object ioLock = new Object();
    private final Object persistNotifyLock = new Object();
    private final ExecutorService persistExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-diag-io");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicBoolean persistDrainScheduled = new AtomicBoolean(false);
    private boolean persistDirty = false;
    private boolean clearPending = false;
    private long pendingPersistGen = 0L;
    private long completedPersistGen = 0L;
    private Deque<DiagnosticEntry> memoryRing = null;

    public DiagnosticRetrospectiveStore(File storageDir) {
        this.storageDir = storageDir;
        this.logFile =
                (storageDir != null) ? new File(storageDir, DIAGNOSTICS_FILENAME) : null;
        this.restoreMarkerFile =
                (storageDir != null) ? new File(storageDir, CACHE_RESTORE_MARKER_FILENAME) : null;
    }

    public static DiagnosticRetrospectiveStore getInstance(Context context) {
        if (context == null) {
            return new DiagnosticRetrospectiveStore(null);
        }
        DiagnosticRetrospectiveStore cur = singleton;
        if (cur != null) {
            return cur;
        }
        synchronized (DiagnosticRetrospectiveStore.class) {
            if (singleton == null) {
                Context app = context.getApplicationContext();
                File dir = (app != null) ? app.getFilesDir() : context.getFilesDir();
                singleton = new DiagnosticRetrospectiveStore(dir);
            }
            return singleton;
        }
    }

    public static void recordEvent(Context context, String category, String summary) {
        recordEvent(context, category, summary, "");
    }

    public static void recordEvent(
            Context context, String category, String summary, String detail) {
        if (context == null) {
            return;
        }
        try {
            getInstance(context).appendEntry(System.currentTimeMillis(), category, summary, detail);
        } catch (Throwable ignored) {
        }
    }

    public static void updateLatestServerHealth(
            long timestampMs, WsEnvelope.ServerHealthSnapshot snapshot) {
        if (snapshot != null) {
            latestServerHealth = snapshot;
            latestServerHealthReceivedAtMs =
                    timestampMs > 0L ? timestampMs : System.currentTimeMillis();
        }
    }

    public static WsEnvelope.ServerHealthSnapshot latestServerHealth() {
        return latestServerHealth;
    }

    public static long latestServerHealthReceivedAtMs() {
        return latestServerHealthReceivedAtMs;
    }

    /**
     * Installs the process-wide non-destructive crash telemetry handler once.
     * Quarantines {@code session_cache_v3.json} strictly when {@link #isCacheRestoreArmed()} is true.
     */
    public static void installNonDestructiveCrashHandlerOnce(
            Context context, Supplier<TerminalSessionDiskCache> diskCacheSupplier) {
        if (context == null) {
            return;
        }
        final Context appContext = context.getApplicationContext();
        if (CRASH_HANDLER_INSTALLED.compareAndSet(false, true)) {
            final Thread.UncaughtExceptionHandler previousHandler =
                    Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(
                    (thread, throwable) -> {
                        try {
                            DiagnosticRetrospectiveStore store = getInstance(appContext);
                            boolean restoreWasArmed = store.isCacheRestoreArmed();
                            store.recordThrowable(
                                    System.currentTimeMillis(),
                                    restoreWasArmed ? "cache_restore_crash" : "uncaught_crash",
                                    thread != null ? thread.getName() : "unknown",
                                    throwable);
                            if (restoreWasArmed) {
                                store.disarmCacheRestoreBreadcrumb();
                                TerminalSessionDiskCache cache =
                                        diskCacheSupplier != null ? diskCacheSupplier.get() : null;
                                quarantineSessionCacheOnly(appContext, cache);
                                store.appendEntry(
                                        System.currentTimeMillis(),
                                        "cache_quarantine",
                                        "Quarantined session_cache_v3.json after crash during cache restore",
                                        "");
                            }
                            int purgedShaders = purgeTransientCodeCacheQuietly(appContext);
                            if (purgedShaders > 0) {
                                store.appendEntry(
                                        System.currentTimeMillis(),
                                        "code_cache_purge",
                                        "Purged " + purgedShaders + " transient code_cache entries after crash",
                                        "");
                            }
                            store.persistSynchronouslyForCrash(250L);
                        } catch (Throwable ignored) {
                            // Never throw from UncaughtExceptionHandler.
                        } finally {
                            if (previousHandler != null) {
                                previousHandler.uncaughtException(thread, throwable);
                            }
                        }
                    });
        }
    }

    /**
     * Checks at startup whether a prior native/process crash occurred mid-cache-restore; if so,
     * quarantines {@code session_cache_v3.json} once and disarms the marker.
     */
    public boolean consumeInterruptedCacheRestoreOnStartup(
            Context context, TerminalSessionDiskCache cache) {
        if (!isCacheRestoreArmed()) {
            return false;
        }
        disarmCacheRestoreBreadcrumb();
        quarantineSessionCacheOnly(context, cache);
        appendEntry(
                System.currentTimeMillis(),
                "cache_quarantine",
                "Recovered from interrupted cache restore; quarantined session_cache_v3.json",
                "");
        return true;
    }

    static int purgeTransientCodeCacheQuietly(Context context) {
        if (context == null) {
            return 0;
        }
        try {
            File codeCache = context.getCodeCacheDir();
            return purgeDirectoryContentsOnly(codeCache);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static int purgeDirectoryContentsOnly(File dir) {
        if (dir == null || !dir.isDirectory()) {
            return 0;
        }
        File[] children = dir.listFiles();
        if (children == null) {
            return 0;
        }
        int deleted = 0;
        for (File child : children) {
            deleted += deleteRecursivelyBounded(child, 4);
        }
        return deleted;
    }

    private static int deleteRecursivelyBounded(File target, int remainingDepth) {
        if (target == null || remainingDepth < 0 || !target.exists()) {
            return 0;
        }
        int count = 0;
        try {
            if (Files.isSymbolicLink(target.toPath())) {
                return target.delete() ? 1 : 0;
            }
        } catch (Throwable ignored) {
        }
        if (target.isDirectory()) {
            File[] kids = target.listFiles();
            if (kids != null && remainingDepth > 0) {
                for (File k : kids) {
                    count += deleteRecursivelyBounded(k, remainingDepth - 1);
                }
            }
        }
        if (target.delete()) {
            count++;
        }
        return count;
    }

    /**
     * Ensures crash telemetry survives process termination even if {@code chaosterm-diag-io} is
     * delayed: waits briefly for the background drain, then writes the ring snapshot directly if
     * still dirty.
     */
    public boolean persistSynchronouslyForCrash(long asyncWaitMs) {
        if (awaitPendingPersist(asyncWaitMs)) {
            return true;
        }
        final List<DiagnosticEntry> snapshot;
        final long gen;
        synchronized (lock) {
            if (memoryRing == null || completedPersistGen >= pendingPersistGen) {
                return completedPersistGen >= pendingPersistGen;
            }
            snapshot = new ArrayList<>(memoryRing);
            gen = pendingPersistGen;
            persistDirty = false;
        }
        if (!writeSnapshotToFile(snapshot, ".crash.tmp")) {
            return false;
        }
        synchronized (lock) {
            if (gen > completedPersistGen) {
                completedPersistGen = gen;
            }
        }
        synchronized (persistNotifyLock) {
            persistNotifyLock.notifyAll();
        }
        return true;
    }

    private static void quarantineSessionCacheOnly(
            Context context, TerminalSessionDiskCache cache) {
        try {
            if (cache != null) {
                cache.clearNow();
            }
        } catch (Throwable ignored) {
        }
        if (context == null) {
            return;
        }
        try {
            File filesDir = context.getFilesDir();
            if (filesDir != null) {
                File f = new File(filesDir, "session_cache_v3.json");
                if (f.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
                File tmp = new File(filesDir, "session_cache_v3.json.tmp");
                if (tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public void armCacheRestoreBreadcrumb() {
        if (restoreMarkerFile == null) {
            return;
        }
        synchronized (lock) {
            try {
                File parent = restoreMarkerFile.getParentFile();
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    return;
                }
                try (FileOutputStream fos = new FileOutputStream(restoreMarkerFile, false)) {
                    fos.write(
                            Long.toString(System.currentTimeMillis())
                                    .getBytes(StandardCharsets.US_ASCII));
                    fos.flush();
                    try {
                        fos.getFD().sync();
                    } catch (IOException ignored) {
                    }
                }
            } catch (IOException ignored) {
            }
        }
    }

    public void disarmCacheRestoreBreadcrumb() {
        if (restoreMarkerFile == null) {
            return;
        }
        synchronized (lock) {
            try {
                if (restoreMarkerFile.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    restoreMarkerFile.delete();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public boolean isCacheRestoreArmed() {
        synchronized (lock) {
            return restoreMarkerFile != null && restoreMarkerFile.isFile();
        }
    }

    public void recordThrowable(
            long timestampMs, String category, String threadName, Throwable throwable) {
        if (throwable == null) {
            return;
        }
        String summary =
                throwable.getClass().getSimpleName()
                        + " on thread "
                        + sanitizeZeroPii(threadName)
                        + ": "
                        + sanitizeZeroPii(throwable.getMessage());
        String detail = formatSanitizedStackSummary(throwable);
        appendEntry(timestampMs, category, summary, detail);
    }

    public void appendEntry(long timestampMs, String category, String summary, String detail) {
        long safeTs = timestampMs > 0L ? timestampMs : System.currentTimeMillis();
        String safeCat = clampLen(sanitizeCategory(category), 48);
        String safeSum = clampLen(sanitizeZeroPii(summary), MAX_MESSAGE_CHARS);
        String safeDet = clampLen(sanitizeZeroPii(detail), MAX_MESSAGE_CHARS * 2);
        DiagnosticEntry entry = new DiagnosticEntry(safeTs, safeCat, safeSum, safeDet);

        synchronized (lock) {
            ensureLoadedLocked();
            while (memoryRing.size() >= MAX_ROLLING_ENTRIES) {
                memoryRing.pollFirst();
            }
            memoryRing.addLast(entry);
            pendingPersistGen++;
            persistDirty = true;
            clearPending = false;
        }
        schedulePersistDrain();
    }

    public List<DiagnosticEntry> snapshotEntries() {
        synchronized (lock) {
            ensureLoadedLocked();
            return Collections.unmodifiableList(new ArrayList<>(memoryRing));
        }
    }

    public void clearAll() {
        synchronized (lock) {
            memoryRing = new ArrayDeque<>();
            pendingPersistGen++;
            persistDirty = false;
            clearPending = true;
        }
        schedulePersistDrain();
    }

    /**
     * Waits up to {@code maxWaitMs} for queued async diagnostic writes/clears to finish flushing.
     */
    public boolean awaitPendingPersist(long maxWaitMs) {
        final long targetGen;
        synchronized (lock) {
            targetGen = pendingPersistGen;
            if (completedPersistGen >= targetGen) {
                return true;
            }
        }
        long deadlineNanos = System.nanoTime() + Math.max(0L, maxWaitMs) * 1_000_000L;
        synchronized (persistNotifyLock) {
            while (true) {
                synchronized (lock) {
                    if (completedPersistGen >= targetGen) {
                        return true;
                    }
                }
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    return false;
                }
                try {
                    persistNotifyLock.wait(
                            remainingNanos / 1_000_000L, (int) (remainingNanos % 1_000_000L));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
    }

    private void schedulePersistDrain() {
        if (logFile == null && storageDir == null) {
            synchronized (lock) {
                completedPersistGen = pendingPersistGen;
                persistDirty = false;
                clearPending = false;
            }
            return;
        }
        if (!persistDrainScheduled.compareAndSet(false, true)) {
            return;
        }
        persistExecutor.execute(this::drainPendingPersist);
    }

    private void drainPendingPersist() {
        boolean exitedCleanly = false;
        try {
            while (true) {
                final long gen;
                final boolean doClear;
                final List<DiagnosticEntry> snapshot;
                synchronized (lock) {
                    if (!persistDirty && !clearPending) {
                        persistDrainScheduled.set(false);
                        // Re-check after clearing flag to avoid lost wakeup.
                        if (!persistDirty && !clearPending) {
                            exitedCleanly = true;
                            break;
                        }
                        if (!persistDrainScheduled.compareAndSet(false, true)) {
                            exitedCleanly = true;
                            break;
                        }
                    }
                    gen = pendingPersistGen;
                    doClear = clearPending;
                    if (doClear) {
                        clearPending = false;
                        snapshot = null;
                    } else {
                        persistDirty = false;
                        snapshot = memoryRing != null ? new ArrayList<>(memoryRing) : null;
                    }
                }
                synchronized (ioLock) {
                    if (doClear) {
                        deletePersistedFilesOnIoThread();
                    } else if (snapshot != null) {
                        writeSnapshotOnIoThread(snapshot);
                    }
                    synchronized (lock) {
                        if (gen > completedPersistGen) {
                            completedPersistGen = gen;
                        }
                    }
                }
                synchronized (persistNotifyLock) {
                    persistNotifyLock.notifyAll();
                }
            }
        } finally {
            if (!exitedCleanly) {
                persistDrainScheduled.set(false);
                synchronized (lock) {
                    if (persistDirty || clearPending) {
                        schedulePersistDrain();
                    }
                }
            }
            synchronized (persistNotifyLock) {
                persistNotifyLock.notifyAll();
            }
        }
    }

    public static String sanitizeZeroPii(String raw) {
        return SensitiveTokenRedactor.redact(raw);
    }

    private static String sanitizeCategory(String category) {
        if (category == null || category.trim().isEmpty()) {
            return "event";
        }
        String norm = category.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(norm.length());
        for (int i = 0; i < norm.length(); i++) {
            char c = norm.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "event" : sb.toString();
    }

    private static String clampLen(String text, int maxChars) {
        if (text == null) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, Math.max(1, maxChars - 1)) + "…";
    }

    private static String formatSanitizedStackSummary(Throwable throwable) {
        StringBuilder sb = new StringBuilder(512);
        Throwable cur = throwable;
        int depth = 0;
        while (cur != null && depth < 3) {
            if (depth > 0) {
                sb.append(" | Caused by: ").append(cur.getClass().getSimpleName());
                String msg = sanitizeZeroPii(cur.getMessage());
                if (!msg.isEmpty()) {
                    sb.append(": ").append(clampLen(msg, 120));
                }
            }
            StackTraceElement[] frames = cur.getStackTrace();
            if (frames != null) {
                int limit = Math.min(MAX_STACK_FRAMES, frames.length);
                for (int i = 0; i < limit; i++) {
                    StackTraceElement f = frames[i];
                    if (f != null) {
                        sb.append(i == 0 && depth == 0 ? "at " : " <- ")
                                .append(f.getClassName())
                                .append('.')
                                .append(f.getMethodName())
                                .append(':')
                                .append(f.getLineNumber());
                    }
                }
            }
            cur = cur.getCause();
            depth++;
        }
        return sanitizeZeroPii(sb.toString());
    }

    static final String FALLBACK_APP_VERSION_NAME = "4.3.5";

    static String resolveAppVersionName(Context context) {
        if (context != null) {
            try {
                android.content.pm.PackageManager pm = context.getPackageManager();
                String pkg = context.getPackageName();
                if (pm != null && pkg != null && !pkg.isEmpty()) {
                    android.content.pm.PackageInfo pi = getPackageInfoCompat(pm, pkg);
                    if (pi != null && pi.versionName != null && !pi.versionName.trim().isEmpty()) {
                        return sanitizeZeroPii(pi.versionName.trim());
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return FALLBACK_APP_VERSION_NAME;
    }

    private static android.content.pm.PackageInfo readPackageInfo(Context context) {
        if (context == null) {
            return null;
        }
        try {
            android.content.pm.PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            if (pm != null && pkg != null && !pkg.isEmpty()) {
                return getPackageInfoCompat(pm, pkg);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static long resolveAppVersionCode(Context context) {
        android.content.pm.PackageInfo pi = readPackageInfo(context);
        return pi != null ? pi.getLongVersionCode() : 0L;
    }

    static String formatAppVersionLabel(String versionName, long versionCode) {
        String base =
                (versionName != null && !versionName.trim().isEmpty())
                        ? sanitizeZeroPii(versionName.trim())
                        : FALLBACK_APP_VERSION_NAME;
        return versionCode > 0L ? (base + " (" + versionCode + ")") : base;
    }

    static String resolveAppVersionFooter(Context context) {
        android.content.pm.PackageInfo pi = readPackageInfo(context);
        String name =
                (pi != null && pi.versionName != null && !pi.versionName.trim().isEmpty())
                        ? pi.versionName
                        : FALLBACK_APP_VERSION_NAME;
        long code = pi != null ? pi.getLongVersionCode() : 0L;
        return "ChaosTerminal " + formatAppVersionLabel(name, code);
    }

    static String formatMatchedVersionFooter(
            String clientVersionName, long clientVersionCode, String daemonVersion) {
        return formatMatchedVersionFooter(clientVersionName, clientVersionCode, daemonVersion, false);
    }

    static String formatMatchedVersionFooter(
            String clientVersionName,
            long clientVersionCode,
            String daemonVersion,
            boolean daemonConnected) {
        String clientLabel = formatAppVersionLabel(clientVersionName, clientVersionCode);
        String rawDaemon = daemonVersion == null ? "" : sanitizeZeroPii(daemonVersion.trim());
        if (rawDaemon.isEmpty()) {
            return "Client "
                    + clientLabel
                    + (daemonConnected ? " \u00B7 Daemon connected" : " \u00B7 Daemon offline");
        }
        String normalizedDaemon =
                (rawDaemon.startsWith("v") || rawDaemon.startsWith("V"))
                        ? rawDaemon
                        : ("v" + rawDaemon);
        return "Client " + clientLabel + " \u00B7 Daemon " + normalizedDaemon;
    }

    static String resolveMatchedVersionFooter(
            Context context, WsEnvelope.ServerHealthSnapshot health) {
        return resolveMatchedVersionFooter(context, health, false);
    }

    static String resolveMatchedVersionFooter(
            Context context, WsEnvelope.ServerHealthSnapshot health, boolean daemonConnected) {
        android.content.pm.PackageInfo pi = readPackageInfo(context);
        String name =
                (pi != null && pi.versionName != null && !pi.versionName.trim().isEmpty())
                        ? pi.versionName
                        : FALLBACK_APP_VERSION_NAME;
        long code = pi != null ? pi.getLongVersionCode() : 0L;
        String daemonVer = health != null ? health.daemonVersion() : "";
        return formatMatchedVersionFooter(name, code, daemonVer, daemonConnected);
    }

    @SuppressWarnings("deprecation")
    private static android.content.pm.PackageInfo getPackageInfoCompat(
            android.content.pm.PackageManager pm, String packageName)
            throws android.content.pm.PackageManager.NameNotFoundException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.getPackageInfo(
                    packageName, android.content.pm.PackageManager.PackageInfoFlags.of(0L));
        }
        return pm.getPackageInfo(packageName, 0);
    }

    public String buildRedactedDiagnosticReport(
            Context context, String transportSummary, long pingRttMs) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("=== ChaosTerminal Diagnostics & Retrospectives ===\n");
        sb.append("Version: ")
                .append(resolveAppVersionName(context))
                .append(" · Android API ")
                .append(Build.VERSION.SDK_INT)
                .append('\n');
        sb.append("Transport: ")
                .append(
                        transportSummary != null && !transportSummary.isEmpty()
                                ? sanitizeZeroPii(transportSummary)
                                : "Disconnected");
        if (pingRttMs >= 0L) {
            sb.append(" · RTT ").append(pingRttMs).append(" ms");
        }
        sb.append("\n\n");

        WsEnvelope.ServerHealthSnapshot health = latestServerHealth;
        sb.append("--- Workstation Daemon Health ---\n");
        if (health != null) {
            sb.append("Daemon: ")
                    .append(sanitizeZeroPii(health.daemonVersion()))
                    .append(" · Mode: ")
                    .append(sanitizeZeroPii(health.transportMode()))
                    .append(" · Uptime: ")
                    .append(health.uptimeMs() / 1000L)
                    .append("s\n");
            sb.append("Clients: ")
                    .append(health.activeClientCount())
                    .append(" · Sessions: ")
                    .append(health.activeSessionsCount())
                    .append(" active / ")
                    .append(health.retainedExitedSessionsCount())
                    .append(" retained\n");
            sb.append("JVM Heap: ")
                    .append(health.jvmHeapUsedBytes() / (1024L * 1024L))
                    .append(" / ")
                    .append(health.jvmHeapMaxBytes() / (1024L * 1024L))
                    .append(" MiB · Dropped: ")
                    .append(health.droppedOutputBytes())
                    .append(" B · Evicted chunks: ")
                    .append(health.evictedChunkCount())
                    .append('\n');
            sb.append("Tunnel alive: ")
                    .append(health.cloudflaredAlive())
                    .append(" · Beacon: ")
                    .append(sanitizeZeroPii(health.lastBeaconStatus()))
                    .append(" · JWKS age: ")
                    .append(health.oidcJwksCacheAgeSec())
                    .append("s\n");
            if (health.sudoSupported() != null
                    || (health.hostOsFamily() != null && !health.hostOsFamily().trim().isEmpty())) {
                String osLabel =
                        (health.hostOsFamily() != null && !health.hostOsFamily().trim().isEmpty())
                                ? sanitizeZeroPii(health.hostOsFamily().trim())
                                : "unknown";
                boolean supported = Boolean.TRUE.equals(health.sudoSupported());
                boolean allowed = supported && Boolean.TRUE.equals(health.allowSudo());
                sb.append("Host OS: ")
                        .append(osLabel)
                        .append(" · Sudo: ")
                        .append(allowed ? "enabled" : "disabled")
                        .append(" (")
                        .append(supported ? "supported" : "unsupported");
                if (allowed && Boolean.TRUE.equals(health.daemonRestartNeededForSudo())) {
                    sb.append(" · unit-restart-needed");
                }
                sb.append(")\n");
            }
            List<String> srvEvents = health.recentEvents();
            if (srvEvents != null && !srvEvents.isEmpty()) {
                int maxSrv = Math.min(10, srvEvents.size());
                for (int i = 0; i < maxSrv; i++) {
                    sb.append("  • ").append(sanitizeZeroPii(srvEvents.get(i))).append('\n');
                }
            }
        } else {
            sb.append("(No live SERVER_HEALTH snapshot received yet)\n");
        }
        sb.append('\n');

        if (context != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30ExitInfoHelper.appendHistoricalExits(context, sb);
        }

        List<DiagnosticEntry> entries = snapshotEntries();
        appendRecentUncaughtCrashesSection(entries, sb);
        sb.append("--- On-Device Rolling Events (")
                .append(entries.size())
                .append(" / ")
                .append(MAX_ROLLING_ENTRIES)
                .append(") ---\n");
        if (entries.isEmpty()) {
            sb.append("(No diagnostic events recorded)\n");
        } else {
            for (int i = entries.size() - 1; i >= 0; i--) {
                DiagnosticEntry e = entries.get(i);
                sb.append('[')
                        .append(e.timestampMs())
                        .append("] ")
                        .append(e.category())
                        .append(": ")
                        .append(e.summary());
                if (e.detail() != null && !e.detail().isEmpty()) {
                    sb.append("\n    ").append(e.detail());
                }
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    static String decodeExitReasonSymbolicName(int reason) {
        switch (reason) {
            case 0:
                return "REASON_UNKNOWN";
            case 1:
                return "REASON_EXIT_SELF";
            case 2:
                return "REASON_SIGNALED";
            case 3:
                return "REASON_LOW_MEMORY";
            case 4:
                return "REASON_CRASH";
            case 5:
                return "REASON_CRASH_NATIVE";
            case 6:
                return "REASON_ANR";
            case 7:
                return "REASON_INITIALIZATION_FAILURE";
            case 8:
                return "REASON_PERMISSION_CHANGE";
            case 9:
                return "REASON_EXCESSIVE_RESOURCE_USAGE";
            case 10:
                return "REASON_USER_REQUESTED";
            case 11:
                return "REASON_USER_STOPPED";
            case 12:
                return "REASON_DEPENDENCY_DIED";
            case 13:
                return "REASON_OTHER";
            case 14:
                return "REASON_FREEZER";
            case 15:
                return "REASON_PACKAGE_STATE_CHANGE";
            case 16:
                return "REASON_PACKAGE_UPDATED";
            default:
                return "REASON_" + reason;
        }
    }

    static List<String> extractSanitizedTombstoneHeaderLines(
            InputStream traceStream, int maxLines, int maxTotalChars) {
        if (traceStream == null || maxLines <= 0 || maxTotalChars <= 0) {
            return Collections.emptyList();
        }
        byte[] capBuf = new byte[Math.min(16_384, maxTotalChars * 4)];
        ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.min(4_096, capBuf.length));
        try (InputStream in = traceStream) {
            int remaining = capBuf.length;
            while (remaining > 0) {
                int n = in.read(capBuf, 0, Math.min(1024, remaining));
                if (n < 0) {
                    break;
                }
                if (n > 0) {
                    bos.write(capBuf, 0, n);
                    remaining -= n;
                }
            }
        } catch (Throwable ignored) {
            // Best-effort bounded tombstone prefix read
        }
        byte[] rawBytes = bos.toByteArray();
        if (rawBytes.length == 0) {
            return Collections.emptyList();
        }
        // Skip binary proto tombstone magic if non-text control bytes dominate header
        int printable = 0;
        int sampleLen = Math.min(rawBytes.length, 128);
        for (int i = 0; i < sampleLen; i++) {
            int b = rawBytes[i] & 0xFF;
            if ((b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t') {
                printable++;
            }
        }
        if (sampleLen > 0 && printable * 4 < sampleLen * 3) {
            return Collections.singletonList(
                    "<binary-proto-tombstone bytes=" + rawBytes.length + ">");
        }
        String decoded = new String(rawBytes, StandardCharsets.UTF_8);
        String[] rawLines = decoded.split("\n");
        List<String> out = new ArrayList<>(Math.min(maxLines, rawLines.length));
        int usedChars = 0;
        for (int i = 0; i < rawLines.length && out.size() < maxLines; i++) {
            String sanitized = sanitizeZeroPii(rawLines[i]);
            if (sanitized.isEmpty()) {
                continue;
            }
            int budgetLeft = maxTotalChars - usedChars;
            if (budgetLeft <= 0) {
                break;
            }
            String clamped = clampLen(sanitized, Math.min(180, budgetLeft));
            out.add(clamped);
            usedChars += clamped.length();
        }
        return Collections.unmodifiableList(out);
    }

    static final int MAX_HISTORICAL_EXIT_FETCH = 16;
    static final int MAX_DISPLAYED_EXITS = 8;

    public record HistoricalExitRecord(
            long timestampMs,
            int reasonCode,
            int status,
            int importance,
            int pid,
            long pssKb,
            long rssKb,
            String description,
            String processStateSummary,
            List<String> traceLines) {}

    static boolean isActionableExitReason(int reasonCode, int status) {
        return reasonCode == 4 // REASON_CRASH
                || reasonCode == 5 // REASON_CRASH_NATIVE
                || reasonCode == 6 // REASON_ANR
                || reasonCode == 3 // REASON_LOW_MEMORY
                || reasonCode == 7 // REASON_INITIALIZATION_FAILURE
                || reasonCode == 9 // REASON_EXCESSIVE_RESOURCE_USAGE
                || reasonCode == 14 // REASON_FREEZER
                || (reasonCode == 2 && status == 9); // REASON_SIGNALED (SIGKILL)
    }

    static String decodeProcessStateSummaryBytes(byte[] rawSummary) {
        if (rawSummary == null || rawSummary.length == 0) {
            return "";
        }
        int len = Math.min(rawSummary.length, 128);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            int b = rawSummary[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                sb.append((char) b);
            }
        }
        return clampLen(sanitizeZeroPii(sb.toString().trim()), 128);
    }

    static List<HistoricalExitRecord> selectPrioritizedExitRecords(
            List<HistoricalExitRecord> fetched, int maxDisplay) {
        if (fetched == null || fetched.isEmpty() || maxDisplay <= 0) {
            return Collections.emptyList();
        }
        int limit = Math.min(maxDisplay, fetched.size());
        List<HistoricalExitRecord> selected = new ArrayList<>(limit);
        boolean[] included = new boolean[fetched.size()];
        // Keep the top 4 most-recent exits in chronological order, then reserve remaining slots
        // for any older actionable CRASH/ANR/FREEZER exits that would otherwise be evicted by
        // repeated user force-stops.
        int recentBase = Math.min(4, limit);
        for (int i = 0; i < recentBase; i++) {
            selected.add(fetched.get(i));
            included[i] = true;
        }
        for (int i = recentBase; i < fetched.size() && selected.size() < limit; i++) {
            HistoricalExitRecord rec = fetched.get(i);
            if (isActionableExitReason(rec.reasonCode(), rec.status())) {
                selected.add(rec);
                included[i] = true;
            }
        }
        for (int i = recentBase; i < fetched.size() && selected.size() < limit; i++) {
            if (!included[i]) {
                selected.add(fetched.get(i));
                included[i] = true;
            }
        }
        return Collections.unmodifiableList(selected);
    }

    static void formatHistoricalExitsSection(
            List<HistoricalExitRecord> fetched, int totalFetchedCount, StringBuilder sb) {
        List<HistoricalExitRecord> chosen =
                selectPrioritizedExitRecords(fetched, MAX_DISPLAYED_EXITS);
        sb.append("--- OS Process Exits (").append(chosen.size());
        if (totalFetchedCount > chosen.size()) {
            sb.append(" of ").append(totalFetchedCount);
        }
        sb.append(") ---\n");
        for (int i = 0; i < chosen.size(); i++) {
            HistoricalExitRecord info = chosen.get(i);
            int reasonCode = info.reasonCode();
            sb.append('#')
                    .append(i + 1)
                    .append(" ts=")
                    .append(info.timestampMs())
                    .append(" reason=")
                    .append(decodeExitReasonSymbolicName(reasonCode))
                    .append('(')
                    .append(reasonCode)
                    .append(") status=")
                    .append(info.status())
                    .append(" importance=")
                    .append(info.importance());
            if (info.pid() > 0) {
                sb.append(" pid=").append(info.pid());
            }
            if (info.pssKb() > 0L || info.rssKb() > 0L) {
                sb.append(" pssKb=").append(info.pssKb()).append(" rssKb=").append(info.rssKb());
            }
            if (info.processStateSummary() != null && !info.processStateSummary().isEmpty()) {
                sb.append(" state=").append(info.processStateSummary());
            }
            sb.append(" desc=").append(sanitizeZeroPii(info.description())).append('\n');
            if (info.traceLines() != null) {
                for (int t = 0; t < info.traceLines().size(); t++) {
                    sb.append("    trace: ").append(info.traceLines().get(t)).append('\n');
                }
            }
        }
        sb.append('\n');
    }

    private static void appendRecentUncaughtCrashesSection(
            List<DiagnosticEntry> entries, StringBuilder sb) {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        List<DiagnosticEntry> crashes = new ArrayList<>();
        for (int i = entries.size() - 1; i >= 0 && crashes.size() < 5; i--) {
            DiagnosticEntry e = entries.get(i);
            if ("uncaught_crash".equals(e.category())
                    || "cache_restore_crash".equals(e.category())) {
                crashes.add(e);
            }
        }
        if (crashes.isEmpty()) {
            return;
        }
        sb.append("--- Recent Uncaught Crashes (").append(crashes.size()).append(") ---\n");
        for (int i = 0; i < crashes.size(); i++) {
            DiagnosticEntry c = crashes.get(i);
            sb.append('[')
                    .append(c.timestampMs())
                    .append("] ")
                    .append(c.category())
                    .append(": ")
                    .append(c.summary())
                    .append('\n');
            if (c.detail() != null && !c.detail().isEmpty()) {
                sb.append("    ").append(c.detail()).append('\n');
            }
        }
        sb.append('\n');
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.R)
    private static final class Api30ExitInfoHelper {
        static void appendHistoricalExits(Context context, StringBuilder sb) {
            try {
                ActivityManager am =
                        (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
                if (am == null) {
                    return;
                }
                List<ApplicationExitInfo> exits =
                        am.getHistoricalProcessExitReasons(
                                context.getPackageName(), 0, MAX_HISTORICAL_EXIT_FETCH);
                List<HistoricalExitRecord> records = new ArrayList<>(exits.size());
                for (int i = 0; i < exits.size(); i++) {
                    ApplicationExitInfo info = exits.get(i);
                    int reasonCode = info.getReason();
                    List<String> traceHeader = Collections.emptyList();
                    if (isActionableExitReason(reasonCode, info.getStatus())) {
                        try {
                            traceHeader =
                                    extractSanitizedTombstoneHeaderLines(
                                            info.getTraceInputStream(),
                                            MAX_TOMBSTONE_HEADER_LINES,
                                            MAX_TOMBSTONE_HEADER_CHARS);
                        } catch (Throwable ignoredTrace) {
                        }
                    }
                    String stateSummary = "";
                    try {
                        stateSummary = decodeProcessStateSummaryBytes(info.getProcessStateSummary());
                    } catch (Throwable ignoredSummary) {
                    }
                    records.add(
                            new HistoricalExitRecord(
                                    info.getTimestamp(),
                                    reasonCode,
                                    info.getStatus(),
                                    info.getImportance(),
                                    info.getPid(),
                                    info.getPss(),
                                    info.getRss(),
                                    info.getDescription(),
                                    stateSummary,
                                    traceHeader));
                }
                formatHistoricalExitsSection(records, exits.size(), sb);
            } catch (Throwable ignored) {
            }
        }
    }

    private void ensureLoadedLocked() {
        if (memoryRing != null) {
            return;
        }
        memoryRing = new ArrayDeque<>();
        if (logFile == null || !logFile.isFile()) {
            return;
        }
        long len = logFile.length();
        if (len <= 0L || len > MAX_DIAGNOSTICS_FILE_BYTES) {
            return;
        }
        try {
            List<String> lines = Files.readAllLines(logFile.toPath(), StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line == null || line.trim().isEmpty()) {
                    continue;
                }
                try {
                    Map<String, Object> obj = StrictJson.parseObject(line, 8192, 8);
                    long ts = StrictJson.optLongOrDefault(obj, "ts", 0L);
                    String cat = StrictJson.optString(obj, "cat");
                    String sum = StrictJson.optString(obj, "sum");
                    String det = StrictJson.optString(obj, "det");
                    while (memoryRing.size() >= MAX_ROLLING_ENTRIES) {
                        memoryRing.pollFirst();
                    }
                    memoryRing.addLast(
                            new DiagnosticEntry(
                                    ts,
                                    sanitizeCategory(cat),
                                    sanitizeZeroPii(sum),
                                    sanitizeZeroPii(det)));
                } catch (RuntimeException ignoredMalformedLine) {
                    // Fault-isolated JSONL loading: skip single truncated/corrupt line only.
                }
            }
        } catch (IOException ignored) {
        }
    }

    private void deletePersistedFilesOnIoThread() {
        if (logFile != null && logFile.exists()) {
            //noinspection ResultOfMethodCallIgnored
            logFile.delete();
        }
        if (storageDir != null) {
            File tmp = new File(storageDir, DIAGNOSTICS_FILENAME + ".tmp");
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private boolean writeSnapshotOnIoThread(List<DiagnosticEntry> entries) {
        return writeSnapshotToFile(entries, ".tmp");
    }

    private boolean writeSnapshotToFile(List<DiagnosticEntry> entries, String tmpSuffix) {
        if (logFile == null || entries == null) {
            return false;
        }
        File parent = logFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return false;
        }
        StringBuilder sb = new StringBuilder(entries.size() * 128);
        for (DiagnosticEntry e : entries) {
            sb.append("{\"ts\":").append(e.timestampMs()).append(",\"cat\":");
            StrictJson.appendEscapedString(sb, e.category());
            sb.append(",\"sum\":");
            StrictJson.appendEscapedString(sb, e.summary());
            if (e.detail() != null && !e.detail().isEmpty()) {
                sb.append(",\"det\":");
                StrictJson.appendEscapedString(sb, e.detail());
            }
            sb.append("}\n");
        }
        byte[] utf8 = sb.toString().getBytes(StandardCharsets.UTF_8);
        File tmpFile = new File(parent, logFile.getName() + tmpSuffix);
        try {
            try (FileOutputStream fos = new FileOutputStream(tmpFile, false)) {
                fos.write(utf8);
                fos.flush();
                try {
                    fos.getFD().sync();
                } catch (IOException ignored) {
                }
            }
            try {
                Files.move(
                        tmpFile.toPath(),
                        logFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicUnsupported) {
                Files.move(
                        tmpFile.toPath(),
                        logFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
            }
            return true;
        } catch (IOException ignored) {
            if (tmpFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmpFile.delete();
            }
            return false;
        }
    }
}
