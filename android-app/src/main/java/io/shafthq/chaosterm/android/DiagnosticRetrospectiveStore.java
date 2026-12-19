package io.shafthq.chaosterm.android;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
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
import java.util.regex.Pattern;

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

    private static final Pattern HOME_DIR_PATTERN =
            Pattern.compile("/" + "home/[^/\\s\"':]++");
    private static final Pattern USERS_DIR_PATTERN =
            Pattern.compile("/Users/[^/\\s\"':]++");
    private static final Pattern IPV4_PATTERN =
            Pattern.compile("(?<![0-9])(?:\\d{1,3}\\.){3}\\d{1,3}(?![0-9])");
    private static final Pattern ENDPOINT_URL_PATTERN =
            Pattern.compile("\\b(?:wss|https|ws|http)://[^\\s\"')\\]]++", Pattern.CASE_INSENSITIVE);
    private static final Pattern LONG_HEX_PATTERN =
            Pattern.compile("(?<![0-9a-fA-F])[0-9a-fA-F]{32,}+(?![0-9a-fA-F])");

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
                            store.awaitPendingPersist(250L);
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
        synchronized (ioLock) {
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
                    ioLock.wait(remainingNanos / 1_000_000L, (int) (remainingNanos % 1_000_000L));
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
                    ioLock.notifyAll();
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
            synchronized (ioLock) {
                ioLock.notifyAll();
            }
        }
    }

    private static boolean isBase64UrlChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_'
                || c == '-';
    }

    private static boolean isEmailLocalChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '.'
                || c == '_'
                || c == '%'
                || c == '+'
                || c == '-';
    }

    private static boolean isEmailDomainChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '.'
                || c == '-';
    }

    private static boolean isAsciiAlpha(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    /**
     * Strict O(N) linear-time JWT redactor (eliminates polynomial regex backtracking on adversarial
     * repeated 'eyJ-' or 'beyJ' inputs flagged by CodeQL java/polynomial-redos).
     */
    static String redactJwtsLinear(String input) {
        if (input == null || input.length() < 7 || input.indexOf("eyJ") < 0) {
            return input == null ? "" : input;
        }
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int i = 0;
        while (i < len) {
            int hit = input.indexOf("eyJ", i);
            if (hit < 0) {
                break;
            }
            if (hit > 0 && isBase64UrlChar(input.charAt(hit - 1))) {
                int skip = hit + 3;
                while (skip < len && isBase64UrlChar(input.charAt(skip))) {
                    skip++;
                }
                i = skip;
                continue;
            }
            int p1 = hit + 3;
            while (p1 < len && isBase64UrlChar(input.charAt(p1))) {
                p1++;
            }
            if (p1 <= hit + 3 || p1 >= len || input.charAt(p1) != '.') {
                i = p1;
                continue;
            }
            int p2 = p1 + 1;
            while (p2 < len && isBase64UrlChar(input.charAt(p2))) {
                p2++;
            }
            if (p2 <= p1 + 1 || p2 >= len || input.charAt(p2) != '.') {
                i = p1 + 1;
                continue;
            }
            int p3 = p2 + 1;
            while (p3 < len && isBase64UrlChar(input.charAt(p3))) {
                p3++;
            }
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(input, copiedUpTo, hit).append("<redacted-jwt>");
            copiedUpTo = p3;
            i = p3;
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    /**
     * Strict O(N) linear-time email redactor (eliminates polynomial regex backtracking on long
     * runs of '%' or '.' characters without '@' flagged by CodeQL java/polynomial-redos).
     */
    static String redactEmailsLinear(String input) {
        if (input == null || input.indexOf('@') < 0) {
            return input == null ? "" : input;
        }
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int searchFrom = 0;
        while (searchFrom < len) {
            int atIdx = input.indexOf('@', searchFrom);
            if (atIdx < 0) {
                break;
            }
            int localStart = atIdx;
            while (localStart > copiedUpTo && isEmailLocalChar(input.charAt(localStart - 1))) {
                localStart--;
            }
            int domEnd = atIdx + 1;
            while (domEnd < len && isEmailDomainChar(input.charAt(domEnd))) {
                domEnd++;
            }
            while (domEnd > atIdx + 1) {
                char tail = input.charAt(domEnd - 1);
                if (tail == '.' || tail == '-') {
                    domEnd--;
                } else {
                    break;
                }
            }
            boolean validEmail = false;
            if (localStart < atIdx && domEnd > atIdx + 3) {
                int lastDot = -1;
                for (int k = atIdx + 1; k < domEnd; k++) {
                    if (input.charAt(k) == '.') {
                        lastDot = k;
                    }
                }
                if (lastDot > atIdx + 1 && (domEnd - lastDot - 1) >= 2) {
                    boolean allAlphaTld = true;
                    for (int k = lastDot + 1; k < domEnd; k++) {
                        if (!isAsciiAlpha(input.charAt(k))) {
                            allAlphaTld = false;
                            break;
                        }
                    }
                    validEmail = allAlphaTld;
                }
            }
            if (validEmail) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(input, copiedUpTo, localStart).append("<redacted-email>");
                copiedUpTo = domEnd;
                searchFrom = domEnd;
            } else {
                searchFrom = atIdx + 1;
            }
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    public static String sanitizeZeroPii(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = raw.replace('\r', ' ').trim();
        s = redactJwtsLinear(s);
        s = redactEmailsLinear(s);
        s = ENDPOINT_URL_PATTERN.matcher(s).replaceAll("<redacted-url>");
        s = HOME_DIR_PATTERN.matcher(s).replaceAll("~");
        s = USERS_DIR_PATTERN.matcher(s).replaceAll("~");
        s = IPV4_PATTERN.matcher(s).replaceAll("<redacted-ip>");
        s = LONG_HEX_PATTERN.matcher(s).replaceAll("<redacted-hex>");
        return s;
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

    static final String FALLBACK_APP_VERSION_NAME = "4.3.1";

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
            return Collections.emptyList();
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
                        am.getHistoricalProcessExitReasons(context.getPackageName(), 0, 5);
                sb.append("--- OS Process Exits (").append(exits.size()).append(") ---\n");
                for (int i = 0; i < exits.size(); i++) {
                    ApplicationExitInfo info = exits.get(i);
                    int reasonCode = info.getReason();
                    sb.append('#')
                            .append(i + 1)
                            .append(" ts=")
                            .append(info.getTimestamp())
                            .append(" reason=")
                            .append(decodeExitReasonSymbolicName(reasonCode))
                            .append('(')
                            .append(reasonCode)
                            .append(") status=")
                            .append(info.getStatus())
                            .append(" importance=")
                            .append(info.getImportance())
                            .append(" desc=")
                            .append(sanitizeZeroPii(info.getDescription()))
                            .append('\n');
                    if (reasonCode == ApplicationExitInfo.REASON_CRASH_NATIVE
                            || reasonCode == ApplicationExitInfo.REASON_ANR
                            || reasonCode == ApplicationExitInfo.REASON_CRASH) {
                        try {
                            List<String> traceHeader =
                                    extractSanitizedTombstoneHeaderLines(
                                            info.getTraceInputStream(),
                                            MAX_TOMBSTONE_HEADER_LINES,
                                            MAX_TOMBSTONE_HEADER_CHARS);
                            for (int t = 0; t < traceHeader.size(); t++) {
                                sb.append("    trace: ").append(traceHeader.get(t)).append('\n');
                            }
                        } catch (Throwable ignoredTrace) {
                        }
                    }
                }
                sb.append('\n');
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

    private void writeSnapshotOnIoThread(List<DiagnosticEntry> entries) {
        if (logFile == null || entries == null) {
            return;
        }
        File parent = logFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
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
        File tmpFile = new File(parent, logFile.getName() + ".tmp");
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
        } catch (IOException ignored) {
            if (tmpFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmpFile.delete();
            }
        }
    }
}
