package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Standalone offline local host shell session for Android (#275).
 *
 * <p>Prefers Shizuku UID-2000 shell execution when a zero-AAR Shizuku binder bridge is installed
 * and authorized, otherwise launches {@code /system/bin/sh} (or {@code /bin/sh} on JVM test hosts)
 * directly with UTF-8 streaming I/O, bounded resize, {@code Ctrl+C} interrupt, and clean teardown.
 * Works completely offline without remote daemon or OIDC authentication.
 */
public final class LocalDeviceShellSession implements AutoCloseable {

    public static final String SESSION_ID_PREFIX = "local:";
    public static final String SESSION_BADGE = "LOCAL";
    public static final String ANDROID_SYSTEM_SHELL = "/system/bin/sh";
    public static final String POSIX_FALLBACK_SHELL = "/bin/sh";
    static final String DEFAULT_ANDROID_PATH =
            "/product/bin:/apex/com.android.runtime/bin:/system/bin:/system/xbin:/vendor/bin";
    static final int MAX_HISTORY_ENTRIES = 32;
    private static final byte[] BP_START = "\u001B[200~".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BP_END = "\u001B[201~".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ANSI_UP = "\u001B[A".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ANSI_DOWN = "\u001B[B".getBytes(StandardCharsets.US_ASCII);
    static final long SHIZUKU_STARTUP_PROBE_MS = 150L;
    static final long SHIZUKU_RAPID_EXIT_FALLBACK_WINDOW_MS = 1_500L;
    static final long RAPID_EXIT_DIAG_WINDOW_MS = 1_500L;

    private static final AtomicInteger SESSION_SEQ = new AtomicInteger(0);

    public enum BackendKind {
        SHIZUKU_UID2000("SHIZUKU"),
        SYSTEM_SH("SH");

        private final String label;

        BackendKind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public interface OutputListener {
        void onOutput(String sessionId);

        void onExited(String sessionId, int exitCode);
    }

    public interface ProcessLauncher {
        Process start(List<String> argv, String cwd, int cols, int rows) throws IOException;
    }

    public interface ShizukuProbe {
        boolean isShizukuShellAvailable();

        List<String> shizukuShellCommand();
    }

    private static final ShizukuProbe DEFAULT_SHIZUKU_PROBE =
            new ShizukuProbe() {
                @Override
                public boolean isShizukuShellAvailable() {
                    try {
                        Class<?> shizuku = Class.forName("rikka.shizuku.Shizuku");
                        Object ping = shizuku.getMethod("pingBinder").invoke(null);
                        if (!Boolean.TRUE.equals(ping)) {
                            return false;
                        }
                        Object perm = shizuku.getMethod("checkSelfPermission").invoke(null);
                        return (perm instanceof Integer i) && i.intValue() == 0;
                    } catch (Throwable ignored) {
                        return false;
                    }
                }

                @Override
                public List<String> shizukuShellCommand() {
                    List<String> cmd = new ArrayList<>(3);
                    cmd.add("rish");
                    cmd.add("-c");
                    cmd.add(resolveFallbackShellPath());
                    return cmd;
                }
            };

    private static final ProcessLauncher DEFAULT_LAUNCHER =
            (argv, cwd, cols, rows) -> {
                ProcessBuilder pb = new ProcessBuilder(argv);
                pb.redirectErrorStream(true);
                Map<String, String> env = pb.environment();
                String safeCwd = resolveSafeCwd(cwd);
                env.put("HOME", safeCwd);
                String tmpDir = resolveTmpDir(safeCwd);
                if (tmpDir != null && !tmpDir.isEmpty()) {
                    env.put("TMPDIR", tmpDir);
                }
                String curPath = env.get("PATH");
                if (curPath == null || curPath.trim().isEmpty()) {
                    env.put("PATH", DEFAULT_ANDROID_PATH);
                }
                env.put("TERM", "xterm-256color");
                env.put("COLORTERM", "truecolor");
                env.put("LANG", "C.UTF-8");
                env.put("COLUMNS", Integer.toString(cols));
                env.put("LINES", Integer.toString(rows));
                File dir = new File(safeCwd);
                if (dir.isDirectory() && dir.canExecute()) {
                    pb.directory(dir);
                }
                return pb.start();
            };

    private final String sessionId;
    private final String title;
    private final String initialCwd;
    private volatile String currentCwd;
    private volatile BackendKind backendKind;
    private final TerminalSessionModel model;
    private final ShizukuProbe shizukuProbe;
    private final ProcessLauncher launcher;
    private final OutputListener listener;
    private final long startupProbeMs;
    private final long rapidExitFallbackWindowMs;
    private final Object writeLock = new Object();
    private final Object lifecycleLock = new Object();
    private final Object fallbackSync = new Object();
    private final Object respawnSync = new Object();
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean exited = new AtomicBoolean(false);
    private final AtomicBoolean exitMarked = new AtomicBoolean(false);
    private final AtomicBoolean respawning = new AtomicBoolean(false);
    private final AtomicBoolean userInputSent = new AtomicBoolean(false);
    private final AtomicLong lastOutputNanos = new AtomicLong(0L);
    private final AtomicInteger generation = new AtomicInteger(0);
    private final AtomicInteger fallbackTransitionGen = new AtomicInteger(-1);
    /** Unsynchronized byte accumulator strictly guarded by {@code writeLock}. */
    private static final class RawByteBuf {
        private byte[] buf = new byte[64];
        private int count = 0;

        int size() {
            return count;
        }

        void reset() {
            count = 0;
        }

        void write(byte[] src, int off, int len) {
            if (len <= 0) {
                return;
            }
            int needed = count + len;
            if (needed > buf.length) {
                int nextCap = Math.max(needed, buf.length * 2);
                buf = Arrays.copyOf(buf, nextCap);
            }
            System.arraycopy(src, off, buf, count, len);
            count = needed;
        }

        byte[] toByteArray() {
            return Arrays.copyOf(buf, count);
        }
    }

    private boolean prevInWasCr = false;
    private final RawByteBuf pipeLineDraftBytes = new RawByteBuf();
    private final RawByteBuf pendingEscCarry = new RawByteBuf();
    private final List<String> commandHistory = new ArrayList<>(MAX_HISTORY_ENTRIES);
    private int historyCursor = -1;
    private String historySavedDraft = "";

    private volatile Process process;
    private volatile OutputStream stdin;
    private volatile Thread readerThread;
    private volatile Thread exitWatcherThread;
    private volatile int cols;
    private volatile int rows;

    public LocalDeviceShellSession(
            String title,
            String initialCwd,
            int cols,
            int rows,
            OutputListener listener) {
        this(title, initialCwd, cols, rows, listener, DEFAULT_SHIZUKU_PROBE, DEFAULT_LAUNCHER);
    }

    LocalDeviceShellSession(
            String title,
            String initialCwd,
            int cols,
            int rows,
            OutputListener listener,
            ShizukuProbe shizukuProbe,
            ProcessLauncher launcher) {
        this(
                title,
                initialCwd,
                cols,
                rows,
                listener,
                shizukuProbe,
                launcher,
                SHIZUKU_STARTUP_PROBE_MS,
                SHIZUKU_RAPID_EXIT_FALLBACK_WINDOW_MS);
    }

    LocalDeviceShellSession(
            String title,
            String initialCwd,
            int cols,
            int rows,
            OutputListener listener,
            ShizukuProbe shizukuProbe,
            ProcessLauncher launcher,
            long startupProbeMs,
            long rapidExitFallbackWindowMs) {
        this.sessionId = SESSION_ID_PREFIX + SESSION_SEQ.incrementAndGet();
        String safeTitle =
                (title != null && !title.trim().isEmpty()) ? title.trim() : "Local Device Shell";
        this.title = safeTitle;
        this.initialCwd = resolveSafeCwd(initialCwd);
        this.currentCwd = this.initialCwd;
        this.cols = AnsiTerminalBuffer.clampCols(cols);
        this.rows = AnsiTerminalBuffer.clampRows(rows);
        this.listener = listener;
        this.launcher = (launcher != null) ? launcher : DEFAULT_LAUNCHER;
        this.shizukuProbe = (shizukuProbe != null) ? shizukuProbe : DEFAULT_SHIZUKU_PROBE;
        this.startupProbeMs = Math.max(0L, startupProbeMs);
        this.rapidExitFallbackWindowMs = Math.max(0L, rapidExitFallbackWindowMs);
        this.backendKind =
                this.shizukuProbe.isShizukuShellAvailable()
                        ? BackendKind.SHIZUKU_UID2000
                        : BackendKind.SYSTEM_SH;
        this.model =
                new TerminalSessionModel(
                        this.sessionId,
                        this.title,
                        SESSION_BADGE,
                        this.initialCwd,
                        resolveFallbackShellPath(),
                        true,
                        0,
                        false,
                        this.cols,
                        this.rows);
        this.model.buffer().resize(this.cols, this.rows);
    }

    public static boolean isLocalSessionId(String sessionId) {
        return sessionId != null && sessionId.trim().startsWith(SESSION_ID_PREFIX);
    }

    public static String resolveFallbackShellPath() {
        File androidSh = new File(ANDROID_SYSTEM_SHELL);
        if (androidSh.isFile() && androidSh.canExecute()) {
            return ANDROID_SYSTEM_SHELL;
        }
        return POSIX_FALLBACK_SHELL;
    }

    public String sessionId() {
        return sessionId;
    }

    public String title() {
        return title;
    }

    public BackendKind backendKind() {
        return backendKind;
    }

    public TerminalSessionModel model() {
        return model;
    }

    public int cols() {
        return cols;
    }

    public int rows() {
        return rows;
    }

    public boolean isRunning() {
        Process p = this.process;
        return !closed.get()
                && !exited.get()
                && (fallbackTransitionGen.get() == generation.get() || (p != null && p.isAlive()));
    }

    Process processForTest() {
        return this.process;
    }

    public void start() throws IOException {
        start(this.shizukuProbe);
    }

    void start(ShizukuProbe probeOverride) throws IOException {
        if (!started.compareAndSet(false, true) || closed.get()) {
            return;
        }
        launchInternal(probeOverride, false);
    }

    private void launchInternal(ShizukuProbe probeOverride, boolean isRespawn) throws IOException {
        final int myGen = generation.incrementAndGet();
        ShizukuProbe effectiveProbe =
                (probeOverride != null) ? probeOverride : this.shizukuProbe;
        if (isRespawn) {
            this.backendKind =
                    (effectiveProbe != null && effectiveProbe.isShizukuShellAvailable())
                            ? BackendKind.SHIZUKU_UID2000
                            : BackendKind.SYSTEM_SH;
        }
        Process startedProc;
        boolean launchedShizuku = false;
        String fallbackNotice = null;
        if (backendKind == BackendKind.SHIZUKU_UID2000 && effectiveProbe != null) {
            List<String> shizukuCmd = effectiveProbe.shizukuShellCommand();
            if (shizukuCmd != null && !shizukuCmd.isEmpty()) {
                try {
                    Process candidate = launcher.start(shizukuCmd, initialCwd, cols, rows);
                    if (exitedDuringStartupProbe(candidate, startupProbeMs)) {
                        int quickExitCode = safeExitValue(candidate);
                        String snippet = drainAvailableSnippet(candidate.getInputStream(), 512);
                        destroyAndCloseProcessQuietly(candidate);
                        if (closed.get()) {
                            return;
                        }
                        this.backendKind = BackendKind.SYSTEM_SH;
                        fallbackNotice =
                                formatShizukuStartupFallbackNotice(quickExitCode, snippet);
                        startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
                    } else {
                        startedProc = candidate;
                        launchedShizuku = true;
                    }
                } catch (IOException shizukuFailed) {
                    if (closed.get()) {
                        return;
                    }
                    this.backendKind = BackendKind.SYSTEM_SH;
                    fallbackNotice =
                            "\u001B[33m[LOCAL · FALLBACK]\u001B[0m Shizuku rish unavailable ("
                                    + (shizukuFailed.getMessage() != null
                                            ? shizukuFailed.getMessage()
                                            : "launch failed")
                                    + "); using "
                                    + resolveFallbackShellPath()
                                    + "\r\n";
                    startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
                }
            } else {
                if (closed.get()) {
                    return;
                }
                this.backendKind = BackendKind.SYSTEM_SH;
                startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
            }
        } else {
            if (closed.get()) {
                return;
            }
            startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
        }

        final long startNanos = System.nanoTime();
        try {
            final AtomicReference<Process> procRef = new AtomicReference<>(startedProc);
            final AtomicBoolean allowFbRef = new AtomicBoolean(launchedShizuku);
            final AtomicLong startRef = new AtomicLong(startNanos);
            Thread t =
                    new Thread(
                            () -> pumpOutputLoop(myGen, procRef, startRef, allowFbRef),
                            "chaosterm-local-sh-" + sessionId + "-" + myGen);
            t.setDaemon(true);
            Thread w =
                    new Thread(
                            () -> watchProcessExit(myGen, procRef, startRef, allowFbRef),
                            "chaosterm-local-exit-" + sessionId + "-" + myGen);
            w.setDaemon(true);
            synchronized (lifecycleLock) {
                if (closed.get()) {
                    destroyAndCloseProcessQuietly(startedProc);
                    return;
                }
                synchronized (writeLock) {
                    this.process = startedProc;
                    this.stdin = startedProc.getOutputStream();
                    this.prevInWasCr = false;
                    this.pipeLineDraftBytes.reset();
                    this.pendingEscCarry.reset();
                    this.historyCursor = -1;
                    this.historySavedDraft = "";
                }
                this.readerThread = t;
                this.exitWatcherThread = w;
                this.lastOutputNanos.set(0L);
                this.exited.set(false);
                this.exitMarked.set(false);
                if (isRespawn) {
                    this.userInputSent.set(false);
                }
                this.model.updateMetadata(
                        this.title,
                        SESSION_BADGE,
                        currentCwd,
                        resolveFallbackShellPath(),
                        true,
                        0,
                        false);
                this.model.setActivityState(TerminalSessionModel.STATE_IDLE);
                this.model.setActiveCommand("");
            }

            if (fallbackNotice != null && !fallbackNotice.isEmpty()) {
                model.buffer().appendAnsi(fallbackNotice);
            }
            model.buffer()
                    .appendAnsi(
                            (isRespawn ? "\r\n" : "")
                                    + "\u001B[36m[LOCAL · "
                                    + backendKind.label()
                                    + "]\u001B[0m Offline local device shell ready ("
                                    + cols
                                    + "x"
                                    + rows
                                    + ")\r\n");
            emitPrompt();
            notifyOutput();
            t.start();
            w.start();
        } catch (Throwable setupError) {
            synchronized (lifecycleLock) {
                synchronized (writeLock) {
                    this.stdin = null;
                    this.process = null;
                }
                this.readerThread = null;
                this.exitWatcherThread = null;
                if (isRespawn) {
                    exited.set(true);
                } else {
                    closed.set(true);
                }
            }
            destroyAndCloseProcessQuietly(startedProc);
            if (setupError instanceof IOException ioe) {
                throw ioe;
            }
            if (setupError instanceof RuntimeException re) {
                throw re;
            }
            if (setupError instanceof Error err) {
                throw err;
            }
            throw new IOException("Local device shell initialization failed", setupError);
        }
    }

    public void sendInput(String text) throws IOException {
        if (text == null || text.isEmpty()) {
            return;
        }
        sendInputBytes(text.getBytes(StandardCharsets.UTF_8));
    }

    private void respawnIfExited() throws IOException {
        if (closed.get() || (!exited.get() && !respawning.get())) {
            return;
        }
        if (!respawning.compareAndSet(false, true)) {
            waitForRespawnComplete();
            return;
        }
        try {
            synchronized (lifecycleLock) {
                if (closed.get() || !exited.get()) {
                    return;
                }
                started.set(true);
            }
            launchInternal(this.shizukuProbe, true);
        } finally {
            synchronized (respawnSync) {
                respawning.set(false);
                respawnSync.notifyAll();
            }
        }
    }

    private void waitForRespawnComplete() {
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1_000L);
        synchronized (respawnSync) {
            while (respawning.get() && !closed.get()) {
                long remMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
                if (remMs <= 0L) {
                    break;
                }
                try {
                    respawnSync.wait(remMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    public void sendInputBytes(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length == 0 || closed.get()) {
            return;
        }
        if (exited.get() || respawning.get()) {
            if (containsAny(bytes, (byte) '\r', (byte) '\n')) {
                respawnIfExited();
                if (isNewlineOnly(bytes)) {
                    return;
                }
                if (closed.get() || exited.get()) {
                    return;
                }
            } else if (respawning.get()) {
                waitForRespawnComplete();
                if (closed.get() || exited.get()) {
                    return;
                }
            } else {
                return;
            }
        }
        boolean doInt = false;
        boolean doEof = false;
        boolean dirty = false;
        synchronized (writeLock) {
            OutputStream out = this.stdin;
            if (out == null || closed.get()) {
                throw new IOException("Local shell stdin is not open");
            }
            byte[] combined;
            if (pendingEscCarry.size() > 0) {
                byte[] prev = pendingEscCarry.toByteArray();
                pendingEscCarry.reset();
                combined = new byte[prev.length + bytes.length];
                System.arraycopy(prev, 0, combined, 0, prev.length);
                System.arraycopy(bytes, 0, combined, prev.length, bytes.length);
            } else {
                combined = bytes;
            }
            boolean bpMode = model.buffer().bracketedPasteMode();
            for (int i = 0; i < combined.length; ) {
                byte b = combined[i];
                if (!bpMode && b == 0x1B && startsWith(combined, i, BP_START)) {
                    i += BP_START.length;
                    continue;
                }
                if (!bpMode && b == 0x1B && startsWith(combined, i, BP_END)) {
                    i += BP_END.length;
                    continue;
                }
                if (b == 0x03) {
                    pendingEscCarry.reset();
                    doInt = true;
                    prevInWasCr = false;
                    break;
                }
                if (b == 0x04) {
                    prevInWasCr = false;
                    if (backendKind == BackendKind.SHIZUKU_UID2000
                            || safeProcessPid(this.process) <= 0L) {
                        if (pipeLineDraftBytes.size() > 0) {
                            out.write(pipeLineDraftBytes.toByteArray());
                            pipeLineDraftBytes.reset();
                        }
                        out.write(0x04);
                        out.flush();
                        i++;
                        continue;
                    }
                    if (pipeLineDraftBytes.size() == 0 && !hasRunningChildren(this.process)) {
                        doEof = true;
                        break;
                    }
                    i++;
                    continue;
                }
                if (b == 0x0C) {
                    pendingEscCarry.reset();
                    String draft = currentDraftString();
                    model.buffer().appendAnsi("\u001B[2J\u001B[H");
                    emitPrompt();
                    if (!draft.isEmpty()) {
                        model.buffer().appendAnsi(draft);
                    }
                    dirty = true;
                    prevInWasCr = false;
                    i++;
                    continue;
                }
                if (b == 0x15) {
                    pendingEscCarry.reset();
                    eraseDraftVisually();
                    dirty = true;
                    prevInWasCr = false;
                    i++;
                    continue;
                }
                if (b == 0x08 || b == 0x7F) {
                    if (pipeLineDraftBytes.size() > 0) {
                        byte[] rawDraft = pipeLineDraftBytes.toByteArray();
                        int incompleteTail = trailingIncompleteUtf8Length(rawDraft);
                        if (incompleteTail > 0) {
                            pipeLineDraftBytes.reset();
                            if (rawDraft.length > incompleteTail) {
                                pipeLineDraftBytes.write(
                                        rawDraft, 0, rawDraft.length - incompleteTail);
                            }
                            model.buffer().clearPendingUtf8Bytes();
                        } else {
                            String draft = new String(rawDraft, StandardCharsets.UTF_8);
                            int cpIndex = draft.offsetByCodePoints(draft.length(), -1);
                            int removedCp = draft.codePointAt(cpIndex);
                            int cells = displayCellWidth(removedCp);
                            setDraftString(draft.substring(0, cpIndex));
                            if (cells > 0) {
                                model.buffer().appendAnsi(repeatEraseCells(cells));
                            }
                            dirty = true;
                        }
                    } else {
                        model.buffer().clearPendingUtf8Bytes();
                    }
                    prevInWasCr = false;
                    i++;
                    continue;
                }
                if (startsWith(combined, i, ANSI_UP)) {
                    navigateHistory(-1);
                    dirty = true;
                    prevInWasCr = false;
                    i += ANSI_UP.length;
                    continue;
                }
                if (startsWith(combined, i, ANSI_DOWN)) {
                    navigateHistory(1);
                    dirty = true;
                    prevInWasCr = false;
                    i += ANSI_DOWN.length;
                    continue;
                }
                if (b == 0x1B) {
                    int csiLen = scanCsiSequence(combined, i);
                    if (csiLen < 0) {
                        pendingEscCarry.write(combined, i, combined.length - i);
                        break;
                    }
                    if (csiLen > 0) {
                        i += csiLen;
                        continue;
                    }
                    i++;
                    continue;
                }
                if (b == '\r') {
                    prevInWasCr = true;
                    submitCurrentLineLocked(out);
                    dirty = true;
                    i++;
                    continue;
                }
                if (b == '\n') {
                    if (prevInWasCr) {
                        prevInWasCr = false;
                        i++;
                        continue;
                    }
                    submitCurrentLineLocked(out);
                    dirty = true;
                    i++;
                    continue;
                }
                prevInWasCr = false;
                int start = i;
                while (i < combined.length) {
                    byte c = combined[i];
                    if (c == '\r'
                            || c == '\n'
                            || c == 0x03
                            || c == 0x04
                            || c == 0x08
                            || c == 0x0C
                            || c == 0x15
                            || c == 0x7F
                            || c == 0x1B) {
                        break;
                    }
                    i++;
                }
                if (i > start) {
                    pipeLineDraftBytes.write(combined, start, i - start);
                    model.buffer().feedBytes(combined, start, i - start);
                    dirty = true;
                }
            }
        }
        if (dirty) {
            notifyOutput();
        }
        if (doInt) {
            sendInterrupt();
        } else if (doEof) {
            closeStdinForEof();
        }
    }

    private String currentDraftString() {
        return new String(pipeLineDraftBytes.toByteArray(), StandardCharsets.UTF_8);
    }

    private void setDraftString(String next) {
        pipeLineDraftBytes.reset();
        if (next != null && !next.isEmpty()) {
            byte[] raw = next.getBytes(StandardCharsets.UTF_8);
            pipeLineDraftBytes.write(raw, 0, raw.length);
        }
    }

    private void submitCurrentLineLocked(OutputStream out) throws IOException {
        byte[] rawLine = pipeLineDraftBytes.toByteArray();
        pipeLineDraftBytes.reset();
        pendingEscCarry.reset();
        String line = new String(rawLine, StandardCharsets.UTF_8);
        historyCursor = -1;
        historySavedDraft = "";
        out.write(rawLine);
        out.write('\n');
        out.flush();
        userInputSent.set(true);
        model.buffer().appendAnsi("\r\n");
        String trimmed = line.trim();
        if (!trimmed.isEmpty()) {
            if (commandHistory.isEmpty()
                    || !commandHistory.get(commandHistory.size() - 1).equals(trimmed)) {
                if (commandHistory.size() >= MAX_HISTORY_ENTRIES) {
                    commandHistory.remove(0);
                }
                commandHistory.add(trimmed);
            }
            maybeUpdateLocalCwd(trimmed);
            model.setActivityState(TerminalSessionModel.STATE_WORKING);
            model.setActiveCommand(trimmed);
        }
    }

    private void navigateHistory(int delta) {
        if (commandHistory.isEmpty()) {
            return;
        }
        if (delta < 0) {
            if (historyCursor < 0) {
                historySavedDraft = currentDraftString();
                historyCursor = commandHistory.size() - 1;
            } else if (historyCursor > 0) {
                historyCursor--;
            }
            replaceDraftVisually(commandHistory.get(historyCursor));
        } else if (historyCursor >= 0) {
            if (historyCursor < commandHistory.size() - 1) {
                replaceDraftVisually(commandHistory.get(++historyCursor));
            } else {
                historyCursor = -1;
                replaceDraftVisually(historySavedDraft);
                historySavedDraft = "";
            }
        }
    }

    private void eraseDraftVisually() {
        model.buffer().clearPendingUtf8Bytes();
        if (pipeLineDraftBytes.size() == 0) {
            return;
        }
        int cells = displayWidth(currentDraftString());
        pipeLineDraftBytes.reset();
        if (cells > 0) {
            model.buffer().appendAnsi(repeatEraseCells(cells));
        }
    }

    private void replaceDraftVisually(String next) {
        eraseDraftVisually();
        if (next != null && !next.isEmpty()) {
            setDraftString(next);
            model.buffer().appendAnsi(next);
        }
    }

    private static int displayCellWidth(int cp) {
        if (cp == 0) {
            return 0;
        }
        int type = Character.getType(cp);
        if (type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || type == Character.FORMAT) {
            return 0;
        }
        if (cp >= 0x1100
                && (cp <= 0x115F
                        || cp == 0x2329
                        || cp == 0x232A
                        || (cp >= 0x2E80 && cp <= 0x303E)
                        || (cp >= 0x3040 && cp <= 0xA4CF)
                        || (cp >= 0xAC00 && cp <= 0xD7A3)
                        || (cp >= 0xF900 && cp <= 0xFAFF)
                        || (cp >= 0xFE10 && cp <= 0xFE19)
                        || (cp >= 0xFE30 && cp <= 0xFE6F)
                        || (cp >= 0xFF00 && cp <= 0xFF60)
                        || (cp >= 0xFFE0 && cp <= 0xFFE6)
                        || (cp >= 0x1F300 && cp <= 0x1F6FF)
                        || (cp >= 0x1F900 && cp <= 0x1FAFF)
                        || (cp >= 0x20000 && cp <= 0x3FFFD))) {
            return 2;
        }
        return 1;
    }

    private static int displayWidth(String s) {
        int width = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            width += displayCellWidth(cp);
            i += Character.charCount(cp);
        }
        return width;
    }

    private static String repeatEraseCells(int cells) {
        if (cells <= 0) {
            return "";
        }
        StringBuilder bs = new StringBuilder(cells * 3);
        for (int i = 0; i < cells; i++) {
            bs.append("\b \b");
        }
        return bs.toString();
    }

    private void maybeUpdateLocalCwd(String cmd) {
        if (!cmd.equals("cd") && !cmd.startsWith("cd ")) {
            return;
        }
        String t = cmd.equals("cd") ? initialCwd : cmd.substring(3).trim();
        if (t.length() >= 2
                && ((t.startsWith("\"") && t.endsWith("\""))
                        || (t.startsWith("'") && t.endsWith("'")))) {
            t = t.substring(1, t.length() - 1);
        }
        if (t.isEmpty() || "~".equals(t)) {
            t = initialCwd;
        } else if (t.startsWith("~/")) {
            t = initialCwd + t.substring(1);
        } else if (!t.startsWith("/")) {
            t = currentCwd + "/" + t;
        }
        try {
            File dir = new File(t).getCanonicalFile();
            if (dir.isDirectory() && dir.canExecute()) {
                currentCwd = dir.getPath();
                model.updateMetadata(
                        title,
                        SESSION_BADGE,
                        currentCwd,
                        resolveFallbackShellPath(),
                        true,
                        0,
                        false);
            }
        } catch (IOException ignored) {
        }
    }

    private void closeStdinForEof() {
        OutputStream out;
        synchronized (writeLock) {
            out = this.stdin;
            this.stdin = null;
        }
        closeStreamQuietly(out);
    }

    public void sendInterrupt() {
        if (closed.get() || exited.get()) {
            return;
        }
        Process p;
        BackendKind kind;
        boolean wroteEtx = false;
        synchronized (writeLock) {
            pipeLineDraftBytes.reset();
            pendingEscCarry.reset();
            model.buffer().clearPendingUtf8Bytes();
            historyCursor = -1;
            historySavedDraft = "";
            prevInWasCr = false;
            p = this.process;
            kind = this.backendKind;
            OutputStream out = this.stdin;
            model.buffer().appendAnsi("^C\r\n");
            model.setActivityState(TerminalSessionModel.STATE_IDLE);
            model.setActiveCommand("");
            emitPrompt();
            if (kind == BackendKind.SHIZUKU_UID2000 || safeProcessPid(p) <= 0L) {
                wroteEtx = true;
                if (out != null) {
                    try {
                        out.write(0x03);
                        out.flush();
                    } catch (IOException ignored) {
                    }
                }
            }
        }
        if (!wroteEtx) {
            signalForegroundDescendants(p, 2);
        }
        notifyOutput();
    }

    public void sendSignal(String signalName) {
        if (signalName == null) {
            return;
        }
        String norm = signalName.trim().toUpperCase(Locale.ROOT);
        if ("SIGINT".equals(norm) || "INT".equals(norm)) {
            sendInterrupt();
        } else if ("SIGQUIT".equals(norm) || "QUIT".equals(norm)) {
            signalForegroundDescendants(this.process, 3);
        } else if ("SIGTERM".equals(norm) || "TERM".equals(norm) || "SIGKILL".equals(norm)) {
            close();
        }
    }

    public void resize(int nextCols, int nextRows) {
        int safeCols = AnsiTerminalBuffer.clampCols(nextCols);
        int safeRows = AnsiTerminalBuffer.clampRows(nextRows);
        if (safeCols == this.cols && safeRows == this.rows) {
            return;
        }
        this.cols = safeCols;
        this.rows = safeRows;
        model.updateServerGeometry(safeCols, safeRows);
        model.buffer().resize(safeCols, safeRows);
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        OutputStream out;
        Process p;
        Thread reader;
        Thread watcher;
        synchronized (lifecycleLock) {
            synchronized (writeLock) {
                out = this.stdin;
                this.stdin = null;
                p = this.process;
            }
            reader = this.readerThread;
            watcher = this.exitWatcherThread;
        }
        exited.set(true);
        notifyFallbackWaiters();
        synchronized (respawnSync) {
            respawnSync.notifyAll();
        }
        closeStreamQuietly(out);
        signalForegroundDescendants(p, 15);
        destroyAndCloseProcessQuietly(p);
        if (watcher != null) {
            watcher.interrupt();
        }
        if (reader == null && exitMarked.compareAndSet(false, true)) {
            model.markExited(0);
        }
    }

    private void notifyFallbackWaiters() {
        synchronized (fallbackSync) {
            fallbackSync.notifyAll();
        }
    }

    private void pumpOutputLoop(
            int myGen,
            AtomicReference<Process> procRef,
            AtomicLong startRef,
            AtomicBoolean allowFbRef) {
        int exitCode = 0;
        boolean[] prevOutWasCr = new boolean[] {false};
        try {
            while (!closed.get() && generation.get() == myGen) {
                Process currentProc = procRef.get();
                if (currentProc == null) {
                    break;
                }
                boolean receivedOutput = false;
                try (InputStream in = currentProc.getInputStream()) {
                    byte[] buf = new byte[4096];
                    byte[] outBuf = new byte[8192];
                    int n;
                    while (!closed.get()
                            && generation.get() == myGen
                            && (n = in.read(buf)) != -1) {
                        if (n <= 0) {
                            continue;
                        }
                        receivedOutput = true;
                        lastOutputNanos.set(System.nanoTime());
                        int outLen = normalizePipeNewlineBytes(buf, n, outBuf, prevOutWasCr);
                        if (outLen > 0) {
                            model.buffer().feedBytes(outBuf, 0, outLen);
                            notifyOutput();
                        }
                    }
                    exitCode =
                            currentProc.isAlive()
                                    ? currentProc.waitFor()
                                    : safeExitValue(currentProc);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (IOException ignored) {
                    if (!currentProc.isAlive()) {
                        exitCode = safeExitValue(currentProc);
                    }
                }
                long elapsedMs =
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0L, System.nanoTime() - startRef.get()));
                boolean doFallback = false;
                synchronized (fallbackSync) {
                    if (allowFbRef.get()
                            && !currentProc.isAlive()
                            && !closed.get()
                            && !userInputSent.get()
                            && elapsedMs <= rapidExitFallbackWindowMs) {
                        fallbackTransitionGen.set(myGen);
                        allowFbRef.set(false);
                        doFallback = true;
                    } else {
                        allowFbRef.set(false);
                        fallbackSync.notifyAll();
                    }
                }
                if (doFallback) {
                    destroyAndCloseProcessQuietly(currentProc);
                    Process fb = null;
                    try {
                        fb = launcher.start(defaultShellArgv(), currentCwd, cols, rows);
                        OutputStream prevStdin;
                        synchronized (lifecycleLock) {
                            if (closed.get() || generation.get() != myGen) {
                                destroyAndCloseProcessQuietly(fb);
                                break;
                            }
                            synchronized (writeLock) {
                                prevStdin = this.stdin;
                                this.process = fb;
                                this.stdin = fb.getOutputStream();
                                this.backendKind = BackendKind.SYSTEM_SH;
                                this.prevInWasCr = false;
                            }
                        }
                        closeStreamQuietly(prevStdin);
                        synchronized (fallbackSync) {
                            procRef.set(fb);
                            startRef.set(System.nanoTime());
                            prevOutWasCr[0] = false;
                            fallbackTransitionGen.compareAndSet(myGen, -1);
                            fallbackSync.notifyAll();
                        }
                        model.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[33m[LOCAL · FALLBACK]\u001B[0m Shizuku shell exited after "
                                                + elapsedMs
                                                + "ms (code "
                                                + exitCode
                                                + "); switched to "
                                                + resolveFallbackShellPath()
                                                + "\r\n");
                        emitPrompt();
                        notifyOutput();
                        continue;
                    } catch (IOException e) {
                        synchronized (fallbackSync) {
                            fallbackTransitionGen.compareAndSet(myGen, -1);
                            fallbackSync.notifyAll();
                        }
                        destroyAndCloseProcessQuietly(fb);
                        model.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[31m[LOCAL · ERROR]\u001B[0m Shizuku shell exited (code "
                                                + exitCode
                                                + ") and fallback "
                                                + resolveFallbackShellPath()
                                                + " failed: "
                                                + e.getMessage()
                                                + "\r\n");
                        notifyOutput();
                        if (exitCode == 0) {
                            exitCode = 127;
                        }
                        finalizeProcessExit(myGen, exitCode, elapsedMs, receivedOutput);
                        break;
                    }
                }
                synchronized (fallbackSync) {
                    fallbackTransitionGen.compareAndSet(myGen, -1);
                    fallbackSync.notifyAll();
                }
                finalizeProcessExit(myGen, exitCode, elapsedMs, receivedOutput);
                break;
            }
        } finally {
            synchronized (fallbackSync) {
                fallbackTransitionGen.compareAndSet(myGen, -1);
                allowFbRef.set(false);
                fallbackSync.notifyAll();
            }
            if (generation.get() == myGen) {
                finalizeProcessExit(
                        myGen,
                        exitCode,
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0L, System.nanoTime() - startRef.get())),
                        lastOutputNanos.get() > 0L);
            }
        }
    }

    private void watchProcessExit(
            int myGen,
            AtomicReference<Process> procRef,
            AtomicLong startRef,
            AtomicBoolean allowFbRef) {
        try {
            while (!closed.get() && generation.get() == myGen) {
                Process p = procRef.get();
                if (p == null) {
                    break;
                }
                int code = p.waitFor();
                if (procRef.get() != p) {
                    continue;
                }
                long elapsedMs =
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0L, System.nanoTime() - startRef.get()));
                boolean waitForFallback;
                synchronized (fallbackSync) {
                    waitForFallback =
                            fallbackTransitionGen.get() == myGen
                                    || (allowFbRef.get()
                                            && !closed.get()
                                            && !userInputSent.get()
                                            && elapsedMs <= rapidExitFallbackWindowMs);
                    if (waitForFallback) {
                        while (procRef.get() == p
                                && !closed.get()
                                && generation.get() == myGen
                                && (fallbackTransitionGen.get() == myGen || allowFbRef.get())
                                && !exitMarked.get()) {
                            fallbackSync.wait(50L);
                        }
                    }
                }
                if (waitForFallback) {
                    if (procRef.get() != p && !closed.get() && generation.get() == myGen) {
                        continue;
                    }
                    break;
                }
                long drainStartNanos = System.nanoTime();
                long drainDeadlineNanos = drainStartNanos + TimeUnit.MILLISECONDS.toNanos(400L);
                long quietThresholdNanos = TimeUnit.MILLISECONDS.toNanos(60L);
                while (!exitMarked.get() && !closed.get() && generation.get() == myGen) {
                    if (fallbackTransitionGen.get() == myGen || procRef.get() != p) {
                        break;
                    }
                    long now = System.nanoTime();
                    if (now >= drainDeadlineNanos) {
                        break;
                    }
                    long refNanos = Math.max(lastOutputNanos.get(), drainStartNanos);
                    if (now - refNanos >= quietThresholdNanos) {
                        break;
                    }
                    long remMs = TimeUnit.NANOSECONDS.toMillis(drainDeadlineNanos - now);
                    long sliceMs = Math.min(25L, Math.max(1L, remMs));
                    synchronized (fallbackSync) {
                        if (!exitMarked.get()
                                && !closed.get()
                                && fallbackTransitionGen.get() != myGen
                                && procRef.get() == p) {
                            fallbackSync.wait(sliceMs);
                        }
                    }
                }
                if (fallbackTransitionGen.get() == myGen) {
                    synchronized (fallbackSync) {
                        while (procRef.get() == p
                                && !closed.get()
                                && generation.get() == myGen
                                && fallbackTransitionGen.get() == myGen
                                && !exitMarked.get()) {
                            fallbackSync.wait(50L);
                        }
                    }
                }
                if (procRef.get() != p && !closed.get() && generation.get() == myGen) {
                    continue;
                }
                if (fallbackTransitionGen.get() == myGen
                        || exitMarked.get()
                        || closed.get()
                        || generation.get() != myGen) {
                    break;
                }
                closeStreamQuietly(p.getOutputStream());
                finalizeProcessExit(myGen, code, elapsedMs, lastOutputNanos.get() > 0L);
                break;
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private void finalizeProcessExit(
            int myGen, int exitCode, long elapsedMs, boolean receivedOutput) {
        if (generation.get() != myGen || !exitMarked.compareAndSet(false, true)) {
            return;
        }
        exited.set(true);
        notifyFallbackWaiters();
        synchronized (respawnSync) {
            respawnSync.notifyAll();
        }
        synchronized (writeLock) {
            this.stdin = null;
        }
        if (!closed.get()) {
            if (!userInputSent.get()
                    && !receivedOutput
                    && elapsedMs <= RAPID_EXIT_DIAG_WINDOW_MS) {
                String shellDetail =
                        (backendKind == BackendKind.SHIZUKU_UID2000)
                                ? "rish"
                                : resolveFallbackShellPath();
                model.buffer()
                        .appendAnsi(
                                "\r\n\u001B[33m[LOCAL · EXITED]\u001B[0m "
                                        + backendKind.label()
                                        + " ("
                                        + shellDetail
                                        + ") exited after "
                                        + elapsedMs
                                        + "ms (code "
                                        + exitCode
                                        + ") without interactive output.\r\n");
            } else {
                model.buffer()
                        .appendAnsi(
                                "\r\n\u001B[90m[Local shell exited with code "
                                        + exitCode
                                        + "]\u001B[0m\r\n");
            }
            notifyOutput();
        }
        model.markExited(exitCode);
        if (listener != null) {
            listener.onExited(sessionId, exitCode);
        }
    }

    private void emitPrompt() {
        String clean = (currentCwd == null || currentCwd.trim().isEmpty()) ? "~" : currentCwd.trim();
        String home = System.getProperty("user.home", "");
        String label =
                "/".equals(clean)
                        ? "/"
                        : ((!home.isEmpty() && clean.equals(home))
                                ? "~"
                                : (clean.lastIndexOf('/') >= 0
                                                && clean.lastIndexOf('/') + 1 < clean.length()
                                        ? clean.substring(clean.lastIndexOf('/') + 1)
                                        : clean));
        model.buffer().appendAnsi("\u001B[32m" + label + "\u001B[0m $ ");
    }

    private static boolean containsAny(byte[] b, byte x, byte y) {
        for (byte v : b) {
            if (v == x || v == y) {
                return true;
            }
        }
        return false;
    }

    private static boolean isNewlineOnly(byte[] b) {
        for (byte v : b) {
            if (v != '\r' && v != '\n') {
                return false;
            }
        }
        return b.length > 0;
    }

    private static boolean startsWith(byte[] hay, int off, byte[] pre) {
        if (off < 0 || off + pre.length > hay.length) {
            return false;
        }
        for (int i = 0; i < pre.length; i++) {
            if (hay[off + i] != pre[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Scans a CSI escape sequence starting at {@code buf[escIdx] == 0x1B}: returns total byte
     * length to consume if complete, {@code -1} if incomplete at end-of-buffer, or {@code 0} if
     * not a valid CSI sequence.
     */
    private static int scanCsiSequence(byte[] buf, int escIdx) {
        if (escIdx + 1 >= buf.length) {
            return -1;
        }
        if (buf[escIdx + 1] != '[') {
            return 0;
        }
        int maxParams = 16;
        int j = escIdx + 2;
        int scanned = 0;
        while (j < buf.length && scanned < maxParams) {
            int v = buf[j] & 0xFF;
            if (v >= 0x20 && v <= 0x3F) {
                j++;
                scanned++;
            } else {
                break;
            }
        }
        if (j >= buf.length) {
            return scanned < maxParams ? -1 : 0;
        }
        int fin = buf[j] & 0xFF;
        if (fin >= 0x40 && fin <= 0x7E) {
            return (j - escIdx) + 1;
        }
        return 0;
    }

    static int trailingIncompleteUtf8Length(byte[] raw) {
        int len = raw == null ? 0 : raw.length;
        if (len == 0) {
            return 0;
        }
        if ((raw[len - 1] & 0xFF) < 0x80) {
            return 0;
        }
        int contCount = 0;
        int idx = len - 1;
        while (idx >= 0 && contCount < 3 && (raw[idx] & 0xC0) == 0x80) {
            idx--;
            contCount++;
        }
        if (idx < 0) {
            return 0;
        }
        int lead = raw[idx] & 0xFF;
        int expectedLen;
        if (lead >= 0xC2 && lead <= 0xDF) {
            expectedLen = 2;
        } else if (lead >= 0xE0 && lead <= 0xEF) {
            expectedLen = 3;
        } else if (lead >= 0xF0 && lead <= 0xF4) {
            expectedLen = 4;
        } else {
            return 0;
        }
        int actualLen = len - idx;
        return actualLen < expectedLen ? actualLen : 0;
    }

    static byte[] stripBracketedPasteMarkers(byte[] in) {
        if (in == null || in.length < BP_START.length) {
            return in == null ? new byte[0] : in;
        }
        byte[] out = new byte[in.length];
        int w = 0;
        int i = 0;
        while (i < in.length) {
            if (in[i] == 0x1B && startsWith(in, i, BP_START)) {
                i += BP_START.length;
                continue;
            }
            if (in[i] == 0x1B && startsWith(in, i, BP_END)) {
                i += BP_END.length;
                continue;
            }
            out[w++] = in[i++];
        }
        return w == in.length ? in : Arrays.copyOf(out, w);
    }

    static byte[] normalizePipeInputBytes(byte[] raw, boolean[] prevWasCr) {
        if (raw == null || raw.length == 0) {
            return new byte[0];
        }
        boolean prevCr = prevWasCr != null && prevWasCr.length > 0 && prevWasCr[0];
        byte[] out = new byte[raw.length];
        int w = 0;
        for (byte b : raw) {
            if (b == '\r') {
                out[w++] = '\n';
                prevCr = true;
            } else if (b == '\n' && prevCr) {
                prevCr = false;
            } else {
                prevCr = false;
                out[w++] = b;
            }
        }
        if (prevWasCr != null && prevWasCr.length > 0) {
            prevWasCr[0] = prevCr;
        }
        return w == out.length ? out : Arrays.copyOf(out, w);
    }

    static int normalizePipeNewlineBytes(byte[] in, int inLen, byte[] out, boolean[] prevWasCr) {
        if (in == null || inLen <= 0 || out == null) {
            return 0;
        }
        int lim = Math.min(inLen, in.length);
        if (out.length < lim * 2) {
            throw new IllegalArgumentException(
                    "Output buffer length " + out.length + " < required " + (lim * 2));
        }
        boolean prevCr = prevWasCr != null && prevWasCr.length > 0 && prevWasCr[0];
        int w = 0;
        for (int i = 0; i < lim; i++) {
            byte b = in[i];
            if (b == 0x0A && !prevCr) {
                out[w++] = 0x0D;
            }
            out[w++] = b;
            prevCr = (b == 0x0D);
        }
        if (prevWasCr != null && prevWasCr.length > 0) {
            prevWasCr[0] = prevCr;
        }
        return w;
    }

    static boolean hasRunningChildren(Process proc) {
        long pid = safeProcessPid(proc);
        return pid > 0L && !discoverDescendantPids(pid).isEmpty();
    }

    private static long safeProcessPid(Process proc) {
        if (proc == null) {
            return -1L;
        }
        try {
            Object pidObj = Process.class.getMethod("pid").invoke(proc);
            if (pidObj instanceof Number num) {
                return num.longValue();
            }
        } catch (Throwable ignored) {
            // Fall through to Android API 29-33 UNIXProcess "pid" field reflection.
        }
        Class<?> cls = proc.getClass();
        while (cls != null && cls != Object.class) {
            try {
                Field pidField = cls.getDeclaredField("pid");
                pidField.setAccessible(true);
                Object val = pidField.get(proc);
                if (val instanceof Number num) {
                    return num.longValue();
                }
                return -1L;
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            } catch (Throwable ignored) {
                return -1L;
            }
        }
        return -1L;
    }

    private static void signalForegroundDescendants(Process shellProc, int sig) {
        long sp = safeProcessPid(shellProc);
        if (sp <= 0L) {
            return;
        }
        List<Long> desc = discoverDescendantPids(sp);
        for (int i = desc.size() - 1; i >= 0; i--) {
            long cp = desc.get(i);
            if (cp > 0L && cp != sp) {
                sendPosixSignal(cp, sig);
            }
        }
    }

    static List<Long> discoverDescendantPids(long rootPid) {
        if (rootPid <= 0L) {
            return Collections.emptyList();
        }
        Set<Long> seen = new LinkedHashSet<>();
        Deque<Long> q = new ArrayDeque<>();
        q.add(rootPid);
        while (!q.isEmpty()) {
            for (Long c : readDirectChildPids(q.poll())) {
                if (c != null && c > 0L && c != rootPid && seen.add(c)) {
                    q.add(c);
                }
            }
        }
        return new ArrayList<>(seen);
    }

    private static List<Long> readDirectChildPids(long parentPid) {
        Path cp = Paths.get("/proc/" + parentPid + "/task/" + parentPid + "/children");
        if (Files.isReadable(cp)) {
            try {
                String txt = new String(Files.readAllBytes(cp), StandardCharsets.US_ASCII).trim();
                List<Long> res = new ArrayList<>();
                if (!txt.isEmpty()) {
                    for (String tok : txt.split("\\s+")) {
                        try {
                            long pid = Long.parseLong(tok);
                            if (pid > 0L) {
                                res.add(pid);
                            }
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
                return res;
            } catch (IOException ignored) {
            }
        }
        File[] entries = new File("/proc").listFiles();
        if (entries == null) {
            return Collections.emptyList();
        }
        List<Long> res = new ArrayList<>();
        for (File e : entries) {
            String n = e.getName();
            if (n.isEmpty() || !n.chars().allMatch(ch -> ch >= '0' && ch <= '9')) {
                continue;
            }
            try {
                String st =
                        new String(
                                Files.readAllBytes(Paths.get("/proc/" + n + "/stat")),
                                StandardCharsets.US_ASCII);
                int idx = st.lastIndexOf(')');
                if (idx >= 0 && idx + 2 < st.length()) {
                    String[] r = st.substring(idx + 2).trim().split("\\s+");
                    if (r.length >= 2 && Long.parseLong(r[1]) == parentPid) {
                        res.add(Long.parseLong(n));
                    }
                }
            } catch (IOException | NumberFormatException ignored) {
            }
        }
        return res;
    }

    private static void sendPosixSignal(long pid, int sig) {
        if (pid <= 0L) {
            return;
        }
        try {
            Class.forName("android.system.Os")
                    .getMethod("kill", int.class, int.class)
                    .invoke(null, (int) pid, sig);
            return;
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause != null
                    && "android.system.ErrnoException".equals(cause.getClass().getName())) {
                return;
            }
        } catch (Throwable ignored) {
        }
        String flag =
                switch (sig) {
                    case 2 -> "-INT";
                    case 3 -> "-QUIT";
                    case 9 -> "-KILL";
                    default -> "-TERM";
                };
        File androidKill = new File("/system/bin/kill");
        String killBin =
                (androidKill.isFile() && androidKill.canExecute()) ? "/system/bin/kill" : "/bin/kill";
        try {
            new ProcessBuilder(killBin, flag, Long.toString(pid))
                    .redirectErrorStream(true)
                    .start()
                    .waitFor(500L, TimeUnit.MILLISECONDS);
        } catch (Exception ignored) {
        }
    }

    private static boolean exitedDuringStartupProbe(Process proc, long probeMs) {
        if (proc == null) {
            return true;
        }
        if (probeMs <= 0L) {
            return !proc.isAlive();
        }
        try {
            return proc.waitFor(probeMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return !proc.isAlive();
        }
    }

    private static int safeExitValue(Process proc) {
        if (proc == null) {
            return -1;
        }
        try {
            return proc.exitValue();
        } catch (IllegalThreadStateException ignored) {
            return -1;
        }
    }

    private static String drainAvailableSnippet(InputStream in, int maxBytes) {
        if (in == null || maxBytes <= 0) {
            return "";
        }
        try {
            int avail = in.available();
            if (avail <= 0) {
                return "";
            }
            byte[] buf = new byte[Math.min(avail, maxBytes)];
            int n = in.read(buf);
            if (n <= 0) {
                return "";
            }
            return new String(buf, 0, n, StandardCharsets.UTF_8).replace('\r', ' ').replace('\n', ' ').trim();
        } catch (IOException ignored) {
            return "";
        }
    }

    private static String formatShizukuStartupFallbackNotice(int exitCode, String snippet) {
        String detail = (snippet != null && !snippet.isEmpty()) ? (": " + snippet) : "";
        return "\u001B[33m[LOCAL · FALLBACK]\u001B[0m Shizuku rish exited during startup (code "
                + exitCode
                + detail
                + "); using "
                + resolveFallbackShellPath()
                + "\r\n";
    }

    private static void closeStreamQuietly(OutputStream out) {
        if (out == null) {
            return;
        }
        try {
            out.close();
        } catch (IOException ignored) {
        }
    }

    private static void closeStreamQuietly(InputStream in) {
        if (in == null) {
            return;
        }
        try {
            in.close();
        } catch (IOException ignored) {
        }
    }

    private static void destroyAndCloseProcessQuietly(Process p) {
        if (p == null) {
            return;
        }
        try {
            closeStreamQuietly(p.getOutputStream());
            closeStreamQuietly(p.getInputStream());
            closeStreamQuietly(p.getErrorStream());
        } catch (RuntimeException ignored) {
        }
        try {
            p.destroy();
            if (p.isAlive()) {
                p.destroyForcibly();
            }
        } catch (RuntimeException ignored) {
        }
    }

    private void notifyOutput() {
        if (listener != null) {
            listener.onOutput(sessionId);
        }
    }

    static String normalizePipeNewlines(String raw) {
        if (raw == null || raw.isEmpty() || raw.indexOf('\n') < 0) {
            return raw == null ? "" : raw;
        }
        StringBuilder sb = new StringBuilder(raw.length() + 16);
        char prev = 0;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\n' && prev != '\r') {
                sb.append('\r');
            }
            sb.append(c);
            prev = c;
        }
        return sb.toString();
    }

    private static List<String> defaultShellArgv() {
        List<String> argv = new ArrayList<>(1);
        argv.add(resolveFallbackShellPath());
        return argv;
    }

    private static String resolveTmpDir(String safeCwd) {
        if (safeCwd != null && safeCwd.endsWith("/files")) {
            File parent = new File(safeCwd).getParentFile();
            if (parent != null
                    && isCanonicalWritableDir(new File(parent, "cache"), parent.getPath())) {
                return new File(parent, "cache").getPath();
            }
        }
        String sysTmp = System.getProperty("java.io.tmpdir", "");
        if (sysTmp != null && !sysTmp.trim().isEmpty()) {
            File tmp = new File(sysTmp.trim());
            if (tmp.isDirectory() && tmp.canWrite() && tmp.canExecute()) {
                return tmp.getPath();
            }
        }
        return safeCwd;
    }

    private static String resolveSafeCwd(String requestedCwd) {
        if (requestedCwd != null && !requestedCwd.trim().isEmpty()) {
            String trimmed = requestedCwd.trim();
            if (!trimmed.contains("..") && !"/".equals(trimmed)) {
                File dir = new File(trimmed);
                if (dir.isDirectory() && dir.canWrite() && dir.canExecute()) {
                    return dir.getAbsolutePath();
                }
            }
        }
        String appFiles = probeAndroidAppFilesDir();
        if (appFiles != null) {
            return appFiles;
        }
        for (String prop : new String[] {"user.home", "java.io.tmpdir"}) {
            String v = System.getProperty(prop, "");
            if (v != null && !v.trim().isEmpty()) {
                File d = new File(v.trim());
                if (d.isDirectory() && d.canWrite() && d.canExecute()) {
                    return d.getAbsolutePath();
                }
            }
        }
        return "/";
    }

    private static String probeAndroidAppFilesDir() {
        Path cmdline = Paths.get("/proc/self/cmdline");
        if (!Files.isReadable(cmdline)) {
            return null;
        }
        try {
            byte[] raw = Files.readAllBytes(cmdline);
            int end = 0;
            while (end < raw.length && raw[end] != 0) {
                end++;
            }
            if (end <= 0) {
                return null;
            }
            String pkg = new String(raw, 0, end, StandardCharsets.US_ASCII).trim();
            int colon = pkg.indexOf(':');
            if (colon > 0) {
                pkg = pkg.substring(0, colon);
            }
            if (pkg.isEmpty()
                    || pkg.contains("..")
                    || pkg.indexOf('.') < 0
                    || !pkg.chars()
                            .allMatch(
                                    c ->
                                            (c >= 'a' && c <= 'z')
                                                    || (c >= 'A' && c <= 'Z')
                                                    || (c >= '0' && c <= '9')
                                                    || c == '.'
                                                    || c == '_')) {
                return null;
            }
            for (String root : new String[] {"/data/user/0", "/data/data"}) {
                File cand = new File(root + "/" + pkg + "/files");
                if (isCanonicalWritableDir(cand, root)) {
                    return cand.getCanonicalPath();
                }
            }
        } catch (IOException ignored) {
        }
        return null;
    }

    private static boolean isCanonicalWritableDir(File cand, String allowedRoot) {
        try {
            String base = new File(allowedRoot).getCanonicalPath();
            String prefix = base.endsWith("/") ? base : (base + "/");
            return cand.getCanonicalPath().startsWith(prefix)
                    && cand.isDirectory()
                    && cand.canWrite()
                    && cand.canExecute();
        } catch (IOException ignored) {
            return false;
        }
    }
}
