package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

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
    static final long SHIZUKU_STARTUP_PROBE_MS = 150L;
    static final long SHIZUKU_RAPID_EXIT_FALLBACK_WINDOW_MS = 1_500L;
    static final long RAPID_EXIT_DIAG_WINDOW_MS = 1_500L;

    private static final AtomicInteger SESSION_SEQ = new AtomicInteger(0);

    public enum BackendKind {
        SHIZUKU_UID2000("SHIZUKU"),
        SYSTEM_SH("LOCAL");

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
                env.put("TERM", "xterm-256color");
                env.put("COLORTERM", "truecolor");
                env.put("LANG", "C.UTF-8");
                env.put("COLUMNS", Integer.toString(cols));
                env.put("LINES", Integer.toString(rows));
                if (cwd != null && !cwd.trim().isEmpty()) {
                    File dir = new File(cwd.trim());
                    if (dir.isDirectory() && dir.canExecute()) {
                        pb.directory(dir);
                    }
                }
                return pb.start();
            };

    private final String sessionId;
    private final String title;
    private final String initialCwd;
    private volatile BackendKind backendKind;
    private final TerminalSessionModel model;
    private final ShizukuProbe shizukuProbe;
    private final ProcessLauncher launcher;
    private final OutputListener listener;
    private final long startupProbeMs;
    private final long rapidExitFallbackWindowMs;
    private final Object writeLock = new Object();
    private final Object lifecycleLock = new Object();
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean exitMarked = new AtomicBoolean(false);
    private final AtomicBoolean userInputSent = new AtomicBoolean(false);

    private volatile Process process;
    private volatile OutputStream stdin;
    private volatile Thread readerThread;
    private volatile boolean transitioningFallback = false;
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
        return !closed.get() && (transitioningFallback || (p != null && p.isAlive()));
    }

    public void start() throws IOException {
        start(this.shizukuProbe);
    }

    void start(ShizukuProbe probeOverride) throws IOException {
        if (!started.compareAndSet(false, true)) {
            return;
        }
        if (closed.get()) {
            return;
        }
        ShizukuProbe effectiveProbe =
                (probeOverride != null) ? probeOverride : this.shizukuProbe;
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
            final Process procForLoop = startedProc;
            final boolean allowFallback = launchedShizuku;
            Thread t =
                    new Thread(
                            () -> pumpOutputLoop(procForLoop, startNanos, allowFallback),
                            "chaosterm-local-sh-" + sessionId);
            t.setDaemon(true);
            synchronized (lifecycleLock) {
                if (closed.get()) {
                    destroyAndCloseProcessQuietly(startedProc);
                    return;
                }
                synchronized (writeLock) {
                    this.process = startedProc;
                    this.stdin = startedProc.getOutputStream();
                }
                this.readerThread = t;
            }

            if (fallbackNotice != null && !fallbackNotice.isEmpty()) {
                model.buffer().appendAnsi(fallbackNotice);
            }
            String banner =
                    "\u001B[36m[LOCAL · "
                            + backendKind.label()
                            + "]\u001B[0m Offline local device shell ready ("
                            + cols
                            + "x"
                            + rows
                            + ")\r\n";
            model.buffer().appendAnsi(banner);
            notifyOutput();
            t.start();
        } catch (Throwable setupError) {
            synchronized (lifecycleLock) {
                synchronized (writeLock) {
                    this.stdin = null;
                    this.process = null;
                }
                this.readerThread = null;
                closed.set(true);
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

    public void sendInputBytes(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length == 0 || closed.get()) {
            return;
        }
        synchronized (writeLock) {
            OutputStream out = this.stdin;
            if (out == null || closed.get()) {
                throw new IOException("Local shell stdin is not open");
            }
            out.write(bytes);
            out.flush();
            userInputSent.set(true);
        }
    }

    public void sendInterrupt() {
        if (closed.get()) {
            return;
        }
        try {
            sendInputBytes(new byte[] {0x03});
        } catch (IOException ignored) {
        }
    }

    public void sendSignal(String signalName) {
        if (signalName == null) {
            return;
        }
        String norm = signalName.trim().toUpperCase(Locale.ROOT);
        if ("SIGINT".equals(norm) || "INT".equals(norm)) {
            sendInterrupt();
        } else if ("SIGQUIT".equals(norm) || "QUIT".equals(norm)) {
            try {
                sendInputBytes(new byte[] {0x1C});
            } catch (IOException ignored) {
            }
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
        synchronized (lifecycleLock) {
            synchronized (writeLock) {
                out = this.stdin;
                this.stdin = null;
                p = this.process;
            }
            reader = this.readerThread;
        }
        closeStreamQuietly(out);
        destroyAndCloseProcessQuietly(p);
        if (reader == null && exitMarked.compareAndSet(false, true)) {
            model.markExited(0);
        }
    }

    private void pumpOutputLoop(
            Process initialProc, long initialStartNanos, boolean initialAllowShizukuFallback) {
        int exitCode = 0;
        Process currentProc = initialProc;
        long currentStartNanos = initialStartNanos;
        boolean allowShizukuFallback = initialAllowShizukuFallback;
        try {
            while (!closed.get() && currentProc != null) {
                boolean receivedOutput = false;
                try (InputStream in = currentProc.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while (!closed.get() && (n = in.read(buf)) != -1) {
                        if (n <= 0) {
                            continue;
                        }
                        receivedOutput = true;
                        String chunk = new String(buf, 0, n, StandardCharsets.UTF_8);
                        // Convert bare LF to CRLF for pipe-backed shells without a kernel PTY
                        String normalized = normalizePipeNewlines(chunk);
                        model.buffer().appendAnsi(normalized);
                        notifyOutput();
                    }
                    exitCode = currentProc.waitFor();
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
                                Math.max(0L, System.nanoTime() - currentStartNanos));
                boolean procExited = !currentProc.isAlive();
                if (allowShizukuFallback
                        && procExited
                        && !closed.get()
                        && !userInputSent.get()
                        && elapsedMs <= rapidExitFallbackWindowMs) {
                    transitioningFallback = true;
                    destroyAndCloseProcessQuietly(currentProc);
                    Process fallbackProc = null;
                    try {
                        fallbackProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
                        OutputStream previousStdin;
                        synchronized (lifecycleLock) {
                            if (closed.get()) {
                                destroyAndCloseProcessQuietly(fallbackProc);
                                break;
                            }
                            synchronized (writeLock) {
                                previousStdin = this.stdin;
                                this.process = fallbackProc;
                                this.stdin = fallbackProc.getOutputStream();
                                this.backendKind = BackendKind.SYSTEM_SH;
                            }
                        }
                        closeStreamQuietly(previousStdin);
                        transitioningFallback = false;
                        model.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[33m[LOCAL · FALLBACK]\u001B[0m Shizuku shell exited after "
                                                + elapsedMs
                                                + "ms (code "
                                                + exitCode
                                                + "); switched to "
                                                + resolveFallbackShellPath()
                                                + "\r\n");
                        notifyOutput();
                        currentProc = fallbackProc;
                        currentStartNanos = System.nanoTime();
                        allowShizukuFallback = false;
                        continue;
                    } catch (IOException fallbackError) {
                        transitioningFallback = false;
                        destroyAndCloseProcessQuietly(fallbackProc);
                        model.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[31m[LOCAL · ERROR]\u001B[0m Shizuku shell exited (code "
                                                + exitCode
                                                + ") and fallback "
                                                + resolveFallbackShellPath()
                                                + " failed: "
                                                + fallbackError.getMessage()
                                                + "\r\n");
                        notifyOutput();
                        if (exitCode == 0) {
                            exitCode = 127;
                        }
                        break;
                    }
                }
                transitioningFallback = false;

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
                break;
            }
        } finally {
            transitioningFallback = false;
            closed.set(true);
            if (exitMarked.compareAndSet(false, true)) {
                model.markExited(exitCode);
                if (listener != null) {
                    listener.onExited(sessionId, exitCode);
                }
            }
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

    private static String resolveSafeCwd(String requestedCwd) {
        if (requestedCwd != null && !requestedCwd.trim().isEmpty()) {
            String trimmed = requestedCwd.trim();
            if (!trimmed.contains("..")) {
                File dir = new File(trimmed);
                if (dir.isDirectory()) {
                    return dir.getAbsolutePath();
                }
            }
        }
        String home = System.getProperty("user.home", "/");
        if (home != null && !home.trim().isEmpty() && new File(home).isDirectory()) {
            return home;
        }
        return "/";
    }
}
