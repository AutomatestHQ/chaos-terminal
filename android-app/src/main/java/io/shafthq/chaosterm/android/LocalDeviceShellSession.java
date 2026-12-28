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
                    cmd.add(resolveFallbackShellPath() + " -i");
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
                    if (dir.isDirectory()) {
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
    private final ProcessLauncher launcher;
    private final OutputListener listener;
    private final Object writeLock = new Object();
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean exitMarked = new AtomicBoolean(false);

    private volatile Process process;
    private volatile OutputStream stdin;
    private volatile Thread readerThread;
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
        this.sessionId = SESSION_ID_PREFIX + SESSION_SEQ.incrementAndGet();
        String safeTitle =
                (title != null && !title.trim().isEmpty()) ? title.trim() : "Local Device Shell";
        this.title = safeTitle;
        this.initialCwd = resolveSafeCwd(initialCwd);
        this.cols = AnsiTerminalBuffer.clampCols(cols);
        this.rows = AnsiTerminalBuffer.clampRows(rows);
        this.listener = listener;
        this.launcher = (launcher != null) ? launcher : DEFAULT_LAUNCHER;
        ShizukuProbe probe = (shizukuProbe != null) ? shizukuProbe : DEFAULT_SHIZUKU_PROBE;
        this.backendKind =
                probe.isShizukuShellAvailable() ? BackendKind.SHIZUKU_UID2000 : BackendKind.SYSTEM_SH;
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
        return sessionId != null && sessionId.startsWith(SESSION_ID_PREFIX);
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
        return !closed.get() && p != null && p.isAlive();
    }

    public void start() throws IOException {
        start(DEFAULT_SHIZUKU_PROBE);
    }

    void start(ShizukuProbe shizukuProbe) throws IOException {
        if (!started.compareAndSet(false, true)) {
            return;
        }
        Process startedProc;
        if (backendKind == BackendKind.SHIZUKU_UID2000 && shizukuProbe != null) {
            List<String> shizukuCmd = shizukuProbe.shizukuShellCommand();
            if (shizukuCmd != null && !shizukuCmd.isEmpty()) {
                try {
                    startedProc = launcher.start(shizukuCmd, initialCwd, cols, rows);
                } catch (IOException shizukuFailed) {
                    this.backendKind = BackendKind.SYSTEM_SH;
                    startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
                }
            } else {
                this.backendKind = BackendKind.SYSTEM_SH;
                startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
            }
        } else {
            startedProc = launcher.start(defaultShellArgv(), initialCwd, cols, rows);
        }

        try {
            this.process = startedProc;
            this.stdin = startedProc.getOutputStream();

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

            final Process procForLoop = startedProc;
            Thread t =
                    new Thread(() -> pumpOutputLoop(procForLoop), "chaosterm-local-sh-" + sessionId);
            t.setDaemon(true);
            this.readerThread = t;
            t.start();
        } catch (Throwable setupError) {
            this.stdin = null;
            this.process = null;
            closed.set(true);
            try {
                startedProc.destroy();
                if (startedProc.isAlive()) {
                    startedProc.destroyForcibly();
                }
            } catch (RuntimeException ignored) {
            }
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
        OutputStream out = this.stdin;
        if (out == null) {
            throw new IOException("Local shell stdin is not open");
        }
        synchronized (writeLock) {
            out.write(bytes);
            out.flush();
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
        OutputStream out = this.stdin;
        this.stdin = null;
        if (out != null) {
            try {
                out.close();
            } catch (IOException ignored) {
            }
        }
        Process p = this.process;
        if (p != null) {
            try {
                p.destroy();
                if (p.isAlive()) {
                    p.destroyForcibly();
                }
            } catch (RuntimeException ignored) {
            }
        }
        if (this.readerThread == null && exitMarked.compareAndSet(false, true)) {
            model.markExited(0);
        }
    }

    private void pumpOutputLoop(Process proc) {
        int exitCode = 0;
        try (InputStream in = proc.getInputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while (!closed.get() && (n = in.read(buf)) != -1) {
                if (n <= 0) {
                    continue;
                }
                String chunk = new String(buf, 0, n, StandardCharsets.UTF_8);
                // Convert bare LF to CRLF for pipe-backed shells without a kernel PTY
                String normalized = normalizePipeNewlines(chunk);
                model.buffer().appendAnsi(normalized);
                notifyOutput();
            }
            exitCode = proc.waitFor();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
            if (!proc.isAlive()) {
                try {
                    exitCode = proc.exitValue();
                } catch (IllegalThreadStateException ignored2) {
                }
            }
        } finally {
            closed.set(true);
            if (exitMarked.compareAndSet(false, true)) {
                model.markExited(exitCode);
                if (listener != null) {
                    listener.onExited(sessionId, exitCode);
                }
            }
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
