package io.shafthq.chaosterm.android;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.BadParcelableException;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Zero-AAR Shizuku Binder bridge and Toybox PTY command builder for ChaosTerminal's
 * zero-Gradle APK build.
 *
 * <p>Discovers Shizuku's privileged binder directly through its exported {@code ContentProvider}
 * ({@code content://moe.shizuku.privileged.api.shizuku}) without shipping {@code rikka.shizuku}
 * AAR artifacts or requiring {@code rish} on {@code $PATH}.
 */
public final class ShizukuPtyShellBridge {

    public static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";
    public static final String SHIZUKU_PROVIDER_AUTHORITY = "moe.shizuku.privileged.api.shizuku";
    public static final String SHIZUKU_PROVIDER_URI = "content://" + SHIZUKU_PROVIDER_AUTHORITY;
    public static final String METHOD_GET_BINDER = "getBinder";
    public static final String REPLY_BINDER_KEY = "shizuku:attach-reply-binder";
    public static final String EXTRA_BINDER_CONTAINER = "moe.shizuku.privileged.api.intent.extra.BINDER";
    public static final String ACTION_REQUEST_PERMISSION =
            "moe.shizuku.privileged.api.intent.action.REQUEST_PERMISSION";

    public static final String SHIZUKU_SERVICE_DESCRIPTOR = "moe.shizuku.server.IShizukuService";
    public static final String REMOTE_PROCESS_DESCRIPTOR = "moe.shizuku.server.IRemoteProcess";

    static final int TX_GET_UID = IBinder.FIRST_CALL_TRANSACTION + 3;
    static final int TX_NEW_PROCESS = IBinder.FIRST_CALL_TRANSACTION + 7;
    static final int TX_CHECK_SELF_PERMISSION = IBinder.FIRST_CALL_TRANSACTION + 10;
    static final int TX_REQUEST_PERMISSION = IBinder.FIRST_CALL_TRANSACTION + 11;

    static final int TX_RP_GET_OUTPUT_STREAM = IBinder.FIRST_CALL_TRANSACTION;
    static final int TX_RP_GET_INPUT_STREAM = IBinder.FIRST_CALL_TRANSACTION + 1;
    static final int TX_RP_GET_ERROR_STREAM = IBinder.FIRST_CALL_TRANSACTION + 2;
    static final int TX_RP_WAIT_FOR = IBinder.FIRST_CALL_TRANSACTION + 3;
    static final int TX_RP_EXIT_VALUE = IBinder.FIRST_CALL_TRANSACTION + 4;
    static final int TX_RP_DESTROY = IBinder.FIRST_CALL_TRANSACTION + 5;
    static final int TX_RP_ALIVE = IBinder.FIRST_CALL_TRANSACTION + 6;

    private static final Pattern SAFE_SHELL_PATH_PATTERN = Pattern.compile("^/[A-Za-z0-9._/-]+$");
    private static final int MAX_TOYBOX_LIST_BYTES = 64 * 1024;

    public static final String DEFAULT_SHELL_PATH = "/system/bin/sh";
    public static final String TOYBOX_PATH = "/system/bin/toybox";
    public static final String SCRIPT_PATH = "/system/bin/script";
    public static final int DEFAULT_COLS = 80;
    public static final int DEFAULT_ROWS = 24;
    public static final int MIN_COLS = 20;
    public static final int MAX_COLS = 500;
    public static final int MIN_ROWS = 5;
    public static final int MAX_ROWS = 200;
    public static final int SHELL_UID = 2000;

    private static final int DEFAULT_PERMISSION_REQUEST_CODE = 0x5348;

    public enum ShizukuState {
        UNAVAILABLE,
        PERMISSION_REQUIRED,
        READY_UID2000
    }

    /** Snapshot of a Shizuku binder probe. */
    public static final class ProbeResult {
        private final ShizukuState state;
        private final IBinder serviceBinder;
        private final int remoteUid;
        private final String detail;

        public ProbeResult(ShizukuState state, IBinder serviceBinder, int remoteUid, String detail) {
            this.state = Objects.requireNonNull(state, "state");
            this.serviceBinder = serviceBinder;
            this.remoteUid = remoteUid;
            this.detail = (detail != null) ? detail : "";
        }

        public ShizukuState state() {
            return state;
        }

        public IBinder serviceBinder() {
            return serviceBinder;
        }

        public int remoteUid() {
            return remoteUid;
        }

        public String detail() {
            return detail;
        }

        public boolean isReady() {
            return state == ShizukuState.READY_UID2000 && serviceBinder != null;
        }
    }

    /** Immutable launch plan for either a kernel-PTY Toybox shell or pipe fallback. */
    public static final class ShellLaunchPlan {
        private final List<String> argv;
        private final boolean ptyAllocated;
        private final int cols;
        private final int rows;
        private final String shellPath;

        public ShellLaunchPlan(
                List<String> argv, boolean ptyAllocated, int cols, int rows, String shellPath) {
            this.argv = Collections.unmodifiableList(new ArrayList<>(argv));
            this.ptyAllocated = ptyAllocated;
            this.cols = cols;
            this.rows = rows;
            this.shellPath = shellPath;
        }

        public List<String> argv() {
            return argv;
        }

        public boolean ptyAllocated() {
            return ptyAllocated;
        }

        public int cols() {
            return cols;
        }

        public int rows() {
            return rows;
        }

        public String shellPath() {
            return shellPath;
        }
    }

    /** Query callback for checking binder permission/uid without coupling unit tests to IPC. */
    public interface BinderPermissionInspector {
        boolean isPermissionGranted(IBinder binder) throws RemoteException;

        int getRemoteUid(IBinder binder) throws RemoteException;
    }

    /** Transport backing {@link RemoteBinderProcess} for both live Binder IPC and unit tests. */
    public interface RemoteProcessTransport {
        OutputStream outputStream();

        InputStream inputStream();

        InputStream errorStream();

        int waitForExit() throws InterruptedException;

        boolean isAlive();

        default int exitValue() {
            return 0;
        }

        void destroy();
    }

    /**
     * Standard {@link Process} adapter over Shizuku's remote process transport so
     * {@code LocalDeviceShellSession.ProcessLauncher} consumes privileged shells without {@code rish}.
     */
    public static final class RemoteBinderProcess extends Process {
        private final RemoteProcessTransport transport;
        private final AtomicBoolean destroyed = new AtomicBoolean(false);
        private volatile boolean exited;
        private volatile int exitCode;

        public RemoteBinderProcess(RemoteProcessTransport transport) {
            this.transport = Objects.requireNonNull(transport, "transport");
        }

        @Override
        public OutputStream getOutputStream() {
            return transport.outputStream();
        }

        @Override
        public InputStream getInputStream() {
            return transport.inputStream();
        }

        @Override
        public InputStream getErrorStream() {
            return transport.errorStream();
        }

        @Override
        public int waitFor() throws InterruptedException {
            if (exited) {
                return exitCode;
            }
            int code = transport.waitForExit();
            exitCode = code;
            exited = true;
            return code;
        }

        @Override
        public int exitValue() {
            if (exited) {
                return exitCode;
            }
            if (transport.isAlive()) {
                throw new IllegalThreadStateException("RemoteBinderProcess has not exited");
            }
            int code = transport.exitValue();
            exitCode = code;
            exited = true;
            return code;
        }

        @Override
        public void destroy() {
            if (destroyed.compareAndSet(false, true)) {
                transport.destroy();
                closeQuietly(transport.outputStream());
                closeQuietly(transport.inputStream());
                closeQuietly(transport.errorStream());
                if (!exited) {
                    exitCode = 143;
                    exited = true;
                }
            }
        }

        @Override
        public Process destroyForcibly() {
            destroy();
            return this;
        }

        @Override
        public boolean isAlive() {
            return !exited && !destroyed.get() && transport.isAlive();
        }

        static void closeQuietly(java.io.Closeable closeable) {
            if (closeable == null) {
                return;
            }
            try {
                closeable.close();
            } catch (IOException ignored) {
                // Best-effort cleanup on remote process teardown.
            }
        }
    }

    private final Context context;

    public ShizukuPtyShellBridge(Context context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    /** Probes Shizuku via direct ContentProvider binder discovery and optional reflection fallback. */
    public ProbeResult probe() {
        IBinder binder = discoverServiceBinder(context);
        return classifyBinderState(binder, DEFAULT_INSPECTOR);
    }

    /**
     * Convenience entry point returning a live probe snapshot alongside this bridge instance.
     * Wire into {@code LocalDeviceShellSession} via {@code bridge::startPrivilegedProcess}.
     */
    public static ShizukuPtyShellBridge probeAndLauncher(Context context) {
        ShizukuPtyShellBridge bridge = new ShizukuPtyShellBridge(context);
        bridge.probe();
        return bridge;
    }

    public boolean isShizukuShellAvailable() {
        return probe().isReady();
    }

    /** Discovers the Shizuku {@link IBinder} via ContentProvider with reflection fallback. */
    public static IBinder discoverServiceBinder(Context context) {
        if (context == null) {
            return null;
        }
        try {
            ContentResolver resolver = context.getContentResolver();
            if (resolver != null) {
                Bundle reply = resolver.call(
                        Uri.parse(SHIZUKU_PROVIDER_URI),
                        METHOD_GET_BINDER,
                        null,
                        new Bundle());
                IBinder extracted = extractBinderFromBundle(reply);
                if (extracted != null) {
                    return extracted;
                }
            }
        } catch (RuntimeException ignored) {
            // Provider absent, stopped, or invisible; fall through to optional reflection check.
        }
        return discoverBinderViaReflection();
    }

    static IBinder extractBinderFromBundle(Bundle bundle) {
        if (bundle == null) {
            return null;
        }
        IBinder direct = bundle.getBinder(REPLY_BINDER_KEY);
        if (direct != null) {
            return direct;
        }
        return extractBinderFromContainerSupplier(() -> readBinderContainerCompat(bundle));
    }

    static IBinder extractBinderFromContainerSupplier(Supplier<Object> containerSupplier) {
        if (containerSupplier == null) {
            return null;
        }
        Object container;
        try {
            container = containerSupplier.get();
        } catch (BadParcelableException ignored) {
            return null;
        } catch (RuntimeException ignored) {
            return null;
        }
        if (container instanceof IBinder) {
            return (IBinder) container;
        }
        if (container != null) {
            try {
                Method getter = container.getClass().getMethod("getBinder");
                Object value = getter.invoke(container);
                if (value instanceof IBinder) {
                    return (IBinder) value;
                }
            } catch (ReflectiveOperationException ignored) {
                // Unknown container format; ignore.
            }
        }
        return null;
    }

    @SuppressWarnings("deprecation")
    private static Object readBinderContainerCompat(Bundle bundle) {
        return bundle.get(EXTRA_BINDER_CONTAINER);
    }

    private static IBinder discoverBinderViaReflection() {
        try {
            Class<?> shizukuClass = Class.forName("rikka.shizuku.Shizuku");
            Method ping = shizukuClass.getMethod("pingBinder");
            Object alive = ping.invoke(null);
            if (!Boolean.TRUE.equals(alive)) {
                return null;
            }
            Method getBinder = shizukuClass.getMethod("getBinder");
            Object binder = getBinder.invoke(null);
            return (binder instanceof IBinder) ? (IBinder) binder : null;
        } catch (ReflectiveOperationException ignored) {
            return null;
        }
    }

    /** Classifies the discovered Shizuku binder into a deterministic availability state. */
    public static ProbeResult classifyBinderState(IBinder binder, BinderPermissionInspector inspector) {
        if (binder == null || !binder.isBinderAlive() || !binder.pingBinder()) {
            return new ProbeResult(ShizukuState.UNAVAILABLE, null, -1, "Shizuku binder unavailable");
        }
        if (inspector == null) {
            return new ProbeResult(ShizukuState.PERMISSION_REQUIRED, binder, -1, "No permission inspector");
        }
        try {
            boolean granted = inspector.isPermissionGranted(binder);
            if (!granted) {
                return new ProbeResult(
                        ShizukuState.PERMISSION_REQUIRED, binder, -1, "Shizuku permission required");
            }
            int uid = inspector.getRemoteUid(binder);
            if (uid == SHELL_UID || uid == 0) {
                return new ProbeResult(
                        ShizukuState.READY_UID2000,
                        binder,
                        uid,
                        "Shizuku ready (uid=" + uid + ")");
            }
            return new ProbeResult(
                    ShizukuState.PERMISSION_REQUIRED,
                    binder,
                    uid,
                    "Unexpected Shizuku remote uid=" + uid);
        } catch (SecurityException e) {
            return new ProbeResult(
                    ShizukuState.PERMISSION_REQUIRED, binder, -1, "Shizuku permission denied");
        } catch (RemoteException e) {
            return new ProbeResult(ShizukuState.UNAVAILABLE, null, -1, "Shizuku IPC failed");
        }
    }

    /** Requests Shizuku runtime permission via Binder transaction with broadcast Intent fallback. */
    public static boolean requestPermission(Context context, IBinder binder, int requestCode) {
        int code = (requestCode > 0) ? requestCode : DEFAULT_PERMISSION_REQUEST_CODE;
        if (binder != null && binder.isBinderAlive()) {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(SHIZUKU_SERVICE_DESCRIPTOR);
                data.writeInt(code);
                if (binder.transact(TX_REQUEST_PERMISSION, data, reply, 0)) {
                    reply.readException();
                    return true;
                }
            } catch (RemoteException | SecurityException ignored) {
                // Fall back to explicit broadcast request below.
            } finally {
                reply.recycle();
                data.recycle();
            }
        }
        if (context == null) {
            return false;
        }
        try {
            Intent intent = new Intent(ACTION_REQUEST_PERMISSION);
            intent.setPackage(SHIZUKU_PACKAGE);
            context.sendBroadcast(intent);
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * Starts a privileged remote process via Shizuku's {@code newProcess} Binder transaction,
     * matching {@code LocalDeviceShellSession.ProcessLauncher#start(List, String, int, int)}.
     */
    public Process startPrivilegedProcess(List<String> argv, String cwd, int cols, int rows)
            throws IOException {
        return startPrivilegedProcess(probe(), argv, cwd, cols, rows);
    }

    /**
     * Starts a privileged remote process using a previously captured {@link ProbeResult} so callers
     * do not repeat synchronous Shizuku binder discovery on startup.
     */
    public Process startPrivilegedProcess(
            ProbeResult cachedProbe, List<String> argv, String cwd, int cols, int rows)
            throws IOException {
        ProbeResult result = (cachedProbe != null) ? cachedProbe : probe();
        if (!result.isReady()) {
            throw new IOException("Shizuku unavailable: " + result.detail());
        }
        List<String> effectiveArgv = (argv != null && !argv.isEmpty())
                ? argv
                : buildShellLaunchPlan(cols, rows, DEFAULT_SHELL_PATH, isScriptAppletAvailable()).argv();
        IBinder remoteProcess = transactNewProcess(result.serviceBinder(), effectiveArgv, cwd);
        return new RemoteBinderProcess(BinderRemoteProcessTransport.open(remoteProcess));
    }

    private static IBinder transactNewProcess(IBinder serviceBinder, List<String> argv, String cwd)
            throws IOException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(SHIZUKU_SERVICE_DESCRIPTOR);
            data.writeStringArray(argv.toArray(new String[0]));
            data.writeStringArray(null);
            data.writeString((cwd != null && !cwd.isEmpty()) ? cwd : "/");
            if (!serviceBinder.transact(TX_NEW_PROCESS, data, reply, 0)) {
                throw new IOException("Shizuku newProcess transaction rejected");
            }
            reply.readException();
            IBinder remote = reply.readStrongBinder();
            if (remote == null) {
                throw new IOException("Shizuku newProcess returned null binder");
            }
            return remote;
        } catch (RemoteException e) {
            throw new IOException("Shizuku newProcess IPC error", e);
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    /** Clamps terminal column count to a safe interactive PTY range. */
    public static int clampCols(int cols) {
        if (cols <= 0) {
            return DEFAULT_COLS;
        }
        return Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
    }

    /** Clamps terminal row count to a safe interactive PTY range. */
    public static int clampRows(int rows) {
        if (rows <= 0) {
            return DEFAULT_ROWS;
        }
        return Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
    }

    /** Validates an absolute shell executable path with a strict allowlist and segment checks. */
    public static String validateShellPath(String shellPath) {
        if (shellPath == null || shellPath.trim().isEmpty()) {
            return DEFAULT_SHELL_PATH;
        }
        String trimmed = shellPath.trim();
        if (!SAFE_SHELL_PATH_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid shell path");
        }
        String[] segments = trimmed.split("/", -1);
        for (int i = 1; i < segments.length; i++) {
            String segment = segments[i];
            if (segment.isEmpty() || "..".equals(segment)) {
                throw new IllegalArgumentException("Invalid path segment in shell path");
            }
        }
        return trimmed;
    }

    /**
     * Builds a deterministic shell launch plan, upgrading to a real kernel PTY via
     * {@code /system/bin/toybox script} when the {@code script} applet is available.
     */
    public static ShellLaunchPlan buildShellLaunchPlan(
            int cols, int rows, String shellPath, boolean scriptAppletAvailable) {
        int safeCols = clampCols(cols);
        int safeRows = clampRows(rows);
        String safeShell = validateShellPath(shellPath);
        if (scriptAppletAvailable) {
            String initCmd = "stty cols " + safeCols + " rows " + safeRows
                    + " 2>/dev/null; exec " + safeShell + " -i";
            List<String> argv = Arrays.asList(
                    TOYBOX_PATH, "script", "-q", "-c", initCmd, "/dev/null");
            return new ShellLaunchPlan(argv, true, safeCols, safeRows, safeShell);
        }
        return new ShellLaunchPlan(
                Arrays.asList(safeShell, "-i"),
                false,
                safeCols,
                safeRows,
                safeShell);
    }

    /** Checks whether {@code /system/bin/script} or Toybox's {@code script} applet is executable. */
    public static boolean isScriptAppletAvailable() {
        File direct = new File(SCRIPT_PATH);
        if (direct.canExecute()) {
            return true;
        }
        File toybox = new File(TOYBOX_PATH);
        if (!toybox.canExecute()) {
            return false;
        }
        Process proc = null;
        try {
            proc = new ProcessBuilder(TOYBOX_PATH, "--list").redirectErrorStream(true).start();
            final InputStream in = proc.getInputStream();
            final ByteArrayOutputStream buf = new ByteArrayOutputStream();
            Thread drainer =
                    new Thread(
                            () -> {
                                byte[] chunk = new byte[1024];
                                int total = 0;
                                try {
                                    int n;
                                    while ((n = in.read(chunk)) != -1) {
                                        if (total < MAX_TOYBOX_LIST_BYTES) {
                                            int keep = Math.min(n, MAX_TOYBOX_LIST_BYTES - total);
                                            buf.write(chunk, 0, keep);
                                            total += keep;
                                        }
                                    }
                                } catch (IOException ignored) {
                                    // Stream closed on process termination or timeout.
                                }
                            },
                            "toybox-list-drain");
            drainer.setDaemon(true);
            drainer.start();
            if (!proc.waitFor(2, TimeUnit.SECONDS)) {
                proc.destroyForcibly();
                drainer.join(250L);
                return false;
            }
            drainer.join(500L);
            String list = buf.toString(StandardCharsets.UTF_8.name());
            for (String line : list.split("\\r?\\n")) {
                if ("script".equals(line.trim())) {
                    return true;
                }
            }
            return false;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        } finally {
            if (proc != null) {
                proc.destroy();
            }
        }
    }

    private static final BinderPermissionInspector DEFAULT_INSPECTOR =
            new BinderPermissionInspector() {
                @Override
                public boolean isPermissionGranted(IBinder binder) throws RemoteException {
                    Parcel data = Parcel.obtain();
                    Parcel reply = Parcel.obtain();
                    try {
                        data.writeInterfaceToken(SHIZUKU_SERVICE_DESCRIPTOR);
                        if (!binder.transact(TX_CHECK_SELF_PERMISSION, data, reply, 0)) {
                            return false;
                        }
                        reply.readException();
                        return reply.readInt() == 0;
                    } finally {
                        reply.recycle();
                        data.recycle();
                    }
                }

                @Override
                public int getRemoteUid(IBinder binder) throws RemoteException {
                    Parcel data = Parcel.obtain();
                    Parcel reply = Parcel.obtain();
                    try {
                        data.writeInterfaceToken(SHIZUKU_SERVICE_DESCRIPTOR);
                        if (!binder.transact(TX_GET_UID, data, reply, 0)) {
                            return -1;
                        }
                        reply.readException();
                        return reply.readInt();
                    } finally {
                        reply.recycle();
                        data.recycle();
                    }
                }
            };

    interface PfdTxCaller {
        ParcelFileDescriptor transactPfd(IBinder remote, int txCode);
    }

    interface IntTxCaller {
        boolean transactInt(IBinder remote, int txCode, int[] outValue) throws RemoteException;
    }

    private static final PfdTxCaller PARCEL_PFD_TX_CALLER =
            BinderRemoteProcessTransport::transactPfd;

    private static final IntTxCaller PARCEL_INT_TX_CALLER =
            (remote, txCode, outValue) -> {
                Parcel data = Parcel.obtain();
                Parcel reply = Parcel.obtain();
                try {
                    data.writeInterfaceToken(REMOTE_PROCESS_DESCRIPTOR);
                    if (!remote.transact(txCode, data, reply, 0)) {
                        return false;
                    }
                    reply.readException();
                    outValue[0] = reply.readInt();
                    return true;
                } finally {
                    reply.recycle();
                    data.recycle();
                }
            };

    static final class BinderRemoteProcessTransport implements RemoteProcessTransport {
        private final IBinder remote;
        private final OutputStream out;
        private final InputStream in;
        private final InputStream err;
        private final IntTxCaller intTxCaller;

        static BinderRemoteProcessTransport open(IBinder remote) throws IOException {
            return open(remote, PARCEL_PFD_TX_CALLER, PARCEL_INT_TX_CALLER);
        }

        static BinderRemoteProcessTransport open(
                IBinder remote, PfdTxCaller pfdTxCaller, IntTxCaller intTxCaller)
                throws IOException {
            Objects.requireNonNull(remote, "remote");
            Objects.requireNonNull(pfdTxCaller, "pfdTxCaller");
            Objects.requireNonNull(intTxCaller, "intTxCaller");
            OutputStream out = openOutputStream(remote, pfdTxCaller);
            InputStream in;
            try {
                in = openRequiredInputStream(remote, TX_RP_GET_INPUT_STREAM, pfdTxCaller);
            } catch (IOException | RuntimeException e) {
                RemoteBinderProcess.closeQuietly(out);
                throw e;
            }
            InputStream err;
            try {
                err = openOptionalInputStream(remote, TX_RP_GET_ERROR_STREAM, pfdTxCaller);
            } catch (RuntimeException e) {
                RemoteBinderProcess.closeQuietly(out);
                RemoteBinderProcess.closeQuietly(in);
                throw e;
            }
            return new BinderRemoteProcessTransport(remote, out, in, err, intTxCaller);
        }

        BinderRemoteProcessTransport(
                IBinder remote,
                OutputStream out,
                InputStream in,
                InputStream err,
                IntTxCaller intTxCaller) {
            this.remote = Objects.requireNonNull(remote, "remote");
            this.out = Objects.requireNonNull(out, "out");
            this.in = Objects.requireNonNull(in, "in");
            this.err = Objects.requireNonNull(err, "err");
            this.intTxCaller = Objects.requireNonNull(intTxCaller, "intTxCaller");
        }

        static OutputStream openOutputStream(IBinder binder, PfdTxCaller pfdTxCaller)
                throws IOException {
            ParcelFileDescriptor pfd = pfdTxCaller.transactPfd(binder, TX_RP_GET_OUTPUT_STREAM);
            if (pfd == null) {
                throw new IOException("Shizuku remote process output stream PFD unavailable");
            }
            return new ParcelFileDescriptor.AutoCloseOutputStream(pfd);
        }

        static InputStream openRequiredInputStream(
                IBinder binder, int txCode, PfdTxCaller pfdTxCaller) throws IOException {
            ParcelFileDescriptor pfd = pfdTxCaller.transactPfd(binder, txCode);
            if (pfd == null) {
                throw new IOException(
                        "Shizuku remote process input stream PFD unavailable (tx=" + txCode + ")");
            }
            return new ParcelFileDescriptor.AutoCloseInputStream(pfd);
        }

        static InputStream openOptionalInputStream(
                IBinder binder, int txCode, PfdTxCaller pfdTxCaller) {
            ParcelFileDescriptor pfd = pfdTxCaller.transactPfd(binder, txCode);
            return (pfd != null)
                    ? new ParcelFileDescriptor.AutoCloseInputStream(pfd)
                    : new ByteArrayInputStream(new byte[0]);
        }

        private static ParcelFileDescriptor transactPfd(IBinder binder, int txCode) {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(REMOTE_PROCESS_DESCRIPTOR);
                if (!binder.transact(txCode, data, reply, 0)) {
                    return null;
                }
                reply.readException();
                return reply.readFileDescriptor();
            } catch (RemoteException ignored) {
                return null;
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        @Override
        public OutputStream outputStream() {
            return out;
        }

        @Override
        public InputStream inputStream() {
            return in;
        }

        @Override
        public InputStream errorStream() {
            return err;
        }

        @Override
        public int waitForExit() throws InterruptedException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(REMOTE_PROCESS_DESCRIPTOR);
                if (!remote.transact(TX_RP_WAIT_FOR, data, reply, 0)) {
                    return -1;
                }
                reply.readException();
                return reply.readInt();
            } catch (RemoteException e) {
                return -1;
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        @Override
        public boolean isAlive() {
            if (!remote.isBinderAlive()) {
                return false;
            }
            int[] outValue = new int[1];
            try {
                if (intTxCaller.transactInt(remote, TX_RP_ALIVE, outValue)) {
                    return outValue[0] != 0;
                }
            } catch (RemoteException ignored) {
                return false;
            }
            return isAliveViaExitValueFallback();
        }

        private boolean isAliveViaExitValueFallback() {
            int[] outValue = new int[1];
            try {
                if (!intTxCaller.transactInt(remote, TX_RP_EXIT_VALUE, outValue)) {
                    return false;
                }
                return false;
            } catch (IllegalThreadStateException running) {
                return true;
            } catch (IllegalArgumentException running) {
                return true;
            } catch (RemoteException ignored) {
                return false;
            }
        }

        @Override
        public int exitValue() {
            if (!remote.isBinderAlive()) {
                return -1;
            }
            int[] outValue = new int[1];
            try {
                if (!intTxCaller.transactInt(remote, TX_RP_EXIT_VALUE, outValue)) {
                    return -1;
                }
                return outValue[0];
            } catch (RemoteException ignored) {
                return -1;
            }
        }

        @Override
        public void destroy() {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(REMOTE_PROCESS_DESCRIPTOR);
                remote.transact(TX_RP_DESTROY, data, reply, 0);
            } catch (RemoteException ignored) {
                // Best-effort remote process termination.
            } finally {
                reply.recycle();
                data.recycle();
            }
        }
    }
}
