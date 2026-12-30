package io.shafthq.chaosterm.android;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.RemoteException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.testng.annotations.Test;

// assert-justified: deterministic TestNG + AssertJ suite for ShizukuPtyShellBridge
/** Deterministic TestNG suite for {@link ShizukuPtyShellBridge}. */
public final class ShizukuPtyShellBridgeTest {

    @Test
    public void testBuildShellLaunchPlanUsesToyboxScriptWhenAvailable() {
        ShizukuPtyShellBridge.ShellLaunchPlan plan =
                ShizukuPtyShellBridge.buildShellLaunchPlan(120, 40, "/system/bin/sh", true);
        assertThat(plan.ptyAllocated()).isTrue();
        assertThat(plan.cols()).isEqualTo(120);
        assertThat(plan.rows()).isEqualTo(40);
        assertThat(plan.shellPath()).isEqualTo("/system/bin/sh");
        assertThat(plan.argv())
                .containsExactly(
                        "/system/bin/toybox",
                        "script",
                        "-q",
                        "-c",
                        "stty cols 120 rows 40 2>/dev/null; exec /system/bin/sh -i",
                        "/dev/null");
    }

    @Test
    public void testBuildShellLaunchPlanFallsBackToInteractiveShellPipe() {
        ShizukuPtyShellBridge.ShellLaunchPlan plan =
                ShizukuPtyShellBridge.buildShellLaunchPlan(80, 24, "/system/bin/sh", false);
        assertThat(plan.ptyAllocated()).isFalse();
        assertThat(plan.argv()).containsExactly("/system/bin/sh", "-i");
    }

    @Test
    public void testGeometryClampingDefaultsAndBounds() {
        assertThat(ShizukuPtyShellBridge.clampCols(0)).isEqualTo(80);
        assertThat(ShizukuPtyShellBridge.clampCols(-5)).isEqualTo(80);
        assertThat(ShizukuPtyShellBridge.clampCols(5)).isEqualTo(20);
        assertThat(ShizukuPtyShellBridge.clampCols(999)).isEqualTo(500);

        assertThat(ShizukuPtyShellBridge.clampRows(0)).isEqualTo(24);
        assertThat(ShizukuPtyShellBridge.clampRows(-1)).isEqualTo(24);
        assertThat(ShizukuPtyShellBridge.clampRows(2)).isEqualTo(5);
        assertThat(ShizukuPtyShellBridge.clampRows(400)).isEqualTo(200);
    }

    @Test
    public void testValidateShellPathAcceptsSafePathsAndRejectsInjection() {
        assertThat(ShizukuPtyShellBridge.validateShellPath(null)).isEqualTo("/system/bin/sh");
        assertThat(ShizukuPtyShellBridge.validateShellPath("   ")).isEqualTo("/system/bin/sh");
        assertThat(ShizukuPtyShellBridge.validateShellPath("/data/local/tmp/bash"))
                .isEqualTo("/data/local/tmp/bash");

        for (String bad : Arrays.asList(
                "sh",
                "/system/bin/sh;id",
                "/system/bin/sh && whoami",
                "/system/bin/sh|cat",
                "/system/bin/$(id)",
                "/system/bin/sh\nwhoami",
                "/system/bin/*",
                "/system/bin/sh?",
                "/system/bin/[s]h",
                "/system/bin/sh~",
                "/system/bin/{sh,bash}",
                "/system/bin/../bin/sh",
                "/system//bin/sh",
                "/system/bin/sh/")) {
            assertThatThrownBy(() -> ShizukuPtyShellBridge.validateShellPath(bad))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    public void testClassifyBinderStateCoversUnavailablePermissionRequiredAndReady() {
        ShizukuPtyShellBridge.ProbeResult nullResult =
                ShizukuPtyShellBridge.classifyBinderState(null, null);
        assertThat(nullResult.state()).isEqualTo(ShizukuPtyShellBridge.ShizukuState.UNAVAILABLE);
        assertThat(nullResult.isReady()).isFalse();

        IBinder dead = new FakeBinder(false, false);
        ShizukuPtyShellBridge.ProbeResult deadResult =
                ShizukuPtyShellBridge.classifyBinderState(dead, null);
        assertThat(deadResult.state()).isEqualTo(ShizukuPtyShellBridge.ShizukuState.UNAVAILABLE);

        IBinder alive = new FakeBinder(true, true);
        ShizukuPtyShellBridge.ProbeResult permReq =
                ShizukuPtyShellBridge.classifyBinderState(
                        alive,
                        new ShizukuPtyShellBridge.BinderPermissionInspector() {
                            @Override
                            public boolean isPermissionGranted(IBinder binder) {
                                return false;
                            }

                            @Override
                            public int getRemoteUid(IBinder binder) {
                                return 2000;
                            }
                        });
        assertThat(permReq.state())
                .isEqualTo(ShizukuPtyShellBridge.ShizukuState.PERMISSION_REQUIRED);
        assertThat(permReq.isReady()).isFalse();

        ShizukuPtyShellBridge.ProbeResult ready =
                ShizukuPtyShellBridge.classifyBinderState(
                        alive,
                        new ShizukuPtyShellBridge.BinderPermissionInspector() {
                            @Override
                            public boolean isPermissionGranted(IBinder binder) {
                                return true;
                            }

                            @Override
                            public int getRemoteUid(IBinder binder) {
                                return 2000;
                            }
                        });
        assertThat(ready.state()).isEqualTo(ShizukuPtyShellBridge.ShizukuState.READY_UID2000);
        assertThat(ready.remoteUid()).isEqualTo(2000);
        assertThat(ready.isReady()).isTrue();
    }

    @Test
    public void testRemoteBinderProcessLifecycleAndStreams() throws Exception {
        ByteArrayInputStream stdout =
                new ByteArrayInputStream("uid=2000(shell)\n".getBytes(StandardCharsets.UTF_8));
        ByteArrayInputStream stderr =
                new ByteArrayInputStream("warn\n".getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream stdin = new ByteArrayOutputStream();
        AtomicBoolean alive = new AtomicBoolean(true);
        AtomicInteger destroyCount = new AtomicInteger(0);

        ShizukuPtyShellBridge.RemoteProcessTransport transport =
                new ShizukuPtyShellBridge.RemoteProcessTransport() {
                    @Override
                    public OutputStream outputStream() {
                        return stdin;
                    }

                    @Override
                    public InputStream inputStream() {
                        return stdout;
                    }

                    @Override
                    public InputStream errorStream() {
                        return stderr;
                    }

                    @Override
                    public int waitForExit() {
                        alive.set(false);
                        return 0;
                    }

                    @Override
                    public boolean isAlive() {
                        return alive.get();
                    }

                    @Override
                    public void destroy() {
                        destroyCount.incrementAndGet();
                        alive.set(false);
                    }
                };

        ShizukuPtyShellBridge.RemoteBinderProcess proc =
                new ShizukuPtyShellBridge.RemoteBinderProcess(transport);
        assertThat(proc.isAlive()).isTrue();
        assertThatThrownBy(proc::exitValue).isInstanceOf(IllegalThreadStateException.class);

        proc.getOutputStream().write("id\n".getBytes(StandardCharsets.UTF_8));
        assertThat(stdin.toString(StandardCharsets.UTF_8)).isEqualTo("id\n");

        byte[] outBuf = new byte[32];
        int outLen = proc.getInputStream().read(outBuf);
        assertThat(new String(outBuf, 0, outLen, StandardCharsets.UTF_8))
                .isEqualTo("uid=2000(shell)\n");

        byte[] errBuf = new byte[16];
        int errLen = proc.getErrorStream().read(errBuf);
        assertThat(new String(errBuf, 0, errLen, StandardCharsets.UTF_8)).isEqualTo("warn\n");

        assertThat(proc.waitFor()).isEqualTo(0);
        assertThat(proc.isAlive()).isFalse();
        assertThat(proc.exitValue()).isEqualTo(0);

        proc.destroy();
        proc.destroy();
        assertThat(destroyCount.get()).isEqualTo(1);
    }

    @Test
    public void testRemoteBinderProcessExitValueWhenDiedBeforeWaitFor() {
        AtomicBoolean alive = new AtomicBoolean(false);
        AtomicInteger remoteExit = new AtomicInteger(42);
        ShizukuPtyShellBridge.RemoteProcessTransport transport =
                new ShizukuPtyShellBridge.RemoteProcessTransport() {
                    @Override
                    public OutputStream outputStream() {
                        return new ByteArrayOutputStream();
                    }

                    @Override
                    public InputStream inputStream() {
                        return new ByteArrayInputStream(new byte[0]);
                    }

                    @Override
                    public InputStream errorStream() {
                        return new ByteArrayInputStream(new byte[0]);
                    }

                    @Override
                    public int waitForExit() {
                        alive.set(false);
                        return remoteExit.get();
                    }

                    @Override
                    public boolean isAlive() {
                        return alive.get();
                    }

                    @Override
                    public int exitValue() {
                        return remoteExit.get();
                    }

                    @Override
                    public void destroy() {
                        alive.set(false);
                    }
                };

        ShizukuPtyShellBridge.RemoteBinderProcess proc =
                new ShizukuPtyShellBridge.RemoteBinderProcess(transport);
        assertThat(proc.isAlive()).isFalse();
        assertThat(proc.exitValue()).isEqualTo(42);
    }

    @Test
    public void testRemoteBinderProcessDestroySetsExitCode143BeforeExited() throws Exception {
        AtomicBoolean alive = new AtomicBoolean(true);
        ShizukuPtyShellBridge.RemoteProcessTransport transport =
                new ShizukuPtyShellBridge.RemoteProcessTransport() {
                    @Override
                    public OutputStream outputStream() {
                        return new ByteArrayOutputStream();
                    }

                    @Override
                    public InputStream inputStream() {
                        return new ByteArrayInputStream(new byte[0]);
                    }

                    @Override
                    public InputStream errorStream() {
                        return new ByteArrayInputStream(new byte[0]);
                    }

                    @Override
                    public int waitForExit() {
                        return 0;
                    }

                    @Override
                    public boolean isAlive() {
                        return alive.get();
                    }

                    @Override
                    public int exitValue() {
                        return 0;
                    }

                    @Override
                    public void destroy() {
                        alive.set(false);
                    }
                };

        ShizukuPtyShellBridge.RemoteBinderProcess proc =
                new ShizukuPtyShellBridge.RemoteBinderProcess(transport);
        assertThat(proc.isAlive()).isTrue();
        proc.destroy();
        assertThat(proc.isAlive()).isFalse();
        assertThat(proc.exitValue()).isEqualTo(143);
        assertThat(proc.waitFor()).isEqualTo(143);
        proc.destroy();
        assertThat(proc.exitValue()).isEqualTo(143);
    }

    @Test
    public void testBinderRemoteProcessTransportFailsClosedOnNullRequiredPfds() throws Exception {
        FakeBinder fakeRemote = new FakeBinder(true, true);
        ShizukuPtyShellBridge.PfdTxCaller nullPfd = (remote, txCode) -> null;
        ShizukuPtyShellBridge.IntTxCaller intCaller = (remote, txCode, out) -> false;

        assertThatThrownBy(
                        () ->
                                ShizukuPtyShellBridge.BinderRemoteProcessTransport.open(
                                        fakeRemote, nullPfd, intCaller))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("output stream");

        assertThatThrownBy(
                        () ->
                                ShizukuPtyShellBridge.BinderRemoteProcessTransport
                                        .openRequiredInputStream(
                                                fakeRemote,
                                                ShizukuPtyShellBridge.TX_RP_GET_INPUT_STREAM,
                                                nullPfd))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("input stream");

        try (InputStream err =
                ShizukuPtyShellBridge.BinderRemoteProcessTransport.openOptionalInputStream(
                        fakeRemote, ShizukuPtyShellBridge.TX_RP_GET_ERROR_STREAM, nullPfd)) {
            assertThat(err.read()).isEqualTo(-1);
        }
    }

    @Test
    public void testBinderRemoteProcessTransportIsAliveAndLegacyFallback() {
        AtomicInteger aliveReply = new AtomicInteger(1);
        AtomicBoolean supportAliveTx = new AtomicBoolean(true);
        AtomicInteger exitReply = new AtomicInteger(17);
        AtomicBoolean throwLegacyIllegalThreadState = new AtomicBoolean(false);
        AtomicBoolean throwLegacyIllegalArg = new AtomicBoolean(false);

        FakeBinder fakeRemote =
                new FakeBinder(
                        true,
                        true,
                        (code, data, reply, flags) -> {
                            if (code == ShizukuPtyShellBridge.TX_RP_ALIVE) {
                                return supportAliveTx.get();
                            }
                            return code == ShizukuPtyShellBridge.TX_RP_EXIT_VALUE;
                        });

        ShizukuPtyShellBridge.IntTxCaller caller =
                (remote, txCode, outValue) -> {
                    if (!remote.transact(txCode, null, null, 0)) {
                        return false;
                    }
                    if (txCode == ShizukuPtyShellBridge.TX_RP_ALIVE) {
                        outValue[0] = aliveReply.get();
                        return true;
                    }
                    if (txCode == ShizukuPtyShellBridge.TX_RP_EXIT_VALUE) {
                        if (throwLegacyIllegalThreadState.get()) {
                            throw new IllegalThreadStateException("still running");
                        }
                        if (throwLegacyIllegalArg.get()) {
                            throw new IllegalArgumentException("not exited");
                        }
                        outValue[0] = exitReply.get();
                        return true;
                    }
                    return false;
                };

        ShizukuPtyShellBridge.BinderRemoteProcessTransport transport =
                new ShizukuPtyShellBridge.BinderRemoteProcessTransport(
                        fakeRemote,
                        new ByteArrayOutputStream(),
                        new ByteArrayInputStream(new byte[0]),
                        new ByteArrayInputStream(new byte[0]),
                        caller);

        assertThat(transport.isAlive()).isTrue();
        aliveReply.set(0);
        assertThat(transport.isAlive()).isFalse();
        assertThat(transport.exitValue()).isEqualTo(17);

        // Legacy fallback when TX_RP_ALIVE returns false.
        supportAliveTx.set(false);
        throwLegacyIllegalThreadState.set(true);
        assertThat(transport.isAlive()).isTrue();

        throwLegacyIllegalThreadState.set(false);
        throwLegacyIllegalArg.set(true);
        assertThat(transport.isAlive()).isTrue();

        throwLegacyIllegalArg.set(false);
        assertThat(transport.isAlive()).isFalse();
    }

    @Test
    public void testExtractBinderFromContainerSupplierSurvivesRuntimeExceptions() {
        IBinder fake = new FakeBinder(true, true);
        assertThat(ShizukuPtyShellBridge.extractBinderFromContainerSupplier(() -> fake))
                .isSameAs(fake);
        assertThat(
                        ShizukuPtyShellBridge.extractBinderFromContainerSupplier(
                                () -> {
                                    throw new RuntimeException("BadParcelableException");
                                }))
                .isNull();
        assertThat(ShizukuPtyShellBridge.extractBinderFromBundle(null)).isNull();
    }

    @FunctionalInterface
    private interface TransactHandler {
        boolean transact(int code, Parcel data, Parcel reply, int flags) throws RemoteException;
    }

    private static final class FakeBinder implements IBinder {
        private final boolean alive;
        private final boolean ping;
        private final TransactHandler handler;

        FakeBinder(boolean alive, boolean ping) {
            this(alive, ping, (code, data, reply, flags) -> false);
        }

        FakeBinder(boolean alive, boolean ping, TransactHandler handler) {
            this.alive = alive;
            this.ping = ping;
            this.handler = handler;
        }

        @Override
        public String getInterfaceDescriptor() {
            return ShizukuPtyShellBridge.SHIZUKU_SERVICE_DESCRIPTOR;
        }

        @Override
        public boolean isBinderAlive() {
            return alive;
        }

        @Override
        public boolean pingBinder() {
            return ping;
        }

        @Override
        public IInterface queryLocalInterface(String descriptor) {
            return null;
        }

        @Override
        public void dump(FileDescriptor fd, String[] args) {}

        @Override
        public void dumpAsync(FileDescriptor fd, String[] args) {}

        @Override
        public boolean transact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            return handler.transact(code, data, reply, flags);
        }

        @Override
        public void linkToDeath(DeathRecipient recipient, int flags) {}

        @Override
        public boolean unlinkToDeath(DeathRecipient recipient, int flags) {
            return false;
        }
    }
}
