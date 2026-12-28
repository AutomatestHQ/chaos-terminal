package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AltScreenTouchScrollEngine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import java.io.File;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * JVM unit tests for {@link ServerProfileStore}, multi-host {@link SingleQrPairingIntake},
 * {@link LocalDeviceShellSession} (offline shell, UTF-8 I/O, resize, Ctrl+C, teardown), and
 * primary-screen mouse-tracking touch-scroll routing (#274, #275, #276).
 */
public final class ServerProfileStoreAndLocalShellTest {

    private static final String SPKI_1 = "11".repeat(32);
    private static final String SPKI_2 = "22".repeat(32);
    private static final String SPKI_3 = "33".repeat(32);
    private static final String CLIENT_SPKI = "aa".repeat(32);

    private static ServerProfileStore.KeyValueBacking inMemoryBacking() {
        final Map<String, String> map = new HashMap<>();
        return new ServerProfileStore.KeyValueBacking() {
            @Override
            public String getString(String key) {
                return map.get(key);
            }

            @Override
            public boolean putString(String key, String value) {
                map.put(key, value);
                return true;
            }
        };
    }

    @Test
    public void serverProfileStoreAddsMultipleHostsAcrossOsWithoutWipingPriorProfiles() {
        ServerProfileStore.KeyValueBacking backing = inMemoryBacking();
        ServerProfileStore store = new ServerProfileStore(backing, null);

        String pairUriLinux =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                SPKI_1, "", CLIENT_SPKI, "chaosterm", "192.168.10.10", 9443));
        ServerProfileStore.HostProfile p1 =
                SingleQrPairingIntake.acceptMultiHostPayload(
                        pairUriLinux, store, "Linux Build Box", "linux");

        String connectUriMac =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + SPKI_2
                        + "&name=Mac+Workstation&os=macos&wss=wss%3A%2F%2Fmac.example.invalid%2Fws";
        ServerProfileStore.HostProfile p2 = store.upsertFromConnectUri(connectUriMac);

        String connectUriWin =
                "chaosterm://connect?host=192.168.10.30&port=9443&spki="
                        + SPKI_3
                        + "&name=Windows+Lab&os=windows";
        ServerProfileStore.HostProfile p3 = store.upsertFromConnectUri(connectUriWin);

        Assert.assertEquals(store.listProfiles().size(), 3);
        Assert.assertNotNull(store.findById(p1.profileId()));
        Assert.assertNotNull(store.findById(p2.profileId()));
        Assert.assertNotNull(store.findById(p3.profileId()));
        Assert.assertEquals(p2.internetEndpoint(), "wss://mac.example.invalid/ws");

        Map<String, List<ServerProfileStore.HostProfile>> grouped = store.listGroupedByOs();
        Assert.assertEquals(grouped.get("Linux").size(), 1);
        Assert.assertEquals(grouped.get("macOS").size(), 1);
        Assert.assertEquals(grouped.get("Windows").size(), 1);

        // Reload from backing preserves all 3 hosts and active profile
        ServerProfileStore reloaded = new ServerProfileStore(backing, null);
        Assert.assertEquals(reloaded.listProfiles().size(), 3);
        Assert.assertEquals(reloaded.activeProfileId(), p3.profileId());

        // Pin mismatch when updating an existing host fails closed
        String spoofUri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "ff".repeat(32), "", CLIENT_SPKI, "chaosterm", "192.168.10.10", 9443));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.acceptMultiHostPayload(spoofUri, reloaded, null, null));
    }

    @Test
    public void localDeviceShellRunsOfflineWithUtf8ResizeAndCleanTeardown() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        CountDownLatch outputLatch = new CountDownLatch(1);
        CountDownLatch exitLatch = new CountDownLatch(1);
        AtomicReference<String> seenSid = new AtomicReference<>("");

        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "Offline Local",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {
                                seenSid.set(sessionId);
                                List<AnsiTerminalBuffer.StyledLine> lines =
                                        localModelLines(sessionId);
                                if (lines != null) {
                                    outputLatch.countDown();
                                }
                            }

                            private List<AnsiTerminalBuffer.StyledLine> localModelLines(String sid) {
                                return null;
                            }

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitLatch.countDown();
                            }
                        });
        Assert.assertTrue(LocalDeviceShellSession.isLocalSessionId(local.sessionId()));
        Assert.assertEquals(local.model().backend(), "LOCAL");

        local.start();
        try {
            Assert.assertTrue(local.isRunning());
            local.resize(100, 32);
            Assert.assertEquals(local.cols(), 100);
            Assert.assertEquals(local.rows(), 32);
            local.sendInput("printf 'LOCAL_UTF8_✓_OK\\n'\n");
            long deadline = System.currentTimeMillis() + 3_000L;
            boolean sawToken = false;
            while (System.currentTimeMillis() < deadline) {
                for (AnsiTerminalBuffer.StyledLine line : local.model().buffer().snapshotLines(true)) {
                    if (line.plainText().contains("LOCAL_UTF8_✓_OK")) {
                        sawToken = true;
                        break;
                    }
                }
                if (sawToken) {
                    break;
                }
                Thread.yield();
            }
            Assert.assertTrue(sawToken, "Local shell must stream UTF-8 output into AnsiTerminalBuffer");
            local.sendInterrupt();
            local.sendInput("\nexit 0\n");
            Assert.assertTrue(exitLatch.await(3, TimeUnit.SECONDS), "Local shell must exit cleanly");
        } finally {
            local.close();
            Assert.assertFalse(local.isRunning());
        }
    }

    @Test
    public void viewportTouchRoutingCoversPrimaryScreenMouseTrackingAndAltScreen() {
        Assert.assertTrue(
                ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, false, 1002, false));
        Assert.assertTrue(
                ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, true, 0, true));
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, false, 0, true));
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        true, true, true, false, true, 1002, true));
        Assert.assertTrue(
                AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1000, false));
    }
}
