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

        // Pin mismatch when updating an existing host fails closed for BOTH pair/v1 and connect URIs (P1 #1)
        String spoofUri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "ff".repeat(32), "", CLIENT_SPKI, "chaosterm", "192.168.10.10", 9443));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.acceptMultiHostPayload(spoofUri, reloaded, null, null));

        String spoofConnectUri =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + "ee".repeat(32)
                        + "&name=Hijack+Mac&os=macos";
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> reloaded.upsertFromConnectUri(spoofConnectUri));

        // Confirmation preview describes target host without mutating store
        String preview = SingleQrPairingIntake.describePendingUriForConfirmation(connectUriMac);
        Assert.assertTrue(preview.contains("192.168.10.20:9443"));
        Assert.assertTrue(preview.contains("macOS"));
        Assert.assertTrue(preview.contains(SPKI_2.substring(0, 8)));

        // P2 #5: DeepLinkReviewUriValidator rejects malformed/userinfo/fragment/oversized wss endpoints
        for (String badWss : new String[] {
            "wss://user@mac.example.invalid/ws",
            "wss:///missing-host",
            "wss://mac.example.invalid/ws#frag",
            "https://mac.example.invalid/ws",
            "wss://mac.example.invalid/" + "a".repeat(520)
        }) {
            String badUri =
                    "chaosterm://connect?host=192.168.10.40&port=9443&spki="
                            + SPKI_1
                            + "&wss="
                            + java.net.URLEncoder.encode(badWss, java.nio.charset.StandardCharsets.UTF_8);
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> io.shafthq.chaosterm.core.DeepLinkReviewUriValidator.parseConnect(badUri));
        }

        // OIDC issuer check rejects bare hostnames without https://
        Assert.assertTrue(
                OidcPkceAuthManager.matchesConfiguredIssuer(
                        "https://idp.example.invalid/", "https://idp.example.invalid"));
        Assert.assertFalse(
                OidcPkceAuthManager.matchesConfiguredIssuer(
                        "idp.example.invalid", "https://idp.example.invalid"));
    }

    @Test
    public void rejectsNextSpkiPinHijackWhileAllowingPrimaryAndPrePinnedNextPromotion() {
        ServerProfileStore store = new ServerProfileStore(inMemoryBacking(), null);
        String existingPrimary = SPKI_1;
        String existingNext = SPKI_2;
        String attackerSpki = "ee".repeat(32);

        // Seed host with existing primary + pre-pinned next SPKI
        String initialConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + existingPrimary
                        + "&next_spki="
                        + existingNext
                        + "&name=Primary+Box&os=linux";
        ServerProfileStore.HostProfile seeded = store.upsertFromConnectUri(initialConnect);
        Assert.assertEquals(seeded.serverSpkiSha256Hex(), existingPrimary);
        Assert.assertEquals(seeded.nextServerSpkiSha256Hex(), existingNext);

        // Attack 1: connect URI places attacker in primary `spki` and victim's primary in `next_spki`
        String hijackPrimaryConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + attackerSpki
                        + "&next_spki="
                        + existingPrimary;
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> store.upsertFromConnectUri(hijackPrimaryConnect));

        // Attack 2: connect URI places attacker in primary `spki` and victim's pre-pinned next in `next_spki`
        String hijackNextConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + attackerSpki
                        + "&next_spki="
                        + existingNext;
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> store.upsertFromConnectUri(hijackNextConnect));

        // Attack 3 & 4: identical attacks via chaosterm://pair/v1 intake
        String hijackPrimaryPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                attackerSpki, existingPrimary, CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.acceptMultiHostPayload(hijackPrimaryPair, store, null, null));

        String hijackNextPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                attackerSpki, existingNext, CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> SingleQrPairingIntake.acceptMultiHostPayload(hijackNextPair, store, null, null));

        // Stored primary pin must remain intact after all hijack attempts
        Assert.assertEquals(
                store.findById(seeded.profileId()).serverSpkiSha256Hex(), existingPrimary);

        // Legitimate update 1: keep existing primary while updating pre-pinned next SPKI
        String keepPrimaryConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + existingPrimary
                        + "&next_spki="
                        + SPKI_3;
        ServerProfileStore.HostProfile keptPrimary = store.upsertFromConnectUri(keepPrimaryConnect);
        Assert.assertEquals(keptPrimary.serverSpkiSha256Hex(), existingPrimary);
        Assert.assertEquals(keptPrimary.nextServerSpkiSha256Hex(), SPKI_3);

        // Legitimate update 2: promote pre-pinned next SPKI (SPKI_3) to primary via pair/v1
        String promoteNextPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                SPKI_3, "", CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        ServerProfileStore.HostProfile promoted =
                SingleQrPairingIntake.acceptMultiHostPayload(promoteNextPair, store, null, null);
        Assert.assertEquals(promoted.serverSpkiSha256Hex(), SPKI_3);
        Assert.assertEquals(promoted.nextServerSpkiSha256Hex(), "");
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

    @Test
    public void shizukuIoExceptionFallsBackToSystemShellAndLifecycleInvariantsHold() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        java.util.concurrent.atomic.AtomicInteger launchAttempts =
                new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicInteger exitCallbacks =
                new java.util.concurrent.atomic.AtomicInteger(0);
        CountDownLatch exitLatch = new CountDownLatch(1);

        LocalDeviceShellSession.ShizukuProbe failingShizuku =
                new LocalDeviceShellSession.ShizukuProbe() {
                    @Override
                    public boolean isShizukuShellAvailable() {
                        return true;
                    }

                    @Override
                    public List<String> shizukuShellCommand() {
                        return List.of("nonexistent-rish-binary-xyz", "-c", "/bin/sh");
                    }
                };
        LocalDeviceShellSession.ProcessLauncher launcher =
                (argv, cwd, cols, rows) -> {
                    int attempt = launchAttempts.incrementAndGet();
                    if (attempt == 1 && "nonexistent-rish-binary-xyz".equals(argv.get(0))) {
                        throw new java.io.IOException("rish not found");
                    }
                    ProcessBuilder pb = new ProcessBuilder(argv);
                    pb.redirectErrorStream(true);
                    return pb.start();
                };

        LocalDeviceShellSession session =
                new LocalDeviceShellSession(
                        "Fallback Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitCallbacks.incrementAndGet();
                                exitLatch.countDown();
                            }
                        },
                        failingShizuku,
                        launcher);
        Assert.assertEquals(session.backendKind(), LocalDeviceShellSession.BackendKind.SHIZUKU_UID2000);
        session.start(failingShizuku);
        try {
            Assert.assertEquals(launchAttempts.get(), 2, "Must fall back to system shell on rish IOException");
            Assert.assertEquals(session.backendKind(), LocalDeviceShellSession.BackendKind.SYSTEM_SH);
            Assert.assertTrue(session.isRunning());
            session.sendInput("exit 0\n");
            Assert.assertTrue(exitLatch.await(3, TimeUnit.SECONDS));
        } finally {
            session.close();
        }
        Assert.assertEquals(exitCallbacks.get(), 1, "onExited must fire exactly once");

        // Verify source invariants for P1 #3, P2 #1, P2 #2, P3 #4
        java.nio.file.Path mainPath = resolveAndroidSource("MainActivity.java");
        String mainSrc = java.nio.file.Files.readString(mainPath);
        Assert.assertTrue(mainSrc.contains("pendingLocalLink = initialLocalLink;"));
        Assert.assertTrue(mainSrc.contains("localShellLaunchExecutor.execute("));
        Assert.assertTrue(mainSrc.contains("confirmAndApplyExternalPairingUri("));

        String wsSrc = java.nio.file.Files.readString(resolveAndroidSource("MtlsWsClient.java"));
        Assert.assertTrue(wsSrc.contains("localsToClose.addAll(localSessionsById.values());"));
        Assert.assertTrue(wsSrc.contains("(hostProf != null)\n                        ? hostProf.internetEndpoint().trim()"));

        String drawerSrc = java.nio.file.Files.readString(resolveAndroidSource("VerticalTabDrawerView.java"));
        Assert.assertTrue(drawerSrc.contains("\"+ Open Local Shell · LOCAL\""));
    }

    private static java.nio.file.Path resolveAndroidSource(String fileName) {
        java.nio.file.Path p =
                java.nio.file.Path.of(
                        "android-app/src/main/java/io/shafthq/chaosterm/android/" + fileName);
        if (!java.nio.file.Files.isRegularFile(p)) {
            p = java.nio.file.Path.of("src/main/java/io/shafthq/chaosterm/android/" + fileName);
        }
        return p;
    }
}
