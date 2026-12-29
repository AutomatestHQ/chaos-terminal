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
import org.assertj.core.api.Assertions;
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

        Assertions.assertThat(store.listProfiles().size()).isEqualTo(3);
        Assertions.assertThat(store.findById(p1.profileId())).isNotNull();
        Assertions.assertThat(store.findById(p2.profileId())).isNotNull();
        Assertions.assertThat(store.findById(p3.profileId())).isNotNull();
        Assertions.assertThat(p2.internetEndpoint()).isEqualTo("wss://mac.example.invalid/ws");

        Map<String, List<ServerProfileStore.HostProfile>> grouped = store.listGroupedByOs();
        Assertions.assertThat(grouped.get("Linux").size()).isEqualTo(1);
        Assertions.assertThat(grouped.get("macOS").size()).isEqualTo(1);
        Assertions.assertThat(grouped.get("Windows").size()).isEqualTo(1);

        // Reload from backing preserves all 3 hosts and active profile
        ServerProfileStore reloaded = new ServerProfileStore(backing, null);
        Assertions.assertThat(reloaded.listProfiles().size()).isEqualTo(3);
        Assertions.assertThat(reloaded.activeProfileId()).isEqualTo(p3.profileId());

        // Pin mismatch when updating an existing host fails closed for BOTH pair/v1 and connect URIs (P1 #1)
        String spoofUri =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                "ff".repeat(32), "", CLIENT_SPKI, "chaosterm", "192.168.10.10", 9443));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingIntake.acceptMultiHostPayload(spoofUri, reloaded, null, null)).actual();

        String spoofConnectUri =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + "ee".repeat(32)
                        + "&name=Hijack+Mac&os=macos";
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> reloaded.upsertFromConnectUri(spoofConnectUri)).actual();

        // Confirmation preview describes target host without mutating store
        String preview = SingleQrPairingIntake.describePendingUriForConfirmation(connectUriMac);
        Assertions.assertThat(preview.contains("192.168.10.20:9443")).isTrue();
        Assertions.assertThat(preview.contains("macOS")).isTrue();
        Assertions.assertThat(preview.contains(SPKI_2.substring(0, 8))).isTrue();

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
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> io.shafthq.chaosterm.core.DeepLinkReviewUriValidator.parseConnect(badUri)).actual();
        }

        // OIDC issuer check rejects bare hostnames without https://
        Assertions.assertThat(OidcPkceAuthManager.matchesConfiguredIssuer(
                        "https://idp.example.invalid/", "https://idp.example.invalid")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.matchesConfiguredIssuer(
                        "idp.example.invalid", "https://idp.example.invalid")).isFalse();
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
        Assertions.assertThat(seeded.serverSpkiSha256Hex()).isEqualTo(existingPrimary);
        Assertions.assertThat(seeded.nextServerSpkiSha256Hex()).isEqualTo(existingNext);

        // Attack 1: connect URI places attacker in primary `spki` and victim's primary in `next_spki`
        String hijackPrimaryConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + attackerSpki
                        + "&next_spki="
                        + existingPrimary;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> store.upsertFromConnectUri(hijackPrimaryConnect)).actual();

        // Attack 2: connect URI places attacker in primary `spki` and victim's pre-pinned next in `next_spki`
        String hijackNextConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + attackerSpki
                        + "&next_spki="
                        + existingNext;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> store.upsertFromConnectUri(hijackNextConnect)).actual();

        // Attack 3 & 4: identical attacks via chaosterm://pair/v1 intake
        String hijackPrimaryPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                attackerSpki, existingPrimary, CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingIntake.acceptMultiHostPayload(hijackPrimaryPair, store, null, null)).actual();

        String hijackNextPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                attackerSpki, existingNext, CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> SingleQrPairingIntake.acceptMultiHostPayload(hijackNextPair, store, null, null)).actual();

        // Stored primary pin must remain intact after all hijack attempts
        Assertions.assertThat(store.findById(seeded.profileId()).serverSpkiSha256Hex()).isEqualTo(existingPrimary);

        // Legitimate update 1: keep existing primary while updating pre-pinned next SPKI
        String keepPrimaryConnect =
                "chaosterm://connect?host=192.168.10.50&port=9443&spki="
                        + existingPrimary
                        + "&next_spki="
                        + SPKI_3;
        ServerProfileStore.HostProfile keptPrimary = store.upsertFromConnectUri(keepPrimaryConnect);
        Assertions.assertThat(keptPrimary.serverSpkiSha256Hex()).isEqualTo(existingPrimary);
        Assertions.assertThat(keptPrimary.nextServerSpkiSha256Hex()).isEqualTo(SPKI_3);

        // Legitimate update 2: promote pre-pinned next SPKI (SPKI_3) to primary via pair/v1
        String promoteNextPair =
                SingleQrPairingCodec.encode(
                        new SingleQrPairingCodec.Payload(
                                SPKI_3, "", CLIENT_SPKI, "chaosterm", "192.168.10.50", 9443));
        ServerProfileStore.HostProfile promoted =
                SingleQrPairingIntake.acceptMultiHostPayload(promoteNextPair, store, null, null);
        Assertions.assertThat(promoted.serverSpkiSha256Hex()).isEqualTo(SPKI_3);
        Assertions.assertThat(promoted.nextServerSpkiSha256Hex()).isEqualTo("");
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
        Assertions.assertThat(LocalDeviceShellSession.isLocalSessionId(local.sessionId())).isTrue();
        Assertions.assertThat(local.model().backend()).isEqualTo("LOCAL");

        local.start();
        try {
            Assertions.assertThat(local.isRunning()).isTrue();
            local.resize(100, 32);
            Assertions.assertThat(local.cols()).isEqualTo(100);
            Assertions.assertThat(local.rows()).isEqualTo(32);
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
            Assertions.assertThat(sawToken).as("%s", "Local shell must stream UTF-8 output into AnsiTerminalBuffer").isTrue();
            local.sendInterrupt();
            local.sendInput("\nexit 0\n");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).as("%s", "Local shell must exit cleanly").isTrue();
        } finally {
            local.close();
            Assertions.assertThat(local.isRunning()).isFalse();
        }
    }

    @Test
    public void viewportTouchRoutingCoversPrimaryScreenMouseTrackingAndAltScreen() {
        Assertions.assertThat(ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, false, 1002, false)).isTrue();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, true, 0, true)).isTrue();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        false, true, true, false, false, 0, true)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldRouteTouchScrollToTerminal(
                        true, true, true, false, true, 1002, true)).isFalse();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1000, false)).isTrue();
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
        Assertions.assertThat(session.backendKind()).isEqualTo(LocalDeviceShellSession.BackendKind.SHIZUKU_UID2000);
        session.start(failingShizuku);
        try {
            Assertions.assertThat(launchAttempts.get()).as("%s", "Must fall back to system shell on rish IOException").isEqualTo(2);
            Assertions.assertThat(session.backendKind()).isEqualTo(LocalDeviceShellSession.BackendKind.SYSTEM_SH);
            Assertions.assertThat(session.isRunning()).isTrue();
            session.sendInput("exit 0\n");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            session.close();
        }
        Assertions.assertThat(exitCallbacks.get()).as("%s", "onExited must fire exactly once").isEqualTo(1);

        // Verify source invariants for P1 #3, P2 #1, P2 #2, P3 #4, and #278
        java.nio.file.Path mainPath = resolveAndroidSource("MainActivity.java");
        String mainSrc = java.nio.file.Files.readString(mainPath);
        Assertions.assertThat(mainSrc.contains("pendingLocalLink = initialLocalLink;")).isTrue();
        Assertions.assertThat(mainSrc.contains("localShellLaunchExecutor.execute(")).isTrue();
        Assertions.assertThat(mainSrc.contains("confirmAndApplyExternalPairingUri(")).isTrue();
        Assertions.assertThat(mainSrc.contains("shouldSurfaceDeferredPairingNotice(")).isTrue();
        Assertions.assertThat(mainSrc.contains("DEFERRED_PAIRING_URI_LOCAL_NOTICE")).isTrue();
        Assertions.assertThat(mainSrc.contains("STATE_PENDING_PAIRING_URI")).isTrue();

        String authSrc =
                java.nio.file.Files.readString(
                        resolveAndroidSource("AuthAndLockScreensController.java"));
        Assertions.assertThat(authSrc.contains("describePendingUriForConfirmation(")).isTrue();
        Assertions.assertThat(authSrc.contains("rawUri, serverProfileStore")).isTrue();
        Assertions.assertThat(authSrc.contains("isBlockedByExistingHostPin(")).isTrue();

        String wsSrc = java.nio.file.Files.readString(resolveAndroidSource("MtlsWsClient.java"));
        Assertions.assertThat(wsSrc.contains("localsToClose.addAll(localSessionsById.values());")).isTrue();
        Assertions.assertThat(wsSrc.contains("(hostProf != null)\n                        ? hostProf.internetEndpoint().trim()")).isTrue();

        String drawerSrc = java.nio.file.Files.readString(resolveAndroidSource("VerticalTabDrawerView.java"));
        Assertions.assertThat(drawerSrc.contains("\"+ Local\"")).isTrue();
        Assertions.assertThat(drawerSrc.contains("\"+ Open Local Shell · LOCAL\"")).isFalse();
        Assertions.assertThat(drawerSrc.contains("LOCAL DEVICE")).isFalse();
        Assertions.assertThat(drawerSrc.contains("formatCollapsedHostSubtitle(")).isTrue();
        Assertions.assertThat(drawerSrc.contains("formatHostsToggleLabel(")).isTrue();
        Assertions.assertThat(drawerSrc.contains("hostsExpandedScroll")).isTrue();
    }

    @Test
    public void canonicalHostMatchingCoversTrailingDotIpv6BracketsAndLoopbackAliases() {
        ServerProfileStore store = new ServerProfileStore(inMemoryBacking(), null);
        String attackerSpki = "ee".repeat(32);

        // 1. Trailing dot canonicalization
        ServerProfileStore.HostProfile fqdn =
                store.upsertFromConnectUri(
                        "chaosterm://connect?host=workstation.lan&port=9443&spki="
                                + SPKI_1
                                + "&name=FQDN+Box&os=linux");
        Assertions.assertThat(store.findByHostIgnoreCase("workstation.lan.")).isEqualTo(fqdn);
        Assertions.assertThat(store.findByHostIgnoreCase("WORKSTATION.LAN..")).isEqualTo(fqdn);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                store.upsertFromConnectUri(
                                        "chaosterm://connect?host=workstation.lan.&port=9443&spki="
                                                + attackerSpki));

        // 2. IPv6 brackets, zero-compression, zone IDs, and IPv4-mapped IPv6
        ServerProfileStore.HostProfile v6 =
                store.upsertFromConnectUri(
                        "chaosterm://connect?host=%5B2001%3Adb8%3A%3A1%5D&port=9443&spki="
                                + SPKI_2
                                + "&name=IPv6+Box&os=linux");
        Assertions.assertThat(store.findByHostIgnoreCase("2001:db8::1")).isEqualTo(v6);
        Assertions.assertThat(store.findByHostIgnoreCase("[2001:0DB8:0:0:0:0:0:1]"))
                .isEqualTo(v6);
        Assertions.assertThat(store.findByHostIgnoreCase("[2001:db8::1%wlan0]")).isEqualTo(v6);
        Assertions.assertThat(store.findByHostIgnoreCase("[2001:db8::1].")).isEqualTo(v6);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                store.upsertFromConnectUri(
                                        "chaosterm://connect?host=2001%3A0db8%3A%3A1&port=9443&spki="
                                                + attackerSpki));

        ServerProfileStore.HostProfile v4 =
                store.upsertFromConnectUri(
                        "chaosterm://connect?host=192.168.10.10&port=9443&spki="
                                + SPKI_3
                                + "&name=IPv4+Box&os=linux");
        Assertions.assertThat(store.findByHostIgnoreCase("::ffff:192.168.10.10")).isEqualTo(v4);
        Assertions.assertThat(store.findByHostIgnoreCase("[::ffff:192.168.10.10]")).isEqualTo(v4);

        // 3. Loopback aliases (localhost / 127.0.0.1 / ::1 / expanded / IPv4-mapped)
        ServerProfileStore.HostProfile loopback =
                store.upsertFromConnectUri(
                        "chaosterm://connect?host=localhost&port=9443&spki="
                                + "44".repeat(32)
                                + "&name=Loopback+Box&os=linux");
        Assertions.assertThat(store.findByHostIgnoreCase("LOCALHOST.")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("127.0.0.1")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("127.0.0.2")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("::1")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("[::1]")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("[::1%lo]")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("0:0:0:0:0:0:0:1")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("[::ffff:127.0.0.1]")).isEqualTo(loopback);
        Assertions.assertThat(store.findByHostIgnoreCase("::127.0.0.1")).isEqualTo(loopback);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                store.upsertFromConnectUri(
                                        "chaosterm://connect?host=127.0.0.1&port=9443&spki="
                                                + attackerSpki));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                store.upsertFromConnectUri(
                                        "chaosterm://connect?host=%5B%3A%3A1%5D&port=9443&spki="
                                                + attackerSpki));

        // 4. Ambiguous leading-zero IPv4 octets are not parsed as decimal, and bracket/zone stripping is IPv6-only
        Assertions.assertThat(ServerProfileStore.canonicalizeHost("0177.0.0.1"))
                .isEqualTo("0177.0.0.1")
                .isNotEqualTo("177.0.0.1");
        Assertions.assertThat(ServerProfileStore.canonicalizeHost("010.0.0.1"))
                .isEqualTo("010.0.0.1")
                .isNotEqualTo("10.0.0.1");
        Assertions.assertThat(ServerProfileStore.canonicalizeHost("::ffff:0177.0.0.1"))
                .isEqualTo("::ffff:0177.0.0.1")
                .isNotEqualTo("177.0.0.1");
        Assertions.assertThat(ServerProfileStore.canonicalizeHost("[workstation.lan]"))
                .isEqualTo("[workstation.lan]");
        Assertions.assertThat(ServerProfileStore.canonicalizeHost("workstation.lan%foo"))
                .isEqualTo("workstation.lan%foo");

        // 5. Non-loopback hostnames starting with 127. and blank/dot-only inputs do not falsely match
        Assertions.assertThat(store.findByHostIgnoreCase("127.example.invalid")).isNull();
        Assertions.assertThat(store.findByHostIgnoreCase(null)).isNull();
        Assertions.assertThat(store.findByHostIgnoreCase("")).isNull();
        Assertions.assertThat(store.findByHostIgnoreCase(".")).isNull();
        Assertions.assertThat(store.findByHostIgnoreCase("...")).isNull();
    }

    @Test
    public void unsealedPlaceholderGuardFailsClosedInLockedOrSealedBuilds() {
        String realPin = SPKI_1;
        String placeholder = ServerProfileStore.UNSEALED_PLACEHOLDER_SPKI_SHA256_HEX;

        // Unsealed build with placeholder compile-time default exempts ONLY empty/placeholder
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin(
                                placeholder, placeholder, false))
                .isTrue();
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin("", placeholder, false))
                .isTrue();
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin(realPin, placeholder, false))
                .isFalse();

        // Locked production build NEVER exempts placeholder or empty pins
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin(placeholder, placeholder, true))
                .isFalse();
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin("", placeholder, true))
                .isFalse();

        // Compile-time sealed pin (not equal to empty-SHA256) NEVER exempts itself or empty pins
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin(realPin, realPin, false))
                .isFalse();
        Assertions.assertThat(
                        ServerProfileStore.isUnsealedPlaceholderPin(placeholder, realPin, false))
                .isFalse();
        Assertions.assertThat(ServerProfileStore.isUnsealedPlaceholderPin("", realPin, false))
                .isFalse();

        // ServerProfileStore configured with LOCKED_PRODUCTION_BUILD=true rejects replacing placeholder
        java.util.Properties lockedProps = new java.util.Properties();
        lockedProps.setProperty("LOCKED_PRODUCTION_BUILD", "true");
        lockedProps.setProperty("DEFAULT_CHAOS_HOST", "192.168.10.99");
        lockedProps.setProperty("PINNED_CHAOS_SPKI_SHA256_HEX", placeholder);
        AndroidLockConfig lockedCfg = AndroidLockConfig.fromProperties(lockedProps);
        ServerProfileStore lockedStore = new ServerProfileStore(inMemoryBacking(), lockedCfg);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                lockedStore.upsertFromConnectUri(
                                        "chaosterm://connect?host=192.168.10.99&port=9443&spki="
                                                + SPKI_2));

        // Asset-sealed real pin rejects replacing an empty-pin host even when LOCKED_PRODUCTION_BUILD=false
        java.util.Properties assetSealedProps = new java.util.Properties();
        assetSealedProps.setProperty("LOCKED_PRODUCTION_BUILD", "false");
        assetSealedProps.setProperty("DEFAULT_CHAOS_HOST", "192.168.10.88");
        assetSealedProps.setProperty("PINNED_CHAOS_SPKI_SHA256_HEX", realPin);
        AndroidLockConfig assetSealedCfg = AndroidLockConfig.fromProperties(assetSealedProps);
        ServerProfileStore assetSealedStore =
                new ServerProfileStore(inMemoryBacking(), assetSealedCfg);
        assetSealedStore.upsertProfile(
                new ServerProfileStore.HostProfile(
                        "host-empty-pin",
                        "Empty Pin Host",
                        ServerProfileStore.OS_LINUX,
                        "192.168.10.77",
                        9443,
                        "",
                        "",
                        "",
                        1L));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                assetSealedStore.upsertFromConnectUri(
                                        "chaosterm://connect?host=192.168.10.77&port=9443&spki="
                                                + SPKI_2));
    }

    @Test
    public void deferredPairingUriNoticeTriggersOnlyWhenOfflineWithPendingUri() {
        String uri =
                "chaosterm://connect?host=192.168.10.20&port=9443&spki="
                        + SPKI_1
                        + "&os=linux";
        Assertions.assertThat(MainActivity.shouldSurfaceDeferredPairingNotice(uri, false)).isTrue();
        Assertions.assertThat(MainActivity.shouldSurfaceDeferredPairingNotice(uri, true)).isFalse();
        Assertions.assertThat(MainActivity.shouldSurfaceDeferredPairingNotice(null, false))
                .isFalse();
        Assertions.assertThat(MainActivity.shouldSurfaceDeferredPairingNotice("   ", false))
                .isFalse();
        Assertions.assertThat(MainActivity.DEFERRED_PAIRING_URI_LOCAL_NOTICE)
                .containsIgnoringCase("deferred")
                .containsIgnoringCase("local");
    }

    @Test
    public void localShellNormalizesCrInputStripsUnnegotiatedBracketedPasteAndEmitsShBanner()
            throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        // Unit-check stateful ICRNL helper across chunk boundary
        boolean[] inState = new boolean[] {false};
        byte[] part1 =
                LocalDeviceShellSession.normalizePipeInputBytes(
                        "echo A\r".getBytes(java.nio.charset.StandardCharsets.UTF_8), inState);
        byte[] part2 =
                LocalDeviceShellSession.normalizePipeInputBytes(
                        "\necho B\r\necho C\r".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        inState);
        Assertions.assertThat(new String(part1, java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("echo A\n");
        Assertions.assertThat(new String(part2, java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("echo B\necho C\n");

        // Unit-check bracketed paste marker stripping
        byte[] stripped =
                LocalDeviceShellSession.stripBracketedPasteMarkers(
                        "\u001B[200~printf 'BP_OK'\u001B[201~"
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Assertions.assertThat(new String(stripped, java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("printf 'BP_OK'");

        CountDownLatch exitLatch = new CountDownLatch(1);
        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "RC1-RC4 Shell",
                        "/",
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitLatch.countDown();
                            }
                        });
        Assertions.assertThat(local.backendKind())
                .isEqualTo(LocalDeviceShellSession.BackendKind.SYSTEM_SH);
        Assertions.assertThat(local.backendKind().label()).isEqualTo("SH");
        Assertions.assertThat(local.model().cwd()).isNotEqualTo("/");

        local.start();
        try {
            String initial = bufferText(local);
            Assertions.assertThat(initial)
                    .contains("[LOCAL · SH] Offline local device shell ready (80x24)");
            Assertions.assertThat(initial).contains(" $ ");

            // Bare CR executes command (RC-1) and unnegotiated bracketed paste markers are stripped (RC-2)
            local.sendInput("\u001B[200~printf 'CR_TOKEN_%s\\n' 1\u001B[201~");
            local.sendInput("\r");
            // Chunk-split CRLF should execute cleanly as a single newline
            local.sendInput("\nprintf 'CR_TOKEN_%s\\n' 2\r");
            local.sendInput("\n");
            Assertions.assertThat(awaitBufferContains(local, "CR_TOKEN_1", 3_000L)).isTrue();
            Assertions.assertThat(awaitBufferContains(local, "CR_TOKEN_2", 3_000L)).isTrue();
            Assertions.assertThat(bufferText(local)).doesNotContain("[200~").doesNotContain("[201~");

            // Line discipline: backspace, Ctrl+U, Ctrl+L, history up (RC-5)
            local.sendInput("printf 'TYPO_Z'");
            local.sendInputBytes(new byte[] {0x7F, 0x7F});
            local.sendInput("OK\\n'\r");
            Assertions.assertThat(awaitBufferContains(local, "TYPO_OK", 3_000L)).isTrue();

            local.sendInput("garbage");
            local.sendInputBytes(new byte[] {0x15}); // Ctrl+U
            local.sendInputBytes(new byte[] {0x0C}); // Ctrl+L
            local.sendInput("printf 'AFTER_CTRL_L\\n'\r");
            Assertions.assertThat(awaitBufferContains(local, "AFTER_CTRL_L", 3_000L)).isTrue();

            local.sendInput("exit 0\r");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            local.close();
        }
    }

    @Test
    public void localShellStreamsSplitUtf8AndStatefulOnlcrWithoutMojibake() {
        boolean[] outState = new boolean[] {false};
        byte[] outBuf = new byte[64];
        int n1 =
                LocalDeviceShellSession.normalizePipeNewlineBytes(
                        new byte[] {'A', 0x0D}, 2, outBuf, outState);
        int n2 =
                LocalDeviceShellSession.normalizePipeNewlineBytes(
                        new byte[] {0x0A, 'B', 0x0A}, 3, outBuf, outState);
        // Verify first chunk ended with CR and second chunk swallowed duplicate CR insertion
        Assertions.assertThat(n1).isEqualTo(2);
        Assertions.assertThat(outState[0]).isFalse();
        Assertions.assertThat(n2).isEqualTo(4); // LF, 'B', CR, LF

        // Feed 3-byte UTF-8 checkmark (E2 9C 93) 1 byte at a time into AnsiTerminalBuffer
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer();
        buf.resize(80, 24);
        byte[] utf8 =
                "OK_\u2713_\uD83D\uDE80_END\r\n"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        boolean[] streamState = new boolean[] {false};
        byte[] oneOut = new byte[2];
        for (byte b : utf8) {
            int k =
                    LocalDeviceShellSession.normalizePipeNewlineBytes(
                            new byte[] {b}, 1, oneOut, streamState);
            buf.feedBytes(oneOut, 0, k);
        }
        StringBuilder rendered = new StringBuilder();
        for (AnsiTerminalBuffer.StyledLine line : buf.snapshotLines(true)) {
            rendered.append(line.plainText());
        }
        Assertions.assertThat(rendered.toString()).contains("OK_\u2713_\uD83D\uDE80_END");
    }

    @Test
    public void localShellCtrlCInterruptsForegroundChildCtrlDExitsAndEnterRespawns()
            throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        java.util.concurrent.atomic.AtomicInteger exitCount =
                new java.util.concurrent.atomic.AtomicInteger(0);
        CountDownLatch firstExitLatch = new CountDownLatch(1);
        CountDownLatch secondExitLatch = new CountDownLatch(1);
        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "Signal & Respawn Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                int count = exitCount.incrementAndGet();
                                if (count == 1) {
                                    firstExitLatch.countDown();
                                } else if (count == 2) {
                                    secondExitLatch.countDown();
                                }
                            }
                        });
        local.start();
        try {
            // Start a foreground sleep 30 child, wait for child PID to appear, then Ctrl+C
            local.sendInput("printf 'SLEEP_%s\\n' START; sleep 30\r");
            Assertions.assertThat(awaitBufferContains(local, "SLEEP_START", 3_000L)).isTrue();
            Assertions.assertThat(local.model().isWorking()).isTrue();
            Assertions.assertThat(
                            awaitCondition(
                                    () ->
                                            LocalDeviceShellSession.hasRunningChildren(
                                                    local.processForTest()),
                                    2_000L))
                    .isTrue();
            local.sendInterrupt();
            Assertions.assertThat(awaitBufferContains(local, "^C", 2_000L)).isTrue();
            Assertions.assertThat(local.isRunning()).isTrue();

            // Parent interactive shell must stay alive for a follow-up command
            local.sendInput("printf 'ALIVE_%s_SIGINT\\n' AFTER\r");
            Assertions.assertThat(awaitBufferContains(local, "ALIVE_AFTER_SIGINT", 3_000L))
                    .isTrue();

            // Ctrl+D on empty draft with no running child closes stdin and exits cleanly (EOF)
            Assertions.assertThat(
                            awaitCondition(
                                    () ->
                                            !LocalDeviceShellSession.hasRunningChildren(
                                                    local.processForTest()),
                                    2_000L))
                    .isTrue();
            local.sendInputBytes(new byte[] {0x04});
            Assertions.assertThat(firstExitLatch.await(3, TimeUnit.SECONDS)).isTrue();
            Assertions.assertThat(local.isRunning()).isFalse();

            // RC-7: Enter respawns a fresh shell process in-place after exit
            local.sendInput("\r");
            Assertions.assertThat(local.isRunning()).isTrue();
            local.sendInput("printf 'RESPAWNED_%s\\n' OK\r");
            Assertions.assertThat(awaitBufferContains(local, "RESPAWNED_OK", 3_000L)).isTrue();

            local.sendInput("exit 0\r");
            Assertions.assertThat(secondExitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            local.close();
            Assertions.assertThat(local.isRunning()).isFalse();
        }
    }

    @Test
    public void localShellExitsPromptlyWhenBackgroundChildHoldsStdoutOpen() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        CountDownLatch exitLatch = new CountDownLatch(1);
        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "BG Child Exit Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitLatch.countDown();
                            }
                        });
        local.start();
        try {
            local.sendInput("sleep 10 &\nexit 0\n");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS))
                    .as("Shell exit must not hang on background child holding inherited stdout")
                    .isTrue();
            Assertions.assertThat(local.isRunning()).isFalse();
        } finally {
            local.close();
        }
    }

    @Test
    public void localShellPreservesSplitMultibyteUtf8AndStripsSplitBracketedPasteMarkers()
            throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        CountDownLatch exitLatch = new CountDownLatch(1);
        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "Split UTF-8 & BP Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitLatch.countDown();
                            }
                        });
        local.start();
        try {
            // Split 3-byte UTF-8 checkmark (E2 9C 93) mid-character across sendInputBytes calls
            byte[] cmd =
                    "printf 'UTF8_\u2713\\n'\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            int splitIdx = -1;
            for (int i = 0; i < cmd.length; i++) {
                if ((cmd[i] & 0xFF) == 0xE2) {
                    splitIdx = i + 2; // cut between 0x9C and 0x93
                    break;
                }
            }
            Assertions.assertThat(splitIdx).isGreaterThan(0);
            local.sendInputBytes(java.util.Arrays.copyOfRange(cmd, 0, splitIdx));
            local.sendInputBytes(java.util.Arrays.copyOfRange(cmd, splitIdx, cmd.length));
            Assertions.assertThat(awaitBufferContains(local, "UTF8_\u2713", 3_000L)).isTrue();
            Assertions.assertThat(bufferText(local)).doesNotContain("\uFFFD");

            // Split bracketed paste markers across chunks: ESC[20 | 0~...ESC[20 | 1~\r
            local.sendInputBytes(
                    "\u001B[20".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            local.sendInputBytes(
                    "0~printf 'SPLIT_BP_%s\\n' OK\u001B[20"
                            .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            local.sendInputBytes("1~\r".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            Assertions.assertThat(awaitBufferContains(local, "SPLIT_BP_OK", 3_000L)).isTrue();
            Assertions.assertThat(bufferText(local)).doesNotContain("[200~").doesNotContain("[201~");

            local.sendInput("exit 0\r");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            local.close();
        }
    }

    @Test
    public void mtlsWsClientLocalSessionExitAndEnterRespawnEndToEnd() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        CountDownLatch exitLatch = new CountDownLatch(1);
        java.util.List<String> protocolErrors =
                java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        MtlsWsClient client =
                new MtlsWsClient(
                        new MtlsWsClient.Listener() {
                            @Override
                            public void onHandshaking(String host, int port) {}

                            @Override
                            public void onConnected(
                                    String host, int port, List<TerminalSessionModel> sessions) {}

                            @Override
                            public void onSessionsUpdated(
                                    List<TerminalSessionModel> sessions,
                                    String newlyStartedSessionId) {}

                            @Override
                            public void onTerminalFrameBatch() {}

                            @Override
                            public void onOfflineReconnecting(
                                    int attempt, long nextDelayMs, String reason) {}

                            @Override
                            public void onProtocolError(String diagnosticMessage) {
                                protocolErrors.add(diagnosticMessage);
                            }

                            @Override
                            public void onSecurityAlert(String fatalSecurityMessage) {}

                            @Override
                            public void onSessionExited(
                                    String sessionId, String title, int exitCode) {
                                exitLatch.countDown();
                            }
                        },
                        ignored -> {});
        try {
            LocalDeviceShellSession local =
                    client.startLocalDeviceSession(
                            "MTLS E2E Local",
                            System.getProperty("java.io.tmpdir", "/tmp"),
                            80,
                            24);
            String sid = local.sessionId();
            Assertions.assertThat(client.isLocalSessionRunning(sid)).isTrue();

            client.sendInput(sid, "exit 0\r");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
            Assertions.assertThat(client.isLocalSessionRunning(sid)).isFalse();

            client.sendInput(sid, "\r");
            Assertions.assertThat(client.isLocalSessionRunning(sid)).isTrue();

            client.sendInput(sid, "printf 'MTLS_RESPAWN_OK\\n'\r");
            Assertions.assertThat(awaitBufferContains(local, "MTLS_RESPAWN_OK", 3_000L)).isTrue();
            Assertions.assertThat(protocolErrors).isEmpty();

            client.stopSession(sid, false);
            Assertions.assertThat(client.isLocalSessionRunning(sid)).isFalse();
        } finally {
            client.close();
        }
    }

    @Test
    public void localShellConsumesUnknownAndSplitCsiSequencesWithoutLeaking() throws Exception {
        if (!new File("/bin/sh").canExecute() && !new File("/system/bin/sh").canExecute()) {
            return;
        }
        Assertions.assertThat(
                        LocalDeviceShellSession.trailingIncompleteUtf8Length(
                                new byte[] {'A', (byte) 0xE2, (byte) 0x9C}))
                .isEqualTo(2);
        Assertions.assertThat(
                        LocalDeviceShellSession.trailingIncompleteUtf8Length(
                                new byte[] {(byte) 0xE2, (byte) 0x9C, (byte) 0x93}))
                .isEqualTo(0);
        Assertions.assertThat(
                        LocalDeviceShellSession.trailingIncompleteUtf8Length(
                                new byte[] {(byte) 0xC3}))
                .isEqualTo(1);
        Assertions.assertThat(
                        LocalDeviceShellSession.trailingIncompleteUtf8Length(
                                new byte[] {(byte) 0xF0, (byte) 0x9F, (byte) 0x9A}))
                .isEqualTo(3);

        CountDownLatch exitLatch = new CountDownLatch(1);
        LocalDeviceShellSession local =
                new LocalDeviceShellSession(
                        "CSI Filter Shell",
                        System.getProperty("java.io.tmpdir", "/tmp"),
                        80,
                        24,
                        new LocalDeviceShellSession.OutputListener() {
                            @Override
                            public void onOutput(String sessionId) {}

                            @Override
                            public void onExited(String sessionId, int exitCode) {
                                exitLatch.countDown();
                            }
                        });
        local.start();
        try {
            local.sendInput("printf 'CSI_\u001B[C\u001B[D\u001B[H\u001B[F\u001B[3~");
            local.sendInputBytes(new byte[] {0x1B});
            local.sendInput("[C");
            local.sendInput("OK\\n'\r");
            Assertions.assertThat(awaitBufferContains(local, "CSI_OK", 3_000L)).isTrue();
            String txt = bufferText(local);
            Assertions.assertThat(txt)
                    .doesNotContain("[C")
                    .doesNotContain("[D")
                    .doesNotContain("[H")
                    .doesNotContain("[F")
                    .doesNotContain("[3~");

            // Backspace after partial split UTF-8 drops incomplete bytes without erasing prior ASCII
            local.sendInput("printf 'BS_");
            local.sendInputBytes(new byte[] {(byte) 0xE2, (byte) 0x9C});
            local.sendInputBytes(new byte[] {0x7F});
            local.sendInput("OK\\n'\r");
            Assertions.assertThat(awaitBufferContains(local, "BS_OK", 3_000L)).isTrue();

            local.sendInput("exit 0\r");
            Assertions.assertThat(exitLatch.await(3, TimeUnit.SECONDS)).isTrue();
        } finally {
            local.close();
        }
    }

    @Test
    public void normalizePipeNewlineBytesRejectsUndersizedOutputBuffer() {
        byte[] in = new byte[] {'A', '\n', 'B'};
        byte[] tooSmall = new byte[5]; // requires >= 6 (lim * 2)
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(
                        () ->
                                LocalDeviceShellSession.normalizePipeNewlineBytes(
                                        in, in.length, tooSmall, new boolean[] {false}));
    }

    private static boolean awaitCondition(
            java.util.function.BooleanSupplier condition, long timeoutMs) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(15));
        }
        return condition.getAsBoolean();
    }

    private static String bufferText(LocalDeviceShellSession session) {
        StringBuilder sb = new StringBuilder();
        for (AnsiTerminalBuffer.StyledLine line : session.model().buffer().snapshotLines(true)) {
            sb.append(line.plainText()).append('\n');
        }
        return sb.toString();
    }

    private static boolean awaitBufferContains(
            LocalDeviceShellSession session, String token, long timeoutMs) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (System.nanoTime() < deadline) {
            if (bufferText(session).contains(token)) {
                return true;
            }
            java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(15));
        }
        return bufferText(session).contains(token);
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
