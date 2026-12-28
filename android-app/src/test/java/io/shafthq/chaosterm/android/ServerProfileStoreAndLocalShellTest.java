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
