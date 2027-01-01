package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.FleetHostPeerContract.HostKind;
import io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost;
import io.shafthq.chaosterm.core.FleetHostPeerContract.TargetHostSpec;
import io.shafthq.chaosterm.core.FleetHostPeerContract.TransportState;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering #322 (ShizukuPtyShellBridge -> LocalDeviceShellSession wiring),
 * #323 (CaliberBackNavAndForensicsHelper predictive back, floating exit toast, exit forensics),
 * and #324 WS3 (OS_ANDROID fleet peers in ServerProfileStore, VerticalTabDrawerView, MtlsWsClient).
 */
public final class FleetAndroidHostsAndBackNavTest {

    private static final String SPKI_WORKSTATION = "aa".repeat(32);
    private static final String LEGACY_HEX = "#00" + "5596";

    private static final class InMemoryBacking implements ServerProfileStore.KeyValueBacking {
        final Map<String, String> map = new HashMap<>();
        final AtomicInteger putCount = new AtomicInteger();

        @Override
        public String getString(String key) {
            return map.get(key);
        }

        @Override
        public boolean putString(String key, String value) {
            putCount.incrementAndGet();
            map.put(key, value);
            return true;
        }

        @Override
        public boolean containsKey(String key) {
            return map.containsKey(key);
        }
    }

    @Test
    public void serverProfileStoreSupportsAndroidNormalizationLegacyLoadAndNonDestructiveMerge() {
        Assertions.assertThat(ServerProfileStore.OS_ANDROID)
                .isEqualTo(FleetHostPeerContract.OS_ANDROID);
        Assertions.assertThat(ServerProfileStore.normalizeOsFamily("ANDROID"))
                .isEqualTo(ServerProfileStore.OS_ANDROID);
        Assertions.assertThat(ServerProfileStore.normalizeOsFamily("android"))
                .isEqualTo(ServerProfileStore.OS_ANDROID);
        Assertions.assertThat(ServerProfileStore.osGroupLabel(ServerProfileStore.OS_ANDROID))
                .isEqualTo("Android");
        Assertions.assertThat(ServerProfileStore.osGroupLabel("linux")).isEqualTo("Linux");
        Assertions.assertThat(ServerProfileStore.osGroupLabel("macos")).isEqualTo("macOS");
        Assertions.assertThat(ServerProfileStore.osGroupLabel("windows")).isEqualTo("Windows");
        Assertions.assertThat(ServerProfileStore.osGroupLabel("local")).isEqualTo("Local Device");

        // Backward-compatible deserialization of legacy 9-field persisted workstation JSON.
        InMemoryBacking backing = new InMemoryBacking();
        String legacyJson =
                "{\"schemaVersion\":1,\"profiles\":[{"
                        + "\"profileId\":\"workstation-main\","
                        + "\"displayName\":\"Main Workstation\","
                        + "\"osFamily\":\"linux\","
                        + "\"lanHost\":\"192.168.10.25\","
                        + "\"lanPort\":9443,"
                        + "\"internetEndpoint\":\"wss://ws.example.invalid/ws\","
                        + "\"serverSpkiSha256Hex\":\""
                        + SPKI_WORKSTATION
                        + "\","
                        + "\"nextServerSpkiSha256Hex\":\"\","
                        + "\"addedAtEpochMs\":1700000000000"
                        + "}]}";
        backing.map.put(ServerProfileStore.KEY_PROFILES_JSON, legacyJson);
        backing.map.put(ServerProfileStore.KEY_ACTIVE_PROFILE_ID, "workstation-main");

        ServerProfileStore store = new ServerProfileStore(backing, null);
        ServerProfileStore.HostProfile ws = store.findById("workstation-main");
        Assertions.assertThat(ws).isNotNull();
        Assertions.assertThat(ws.hostKind()).isEqualTo(HostKind.WORKSTATION);
        Assertions.assertThat(ws.transportState()).isEqualTo(TransportState.LAN_MTLS_DIRECT);
        Assertions.assertThat(ws.online()).isTrue();
        Assertions.assertThat(ws.shizukuReady()).isFalse();
        Assertions.assertThat(ws.ephemeralFleetPeer()).isFalse();

        // Non-destructive merge of live Android fleet peers never mutates persisted JSON.
        int putsBeforeMerge = backing.putCount.get();
        String rawJsonBefore = backing.map.get(ServerProfileStore.KEY_PROFILES_JSON);
        String activeBefore = backing.map.get(ServerProfileStore.KEY_ACTIVE_PROFILE_ID);

        PeerHost adbPeer =
                new PeerHost(
                        "adb-112233445566",
                        "Mobile Alpha",
                        FleetHostPeerContract.OS_ANDROID,
                        HostKind.ANDROID_ADB,
                        TransportState.ADB_USB,
                        true,
                        true,
                        60,
                        1L);
        PeerHost relayPeer =
                new PeerHost(
                        "peer-mobile-01",
                        "Mobile Beta",
                        FleetHostPeerContract.OS_ANDROID,
                        HostKind.ANDROID_FLEET_PEER,
                        TransportState.E2EE_BLIND_RELAY,
                        true,
                        false,
                        30,
                        2L);
        store.mergeLiveFleetPeers(List.of(adbPeer, relayPeer));

        Assertions.assertThat(backing.putCount.get()).isEqualTo(putsBeforeMerge);
        Assertions.assertThat(backing.map.get(ServerProfileStore.KEY_PROFILES_JSON))
                .isEqualTo(rawJsonBefore);
        Assertions.assertThat(backing.map.get(ServerProfileStore.KEY_ACTIVE_PROFILE_ID))
                .isEqualTo(activeBefore);

        Map<String, List<ServerProfileStore.HostProfile>> grouped = store.listGroupedByOs();
        Assertions.assertThat(new ArrayList<>(grouped.keySet()))
                .containsExactly("Linux", "Android");
        Assertions.assertThat(grouped.get("Linux")).hasSize(1);
        Assertions.assertThat(grouped.get("Android")).hasSize(2);
        Assertions.assertThat(store.listProfiles()).hasSize(3);

        // Selecting an ephemeral Android peer works in memory without overwriting disk active ID.
        Assertions.assertThat(store.setActiveProfile("adb-112233445566")).isTrue();
        Assertions.assertThat(store.activeProfileId()).isEqualTo("adb-112233445566");
        Assertions.assertThat(store.activeProfile().ephemeralFleetPeer()).isTrue();
        Assertions.assertThat(store.activeProfile().shizukuReady()).isTrue();
        Assertions.assertThat(backing.map.get(ServerProfileStore.KEY_ACTIVE_PROFILE_ID))
                .isEqualTo("workstation-main");
        Assertions.assertThat(backing.putCount.get()).isEqualTo(putsBeforeMerge);

        // When peer snapshot drops the selected Android peer, active falls back to workstation.
        store.mergeLiveFleetPeers(List.of(relayPeer));
        Assertions.assertThat(store.activeProfileId()).isEqualTo("workstation-main");
        Assertions.assertThat(store.findById("adb-112233445566")).isNull();
        Assertions.assertThat(store.findById("peer-mobile-01")).isNotNull();

        // Switching explicitly back to workstation persists cleanly.
        Assertions.assertThat(store.setActiveProfile("peer-mobile-01")).isTrue();
        Assertions.assertThat(store.setActiveProfile("workstation-main")).isTrue();
        Assertions.assertThat(store.activeProfileId()).isEqualTo("workstation-main");

        // Upserting a workstation clears any stale ephemeralActiveProfileId.
        Assertions.assertThat(store.setActiveProfile("peer-mobile-01")).isTrue();
        Assertions.assertThat(store.activeProfileId()).isEqualTo("peer-mobile-01");
        ServerProfileStore.HostProfile newWorkstation =
                new ServerProfileStore.HostProfile(
                        "workstation-secondary",
                        "Secondary Workstation",
                        ServerProfileStore.OS_LINUX,
                        "192.168.10.26",
                        9443,
                        "",
                        "cc".repeat(32),
                        "",
                        1700000001000L);
        store.upsertProfile(newWorkstation);
        Assertions.assertThat(store.activeProfileId()).isEqualTo("workstation-secondary");
        Assertions.assertThat(store.activeProfile()).isEqualTo(newWorkstation);
        Assertions.assertThat(store.activeProfile().ephemeralFleetPeer()).isFalse();

        // Removing a profile clears any stale ephemeralActiveProfileId.
        Assertions.assertThat(store.setActiveProfile("peer-mobile-01")).isTrue();
        Assertions.assertThat(store.removeProfile("workstation-secondary")).isTrue();
        Assertions.assertThat(store.activeProfileId()).isEqualTo("workstation-main");
    }

    @Test
    public void verticalTabDrawerFormatsAndroidAndWorkstationHostsProperly() {
        ServerProfileStore.HostProfile workstation =
                new ServerProfileStore.HostProfile(
                        "workstation-main",
                        "Primary Workstation",
                        ServerProfileStore.OS_LINUX,
                        "192.168.100.25",
                        9443,
                        "",
                        SPKI_WORKSTATION,
                        "",
                        1L);
        ServerProfileStore.HostProfile adbShizuku =
                new ServerProfileStore.HostProfile(
                        "adb-112233445566",
                        "Mobile Alpha",
                        ServerProfileStore.OS_ANDROID,
                        "",
                        9443,
                        "",
                        "",
                        "",
                        2L,
                        HostKind.ANDROID_ADB,
                        TransportState.ADB_USB,
                        true,
                        true,
                        true);
        ServerProfileStore.HostProfile relayOnline =
                new ServerProfileStore.HostProfile(
                        "peer-mobile-01",
                        "Mobile Beta",
                        ServerProfileStore.OS_ANDROID,
                        "",
                        9443,
                        "",
                        "",
                        "",
                        3L,
                        HostKind.ANDROID_FLEET_PEER,
                        TransportState.E2EE_BLIND_RELAY,
                        true,
                        false,
                        true);
        ServerProfileStore.HostProfile offlinePeer =
                new ServerProfileStore.HostProfile(
                        "peer-mobile-02",
                        "Mobile Gamma",
                        ServerProfileStore.OS_ANDROID,
                        "",
                        9443,
                        "",
                        "",
                        "",
                        4L,
                        HostKind.ANDROID_FLEET_PEER,
                        TransportState.OFFLINE,
                        false,
                        false,
                        true);

        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(null))
                .isEqualTo("LOCAL · This device");
        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(workstation))
                .isEqualTo("LOCAL · Primary Workstation");
        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(adbShizuku))
                .isEqualTo("ANDROID · Mobile Alpha");

        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(workstation, true))
                .isEqualTo("● Primary Workstation · 192.168.100.25");
        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(adbShizuku, false))
                .isEqualTo("● Mobile Alpha · USB ADB · Shizuku");
        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(relayOnline, false))
                .isEqualTo("● Mobile Beta · Relay");
        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(offlinePeer, false))
                .isEqualTo("○ Mobile Gamma · Offline");
        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(offlinePeer, true))
                .isEqualTo("● Mobile Gamma · Offline");

        // Persisted user-paired OS_ANDROID host (ephemeralFleetPeer=false) keeps LAN defaults.
        ServerProfileStore.HostProfile pairedAndroid =
                new ServerProfileStore.HostProfile(
                        "android-paired-1",
                        "Paired Tablet",
                        ServerProfileStore.OS_ANDROID,
                        "192.168.100.40",
                        9443,
                        "",
                        SPKI_WORKSTATION,
                        "",
                        5L);
        Assertions.assertThat(pairedAndroid.ephemeralFleetPeer()).isFalse();
        Assertions.assertThat(pairedAndroid.online()).isTrue();
        Assertions.assertThat(pairedAndroid.transportState())
                .isEqualTo(TransportState.LAN_MTLS_DIRECT);
        Assertions.assertThat(VerticalTabDrawerView.formatCollapsedHostSubtitle(pairedAndroid))
                .isEqualTo("ANDROID · Paired Tablet");
        Assertions.assertThat(
                        VerticalTabDrawerView.formatExpandedHostRowLabel(pairedAndroid, true))
                .isEqualTo("● Paired Tablet · 192.168.100.40");
    }

    @Test
    public void mtlsWsClientHandlesFleetSnapshotRequestStartAndNonDisruptiveSwitch() {
        List<String> sentFrames = new ArrayList<>();
        AtomicReference<List<PeerHost>> receivedPeers = new AtomicReference<>();
        AtomicReference<FleetHostPeerContract.WakeOnReconnectNotice> receivedWake =
                new AtomicReference<>();
        MtlsWsClient.Listener listener =
                new MtlsWsClient.Listener() {
                    @Override
                    public void onHandshaking(String host, int port) {}

                    @Override
                    public void onConnected(
                            String host, int port, List<TerminalSessionModel> sessions) {}

                    @Override
                    public void onSessionsUpdated(
                            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {}

                    @Override
                    public void onTerminalFrameBatch() {}

                    @Override
                    public void onOfflineReconnecting(int attempt, long nextDelayMs, String reason) {}

                    @Override
                    public void onProtocolError(String diagnosticMessage) {}

                    @Override
                    public void onSecurityAlert(String fatalSecurityMessage) {}

                    @Override
                    public void onFleetHostsSnapshot(List<PeerHost> peers) {
                        receivedPeers.set(peers);
                    }

                    @Override
                    public void onFleetWakeOnReconnect(
                            FleetHostPeerContract.WakeOnReconnectNotice notice) {
                        receivedWake.set(notice);
                    }
                };

        MtlsWsClient client = new MtlsWsClient(listener, sentFrames::add);
        try {
            client.setAuthenticatedForTest(true);
            PeerHost adbPeer =
                    new PeerHost(
                            "adb-112233445566",
                            "Mobile Alpha",
                            FleetHostPeerContract.OS_ANDROID,
                            HostKind.ANDROID_ADB,
                            TransportState.ADB_USB,
                            true,
                            true,
                            60,
                            3L);
            PeerHost fleetPeer =
                    new PeerHost(
                            "peer-mobile-01",
                            "Mobile Beta",
                            FleetHostPeerContract.OS_ANDROID,
                            HostKind.ANDROID_FLEET_PEER,
                            TransportState.E2EE_BLIND_RELAY,
                            true,
                            false,
                            30,
                            4L);

            // Live TYPE_FLEET_HOSTS_SNAPSHOT decodes and forwards cleanly.
            String snapshotWire =
                    WsEnvelopeCodec.encode(
                            WsEnvelope.fleetHostsSnapshot(
                                    "fleet-1",
                                    FleetHostPeerContract.encodeSnapshot(
                                            List.of(adbPeer, fleetPeer))));
            client.handleTextMessageForTest(snapshotWire);
            Assertions.assertThat(receivedPeers.get()).containsExactly(adbPeer, fleetPeer);

            // Live TYPE_FLEET_WAKE_ON_RECONNECT decodes and forwards cleanly.
            FleetHostPeerContract.WakeOnReconnectNotice wakeNotice =
                    new FleetHostPeerContract.WakeOnReconnectNotice(
                            "workstation-linux",
                            FleetHostPeerContract.OS_LINUX,
                            "0123456789abcdef",
                            "4.20261231.0",
                            1_767_200_500_000L);
            String wakeWire =
                    WsEnvelopeCodec.encode(
                            WsEnvelope.fleetWakeOnReconnect(
                                    null, FleetHostPeerContract.encodeWakeNoticeJson(wakeNotice)));
            client.handleTextMessageForTest(wakeWire);
            Assertions.assertThat(receivedWake.get()).isEqualTo(wakeNotice);

            // requestFleetHosts sends TYPE_FLEET_HOSTS_REQUEST.
            client.requestFleetHosts();
            WsEnvelope reqEnv = WsEnvelopeCodec.decode(sentFrames.get(sentFrames.size() - 1));
            Assertions.assertThat(reqEnv.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_REQUEST);

            // Switching to an ephemeral Android peer does NOT disconnect workstation tunnel
            // and MUST preserve the active workstation profile and its SPKI pin.
            String customWorkstationPin = "bb".repeat(32);
            ServerProfileStore.HostProfile workstationProfile =
                    new ServerProfileStore.HostProfile(
                            "workstation-pinned",
                            "Pinned Workstation",
                            ServerProfileStore.OS_LINUX,
                            "192.168.100.25",
                            9443,
                            "",
                            customWorkstationPin,
                            "",
                            5L);
            client.setActiveHostProfile(workstationProfile);
            ServerProfileStore.HostProfile adbProfile =
                    new ServerProfileStore.HostProfile(
                            adbPeer.peerId(),
                            adbPeer.displayName(),
                            ServerProfileStore.OS_ANDROID,
                            "",
                            9443,
                            "",
                            "",
                            "",
                            10L,
                            HostKind.ANDROID_ADB,
                            TransportState.ADB_USB,
                            true,
                            true,
                            true);
            client.switchTargetHostProfile(adbProfile);
            Assertions.assertThat(client.isAuthenticated()).isTrue();
            Assertions.assertThat(client.activeHostProfile()).isEqualTo(workstationProfile);
            Assertions.assertThat(client.activeHostProfile().serverSpkiSha256Hex())
                    .isEqualTo(customWorkstationPin);

            // Endpointless non-ephemeral OS_ANDROID profile MUST NOT overwrite activeHostProfile
            // or its workstation SPKI pin.
            ServerProfileStore.HostProfile endpointlessAndroid =
                    new ServerProfileStore.HostProfile(
                            "android-endpointless",
                            "Endpointless Android",
                            ServerProfileStore.OS_ANDROID,
                            "",
                            9443,
                            "",
                            "dd".repeat(32),
                            "",
                            12L);
            Assertions.assertThat(endpointlessAndroid.ephemeralFleetPeer()).isFalse();
            client.switchTargetHostProfile(endpointlessAndroid);
            Assertions.assertThat(client.isAuthenticated()).isTrue();
            Assertions.assertThat(client.activeHostProfile()).isEqualTo(workstationProfile);
            Assertions.assertThat(client.activeHostProfile().serverSpkiSha256Hex())
                    .isEqualTo(customWorkstationPin);

            // startRemoteAndroidSession sends android-adb + TargetHostSpec.
            client.startRemoteAndroidSession(adbProfile, "Android · Mobile Alpha", 100, 32);
            WsEnvelope adbStart = WsEnvelopeCodec.decode(sentFrames.get(sentFrames.size() - 1));
            Assertions.assertThat(adbStart.type()).isEqualTo(WsEnvelope.TYPE_SESSION_START);
            Assertions.assertThat(adbStart.backend())
                    .isEqualTo(FleetHostPeerContract.BACKEND_ANDROID_ADB);
            Assertions.assertThat(adbStart.cols()).isEqualTo(100);
            Assertions.assertThat(adbStart.rows()).isEqualTo(32);
            TargetHostSpec adbSpec = FleetHostPeerContract.decodeTargetHostJson(adbStart.data());
            Assertions.assertThat(adbSpec)
                    .isEqualTo(new TargetHostSpec("adb-112233445566", HostKind.ANDROID_ADB));

            // startRemoteAndroidSession sends android-fleet-peer for fleet peer.
            ServerProfileStore.HostProfile relayProfile =
                    new ServerProfileStore.HostProfile(
                            fleetPeer.peerId(),
                            fleetPeer.displayName(),
                            ServerProfileStore.OS_ANDROID,
                            "",
                            9443,
                            "",
                            "",
                            "",
                            11L,
                            HostKind.ANDROID_FLEET_PEER,
                            TransportState.E2EE_BLIND_RELAY,
                            true,
                            false,
                            true);
            client.startRemoteAndroidSession(relayProfile, "Android · Mobile Beta", 80, 24);
            WsEnvelope relayStart = WsEnvelopeCodec.decode(sentFrames.get(sentFrames.size() - 1));
            Assertions.assertThat(relayStart.backend())
                    .isEqualTo(FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER);
            TargetHostSpec relaySpec = FleetHostPeerContract.decodeTargetHostJson(relayStart.data());
            Assertions.assertThat(relaySpec)
                    .isEqualTo(new TargetHostSpec("peer-mobile-01", HostKind.ANDROID_FLEET_PEER));
        } finally {
            client.shutdown();
        }
    }

    @Test
    public void shizukuBridgeWiringSelectsPrivilegedPlanWhenReadyAndFallsBackWhenUnavailable()
            throws Exception {
        AtomicBoolean launcherInvoked = new AtomicBoolean(false);
        AtomicReference<List<String>> launchedArgv = new AtomicReference<>();
        List<String> expectedArgv =
                ShizukuPtyShellBridge.buildShellLaunchPlan(
                                90, 30, ShizukuPtyShellBridge.DEFAULT_SHELL_PATH, true)
                        .argv();

        LocalDeviceShellSession.ProcessLauncher fakeLauncher =
                (argv, cwd, cols, rows) -> {
                    launcherInvoked.set(true);
                    launchedArgv.set(new ArrayList<>(argv));
                    return new ShizukuPtyShellBridge.RemoteBinderProcess(
                            new ShizukuPtyShellBridge.RemoteProcessTransport() {
                                private final ByteArrayOutputStream out = new ByteArrayOutputStream();
                                private final ByteArrayInputStream in =
                                        new ByteArrayInputStream(new byte[0]);
                                private final ByteArrayInputStream err =
                                        new ByteArrayInputStream(new byte[0]);
                                private final CountDownLatch exitLatch = new CountDownLatch(1);
                                private volatile boolean alive = true;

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
                                    exitLatch.await();
                                    alive = false;
                                    return 0;
                                }

                                @Override
                                public boolean isAlive() {
                                    return alive;
                                }

                                @Override
                                public void destroy() {
                                    alive = false;
                                    exitLatch.countDown();
                                }
                            });
                };

        LocalDeviceShellSession readySession =
                MtlsWsClient.createLocalSessionWithShizukuBridge(
                        "Shizuku Test",
                        "",
                        90,
                        30,
                        null,
                        true,
                        () -> true,
                        () -> expectedArgv,
                        fakeLauncher);
        try {
            Assertions.assertThat(readySession.backendKind())
                    .isEqualTo(LocalDeviceShellSession.BackendKind.SHIZUKU_UID2000);
            readySession.start();
            Assertions.assertThat(launcherInvoked.get()).isTrue();
            Assertions.assertThat(launchedArgv.get()).isEqualTo(expectedArgv);
        } finally {
            readySession.close();
        }

        LocalDeviceShellSession fallbackSession =
                MtlsWsClient.createLocalSessionWithShizukuBridge(
                        "Fallback Test",
                        "",
                        80,
                        24,
                        null,
                        false,
                        () -> false,
                        () -> expectedArgv,
                        fakeLauncher);
        try {
            Assertions.assertThat(fallbackSession.backendKind())
                    .isEqualTo(LocalDeviceShellSession.BackendKind.SYSTEM_SH);
        } finally {
            fallbackSession.close();
        }
    }

    @Test
    public void caliberBackNavFloatingToastTokensAndExitForensicsContract() {
        // Pop-by-one surface unwind order.
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                                        CaliberBackNavAndForensicsHelper.SurfaceState.MODAL_SHEET,
                                        1_000L,
                                        -1L,
                                        false,
                                        -1L)
                                .action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.POP_MODAL_SHEET);
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                                        CaliberBackNavAndForensicsHelper.SurfaceState.SESSION_DRAWER,
                                        1_300L,
                                        1_000L,
                                        false,
                                        -1L)
                                .action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.CLOSE_SESSION_DRAWER);
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                                        CaliberBackNavAndForensicsHelper.SurfaceState
                                                .FIND_IN_SCROLLBACK,
                                        1_600L,
                                        1_300L,
                                        false,
                                        -1L)
                                .action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.CLOSE_FIND_IN_SCROLLBACK);
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                                        CaliberBackNavAndForensicsHelper.SurfaceState
                                                .FILE_ATTACH_SELECTOR,
                                        1_900L,
                                        1_600L,
                                        false,
                                        -1L)
                                .action())
                .isEqualTo(
                        CaliberBackNavAndForensicsHelper.BackAction.CLOSE_FILE_ATTACH_SELECTOR);

        // 180ms dedup window ignores rapid duplicate back events.
        CaliberBackNavAndForensicsHelper.BackDecision dedup =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        2_050L,
                        1_900L,
                        false,
                        -1L);
        Assertions.assertThat(dedup.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.IGNORED_DEDUP);
        Assertions.assertThat(dedup.shouldConsume()).isTrue();

        // First root back shows floating exit toast and arms exit timer.
        CaliberBackNavAndForensicsHelper.BackDecision firstRoot =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        3_000L,
                        1_900L,
                        false,
                        -1L);
        Assertions.assertThat(firstRoot.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.SHOW_FLOATING_EXIT_TOAST);
        Assertions.assertThat(firstRoot.nextExitArmed()).isTrue();
        Assertions.assertThat(firstRoot.nextExitArmedAtMs()).isEqualTo(3_000L);

        // Second root back within 2200ms confirms exit.
        CaliberBackNavAndForensicsHelper.BackDecision secondRoot =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        4_800L,
                        3_000L,
                        firstRoot.nextExitArmed(),
                        firstRoot.nextExitArmedAtMs());
        Assertions.assertThat(secondRoot.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.EXIT_APP);
        Assertions.assertThat(secondRoot.nextExitArmed()).isFalse();

        // Second root back after 2200ms re-arms toast instead of exiting.
        CaliberBackNavAndForensicsHelper.BackDecision expiredRoot =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        5_500L,
                        3_000L,
                        firstRoot.nextExitArmed(),
                        firstRoot.nextExitArmedAtMs());
        Assertions.assertThat(expiredRoot.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.SHOW_FLOATING_EXIT_TOAST);
        Assertions.assertThat(expiredRoot.nextExitArmed()).isTrue();

        // Monotonic clock negative deltas never falsely dedup or exit.
        CaliberBackNavAndForensicsHelper.BackDecision negativeDelta =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        2_500L,
                        3_000L,
                        true,
                        3_000L);
        Assertions.assertThat(negativeDelta.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.SHOW_FLOATING_EXIT_TOAST);
        Assertions.assertThat(negativeDelta.nextExitArmed()).isTrue();
        Assertions.assertThat(negativeDelta.nextExitArmedAtMs()).isEqualTo(2_500L);

        // lastHandledElapsedMs == 0L represents no prior back press (never dedups).
        CaliberBackNavAndForensicsHelper.BackDecision zeroPrior =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT,
                        50L,
                        0L,
                        false,
                        -1L);
        Assertions.assertThat(zeroPrior.action())
                .isEqualTo(CaliberBackNavAndForensicsHelper.BackAction.SHOW_FLOATING_EXIT_TOAST);

        // Caliber v2.1 floating exit toast colors (zero legacy sapphire hex).
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastSurfaceHex(true))
                .isEqualTo("#162033");
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastSurfaceHex(false))
                .isEqualTo("#FFFFFF");
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastDotHex(true))
                .isEqualTo("#4ADE32");
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastDotHex(false))
                .isEqualTo("#3C8527");
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastSurfaceHex(true))
                .doesNotContain(LEGACY_HEX);
        Assertions.assertThat(CaliberBackNavAndForensicsHelper.floatingExitToastBorderHex(true))
                .doesNotContain(LEGACY_HEX);

        // ApplicationExitInfo classification and zero-PII <= 128B process state summary.
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.classifyExitReason("REASON_SIGNALED", 9))
                .isEqualTo("ACTIONABLE_OOM_SIGKILL_9");
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.classifyExitReason("REASON_SIGNALED", 15))
                .isEqualTo("OBSERVED_REASON_SIGNALED");
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.classifyExitReason("REASON_ANR", 0))
                .isEqualTo("ACTIONABLE_REASON_ANR");
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.classifyExitReason(
                                "REASON_USER_REQUESTED", 0))
                .isEqualTo("BENIGN_LIFECYCLE");

        byte[] summaryBytes =
                CaliberBackNavAndForensicsHelper.encodeProcessStateSummary(
                        "remote/user@secret-host-with-very-long-identifier-value",
                        "DARK",
                        120,
                        40);
        Assertions.assertThat(summaryBytes.length)
                .isLessThanOrEqualTo(CaliberBackNavAndForensicsHelper.MAX_PROCESS_SUMMARY_BYTES);
        String summaryText = new String(summaryBytes, StandardCharsets.UTF_8);
        Assertions.assertThat(summaryText)
                .startsWith("app=ct;sess=")
                .contains(";theme=dark;grid=120x40");
        Assertions.assertThat(summaryText).doesNotContain("@").doesNotContain("/");
        Assertions.assertThat(
                        new String(
                                CaliberBackNavAndForensicsHelper.encodeProcessStateSummary(
                                        "s", "LIGHT", 0, 2000),
                                StandardCharsets.UTF_8))
                .contains(";grid=1x999");
        Assertions.assertThat(
                        new String(
                                CaliberBackNavAndForensicsHelper.encodeProcessStateSummary(
                                        "s", "LIGHT", 1500, -5),
                                StandardCharsets.UTF_8))
                .contains(";grid=999x1");
        Assertions.assertThat(
                        CaliberBackNavAndForensicsHelper.publishProcessStateSummary(
                                null, "remote", "DARK", 80, 24))
                .isFalse();
    }

    @Test
    public void serverProfileStoreNormalizesDescriptorsEnforcesSpkiPinAndResolvesWakePrefix() {
        InMemoryBacking backing = new InMemoryBacking();
        ServerProfileStore store = new ServerProfileStore(backing, null);
        String linuxSpki = "11".repeat(32);
        String rogueSpki = "99".repeat(32);
        long seenTs = 1_767_200_000_000L;

        FleetHostPeerContract.NormalizedFleetHostDescriptor linuxDesc =
                new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                        "workstation-linux",
                        "LINUX",
                        linuxSpki,
                        "4.20261231.0",
                        HostKind.WORKSTATION,
                        TransportState.LAN_MTLS_DIRECT,
                        true,
                        seenTs);
        ServerProfileStore.HostProfile saved =
                store.upsertFromNormalizedFleetDescriptor(linuxDesc, "192.168.100.25", 9443, "");
        Assertions.assertThat(saved.osFamily()).isEqualTo(ServerProfileStore.OS_LINUX);
        Assertions.assertThat(saved.serverSpkiSha256Hex()).isEqualTo(linuxSpki);
        Assertions.assertThat(store.findBySpkiPrefix(linuxSpki.substring(0, 16))).isEqualTo(saved);

        // Verify lastSeenEpochMs persists cleanly across store reload
        ServerProfileStore reloaded = new ServerProfileStore(backing, null);
        ServerProfileStore.HostProfile reloadedHost = reloaded.findBySpkiPrefix(linuxSpki.substring(0, 16));
        Assertions.assertThat(reloadedHost).isNotNull();
        Assertions.assertThat(reloadedHost.lastSeenEpochMs()).isEqualTo(seenTs);

        // Verify dual-pin rotation promotion clears stale nextServerSpkiSha256Hex
        String rotatedSpki = "33".repeat(32);
        ServerProfileStore.HostProfile dualPinned =
                new ServerProfileStore.HostProfile(
                        saved.profileId(),
                        saved.displayName(),
                        saved.osFamily(),
                        saved.lanHost(),
                        saved.lanPort(),
                        saved.internetEndpoint(),
                        linuxSpki,
                        rotatedSpki,
                        saved.addedAtEpochMs(),
                        saved.hostKind(),
                        saved.transportState(),
                        true,
                        false,
                        false,
                        seenTs);
        store.upsertProfile(dualPinned);
        FleetHostPeerContract.NormalizedFleetHostDescriptor rotatedDesc =
                new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                        "workstation-linux",
                        "LINUX",
                        rotatedSpki,
                        "4.20261231.2",
                        HostKind.WORKSTATION,
                        TransportState.LAN_MTLS_DIRECT,
                        true,
                        seenTs + 5_000L);
        ServerProfileStore.HostProfile promoted =
                store.upsertFromNormalizedFleetDescriptor(rotatedDesc, "192.168.100.25", 9443, "");
        Assertions.assertThat(promoted.serverSpkiSha256Hex()).isEqualTo(rotatedSpki);
        Assertions.assertThat(promoted.nextServerSpkiSha256Hex()).isEmpty();
        // Restore original linuxSpki profile for subsequent checks
        store.upsertProfile(saved);

        FleetHostPeerContract.NormalizedFleetHostDescriptor projected =
                ServerProfileStore.toNormalizedFleetHostDescriptor(
                        saved, "workstation-linux", "4.20261231.0");
        Assertions.assertThat(projected.deviceNickname()).isEqualTo("workstation-linux");
        Assertions.assertThat(projected.osFamily()).isEqualTo(FleetHostPeerContract.OS_LINUX);
        Assertions.assertThat(projected.spkiSha256()).isEqualTo(linuxSpki);
        Assertions.assertThat(projected.calverVersion()).isEqualTo("4.20261231.0");

        // Frozen SPKI continuity: attempting to swap pin on existing host must fail closed!
        FleetHostPeerContract.NormalizedFleetHostDescriptor rogueSwap =
                new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                        "workstation-linux",
                        "LINUX",
                        rogueSpki,
                        "4.20261231.1",
                        HostKind.WORKSTATION,
                        TransportState.LAN_MTLS_DIRECT,
                        true,
                        seenTs + 1000L);
        Assertions.assertThatThrownBy(
                        () ->
                                store.upsertFromNormalizedFleetDescriptor(
                                        rogueSwap, "192.168.100.25", 9443, ""))
                .isInstanceOf(IllegalArgumentException.class);

        // Cross-host mergeLiveFleetPeers preserves LINUX vs ANDROID OS families
        PeerHost liveLinux =
                new PeerHost(
                        "fleet-buildbox-aaaaaaaaaaaa",
                        "buildbox-linux",
                        FleetHostPeerContract.OS_LINUX,
                        HostKind.WORKSTATION,
                        TransportState.LAN_MTLS_DIRECT,
                        true,
                        false,
                        0,
                        1L,
                        seenTs,
                        "4.20261231.0");
        PeerHost liveAndroid =
                new PeerHost(
                        "dev-field1-bbbbbbbbbbbb",
                        "field-android",
                        FleetHostPeerContract.OS_ANDROID,
                        HostKind.ANDROID_FLEET_PEER,
                        TransportState.E2EE_BLIND_RELAY,
                        true,
                        false,
                        60,
                        2L,
                        seenTs,
                        "4.20261231.1");
        store.mergeLiveFleetPeers(List.of(liveLinux, liveAndroid));
        Map<String, List<ServerProfileStore.HostProfile>> grouped = store.listGroupedByOs();
        Assertions.assertThat(grouped.get("Linux"))
                .extracting(ServerProfileStore.HostProfile::profileId)
                .contains("fleet-buildbox-aaaaaaaaaaaa");
        Assertions.assertThat(grouped.get("Android"))
                .extracting(ServerProfileStore.HostProfile::profileId)
                .contains("dev-field1-bbbbbbbbbbbb");

        // Caliber v2.1 Sessions Drawer header fleet subtitle (#94A3B8 muted + 6dp semantic dot)
        Assertions.assertThat(ThemePalette.DARK.textMuted).isEqualTo(0xFF94A3B8);
        Assertions.assertThat(
                        VerticalTabDrawerView.resolveFleetStatusDotColor(saved, ThemePalette.DARK))
                .isEqualTo(ThemePalette.DARK.emerald);
        ServerProfileStore.HostProfile offlineHost =
                new ServerProfileStore.HostProfile(
                        "offline-1",
                        "Dormant Box",
                        ServerProfileStore.OS_LINUX,
                        "192.168.100.99",
                        9443,
                        "",
                        "22".repeat(32),
                        "",
                        1L,
                        HostKind.WORKSTATION,
                        TransportState.OFFLINE,
                        false,
                        false,
                        false,
                        seenTs);
        Assertions.assertThat(
                        VerticalTabDrawerView.resolveFleetStatusDotColor(
                                offlineHost, ThemePalette.DARK))
                .isEqualTo(ThemePalette.DARK.textMuted);
        Assertions.assertThat(
                        VerticalTabDrawerView.resolveFleetStatusDotColor(null, ThemePalette.DARK))
                .isEqualTo(ThemePalette.DARK.statusRunningDot());

        // assert-justified: replaced unused typography constants with live Dark/Light/null pill and focus border checks
        Assertions.assertThat(VerticalTabDrawerView.HOST_ROW_STATUS_DOT_DP).isEqualTo(6);
        Assertions.assertThat(VerticalTabDrawerView.resolveHostRowPillFillColor(ThemePalette.DARK))
                .isEqualTo(0xFF162033);
        Assertions.assertThat(
                        VerticalTabDrawerView.resolveHostRowFocusBorderColor(ThemePalette.DARK))
                .isEqualTo(0xFF64748B);
        Assertions.assertThat(VerticalTabDrawerView.resolveHostRowPillFillColor(ThemePalette.LIGHT))
                .isEqualTo(0xFFF8FAFC);
        Assertions.assertThat(
                        VerticalTabDrawerView.resolveHostRowFocusBorderColor(ThemePalette.LIGHT))
                .isEqualTo(0xFFCBD5E1);
        Assertions.assertThat(VerticalTabDrawerView.resolveHostRowPillFillColor(null))
                .isEqualTo(0xFF162033);

        // High-RTT file attachment chip lifecycle on remote Android session (UPLOADING % -> READY)
        PendingAttachmentTrayState tray = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment uploading =
                tray.addUploading(
                        "tx-fleet-1",
                        "android-sess-1",
                        "trace.log",
                        "text/plain",
                        2048L,
                        "content://media/trace.log",
                        false);
        Assertions.assertThat(uploading.status())
                .isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        Assertions.assertThat(tray.advanceProgressMonotonic("tx-fleet-1", 50)).isTrue();
        Assertions.assertThat(tray.findByTransferId("tx-fleet-1").progressPct()).isEqualTo(50);
        Assertions.assertThat(
                        tray.markCommitted(
                                "tx-fleet-1",
                                "/tmp/stage/trace.log",
                                "'/tmp/stage/trace.log'",
                                false,
                                false))
                .isTrue();
        Assertions.assertThat(tray.findByTransferId("tx-fleet-1").status())
                .isEqualTo(PendingAttachmentTrayState.Status.READY);
        Assertions.assertThat(tray.readyCountForSession("android-sess-1")).isEqualTo(1);
    }
}
