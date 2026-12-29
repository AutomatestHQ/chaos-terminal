package io.shafthq.chaosterm.android;

import android.content.Intent;
import io.shafthq.chaosterm.core.EncryptedRendezvousBeacon;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for #328 persistent settings, Keystore transient-lock protection, boot/update
 * watch restoration, START_STICKY policy, network handoff backoff reset, redacted error chips,
 * and LAN/tunnel/beacon failover path tracking.
 */
public final class PersistenceReconnectAndLifecycleTest {

    private static final String SPKI_A = "11".repeat(32);

    private static final class RecordingActions implements WatchLifecyclePolicy.Actions {
        final AtomicInteger startFgsCalls = new AtomicInteger();
        final AtomicInteger updateFgsCalls = new AtomicInteger();
        final AtomicInteger stopFgsCalls = new AtomicInteger();
        final AtomicInteger connectCalls = new AtomicInteger();
        final AtomicInteger disconnectCalls = new AtomicInteger();
        boolean lastQuietMode = false;

        @Override
        public void startWatchFgsImmediate(
                List<String> watchedSessionIds, int workingCount, boolean pinned) {
            startFgsCalls.incrementAndGet();
        }

        @Override
        public void updateWatchFgsStatus(int workingCount, boolean pinned) {
            updateFgsCalls.incrementAndGet();
        }

        @Override
        public void stopWatchFgsRemoveStatusOnly() {
            stopFgsCalls.incrementAndGet();
        }

        @Override
        public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {
            lastQuietMode = quiet;
        }

        @Override
        public void ensureSocketConnected() {
            connectCalls.incrementAndGet();
        }

        @Override
        public void disconnectSocket() {
            disconnectCalls.incrementAndGet();
        }

        @Override
        public void postSessionAlertNotification(WatchLifecyclePolicy.AlertSignal alert) {}

        @Override
        public void postOsTimeoutNotification() {}

        @Override
        public void scheduleNextTimerCheck(long delayMs) {}

        @Override
        public void cancelScheduledTimerChecks() {}
    }

    @Test
    public void transientKeystoreLockNeverWipesServerProfileStore() {
        final Map<String, String> backingMap = new HashMap<>();
        final AtomicInteger putCalls = new AtomicInteger();
        final boolean[] locked = {false};

        ServerProfileStore.KeyValueBacking backing =
                new ServerProfileStore.KeyValueBacking() {
                    @Override
                    public String getString(String key) {
                        if (locked[0]) {
                            return null;
                        }
                        return backingMap.get(key);
                    }

                    @Override
                    public boolean putString(String key, String value) {
                        putCalls.incrementAndGet();
                        backingMap.put(key, value);
                        return true;
                    }

                    @Override
                    public boolean containsKey(String key) {
                        return backingMap.containsKey(key);
                    }
                };

        AndroidLockConfig defaultCfg = AndroidLockConfig.compileTimeDefaults();
        ServerProfileStore initial = new ServerProfileStore(backing, defaultCfg);
        ServerProfileStore.HostProfile saved =
                new ServerProfileStore.HostProfile(
                        "host-box-11111111",
                        "Main Rig",
                        ServerProfileStore.OS_LINUX,
                        "192.168.1.50",
                        9443,
                        "wss://rig.example.invalid/ws",
                        SPKI_A,
                        "",
                        1_700_000_000_000L);
        initial.upsertProfile(saved);
        String originalCiphertext = backingMap.get(ServerProfileStore.KEY_PROFILES_JSON);
        Assertions.assertThat(originalCiphertext).isNotEmpty();

        // Simulate reboot before first unlock: Keystore returns null while prefs key still exists.
        locked[0] = true;
        int putsBeforeLockedLoad = putCalls.get();
        ServerProfileStore lockedReload = new ServerProfileStore(backing, defaultCfg);

        Assertions.assertThat(lockedReload.isTransientlyLocked()).isTrue();
        Assertions.assertThat(lockedReload.isTransientLockedStore()).isTrue();
        Assertions.assertThat(putCalls.get()).isEqualTo(putsBeforeLockedLoad);
        Assertions.assertThat(backingMap.get(ServerProfileStore.KEY_PROFILES_JSON))
                .isEqualTo(originalCiphertext);
        // In-memory fallback is present without clobbering encrypted backing.
        Assertions.assertThat(lockedReload.activeProfile()).isNotNull();

        // P0-1: Mutators while transiently locked must fail closed and never overwrite backing.
        String fallbackId = lockedReload.activeProfileId();
        Assertions.assertThat(lockedReload.setActiveProfile(fallbackId)).isFalse();
        ServerProfileStore.HostProfile replacement =
                new ServerProfileStore.HostProfile(
                        "host-evil-22222222",
                        "Rogue",
                        ServerProfileStore.OS_LINUX,
                        "192.168.1.99",
                        9443,
                        "",
                        "22".repeat(32),
                        "",
                        1_700_000_001_000L);
        Assertions.assertThatThrownBy(() -> lockedReload.upsertProfile(replacement))
                .isInstanceOf(IllegalStateException.class);
        Assertions.assertThatThrownBy(() -> lockedReload.removeProfile(fallbackId))
                .isInstanceOf(IllegalStateException.class);
        Assertions.assertThatThrownBy(
                        () ->
                                lockedReload.upsertFromConnectUri(
                                        "chaosterm://connect?host=192.168.1.50&port=9443&spki="
                                                + "22".repeat(32)))
                .isInstanceOf(IllegalStateException.class);
        Assertions.assertThat(putCalls.get()).isEqualTo(putsBeforeLockedLoad);
        Assertions.assertThat(backingMap.get(ServerProfileStore.KEY_PROFILES_JSON))
                .isEqualTo(originalCiphertext);

        // Unlocking the backing in-place lets subsequent read auto-reload real profiles cleanly.
        locked[0] = false;
        Assertions.assertThat(lockedReload.listProfiles())
                .anyMatch(p -> p.profileId().equals(saved.profileId()));
        Assertions.assertThat(lockedReload.isTransientLockedStore()).isFalse();
        Assertions.assertThat(lockedReload.setActiveProfile(saved.profileId())).isTrue();
        Assertions.assertThat(lockedReload.findById(saved.profileId())).isNotNull();
        Assertions.assertThat(lockedReload.findById(saved.profileId()).displayName())
                .isEqualTo("Main Rig");

        // Cold restart after unlock recovers the original persisted profile intact.
        ServerProfileStore unlockedReload = new ServerProfileStore(backing, defaultCfg);
        Assertions.assertThat(unlockedReload.isTransientlyLocked()).isFalse();
        Assertions.assertThat(unlockedReload.findById(saved.profileId())).isNotNull();
        Assertions.assertThat(unlockedReload.findById(saved.profileId()).displayName())
                .isEqualTo("Main Rig");
    }

    @Test
    public void bootAndUpdatePolicyAndReceiverActionFiltering() {
        Assertions.assertThat(
                        TerminalBootAndUpdateReceiver.isSupportedAction(
                                Intent.ACTION_BOOT_COMPLETED))
                .isTrue();
        Assertions.assertThat(
                        TerminalBootAndUpdateReceiver.isSupportedAction(
                                Intent.ACTION_MY_PACKAGE_REPLACED))
                .isTrue();
        Assertions.assertThat(TerminalBootAndUpdateReceiver.isSupportedAction(null)).isFalse();
        Assertions.assertThat(TerminalBootAndUpdateReceiver.isSupportedAction("")).isFalse();
        Assertions.assertThat(
                        TerminalBootAndUpdateReceiver.isSupportedAction(
                                "android.intent.action.ACTION_SHUTDOWN"))
                .isFalse();

        Assertions.assertThat(
                        WatchLifecyclePolicy.shouldRestoreWatchOnBootOrUpdate(
                                true, true, true, true))
                .isTrue();
        Assertions.assertThat(
                        WatchLifecyclePolicy.shouldRestoreWatchOnBootOrUpdate(
                                false, true, true, true))
                .isFalse();
        Assertions.assertThat(
                        WatchLifecyclePolicy.shouldRestoreWatchOnBootOrUpdate(
                                true, false, true, true))
                .isFalse();
        Assertions.assertThat(
                        WatchLifecyclePolicy.shouldRestoreWatchOnBootOrUpdate(
                                true, true, false, true))
                .isFalse();
        Assertions.assertThat(
                        WatchLifecyclePolicy.shouldRestoreWatchOnBootOrUpdate(
                                true, true, true, false))
                .isFalse();

        Assertions.assertThat(WatchLifecyclePolicy.shouldReturnStartSticky(true)).isTrue();
        Assertions.assertThat(WatchLifecyclePolicy.shouldReturnStartSticky(false)).isFalse();

        AtomicLong clock = new AtomicLong(1_000L);
        RecordingActions actions = new RecordingActions();
        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(clock::get, actions);

        // Unpaired device must not start FGS or connect.
        Assertions.assertThat(policy.onBootOrPackageReplaced(false, true)).isFalse();
        Assertions.assertThat(actions.startFgsCalls.get()).isZero();
        Assertions.assertThat(actions.connectCalls.get()).isZero();
        Assertions.assertThat(policy.isFgsRunning()).isFalse();

        // Paired + permitted + enabled restores background watch and connects socket.
        Assertions.assertThat(policy.onBootOrPackageReplaced(true, true)).isTrue();
        Assertions.assertThat(policy.isActivityForegrounded()).isFalse();
        Assertions.assertThat(policy.isFgsRunning()).isTrue();
        Assertions.assertThat(actions.lastQuietMode).isTrue();
        Assertions.assertThat(actions.startFgsCalls.get()).isEqualTo(1);
        Assertions.assertThat(actions.connectCalls.get()).isEqualTo(1);

        // Sticky restart re-arms without issuing redundant startForegroundService.
        RecordingActions stickyActions = new RecordingActions();
        WatchLifecyclePolicy stickyPolicy = new WatchLifecyclePolicy(clock::get, stickyActions);
        Assertions.assertThat(stickyPolicy.onBootOrPackageReplaced(true, true, false)).isTrue();
        Assertions.assertThat(stickyPolicy.isFgsRunning()).isTrue();
        Assertions.assertThat(stickyPolicy.isActivityForegrounded()).isFalse();
        Assertions.assertThat(stickyActions.startFgsCalls.get()).isZero();
        Assertions.assertThat(stickyActions.connectCalls.get()).isEqualTo(1);

        // P1-1: Android 15 (API 35) forbids dataSync FGS start from BOOT_COMPLETED only.
        Assertions.assertThat(
                        WatchLifecyclePolicy.canStartDataSyncFgsFromBoot(
                                35, Intent.ACTION_BOOT_COMPLETED))
                .isFalse();
        Assertions.assertThat(
                        WatchLifecyclePolicy.canStartDataSyncFgsFromBoot(
                                35, Intent.ACTION_MY_PACKAGE_REPLACED))
                .isTrue();
        Assertions.assertThat(
                        WatchLifecyclePolicy.canStartDataSyncFgsFromBoot(
                                34, Intent.ACTION_BOOT_COMPLETED))
                .isTrue();

        RecordingActions api35Actions = new RecordingActions();
        WatchLifecyclePolicy api35Policy = new WatchLifecyclePolicy(clock::get, api35Actions);
        Assertions.assertThat(
                        api35Policy.onBootOrPackageReplaced(true, true, false, false))
                .isTrue();
        Assertions.assertThat(api35Policy.isBootRestoreEligible()).isTrue();
        Assertions.assertThat(api35Policy.safetyFuseDeadlineElapsedMs())
                .isGreaterThan(clock.get());
        Assertions.assertThat(api35Policy.nextTimerDeadlineElapsedMs())
                .isEqualTo(api35Policy.safetyFuseDeadlineElapsedMs());
        Assertions.assertThat(api35Policy.isFgsRunning()).isFalse();
        Assertions.assertThat(api35Policy.isBootRestoreEligible()).isTrue();
        Assertions.assertThat(api35Actions.startFgsCalls.get()).isZero();
        Assertions.assertThat(api35Actions.connectCalls.get()).isEqualTo(1);

        // P1-1: Foreground-clobber race must never demote an active foregrounded UI.
        RecordingActions fgActions = new RecordingActions();
        WatchLifecyclePolicy fgPolicy = new WatchLifecyclePolicy(clock::get, fgActions);
        fgPolicy.onActivityForegrounded(true, true);
        Assertions.assertThat(fgPolicy.onBootOrPackageReplaced(true, true)).isFalse();
        Assertions.assertThat(fgPolicy.isActivityForegrounded()).isTrue();
        Assertions.assertThat(fgPolicy.isQuietWatchActive()).isFalse();
        Assertions.assertThat(fgPolicy.isFgsRunning()).isFalse();
        Assertions.assertThat(fgActions.startFgsCalls.get()).isZero();
    }

    @Test
    public void validatedNetworkSwitchTriggersImmediateReconnectAndRedactedChip() {
        // Switching from Wi-Fi handle 10 to 5G handle 20 resets backoff even if previously authed.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                10L, 20L, true, false))
                .isTrue();
        // Same network while already connected does not churn socket.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                10L, 10L, true, false))
                .isFalse();
        // First validated network after offline triggers reconnect if not handshaking.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                0L, 20L, false, false))
                .isTrue();
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                0L, 20L, false, true))
                .isFalse();
        // Invalid handle never triggers reconnect.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                10L, 0L, false, false))
                .isFalse();

        SocketTimeoutException err =
                new SocketTimeoutException("connect timed out to 192.168.10.20:9443 /secret/path");
        String chip = TerminalWatchController.formatRedactedTransportErrorChip("Offline", err);
        Assertions.assertThat(chip).isEqualTo("Offline [SocketTimeoutException]");
        Assertions.assertThat(chip).doesNotContain("192.168.10.20");
        Assertions.assertThat(chip).doesNotContain("/secret/path");
        Assertions.assertThat(TerminalWatchController.formatRedactedTransportErrorChip("", null))
                .isEqualTo("Offline");
    }

    @Test
    public void mtlsWsClientTracksLanTunnelAndBeaconFailoverPathsAndRedactedChips() {
        MtlsWsClient.Listener noopListener =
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
                };
        List<String> sent = new ArrayList<>();
        MtlsWsClient client = new MtlsWsClient(noopListener, sent::add);
        try {
            Assertions.assertThat(client.activeFailoverPath())
                    .isEqualTo(MtlsWsClient.TransportFailoverPath.OFFLINE_BACKOFF);
            Assertions.assertThat(client.activeRedactedTransportChip()).isEqualTo("Offline");

            client.setAuthenticatedForTest(true);
            client.recordTransportOutcome(MtlsWsClient.TransportFailoverPath.LAN_DIRECT, "", null);
            Assertions.assertThat(client.activeFailoverPath().token()).isEqualTo("lan");
            Assertions.assertThat(client.activeRedactedTransportChip()).isEqualTo("LAN");
            Assertions.assertThat(client.lastRedactedErrorSimpleName()).isEmpty();

            client.recordTransportOutcome(
                    MtlsWsClient.TransportFailoverPath.INTERNET_TUNNEL, "", null);
            Assertions.assertThat(client.activeFailoverPath().token()).isEqualTo("tunnel");
            Assertions.assertThat(client.activeRedactedTransportChip()).isEqualTo("Tunnel");

            client.recordTransportOutcome(
                    MtlsWsClient.TransportFailoverPath.BEACON_FAILOVER,
                    EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1,
                    null);
            Assertions.assertThat(client.activeFailoverPath().token()).isEqualTo("failover");
            Assertions.assertThat(client.activeBeaconPrefix())
                    .isEqualTo(EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1);
            Assertions.assertThat(client.activeRedactedTransportChip())
                    .isEqualTo("Failover " + EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1);

            client.recordTransportOutcome(
                    MtlsWsClient.TransportFailoverPath.BEACON_FAILOVER, "RTB1", null);
            Assertions.assertThat(client.activeBeaconPrefix()).isEqualTo("RTB1");
            Assertions.assertThat(client.activeRedactedTransportChip()).isEqualTo("Failover RTB1");
            MtlsWsClient.TransportStatusSnapshot rtbSnap = client.transportStatusSnapshot();
            Assertions.assertThat(rtbSnap.failoverPath())
                    .isEqualTo(MtlsWsClient.TransportFailoverPath.BEACON_FAILOVER);
            Assertions.assertThat(rtbSnap.beaconPrefix()).isEqualTo("RTB1");
            Assertions.assertThat(rtbSnap.lastRedactedErrorSimpleName()).isEmpty();

            Assertions.assertThat(MtlsWsClient.normalizeBeaconPrefix(null)).isEmpty();
            Assertions.assertThat(MtlsWsClient.normalizeBeaconPrefix("UNKNOWN")).isEmpty();
            Assertions.assertThat(MtlsWsClient.normalizeBeaconPrefix("CTB1")).isEqualTo("CTB1");
            Assertions.assertThat(MtlsWsClient.normalizeBeaconPrefix("RTB1")).isEqualTo("RTB1");
            client.recordTransportOutcome(
                    MtlsWsClient.TransportFailoverPath.BEACON_FAILOVER, "UNKNOWN", null);
            Assertions.assertThat(client.activeBeaconPrefix()).isEmpty();
            Assertions.assertThat(client.activeRedactedTransportChip()).isEqualTo("Failover");

            client.setAuthenticatedForTest(false);
            client.recordTransportOutcome(
                    MtlsWsClient.TransportFailoverPath.OFFLINE_BACKOFF,
                    "",
                    new SocketTimeoutException("secret-token@10.0.0.5"));
            MtlsWsClient.TransportStatusSnapshot errSnap = client.transportStatusSnapshot();
            Assertions.assertThat(errSnap.failoverPath())
                    .isEqualTo(MtlsWsClient.TransportFailoverPath.OFFLINE_BACKOFF);
            Assertions.assertThat(errSnap.beaconPrefix()).isEmpty();
            Assertions.assertThat(errSnap.lastRedactedErrorSimpleName())
                    .isEqualTo("SocketTimeoutException");
            Assertions.assertThat(client.lastRedactedErrorSimpleName())
                    .isEqualTo("SocketTimeoutException");
            Assertions.assertThat(client.activeRedactedTransportChip())
                    .isEqualTo("Offline [SocketTimeoutException]");
        } finally {
            client.shutdown();
        }
    }
}
