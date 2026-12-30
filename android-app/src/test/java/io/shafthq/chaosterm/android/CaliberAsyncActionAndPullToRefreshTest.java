package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Controller;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.HapticKind;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Phase;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.ResetScheduler;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Snapshot;
import io.shafthq.chaosterm.android.caliber.CaliberPullToRefreshLayout;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.FleetHostPeerContract.HostKind;
import io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost;
import io.shafthq.chaosterm.core.FleetHostPeerContract.TransportState;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM unit & end-to-end journey tests for CaliberAsyncAction 4-phase feedback,
 * CaliberPullToRefreshLayout, quiet K03 secondary chrome, and tabular-nums peer staleness (#352).
 */
public final class CaliberAsyncActionAndPullToRefreshTest {

    private static final class VirtualScheduler implements ResetScheduler {
        long lastDelayMs = -1L;
        Runnable pendingTask = null;
        int cancelCount = 0;

        @Override
        public Object schedule(long delayMs, Runnable task) {
            this.lastDelayMs = delayMs;
            this.pendingTask = task;
            return task;
        }

        @Override
        public void cancel(Object handle) {
            if (handle != null && handle == pendingTask) {
                pendingTask = null;
                cancelCount++;
            }
        }

        void firePending() {
            Runnable r = pendingTask;
            pendingTask = null;
            if (r != null) {
                r.run();
            }
        }
    }

    private static final class InMemoryBacking implements ServerProfileStore.KeyValueBacking {
        final Map<String, String> map = new HashMap<>();

        @Override
        public String getString(String key) {
            return map.get(key);
        }

        @Override
        public boolean putString(String key, String value) {
            map.put(key, value);
            return true;
        }

        @Override
        public boolean containsKey(String key) {
            return map.containsKey(key);
        }
    }

    private static Path resolveRepoRoot() {
        Path p = Paths.get("").toAbsolutePath();
        while (p != null && !Files.isDirectory(p.resolve("android-app"))) {
            p = p.getParent();
        }
        if (p == null) {
            throw new IllegalStateException("Could not locate repo root containing android-app/");
        }
        return p;
    }

    @Test
    public void testFourPhaseLifecycleDedupeFixedWidthClsZeroAndAutoReset() {
        AtomicLong clockMs = new AtomicLong(1_767_100_000_000L);
        VirtualScheduler scheduler = new VirtualScheduler();
        Controller ctrl = new Controller(clockMs::get, scheduler);

        List<Phase> phases = new ArrayList<>();
        List<HapticKind> haptics = new ArrayList<>();
        ctrl.setListener(
                (snap, haptic) -> {
                    phases.add(snap.phase);
                    if (haptic != null) {
                        haptics.add(haptic);
                    }
                });

        // Phase 1: Press ack -> light haptic
        ctrl.notifyPressDown();
        Assertions.assertThat(haptics).containsExactly(HapticKind.PRESS_LIGHT);

        // Phase 2: Start -> loading with fixed min-width lock (CLS=0) & in-flight deduplication
        long token1 = ctrl.tryStart(144);
        Assertions.assertThat(token1).isGreaterThan(0L);
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.LOADING);
        Assertions.assertThat(ctrl.isLoading()).isTrue();
        Assertions.assertThat(ctrl.lockedMinWidthPx()).isEqualTo(144);

        // Concurrent double-tap must be deduplicated (returns 0L)
        Assertions.assertThat(ctrl.tryStart(96)).isEqualTo(0L);
        Assertions.assertThat(ctrl.lockedMinWidthPx()).isEqualTo(144);

        // Stale/wrong token cannot complete in-flight operation
        Assertions.assertThat(ctrl.completeSuccess(token1 + 99)).isFalse();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.LOADING);

        // Phase 3a: Success -> ConfirmPulse 220ms, CONFIRM haptic, 1.2s hold, freshness timestamp
        Assertions.assertThat(ctrl.completeSuccess(token1)).isTrue();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.SUCCESS);
        Assertions.assertThat(ctrl.lastSuccessEpochMs()).isEqualTo(clockMs.get());
        Assertions.assertThat(ctrl.freshnessText()).startsWith("Updated ");
        Assertions.assertThat(haptics).containsExactly(HapticKind.PRESS_LIGHT, HapticKind.CONFIRM);
        Assertions.assertThat(scheduler.lastDelayMs).isEqualTo(CaliberAsyncAction.CONFIRM_HOLD_MS);

        Snapshot successSnap = ctrl.snapshot();
        Assertions.assertThat(successSnap.effectiveIconSwapMs()).isEqualTo(180L);
        Assertions.assertThat(successSnap.effectiveConfirmPulseMs()).isEqualTo(220L);
        Assertions.assertThat(successSnap.lockedMinWidthPx).isEqualTo(144);

        // Phase 4: Auto-reset after 1.2s -> idle while retaining CLS=0 minWidth & freshness text
        scheduler.firePending();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.IDLE);
        Assertions.assertThat(ctrl.lockedMinWidthPx()).isEqualTo(144);
        Assertions.assertThat(ctrl.freshnessText()).startsWith("Updated ");
        Assertions.assertThat(phases)
                .containsExactly(Phase.IDLE, Phase.LOADING, Phase.SUCCESS, Phase.IDLE);
    }

    @Test
    public void testErrorRedactionRejectHapticAndOneTapRetryRecovery() {
        AtomicLong clockMs = new AtomicLong(1_767_100_060_000L);
        VirtualScheduler scheduler = new VirtualScheduler();
        Controller ctrl = new Controller(clockMs::get, scheduler);

        List<HapticKind> haptics = new ArrayList<>();
        ctrl.setListener(
                (snap, haptic) -> {
                    if (haptic != null) {
                        haptics.add(haptic);
                    }
                });

        long t1 = ctrl.tryStart(120);
        String sensitiveErr =
                "https://alice:supersecret@example.com failed: Bearer tok_secret1234567890 token=abc999\npassword=hunter2";
        Assertions.assertThat(ctrl.completeError(t1, sensitiveErr)).isTrue();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.ERROR);
        Assertions.assertThat(haptics).containsExactly(HapticKind.REJECT);
        String redacted = ctrl.redactedError();
        Assertions.assertThat(redacted)
                .doesNotContain("supersecret")
                .doesNotContain("tok_secret1234567890")
                .doesNotContain("abc999")
                .doesNotContain("hunter2")
                .doesNotContain("\n")
                .contains("[REDACTED]");
        Assertions.assertThat(redacted.length())
                .isLessThanOrEqualTo(CaliberAsyncAction.MAX_ERROR_BANNER_CHARS);

        // Blank error falls back cleanly
        Assertions.assertThat(CaliberAsyncAction.redactErrorMessage("  \r\n "))
                .isEqualTo(CaliberAsyncAction.DEFAULT_ERROR_MESSAGE);

        // Adversarial secret-redaction vectors (P0 parity: Authorization Bearer/Basic, underscore keys, userinfo-only URLs, raw tokens)
        String authHeader =
                CaliberAsyncAction.redactErrorMessage(
                        "Authorization: Bearer secret_xyz12345 Authorization: Basic dXNlcjpwYXNz access_token=tok_abc123 client_secret=sec_987");
        Assertions.assertThat(authHeader)
                .doesNotContain("secret_xyz12345")
                .doesNotContain("dXNlcjpwYXNz")
                .doesNotContain("tok_abc123")
                .doesNotContain("sec_987")
                .contains("[REDACTED]");
        String syntheticGh = "ghp" + "_1234567890abcdef";
        String syntheticSk = "sk" + "-abcdef1234567890";
        String rawTokenUrl =
                CaliberAsyncAction.redactErrorMessage(
                        "https://" + syntheticGh + "@example.com/api " + syntheticSk);
        Assertions.assertThat(rawTokenUrl)
                .doesNotContain(syntheticGh)
                .doesNotContain(syntheticSk)
                .contains("[REDACTED]");

        // 1-tap Retry (T19) recovers cleanly from ERROR -> LOADING -> SUCCESS
        long t2 = ctrl.tryStart(120);
        Assertions.assertThat(t2).isGreaterThan(t1);
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.LOADING);
        Assertions.assertThat(ctrl.redactedError()).isEmpty();
        Assertions.assertThat(ctrl.completeSuccess(t2)).isTrue();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.SUCCESS);
        Assertions.assertThat(haptics).containsExactly(HapticKind.REJECT, HapticKind.CONFIRM);
    }

    @Test
    public void testReducedMotionZeroMsAndLifecycleSafeDetach() {
        AtomicLong clockMs = new AtomicLong(1_767_100_120_000L);
        VirtualScheduler scheduler = new VirtualScheduler();
        Controller ctrl = new Controller(clockMs::get, scheduler);
        ctrl.setReducedMotion(true);

        Assertions.assertThat(ctrl.snapshot().effectivePressMs()).isEqualTo(0L);
        Assertions.assertThat(ctrl.snapshot().effectiveIconSwapMs()).isEqualTo(0L);
        Assertions.assertThat(ctrl.snapshot().effectiveConfirmPulseMs()).isEqualTo(0L);
        Assertions.assertThat(CaliberPullToRefreshLayout.resolveSnapDurationMs(true)).isEqualTo(0L);
        Assertions.assertThat(CaliberPullToRefreshLayout.resolveSnapDurationMs(false))
                .isEqualTo(CaliberPullToRefreshLayout.SNAP_DURATION_MS);

        // Start -> detach mid-flight -> stale completion ignored
        long inFlight = ctrl.tryStart(110);
        Assertions.assertThat(inFlight).isGreaterThan(0L);
        ctrl.detach();
        Assertions.assertThat(ctrl.phase()).isEqualTo(Phase.IDLE);
        Assertions.assertThat(ctrl.completeSuccess(inFlight)).isFalse();
        Assertions.assertThat(ctrl.completeError(inFlight, "late error")).isFalse();
        Assertions.assertThat(ctrl.tryStart(110)).isEqualTo(0L);

        // Re-attach -> complete -> detach cancels pending 1.2s timer
        ctrl.attach();
        long t2 = ctrl.tryStart(110);
        Assertions.assertThat(ctrl.completeSuccess(t2)).isTrue();
        Assertions.assertThat(scheduler.pendingTask).isNotNull();
        ctrl.detach();
        Assertions.assertThat(scheduler.pendingTask).isNull();
        Assertions.assertThat(scheduler.cancelCount).isEqualTo(1);
    }

    @Test
    public void testPullToRefreshPalettePhysicsAndTriggerThreshold() {
        Assertions.assertThat(CaliberPullToRefreshLayout.containerBgArgb(false))
                .isEqualTo(0xFF162033);
        Assertions.assertThat(CaliberPullToRefreshLayout.containerBgArgb(true))
                .isEqualTo(0xFFFFFFFF);
        Assertions.assertThat(CaliberPullToRefreshLayout.borderArgb(false))
                .isEqualTo(0xFF64748B);
        Assertions.assertThat(CaliberPullToRefreshLayout.borderArgb(true))
                .isEqualTo(0xFF526378);

        float dampedSmall = CaliberPullToRefreshLayout.computeDampedPullPx(40f, 220f);
        float dampedLarge = CaliberPullToRefreshLayout.computeDampedPullPx(300f, 220f);
        Assertions.assertThat(dampedSmall).isGreaterThan(0f).isLessThan(40f);
        Assertions.assertThat(dampedLarge).isGreaterThan(64f).isLessThan(121f);
        Assertions.assertThat(CaliberPullToRefreshLayout.computeDampedPullPx(-10f, 220f))
                .isEqualTo(0f);

        Assertions.assertThat(CaliberPullToRefreshLayout.shouldTriggerRefresh(63.9f, 64f, false))
                .isFalse();
        Assertions.assertThat(CaliberPullToRefreshLayout.shouldTriggerRefresh(64.0f, 64f, false))
                .isTrue();
        Assertions.assertThat(CaliberPullToRefreshLayout.shouldTriggerRefresh(80.0f, 64f, true))
                .isFalse();
    }

    @Test
    public void testRelativeStalenessAgeAndDrawerHostRowEndToEndJourney() throws Exception {
        long nowMs = 1_767_100_720_000L; // deterministic epoch
        Assertions.assertThat(
                        CaliberAsyncAction.formatUpdatedFreshness(0L, TimeZone.getTimeZone("UTC")))
                .isEqualTo(CaliberAsyncAction.UPDATED_LABEL);
        Assertions.assertThat(
                        CaliberAsyncAction.formatUpdatedFreshness(
                                1_767_100_720_000L, TimeZone.getTimeZone("UTC")))
                .matches("Updated \\d{2}:\\d{2}:\\d{2}");

        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(nowMs - 5_000L, nowMs))
                .isEqualTo("just now");
        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(nowMs + 5_000L, nowMs))
                .isEqualTo("just now");
        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(nowMs - 45_000L, nowMs))
                .isEqualTo("45s ago");
        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(
                                nowMs - 12L * 60_000L, nowMs))
                .isEqualTo("12m ago");
        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(
                                nowMs - 2L * 3_600_000L, nowMs))
                .isEqualTo("2h ago");
        Assertions.assertThat(
                        CaliberAsyncAction.formatRelativeStalenessAge(
                                nowMs - 3L * 86_400_000L, nowMs))
                .isEqualTo("3d ago");
        Assertions.assertThat(
                        CaliberAsyncAction.formatStatusWithStaleness(
                                "Offline", nowMs - 12L * 60_000L, nowMs))
                .isEqualTo("Offline \u00B7 12m ago");

        // End-to-end journey: FleetHostPeerContract wire round-trip -> ServerProfileStore -> Drawer row
        PeerHost offlinePeer =
                new PeerHost(
                        "peer-mobile-12m",
                        "Mobile Gamma",
                        FleetHostPeerContract.OS_ANDROID,
                        HostKind.ANDROID_FLEET_PEER,
                        TransportState.OFFLINE,
                        false,
                        false,
                        0,
                        4L,
                        nowMs - 12L * 60_000L);
        String wireJson = FleetHostPeerContract.encodeSnapshot(List.of(offlinePeer));
        List<PeerHost> decoded = FleetHostPeerContract.decodeSnapshot(wireJson);
        Assertions.assertThat(decoded).hasSize(1);
        Assertions.assertThat(decoded.get(0).lastSeenEpochMs())
                .isEqualTo(nowMs - 12L * 60_000L);

        ServerProfileStore store = new ServerProfileStore(new InMemoryBacking(), null);
        store.mergeLiveFleetPeers(decoded);
        ServerProfileStore.HostProfile merged = store.findById("peer-mobile-12m");
        Assertions.assertThat(merged).isNotNull();
        Assertions.assertThat(merged.lastSeenEpochMs()).isEqualTo(nowMs - 12L * 60_000L);

        String formattedRow =
                VerticalTabDrawerView.formatExpandedHostRowLabel(merged, false, nowMs);
        Assertions.assertThat(formattedRow)
                .isEqualTo("\u25CB Mobile Gamma \u00B7 Offline \u00B7 12m ago");

        // Live wiring verification across Android drawer, reconnect, and settings surfaces
        Path root = resolveRepoRoot();
        String drawerSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(drawerSrc).contains("CaliberPullToRefreshLayout");
        Assertions.assertThat(drawerSrc).contains("createQuietSecondaryTrigger");
        Assertions.assertThat(drawerSrc).contains("createErrorRetryBanner");
        Assertions.assertThat(drawerSrc).contains("CaliberTerminalComponents.applyTabularZero(hostRow)");

        String uiKitSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(uiKitSrc).contains("CaliberAsyncAction.ExistingButtonBinding");

        String settingsSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(settingsSrc).contains("CaliberAsyncAction.ExistingButtonBinding");
        Assertions.assertThat(CaliberTerminalComponents.CHROME_TEXT_PRIMARY_SP).isEqualTo(14.0f);
        Assertions.assertThat(CaliberTerminalComponents.CHROME_TEXT_SECONDARY_SP).isEqualTo(12.5f);
        Assertions.assertThat(CaliberTerminalComponents.CHROME_TEXT_META_SP).isEqualTo(11.0f);
    }
}
