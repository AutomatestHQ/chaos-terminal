package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Controller;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.HapticKind;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Phase;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.ResetScheduler;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction.Snapshot;
import io.shafthq.chaosterm.android.caliber.CaliberPullToRefreshLayout;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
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

    @Test
    public void testPreReservedMaxPhaseWidthClsZeroAcrossFontScales() {
        // Density 2.0: 48dp floor = 96px, 14dp spinner = 28px, 4dp gap = 8px, 16dp padH = 32px
        float density = 2.0f;
        int baseMinPx = Math.round(48f * density);
        int spinnerPx = Math.round(14f * density);
        int gapPx = Math.round(4f * density);
        int padHPx = Math.round(16f * density);

        for (float fontScale : new float[] {1.0f, 1.5f}) {
            float pxPerChar = 6.5f * density * fontScale;
            CaliberAsyncAction.TextWidthMeasurer measurer =
                    text -> text == null ? 0f : text.length() * pxPerChar;

            // 1) Header refresh trigger: idle="↻", loading="" (spinner only), success="✓ Updated", error="Retry"
            int headerReserved =
                    CaliberAsyncAction.computeMaxPhaseWidthPx(
                            "\u21BB",
                            "",
                            CaliberAsyncAction.UPDATED_LABEL,
                            CaliberAsyncAction.RETRY_LABEL,
                            spinnerPx,
                            0,
                            padHPx,
                            baseMinPx,
                            measurer);

            // Simulate layout measure across IDLE -> LOADING -> SUCCESS -> ERROR -> IDLE
            int idleW = Math.max(headerReserved, (int) Math.ceil(measurer.measureTextPx("\u21BB")) + padHPx);
            int loadW = Math.max(headerReserved, spinnerPx + padHPx);
            int okW = Math.max(headerReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.UPDATED_LABEL)) + padHPx);
            int errW = Math.max(headerReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.RETRY_LABEL)) + padHPx);
            Assertions.assertThat(idleW).isEqualTo(headerReserved);
            Assertions.assertThat(loadW).isEqualTo(headerReserved);
            Assertions.assertThat(okW).isEqualTo(headerReserved);
            Assertions.assertThat(errW).isEqualTo(headerReserved);
            Assertions.assertThat(okW - idleW).isEqualTo(0);
            Assertions.assertThat(loadW - idleW).isEqualTo(0);
            Assertions.assertThat(errW - okW).isEqualTo(0);

            // 2) Fleet sync trigger with spinner + loading text
            int fleetReserved =
                    CaliberAsyncAction.computeMaxPhaseWidthPx(
                            "\u21BB Sync",
                            "Sync",
                            CaliberAsyncAction.UPDATED_LABEL,
                            CaliberAsyncAction.RETRY_LABEL,
                            spinnerPx,
                            gapPx,
                            padHPx,
                            baseMinPx,
                            measurer);
            int fleetIdle = Math.max(fleetReserved, (int) Math.ceil(measurer.measureTextPx("\u21BB Sync")) + padHPx);
            int fleetLoad = Math.max(fleetReserved, spinnerPx + gapPx + (int) Math.ceil(measurer.measureTextPx("Sync")) + padHPx);
            int fleetOk = Math.max(fleetReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.UPDATED_LABEL)) + padHPx);
            int fleetErr = Math.max(fleetReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.RETRY_LABEL)) + padHPx);
            Assertions.assertThat(fleetIdle).isEqualTo(fleetReserved);
            Assertions.assertThat(fleetLoad).isEqualTo(fleetReserved);
            Assertions.assertThat(fleetOk).isEqualTo(fleetReserved);
            Assertions.assertThat(fleetErr).isEqualTo(fleetReserved);

            // 3) Custom phase labels where loading text dominates
            int customReserved =
                    CaliberAsyncAction.computeMaxPhaseWidthPx(
                            "Sync",
                            "Synchronizing...",
                            "Done",
                            "Retry now",
                            spinnerPx,
                            gapPx,
                            padHPx,
                            baseMinPx,
                            measurer);
            int customLoad = spinnerPx + gapPx + (int) Math.ceil(measurer.measureTextPx("Synchronizing...")) + padHPx;
            Assertions.assertThat(customReserved).isEqualTo(customLoad);

            // 4) Text-only ExistingButtonBinding ("Retry Now" / "Retrying...")
            int btnPadHPx = Math.round(24f * density);
            int btnBaseMinPx = Math.round(64f * density);
            int btnReserved =
                    CaliberAsyncAction.computeMaxPhaseWidthPx(
                            "Retry Now",
                            "Retrying...",
                            CaliberAsyncAction.UPDATED_LABEL,
                            CaliberAsyncAction.RETRY_LABEL,
                            btnPadHPx,
                            btnBaseMinPx,
                            measurer);
            int btnIdle = Math.max(btnReserved, (int) Math.ceil(measurer.measureTextPx("Retry Now")) + btnPadHPx);
            int btnLoad = Math.max(btnReserved, (int) Math.ceil(measurer.measureTextPx("Retrying...")) + btnPadHPx);
            int btnOk = Math.max(btnReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.UPDATED_LABEL)) + btnPadHPx);
            int btnErr = Math.max(btnReserved, (int) Math.ceil(measurer.measureTextPx(CaliberAsyncAction.RETRY_LABEL)) + btnPadHPx);
            Assertions.assertThat(btnIdle).isEqualTo(btnReserved);
            Assertions.assertThat(btnLoad).isEqualTo(btnReserved);
            Assertions.assertThat(btnOk).isEqualTo(btnReserved);
            Assertions.assertThat(btnErr).isEqualTo(btnReserved);
        }

        // fontScale=1.5 must reserve strictly more width than fontScale=1.0
        int headerAt1x =
                CaliberAsyncAction.computeMaxPhaseWidthPx(
                        "\u21BB",
                        "",
                        CaliberAsyncAction.UPDATED_LABEL,
                        CaliberAsyncAction.RETRY_LABEL,
                        spinnerPx,
                        0,
                        padHPx,
                        baseMinPx,
                        t -> t.length() * 6.5f * density * 1.0f);
        int headerAt15x =
                CaliberAsyncAction.computeMaxPhaseWidthPx(
                        "\u21BB",
                        "",
                        CaliberAsyncAction.UPDATED_LABEL,
                        CaliberAsyncAction.RETRY_LABEL,
                        spinnerPx,
                        0,
                        padHPx,
                        baseMinPx,
                        t -> t.length() * 6.5f * density * 1.5f);
        Assertions.assertThat(headerAt15x).isGreaterThan(headerAt1x);

        // Null measurer falls back cleanly to max(baseMinWidthPx, spinnerWidthPx + horizontalPaddingPx)
        Assertions.assertThat(
                        CaliberAsyncAction.computeMaxPhaseWidthPx(
                                "A", "B", "C", "D", spinnerPx, gapPx, padHPx, baseMinPx, null))
                .isEqualTo(baseMinPx);
        Assertions.assertThat(
                        CaliberAsyncAction.computeMaxPhaseWidthPx(
                                "A", "B", "C", "D", spinnerPx, gapPx, padHPx, 10, null))
                .isEqualTo(spinnerPx + padHPx);

        // Compact drawer header budget at fontScale=1.5 with capped 11.5dp text & compact "✓" success label:
        // headerRefreshTrigger must stay <= 68dp so headerTitleView + needsInputJumpChip are never crushed.
        float cappedDp = TerminalUiKit.cappedTopBarBadgeTextDp(11f, 1.5f, 11.5f);
        Assertions.assertThat(cappedDp).isEqualTo(11.5f);
        float pxPerCharCapped = 6.5f * density * (cappedDp / 11.0f);
        int compactHeaderReservedPx =
                CaliberAsyncAction.computeMaxPhaseWidthPx(
                        "\u21BB",
                        "",
                        "\u2713",
                        CaliberAsyncAction.RETRY_LABEL,
                        spinnerPx,
                        0,
                        padHPx,
                        baseMinPx,
                        t -> t.length() * pxPerCharCapped);
        float compactHeaderReservedDp = compactHeaderReservedPx / density;
        Assertions.assertThat(compactHeaderReservedDp).isLessThanOrEqualTo(68.0f);
    }

    @Test
    public void testOpticalAlignmentWithinOneDpAndReducedMotionZeroMs() {
        for (float density : new float[] {1.0f, 2.0f, 3.0f}) {
            int containerPx = Math.round(48f * density);
            int spinnerPx = Math.round(14f * density);
            int spinnerStart = (containerPx - spinnerPx) / 2;
            float drift =
                    CaliberAsyncAction.computeOpticalCenterDriftPx(
                            0, containerPx, spinnerStart, spinnerPx);
            Assertions.assertThat(CaliberAsyncAction.meetsOpticalAlignment(drift, density))
                    .isTrue();
            Assertions.assertThat(drift / density)
                    .isLessThanOrEqualTo(CaliberAsyncAction.MAX_OPTICAL_ALIGNMENT_DRIFT_DP);

            int textHeightPx = Math.round(13f * density);
            int textStart = (containerPx - textHeightPx) / 2;
            float textDrift =
                    CaliberAsyncAction.computeOpticalCenterDriftPx(
                            0, containerPx, textStart, textHeightPx);
            Assertions.assertThat(CaliberAsyncAction.meetsOpticalAlignment(textDrift, density))
                    .isTrue();

            // Drift exceeding 1dp must fail alignment check
            Assertions.assertThat(
                            CaliberAsyncAction.meetsOpticalAlignment(1.5f * density, density))
                    .isFalse();
        }
        Assertions.assertThat(CaliberAsyncAction.meetsOpticalAlignment(Float.NaN, 2.0f)).isFalse();
        Assertions.assertThat(CaliberAsyncAction.meetsOpticalAlignment(0f, 0f)).isFalse();

        // Reduced motion strictly 0ms across ConfirmPulse & OpticalIconSwap
        Assertions.assertThat(CaliberTerminalMotion.ConfirmPulse.resolveDurationMs(true))
                .isEqualTo(0L);
        Assertions.assertThat(CaliberTerminalMotion.ConfirmPulse.resolveDurationMs(false))
                .isEqualTo(220L);
        Assertions.assertThat(CaliberTerminalMotion.OpticalIconSwap.resolveDurationMs(true))
                .isEqualTo(0L);
        Assertions.assertThat(CaliberTerminalMotion.OpticalIconSwap.resolveDurationMs(false))
                .isEqualTo(180L);
    }

    @Test
    public void testConfirmPulseParentUnclippingAndPreReserveWiring() throws Exception {
        Path root = resolveRepoRoot();
        String asyncSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberAsyncAction.java"),
                        StandardCharsets.UTF_8);
        // No lazy lock-on-click inside TriggerViewHolder.render
        Assertions.assertThat(asyncSrc).doesNotContain("ownLockedMinWidthPx");
        Assertions.assertThat(asyncSrc).contains("reserveMaxPhaseWidth(this.lastResourceFontScale);");
        Assertions.assertThat(asyncSrc).contains("reserveMaxPhaseWidth(effectiveScale);");
        Assertions.assertThat(asyncSrc).contains("onFontScaleChanged(float fontScale, float newCappedDp)");
        Assertions.assertThat(asyncSrc).contains("labelView.getCompoundPaddingLeft()");
        Assertions.assertThat(asyncSrc).contains("TypedValue.deriveDimension(");
        Assertions.assertThat(asyncSrc).contains("resolveLiveReducedMotion(");
        Assertions.assertThat(asyncSrc).contains("root.setBaselineAligned(false);");
        Assertions.assertThat(asyncSrc).contains("labelTv.setIncludeFontPadding(false);");
        Assertions.assertThat(asyncSrc).contains("button.setSingleLine(true);");
        Assertions.assertThat(asyncSrc).contains("button.setEllipsize(TextUtils.TruncateAt.END);");
        Assertions.assertThat(asyncSrc).contains("button.setIncludeFontPadding(false);");
        Assertions.assertThat(asyncSrc).contains("button.setMinWidth(reserved);");
        Assertions.assertThat(asyncSrc).contains("button.setMinimumWidth(reserved);");
        Assertions.assertThat(asyncSrc).contains("if (previousPhase != Phase.SUCCESS)");
        Assertions.assertThat(asyncSrc).contains("spinner.animate().cancel();");
        Assertions.assertThat(asyncSrc).contains("lastRenderedPhase = snap.phase;");
        // Fast-tap reset on LOADING + animation cleanup on detach()
        int loadingIdx = asyncSrc.indexOf("if (snap.phase == Phase.LOADING)");
        Assertions.assertThat(loadingIdx).isGreaterThan(0);
        String loadingBlock = asyncSrc.substring(loadingIdx, loadingIdx + 220);
        Assertions.assertThat(loadingBlock).contains("root.animate().cancel();");
        Assertions.assertThat(loadingBlock).contains("root.setScaleX(REST_SCALE);");
        Assertions.assertThat(loadingBlock).contains("root.setScaleY(REST_SCALE);");
        int triggerDetachIdx = asyncSrc.indexOf("public void detach()", asyncSrc.indexOf("TriggerViewHolder"));
        Assertions.assertThat(triggerDetachIdx).isGreaterThan(0);
        int triggerDetachEnd = asyncSrc.indexOf('}', triggerDetachIdx);
        Assertions.assertThat(triggerDetachEnd).isGreaterThan(triggerDetachIdx);
        String triggerDetachBlock = asyncSrc.substring(triggerDetachIdx, triggerDetachEnd + 1);
        Assertions.assertThat(triggerDetachBlock).contains("root.animate().cancel();");
        Assertions.assertThat(triggerDetachBlock).contains("spinner.animate().cancel();");
        Assertions.assertThat(triggerDetachBlock).contains("lastRenderedPhase = null;");
        int detachIdx = asyncSrc.lastIndexOf("public void detach()");
        Assertions.assertThat(detachIdx).isGreaterThan(0);
        int detachEnd = asyncSrc.indexOf('}', detachIdx);
        Assertions.assertThat(detachEnd).isGreaterThan(detachIdx);
        String detachBlock = asyncSrc.substring(detachIdx, detachEnd + 1);
        Assertions.assertThat(detachBlock).contains("button.animate().cancel();");
        Assertions.assertThat(detachBlock).contains("button.setScaleX(REST_SCALE);");
        Assertions.assertThat(detachBlock).contains("button.setScaleY(REST_SCALE);");
        Assertions.assertThat(detachBlock).contains("lastRenderedPhase = null;");

        String motionSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalMotion.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(motionSrc).contains("container.setClipChildren(false);");
        Assertions.assertThat(motionSrc).contains("container.setClipToPadding(false);");
        Assertions.assertThat(motionSrc).contains("ensureUnclippedParent(view);");
        Assertions.assertThat(motionSrc).contains("vg instanceof CaliberPullToRefreshLayout");

        String drawerSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(drawerSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.disableClipping(headerRow);");
        Assertions.assertThat(drawerSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.disableClipping(hostsToggleRow);");
        Assertions.assertThat(drawerSrc)
                .contains("headerRefreshTrigger.onFontScaleChanged(fontScale, cappedHeaderDp);");
        Assertions.assertThat(drawerSrc)
                .contains("fleetSyncTrigger.onFontScaleChanged(fontScale);");
        Assertions.assertThat(drawerSrc).contains("\"\\u2713\",");
        Assertions.assertThat(drawerSrc)
                .contains("syncActionController.setReducedMotion(");
        Assertions.assertThat(drawerSrc).contains("headerRefreshTrigger.detach();");
        Assertions.assertThat(drawerSrc).contains("fleetSyncTrigger.detach();");

        String uiKitSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(uiKitSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.disableClipping(offlineBannerView);");

        String settingsSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(settingsSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.disableClipping(connActionRow);");
        Assertions.assertThat(settingsSrc)
                .contains("new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.5f)");

        String copySheetSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(copySheetSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.disableClipping(card);");

        String keyDockSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(keyDockSrc)
                .contains(
                        "CaliberTerminalMotion.ConfirmPulse.disableClipping(composerAttachmentTrayRow);");
        Assertions.assertThat(keyDockSrc)
                .contains("composerAttachmentTrayScroll.setPadding(dp(6), dp(4), dp(6), dp(4));");
        Assertions.assertThat(keyDockSrc)
                .contains("composerAttachmentTrayScroll.setClipToPadding(false);");

        String ptrSrc =
                Files.readString(
                        root.resolve(
                                "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberPullToRefreshLayout.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(ptrSrc).contains("setClipToPadding(false);");
        Assertions.assertThat(ptrSrc).contains("indicatorPill.setBaselineAligned(false);");
        Assertions.assertThat(ptrSrc).contains("indicatorLabel.setIncludeFontPadding(false);");
        Assertions.assertThat(ptrSrc)
                .contains("CaliberTerminalMotion.isReducedMotionEnabled(getContext());");
        Assertions.assertThat(ptrSrc)
                .contains("CaliberTerminalMotion.ConfirmPulse.apply(indicatorPill, reduced);");
        Assertions.assertThat(ptrSrc).contains("indicatorPill.animate().cancel();");
    }
}
