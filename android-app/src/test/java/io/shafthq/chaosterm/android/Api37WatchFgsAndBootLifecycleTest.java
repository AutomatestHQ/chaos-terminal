package io.shafthq.chaosterm.android;

import android.content.Intent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class Api37WatchFgsAndBootLifecycleTest {

    private static Path resolveAndroidMainFile(String simpleName) {
        Path[] candidates =
                new Path[] {
                    Path.of("android-app/src/main/java/io/shafthq/chaosterm/android", simpleName),
                    Path.of("src/main/java/io/shafthq/chaosterm/android", simpleName),
                    Path.of("../android-app/src/main/java/io/shafthq/chaosterm/android", simpleName)
                };
        for (Path c : candidates) {
            if (Files.isRegularFile(c)) {
                return c;
            }
        }
        throw new IllegalStateException("Could not locate " + simpleName);
    }

    private static final class CountingActions implements WatchLifecyclePolicy.Actions {
        final AtomicInteger startFgs = new AtomicInteger();
        final AtomicInteger updateFgs = new AtomicInteger();
        final AtomicInteger stopFgs = new AtomicInteger();
        final AtomicInteger connect = new AtomicInteger();
        final AtomicInteger quietCalls = new AtomicInteger();
        final AtomicInteger postedAlerts = new AtomicInteger();
        boolean lastQuiet = false;

        @Override
        public void startWatchFgsImmediate(
                List<String> watchedSessionIds, int workingCount, boolean pinned) {
            startFgs.incrementAndGet();
        }

        @Override
        public void updateWatchFgsStatus(int workingCount, boolean pinned) {
            updateFgs.incrementAndGet();
        }

        @Override
        public void stopWatchFgsRemoveStatusOnly() {
            stopFgs.incrementAndGet();
        }

        @Override
        public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {
            quietCalls.incrementAndGet();
            lastQuiet = quiet;
        }

        @Override
        public void ensureSocketConnected() {
            connect.incrementAndGet();
        }

        @Override
        public void disconnectSocket() {}

        @Override
        public void postSessionAlertNotification(WatchLifecyclePolicy.AlertSignal alert) {
            postedAlerts.incrementAndGet();
        }

        @Override
        public void postOsTimeoutNotification() {}

        @Override
        public void scheduleNextTimerCheck(long delayMs) {}

        @Override
        public void cancelScheduledTimerChecks() {}
    }

    @Test
    public void testApi37BootCompletedFailsClosedWithoutOpeningUnprotectedSocketAndDeduplicates() {
        AtomicLong clock = new AtomicLong(10_000L);
        CountingActions actions = new CountingActions();
        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(clock::get, actions);
        policy.setNotificationsPermitted(true);
        policy.setAutoWatchEnabled(true);

        Assertions.assertThat(
                        WatchLifecyclePolicy.canStartDataSyncFgsFromBoot(
                                37, Intent.ACTION_BOOT_COMPLETED))
                .isFalse();

        WatchLifecyclePolicy.BootRestoreOutcome first =
                policy.evaluateBootOrPackageReplaced(true, true, false, false, true);
        Assertions.assertThat(first)
                .isEqualTo(WatchLifecyclePolicy.BootRestoreOutcome.SKIPPED_API35_FGS_DISALLOWED);
        Assertions.assertThat(first.restored()).isFalse();
        Assertions.assertThat(actions.connect.get()).isZero();
        Assertions.assertThat(actions.startFgs.get()).isZero();
        Assertions.assertThat(policy.isFgsRunning()).isFalse();
        Assertions.assertThat(policy.isQuietWatchActive()).isFalse();
        Assertions.assertThat(policy.isBootRestoreEligible()).isFalse();

        // Second BOOT_COMPLETED in the same process is deduplicated immediately.
        WatchLifecyclePolicy.BootRestoreOutcome duplicate =
                policy.evaluateBootOrPackageReplaced(true, true, false, false, true);
        Assertions.assertThat(duplicate)
                .isEqualTo(
                        WatchLifecyclePolicy.BootRestoreOutcome.SKIPPED_DUPLICATE_BOOT_IN_PROCESS);

        // MY_PACKAGE_REPLACED (deduplicateBootInProcess=false, allowFgsStart=true) still restores FGS.
        WatchLifecyclePolicy.BootRestoreOutcome pkgReplaced =
                policy.evaluateBootOrPackageReplaced(true, true, true, false, false);
        Assertions.assertThat(pkgReplaced)
                .isEqualTo(WatchLifecyclePolicy.BootRestoreOutcome.RESTORED_WITH_FGS);
        Assertions.assertThat(policy.isFgsRunning()).isTrue();
        Assertions.assertThat(actions.startFgs.get()).isEqualTo(1);
        Assertions.assertThat(actions.connect.get()).isEqualTo(1);
    }

    @Test
    public void testOnActivityPausedPrePromotesFgsAndOnActivityStoppedRemainsIdempotent() {
        AtomicLong clock = new AtomicLong(50_000L);
        CountingActions actions = new CountingActions();
        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(clock::get, actions);
        policy.setNotificationsPermitted(true);
        policy.setAutoWatchEnabled(true);
        policy.onActivityForegrounded(true, true);

        // Pre-promote during onPause while Activity still holds foreground FGS start eligibility.
        policy.onActivityPaused(true, List.of("sid-live"), List.of());
        Assertions.assertThat(policy.isFgsRunning()).isTrue();
        Assertions.assertThat(actions.startFgs.get()).isEqualTo(1);
        Assertions.assertThat(actions.updateFgs.get()).isZero();

        // Subsequent onStop must NOT call startForegroundService a second time from background.
        policy.onActivityStopped(true, List.of("sid-live"), List.of());
        Assertions.assertThat(policy.isFgsRunning()).isTrue();
        Assertions.assertThat(actions.startFgs.get()).isEqualTo(1);
        Assertions.assertThat(actions.updateFgs.get()).isEqualTo(1);
    }

    @Test
    public void testServiceUnconditionalStartForegroundAndIsInLayoutSourceInvariants()
            throws Exception {
        String serviceSrc =
                Files.readString(
                        resolveAndroidMainFile("TerminalWatchService.java"),
                        StandardCharsets.UTF_8);
        int startFgIdx = serviceSrc.indexOf("startForeground(");
        int stopActionIdx =
                serviceSrc.indexOf("TerminalWatchController.ACTION_STOP_WATCHING.equals(action)");
        Assertions.assertThat(startFgIdx).isGreaterThan(0);
        Assertions.assertThat(stopActionIdx)
                .as("ACTION_STOP_WATCHING teardown must occur strictly after startForeground()")
                .isGreaterThan(startFgIdx);
        Assertions.assertThat(
                        serviceSrc.contains(
                                "OS foreground service quota timeout (dataSync); stopping watch service"))
                .isTrue();

        String oidcSrc =
                Files.readString(
                        resolveAndroidMainFile("OidcPkceAuthManager.java"), StandardCharsets.UTF_8);
        Assertions.assertThat(oidcSrc.contains("private volatile CachedSession cachedSessionSnapshot"))
                .isTrue();

        String viewportSrc =
                Files.readString(
                        resolveAndroidMainFile("ViewportScrollAndZoomController.java"),
                        StandardCharsets.UTF_8);
        int searchIdx = viewportSrc.indexOf("void scrollToSearchMatchLine(");
        Assertions.assertThat(searchIdx).isGreaterThan(0);
        Assertions.assertThat(
                        viewportSrc
                                .substring(searchIdx, searchIdx + 650)
                                .contains("terminalListView.isInLayout()"))
                .isTrue();

        String copySrc =
                Files.readString(
                        resolveAndroidMainFile("TerminalCopySheetController.java"),
                        StandardCharsets.UTF_8);
        Assertions.assertThat(copySrc.contains("!pickerList.isInLayout()")).isTrue();
    }

    @Test
    public void testDoneNotificationPostsInForegroundAndBackgroundWithoutFgs() {
        AtomicLong clock = new AtomicLong(80_000L);
        CountingActions actions = new CountingActions();
        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(clock::get, actions);
        policy.setNotificationsEnabled(true);
        policy.setNotificationsPermitted(true);
        policy.onActivityForegrounded(true, true);

        WatchLifecyclePolicy.AlertSignal fgDone =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-fg",
                        "term-1",
                        "TASK_FINISHED",
                        "Completed foreground turn",
                        80_000L,
                        1L,
                        "seq-1",
                        "TASK_FINISHED",
                        "agy",
                        0,
                        null);
        Assertions.assertThat(policy.onSessionAlert(fgDone, List.of())).isTrue();
        Assertions.assertThat(actions.postedAlerts.get()).isEqualTo(1);

        // Background without FGS running (e.g. API 35-37 post-boot or FGS denied) still posts OS alert.
        policy.onActivityStopped(true, List.of(), List.of());
        Assertions.assertThat(policy.isFgsRunning()).isFalse();
        WatchLifecyclePolicy.AlertSignal bgDone =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-bg",
                        "term-2",
                        "TASK_FINISHED",
                        "Completed background turn",
                        90_000L,
                        2L,
                        "seq-2",
                        "TASK_FINISHED",
                        "agy",
                        0,
                        null);
        Assertions.assertThat(policy.onSessionAlert(bgDone, List.of())).isTrue();
        Assertions.assertThat(actions.postedAlerts.get()).isEqualTo(2);
    }
}
