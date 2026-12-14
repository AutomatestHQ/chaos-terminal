package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM Android regression tests for v4.1.1 `+ New Terminal` background spawn migration,
 * dynamic diagnostics version reporting, 0-line / 1-line adapter anchoring, and reconnect
 * offline-catchup tab accounting.
 */
public class NewTerminalAndroidLifecycleRegressionTest {

    @Test
    public void verifyV411BackgroundSpawnDefaultMigrationRunsOnceAndRespectsSubsequentUserChoice() {
        AtomicInteger callbackInvocations = new AtomicInteger(0);

        // Upgrade from v4.1.0 where headedSpawnMode was persisted as `true` -> migrates once to `false`
        boolean migratedFirstBoot =
                PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                        true, false, callbackInvocations::incrementAndGet);
        Assert.assertFalse(
                migratedFirstBoot,
                "v4.1.1 startup migration must switch legacy v4.1.0 default headed=true to Background (false)");
        Assert.assertEquals(callbackInvocations.get(), 1);

        // Subsequent boot after user explicitly re-enabled Desktop Window (`headed = true`) in Settings
        boolean userOptedInHeaded =
                PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                        true, true, callbackInvocations::incrementAndGet);
        Assert.assertTrue(userOptedInHeaded);
        Assert.assertEquals(callbackInvocations.get(), 1);

        // Subsequent boot keeping Background (`headed = false`)
        boolean stayedBackground =
                PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                        false, true, callbackInvocations::incrementAndGet);
        Assert.assertFalse(stayedBackground);
    }

    @Test
    public void verifyDiagnosticsReportUsesCurrentVersionAndRecordsNewTerminalBreadcrumbs()
            throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-diag-v411-");
        try {
            DiagnosticRetrospectiveStore store = new DiagnosticRetrospectiveStore(tmpDir.toFile());
            store.appendEntry(
                    1_700_000_001_000L, "session_create", "Requested term-2 (headless, 46x34)", "");
            store.appendEntry(
                    1_700_000_001_120L, "session_created", "Attached term-2 (sid-2)", "");

            WsEnvelope.ServerHealthSnapshot health =
                    new WsEnvelope.ServerHealthSnapshot(
                            "4.1.1",
                            120_000L,
                            "INTERNET_E2EE",
                            1,
                            32L * 1024L * 1024L,
                            256L * 1024L * 1024L,
                            2,
                            0,
                            0L,
                            0L,
                            true,
                            1_700_000_001_100L,
                            "200 OK",
                            12L,
                            List.of("[INFO] SESSION/SESSION_CREATED: Created tmux session"));
            DiagnosticRetrospectiveStore.updateLatestServerHealth(1_700_000_001_200L, health);

            String report = store.buildRedactedDiagnosticReport(null, "INTERNET_E2EE", 28L);
            Assert.assertTrue(
                    report.contains("Version: 4.1.1 · Android API "),
                    "Diagnostics header must never report stale hardcoded 3.5.0: " + report);
            Assert.assertFalse(report.contains("Version: 3.5.0"));
            Assert.assertTrue(report.contains("Daemon: 4.1.1 · Mode: INTERNET_E2EE"));
            Assert.assertTrue(report.contains("Sessions: 2 active / 0 retained"));
            Assert.assertTrue(report.contains("session_create: Requested term-2 (headless, 46x34)"));
            Assert.assertTrue(report.contains("session_created: Attached term-2 (sid-2)"));
        } finally {
            Files.walk(tmpDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (Exception ignored) {
                                }
                            });
        }
    }

    @Test
    public void verifyMobileSpawnedZeroLineBufferAndCatchupTabReconciliation() {
        SessionSummary existingDesk =
                new SessionSummary(
                        "sid-existing",
                        "hrsd-automation-tests",
                        "/workspace/hrsd-automation-tests",
                        180,
                        44,
                        "desk",
                        true,
                        1_700_000_000_000L);
        SessionSummary spawnedMobile =
                new SessionSummary(
                        "sid-new",
                        "term-2",
                        "/home/user",
                        46,
                        34,
                        "headless",
                        true,
                        1_700_000_005_000L);

        Map<String, TerminalSessionModel> sessionsById = new LinkedHashMap<>();
        Set<String> pendingCatchupIds = new HashSet<>();
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                List.of(existingDesk, spawnedMobile),
                1L,
                false,
                false,
                null,
                Collections.emptyMap());

        TerminalSessionModel mobileModel = sessionsById.get("sid-new");
        Assert.assertNotNull(mobileModel);
        mobileModel.setMobileOriginSession(true);
        Assert.assertFalse(
                mobileModel.isDesktopSharedSession(),
                "Mobile-spawned session must not be treated as ultrawide desktop-shared session");

        // Feed hidden cursor escape before prompt arrives -> 0 display lines; adapter anchor must not crash
        mobileModel.feedLiveChunkAtForTest("\u001B[?25l".getBytes(StandardCharsets.UTF_8), 100L);
        List<StyledLine> zeroLines = mobileModel.snapshotDisplayLinesAt(100L);
        Assert.assertEquals(zeroLines.size(), 0);
        Assert.assertEquals(
                TerminalSessionAdapter.resolveAnchoredPosition(zeroLines, 0, -1L, -1L, true), 0);

        // Simulate reconnect where `sid-new` had already exited on the server, while disk cache sent a watermark
        Map<String, Long> sentWatermarks = new LinkedHashMap<>();
        sentWatermarks.put("sid-existing", 512L);
        sentWatermarks.put("sid-new", 4L);

        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                List.of(existingDesk),
                2L,
                false,
                true,
                null,
                sentWatermarks);
        // `sid-new` is held in pendingCatchupIds (1 pending catch-up, 1 live active tab)
        Assert.assertEquals(sessionsById.size(), 2);
        Assert.assertEquals(pendingCatchupIds.size(), 1);
        Assert.assertTrue(pendingCatchupIds.contains("sid-new"));
        int liveActiveCount = Math.max(0, sessionsById.size() - pendingCatchupIds.size());
        Assert.assertEquals(liveActiveCount, 1);

        // Post-catchup barriered SESSION_LIST (with requestId) prunes expired pendingCatchupIds cleanly
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchupIds,
                List.of(existingDesk),
                2L,
                false,
                false,
                "post-auth-barrier",
                Collections.emptyMap());
        Assert.assertEquals(sessionsById.size(), 1);
        Assert.assertEquals(pendingCatchupIds.size(), 0);
        Assert.assertTrue(sessionsById.containsKey("sid-existing"));
    }
}
