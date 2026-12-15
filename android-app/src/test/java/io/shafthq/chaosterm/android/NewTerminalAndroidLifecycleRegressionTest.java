package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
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
                            "4.1.2",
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
                    report.contains("Version: 4.1.2 · Android API "),
                    "Diagnostics header must report current v4.1.2 release version: " + report);
            Assert.assertFalse(report.contains("Version: 3.5.0"));
            Assert.assertTrue(report.contains("Daemon: 4.1.2 · Mode: INTERNET_E2EE"));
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

    @Test
    public void verifyP0And01MidLayoutDeferralNeverMutatesCountAcross12FramesAndPreservesSessionSwitch() {
        List<StyledLine> old500 = new ArrayList<>(500);
        for (int i = 0; i < 500; i++) {
            old500.add(new StyledLine(i, Collections.emptyList(), false, "line-" + i));
        }
        List<StyledLine> newChunk1 =
                List.of(new StyledLine(0L, Collections.emptyList(), false, "prompt-1"));
        List<StyledLine> newChunk2 =
                List.of(
                        new StyledLine(0L, Collections.emptyList(), false, "prompt-1"),
                        new StyledLine(1L, Collections.emptyList(), false, "prompt-2"));

        AtomicBoolean inLayout = new AtomicBoolean(false);
        AtomicBoolean attached = new AtomicBoolean(true);
        Deque<Runnable> frameQueue = new ArrayDeque<>();
        AtomicInteger postDeferredCalls = new AtomicInteger(0);
        AtomicInteger anchorCaptures = new AtomicInteger(0);
        AtomicBoolean lastCommitWasSessionSwitch = new AtomicBoolean(false);

        TerminalSessionAdapter.DeferredLayoutCommitMachine machine =
                new TerminalSessionAdapter.DeferredLayoutCommitMachine(
                        new TerminalSessionAdapter.ScrollPauseCoordinator(),
                        new TerminalSessionAdapter.LayoutStateBridge() {
                            @Override
                            public boolean isInLayout() {
                                return inLayout.get();
                            }

                            @Override
                            public boolean isAttachedToWindow() {
                                return attached.get();
                            }

                            @Override
                            public boolean postNextFrame(Runnable action) {
                                frameQueue.addLast(action);
                                return true;
                            }
                        },
                        new TerminalSessionAdapter.DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public TerminalSessionAdapter.ScrollAnchor capturePreCommitAnchor(
                                    String committedSessionId, List<StyledLine> committedLines) {
                                anchorCaptures.incrementAndGet();
                                return null;
                            }

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred) {
                                lastCommitWasSessionSwitch.set(wasSessionSwitch);
                                if (wasDeferred) {
                                    postDeferredCalls.incrementAndGet();
                                }
                            }
                        });

        // Initial commit outside layout -> 500 lines on sid-old
        machine.submitLines("sid-old", old500);
        Assert.assertEquals(machine.committedCount(), 500);
        Assert.assertEquals(machine.committedSessionId(), "sid-old");

        // Enter 160ms 120Hz drawer close animation (12 consecutive in-layout frames, > old 4-retry cap!)
        inLayout.set(true);
        machine.submitLines("sid-new", newChunk1);
        Assert.assertEquals(
                machine.committedCount(),
                500,
                "P0-AND-01: Adapter getCount() must NEVER change while ListView.isInLayout() is true");
        Assert.assertTrue(machine.isDeferredSessionChangedPending());

        // Second chunk arrives for sid-new BEFORE layout finishes -> sessionChanged flag must NOT be lost!
        machine.submitLines("sid-new", newChunk2);
        Assert.assertTrue(
                machine.isDeferredSessionChangedPending(),
                "P0-AND-01: Multi-chunk frames during deferred layout must preserve deferredSessionChanged");
        Assert.assertEquals(machine.committedSessionId(), "sid-old");

        for (int frame = 1; frame <= 12; frame++) {
            Assert.assertEquals(frameQueue.size(), 1, "Expected 1 coalesced frame callback at frame " + frame);
            Runnable next = frameQueue.pollFirst();
            Assert.assertNotNull(next);
            next.run();
            Assert.assertEquals(
                    machine.committedCount(),
                    500,
                    "P0-AND-01: Must NOT fall through mid-layout even after frame #" + frame);
            Assert.assertTrue(machine.isDeferredSessionChangedPending());
        }

        // Now layout finishes -> next post-layout frame commits atomically without capturing old session anchor!
        int capturesBefore = anchorCaptures.get();
        inLayout.set(false);
        Assert.assertEquals(frameQueue.size(), 1);
        frameQueue.pollFirst().run();
        Assert.assertEquals(machine.committedCount(), 2);
        Assert.assertEquals(machine.committedSessionId(), "sid-new");
        Assert.assertFalse(machine.hasDeferredLayoutUpdatePending());
        Assert.assertFalse(machine.isDeferredSessionChangedPending());
        Assert.assertTrue(lastCommitWasSessionSwitch.get());
        Assert.assertEquals(anchorCaptures.get(), capturesBefore, "Must not capture old session anchor on session switch");
        Assert.assertEquals(postDeferredCalls.get(), 1);

        // Detached window during isInLayout() must NOT spin frame callbacks
        inLayout.set(true);
        attached.set(false);
        frameQueue.clear();
        machine.submitLines("sid-detached", old500);
        Assert.assertEquals(
                frameQueue.size(),
                0,
                "Detached view must not schedule infinite post-layout spin callbacks");
        Assert.assertEquals(machine.committedCount(), 2);
    }

    @Test
    public void verifyP1And06ExcludesCachedExitedSessionsFromResumeWatermarksAndLiveTabCounts() {
        TerminalSessionModel runningModel =
                new TerminalSessionModel(
                        "sid-live", "main", "tmux", "/home/user", "/bin/bash", true, 0, false, 80, 24);
        runningModel.updateOutputWatermark(1024L);

        TerminalSessionModel exitedCachedModel =
                new TerminalSessionModel(
                        "sid-dead", "dead-tab", "tmux", "/home/user", "/bin/bash", false, 1, false, 80, 24);
        exitedCachedModel.setCachedOfflineSnapshot(true);
        exitedCachedModel.updateOutputWatermark(512L);

        Map<String, TerminalSessionModel> sessionsMap = new LinkedHashMap<>();
        sessionsMap.put("sid-live", runningModel);
        sessionsMap.put("sid-dead", exitedCachedModel);

        Map<String, Long> watermarks = MtlsWsClient.collectLiveResumeWatermarks(sessionsMap);
        Assert.assertEquals(watermarks.size(), 1);
        Assert.assertTrue(watermarks.containsKey("sid-live"));
        Assert.assertFalse(
                watermarks.containsKey("sid-dead"),
                "P1-AND-06: Cached non-running tabs must be excluded from snapshotResumeWatermarks");

        // Reconciling initial AUTH_OK SESSION_LIST omitting sid-dead must prune sid-dead immediately
        Set<String> pendingCatchup = new HashSet<>();
        SessionSummary liveSummary =
                new SessionSummary("sid-live", "main", "/home/user", 80, 24, "tmux", true, 1_000L);
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsMap,
                pendingCatchup,
                List.of(liveSummary),
                1L,
                false,
                true,
                null,
                watermarks);
        Assert.assertEquals(sessionsMap.size(), 1);
        Assert.assertFalse(sessionsMap.containsKey("sid-dead"));
        Assert.assertTrue(pendingCatchup.isEmpty());
        Assert.assertEquals(
                MtlsWsClient.countLiveRunningSessions(
                        List.of(runningModel, exitedCachedModel), pendingCatchup),
                1);
    }

    @Test
    public void verifyP0And04DrawerEndActionP0And05GuardsTombstoneDecodeP2Ux01AndLinearRedaction() {
        // P0-AND-04: Close animation end-action guard
        Assert.assertTrue(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(false, false));
        Assert.assertFalse(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(false, true));
        Assert.assertFalse(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(true, false));

        // P2-UX-01: Inline 6s partial-replay indicator inside ultrawideSyncText
        Assert.assertEquals(
                ViewportScrollAndZoomController.formatUltrawideSyncLabelText(180, true),
                "🖥 180c PTY · ⚡ Tail replay");
        Assert.assertEquals(
                ViewportScrollAndZoomController.formatUltrawideSyncLabelText(180, false),
                "🖥 180c PTY");

        // P0-AND-05 (1): Unfocused RawTerminalEditText.bindSessionId must not call imm.restartInput
        Assert.assertFalse(RawTerminalEditText.shouldRestartImeOnSessionBind(true, true, false));
        Assert.assertFalse(RawTerminalEditText.shouldRestartImeOnSessionBind(true, false, true));
        Assert.assertFalse(RawTerminalEditText.shouldRestartImeOnSessionBind(false, true, true));
        Assert.assertTrue(RawTerminalEditText.shouldRestartImeOnSessionBind(true, true, true));

        // P0-AND-05 (2): Suppress registration-time NetworkCallback reconnectNow when handle seeded from 0L
        Assert.assertFalse(
                TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, true, false));
        Assert.assertFalse(
                TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, false, true));
        Assert.assertTrue(
                TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, false, false));
        Assert.assertTrue(
                TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        42L, 99L, true, false));
        Assert.assertFalse(
                TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        42L, 42L, false, true));

        // P0-AND-05 & P1-AND-06: Deduplicated ws_connected singular/plural formatting
        Assert.assertEquals(
                TerminalWatchController.formatAuthenticatedSessionConnectedSummary(1, 0),
                "Authenticated session (1 tab)");
        Assert.assertEquals(
                TerminalWatchController.formatAuthenticatedSessionConnectedSummary(2, 0),
                "Authenticated session (2 tabs)");
        Assert.assertEquals(
                TerminalWatchController.formatAuthenticatedSessionConnectedSummary(1, 1),
                "Authenticated session (1 tab, 1 catch-up)");

        // P0-AND-05 (3): Symbolic ApplicationExitInfo reason names & capped sanitized tombstone lines
        Assert.assertEquals(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(4), "REASON_CRASH");
        Assert.assertEquals(
                DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(5), "REASON_CRASH_NATIVE");
        Assert.assertEquals(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(6), "REASON_ANR");
        Assert.assertEquals(
                DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(10), "REASON_USER_REQUESTED");
        Assert.assertEquals(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(14), "REASON_FREEZER");

        String fakeTombstone =
                "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***\n"
                        + "pid: 18421, tid: 18455, name: RenderThread  >>> io.shafthq.chaosterm.android <<<\n"
                        + "signal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------\n"
                        + "Abort message: 'Vulkan RenderNode mutated during layout for user@example.com at 10.0.0.12'\n";
        List<String> headerLines =
                DiagnosticRetrospectiveStore.extractSanitizedTombstoneHeaderLines(
                        new ByteArrayInputStream(fakeTombstone.getBytes(StandardCharsets.UTF_8)),
                        16,
                        1536);
        Assert.assertEquals(headerLines.size(), 4);
        Assert.assertTrue(headerLines.get(1).contains("RenderThread"));
        Assert.assertTrue(headerLines.get(2).contains("SIGABRT"));
        Assert.assertTrue(headerLines.get(3).contains("<redacted-email>"));
        Assert.assertTrue(headerLines.get(3).contains("<redacted-ip>"));

        // CodeQL java/polynomial-redos regression guard: linear O(N) redaction on adversarial inputs
        StringBuilder advJwt = new StringBuilder("beyJ");
        for (int i = 0; i < 6_000; i++) {
            advJwt.append("-eyJ");
        }
        StringBuilder advPct = new StringBuilder(25_000);
        for (int i = 0; i < 25_000; i++) {
            advPct.append('%');
        }
        long t0 = System.nanoTime();
        String s1 = DiagnosticRetrospectiveStore.sanitizeZeroPii(advJwt.toString());
        String s2 = DiagnosticRetrospectiveStore.sanitizeZeroPii(advPct.toString());
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assert.assertEquals(s1.length(), advJwt.length());
        Assert.assertEquals(s2.length(), advPct.length());
        Assert.assertTrue(elapsedMs < 250L, "Expected O(N) linear redaction <250ms, took " + elapsedMs + "ms");
    }
}
