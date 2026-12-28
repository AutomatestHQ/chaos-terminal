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
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(migratedFirstBoot).as("%s", "v4.1.1 startup migration must switch legacy v4.1.0 default headed=true to Background (false)").isFalse();
        Assertions.assertThat(callbackInvocations.get()).isEqualTo(1);

        // Subsequent boot after user explicitly re-enabled Desktop Window (`headed = true`) in Settings
        boolean userOptedInHeaded =
                PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                        true, true, callbackInvocations::incrementAndGet);
        Assertions.assertThat(userOptedInHeaded).isTrue();
        Assertions.assertThat(callbackInvocations.get()).isEqualTo(1);

        // Subsequent boot keeping Background (`headed = false`)
        boolean stayedBackground =
                PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                        false, true, callbackInvocations::incrementAndGet);
        Assertions.assertThat(stayedBackground).isFalse();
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
            Assertions.assertThat(report.contains("Version: " + DiagnosticRetrospectiveStore.FALLBACK_APP_VERSION_NAME + " · Android API ")).as("%s", "Diagnostics header must report current fallback release version: " + report).isTrue();
            Assertions.assertThat(DiagnosticRetrospectiveStore.formatAppVersionLabel("4.3.5", 31L)).isEqualTo("4.3.5 (31)");
            Assertions.assertThat(DiagnosticRetrospectiveStore.formatAppVersionLabel("4.3.5", 0L)).isEqualTo("4.3.5");
            Assertions.assertThat(DiagnosticRetrospectiveStore.resolveAppVersionFooter(null)).isEqualTo("ChaosTerminal " + DiagnosticRetrospectiveStore.FALLBACK_APP_VERSION_NAME);
            Assertions.assertThat(report.contains("Version: 3.5.0")).isFalse();
            Assertions.assertThat(report.contains("Daemon: 4.1.2 · Mode: INTERNET_E2EE")).isTrue();
            Assertions.assertThat(report.contains("Sessions: 2 active / 0 retained")).isTrue();
            Assertions.assertThat(report.contains("session_create: Requested term-2 (headless, 46x34)")).isTrue();
            Assertions.assertThat(report.contains("session_created: Attached term-2 (sid-2)")).isTrue();
            Assertions.assertThat(store.awaitPendingPersist(2_000L)).isTrue();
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
                        "sample-automation-tests",
                        "/workspace/sample-automation-tests",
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
        Assertions.assertThat(mobileModel).isNotNull();
        mobileModel.setMobileOriginSession(true);
        Assertions.assertThat(mobileModel.isDesktopSharedSession()).as("%s", "Mobile-spawned session must not be treated as ultrawide desktop-shared session").isFalse();

        // Feed hidden cursor escape before prompt arrives -> 0 display lines; adapter anchor must not crash
        mobileModel.feedLiveChunkAtForTest("\u001B[?25l".getBytes(StandardCharsets.UTF_8), 100L);
        List<StyledLine> zeroLines = mobileModel.snapshotDisplayLinesAt(100L);
        Assertions.assertThat(zeroLines.size()).isEqualTo(0);
        Assertions.assertThat(TerminalSessionAdapter.resolveAnchoredPosition(zeroLines, 0, -1L, -1L, true)).isEqualTo(0);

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
        Assertions.assertThat(sessionsById.size()).isEqualTo(2);
        Assertions.assertThat(pendingCatchupIds.size()).isEqualTo(1);
        Assertions.assertThat(pendingCatchupIds.contains("sid-new")).isTrue();
        int liveActiveCount = Math.max(0, sessionsById.size() - pendingCatchupIds.size());
        Assertions.assertThat(liveActiveCount).isEqualTo(1);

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
        Assertions.assertThat(sessionsById.size()).isEqualTo(1);
        Assertions.assertThat(pendingCatchupIds.size()).isEqualTo(0);
        Assertions.assertThat(sessionsById.containsKey("sid-existing")).isTrue();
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
        Assertions.assertThat(machine.committedCount()).isEqualTo(500);
        Assertions.assertThat(machine.committedSessionId()).isEqualTo("sid-old");

        // Enter 160ms 120Hz drawer close animation (12 consecutive in-layout frames, > old 4-retry cap!)
        inLayout.set(true);
        machine.submitLines("sid-new", newChunk1);
        Assertions.assertThat(machine.committedCount()).as("%s", "P0-AND-01: Adapter getCount() must NEVER change while ListView.isInLayout() is true").isEqualTo(500);
        Assertions.assertThat(machine.isDeferredSessionChangedPending()).isTrue();

        // Second chunk arrives for sid-new BEFORE layout finishes -> sessionChanged flag must NOT be lost!
        machine.submitLines("sid-new", newChunk2);
        Assertions.assertThat(machine.isDeferredSessionChangedPending()).as("%s", "P0-AND-01: Multi-chunk frames during deferred layout must preserve deferredSessionChanged").isTrue();
        Assertions.assertThat(machine.committedSessionId()).isEqualTo("sid-old");

        for (int frame = 1; frame <= 12; frame++) {
            Assertions.assertThat(frameQueue.size()).as("%s", "Expected 1 coalesced frame callback at frame " + frame).isEqualTo(1);
            Runnable next = frameQueue.pollFirst();
            Assertions.assertThat(next).isNotNull();
            next.run();
            Assertions.assertThat(machine.committedCount()).as("%s", "P0-AND-01: Must NOT fall through mid-layout even after frame #" + frame).isEqualTo(500);
            Assertions.assertThat(machine.isDeferredSessionChangedPending()).isTrue();
        }

        // Now layout finishes -> next post-layout frame commits atomically without capturing old session anchor!
        int capturesBefore = anchorCaptures.get();
        inLayout.set(false);
        Assertions.assertThat(frameQueue.size()).isEqualTo(1);
        frameQueue.pollFirst().run();
        Assertions.assertThat(machine.committedCount()).isEqualTo(2);
        Assertions.assertThat(machine.committedSessionId()).isEqualTo("sid-new");
        Assertions.assertThat(machine.hasDeferredLayoutUpdatePending()).isFalse();
        Assertions.assertThat(machine.isDeferredSessionChangedPending()).isFalse();
        Assertions.assertThat(lastCommitWasSessionSwitch.get()).isTrue();
        Assertions.assertThat(anchorCaptures.get()).as("%s", "Must not capture old session anchor on session switch").isEqualTo(capturesBefore);
        Assertions.assertThat(postDeferredCalls.get()).isEqualTo(1);

        // Detached window during isInLayout() must NOT spin frame callbacks
        inLayout.set(true);
        attached.set(false);
        frameQueue.clear();
        machine.submitLines("sid-detached", old500);
        Assertions.assertThat(frameQueue.size()).as("%s", "Detached view must not schedule infinite post-layout spin callbacks").isEqualTo(0);
        Assertions.assertThat(machine.committedCount()).isEqualTo(2);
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
        Assertions.assertThat(watermarks.size()).isEqualTo(1);
        Assertions.assertThat(watermarks.containsKey("sid-live")).isTrue();
        Assertions.assertThat(watermarks.containsKey("sid-dead")).as("%s", "P1-AND-06: Cached non-running tabs must be excluded from snapshotResumeWatermarks").isFalse();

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
        Assertions.assertThat(sessionsMap.size()).isEqualTo(1);
        Assertions.assertThat(sessionsMap.containsKey("sid-dead")).isFalse();
        Assertions.assertThat(pendingCatchup.isEmpty()).isTrue();
        Assertions.assertThat(MtlsWsClient.countLiveRunningSessions(
                        List.of(runningModel, exitedCachedModel), pendingCatchup)).isEqualTo(1);
    }

    @Test
    public void verifyP0And04DrawerEndActionP0And05GuardsTombstoneDecodeP2Ux01AndLinearRedaction() {
        // P0-AND-04: Close animation end-action guard
        Assertions.assertThat(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(false, false)).isTrue();
        Assertions.assertThat(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(false, true)).isFalse();
        Assertions.assertThat(VerticalTabDrawerView.shouldKeepDrawerGoneAfterCloseAnimation(true, false)).isFalse();

        // P2-UX-01: Inline 6s partial-replay indicator inside ultrawideSyncText
        Assertions.assertThat(ViewportScrollAndZoomController.formatUltrawideSyncLabelText(180, true)).isEqualTo("🖥 180c PTY · ⚡ Tail replay");
        Assertions.assertThat(ViewportScrollAndZoomController.formatUltrawideSyncLabelText(180, false)).isEqualTo("🖥 180c PTY");

        // P0-AND-05 (1): Unfocused RawTerminalEditText.bindSessionId must not call imm.restartInput
        Assertions.assertThat(RawTerminalEditText.shouldRestartImeOnSessionBind(true, true, false)).isFalse();
        Assertions.assertThat(RawTerminalEditText.shouldRestartImeOnSessionBind(true, false, true)).isFalse();
        Assertions.assertThat(RawTerminalEditText.shouldRestartImeOnSessionBind(false, true, true)).isFalse();
        Assertions.assertThat(RawTerminalEditText.shouldRestartImeOnSessionBind(true, true, true)).isTrue();

        // P0-AND-05 (2): Suppress registration-time NetworkCallback reconnectNow when handle seeded from 0L
        Assertions.assertThat(TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, true, false)).isFalse();
        Assertions.assertThat(TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, false, true)).isFalse();
        Assertions.assertThat(TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        0L, 42L, false, false)).isTrue();
        Assertions.assertThat(TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        42L, 99L, true, false)).isTrue();
        Assertions.assertThat(TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                        42L, 42L, false, true)).isFalse();

        // P0-AND-05 & P1-AND-06: Deduplicated ws_connected singular/plural formatting
        Assertions.assertThat(TerminalWatchController.formatAuthenticatedSessionConnectedSummary(1, 0)).isEqualTo("Authenticated session (1 tab)");
        Assertions.assertThat(TerminalWatchController.formatAuthenticatedSessionConnectedSummary(2, 0)).isEqualTo("Authenticated session (2 tabs)");
        Assertions.assertThat(TerminalWatchController.formatAuthenticatedSessionConnectedSummary(1, 1)).isEqualTo("Authenticated session (1 tab, 1 catch-up)");

        // P0-AND-05 (3): Symbolic ApplicationExitInfo reason names & capped sanitized tombstone lines
        Assertions.assertThat(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(4)).isEqualTo("REASON_CRASH");
        Assertions.assertThat(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(5)).isEqualTo("REASON_CRASH_NATIVE");
        Assertions.assertThat(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(6)).isEqualTo("REASON_ANR");
        Assertions.assertThat(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(10)).isEqualTo("REASON_USER_REQUESTED");
        Assertions.assertThat(DiagnosticRetrospectiveStore.decodeExitReasonSymbolicName(14)).isEqualTo("REASON_FREEZER");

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
        Assertions.assertThat(headerLines.size()).isEqualTo(4);
        Assertions.assertThat(headerLines.get(1).contains("RenderThread")).isTrue();
        Assertions.assertThat(headerLines.get(2).contains("SIGABRT")).isTrue();
        Assertions.assertThat(headerLines.get(3).contains("<redacted-email>")).isTrue();
        Assertions.assertThat(headerLines.get(3).contains("<redacted-ip>")).isTrue();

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
        Assertions.assertThat(s1.length()).isEqualTo(advJwt.length());
        Assertions.assertThat(s2.length()).isEqualTo(advPct.length());
        Assertions.assertThat(elapsedMs < 250L).as("%s", "Expected O(N) linear redaction <250ms, took " + elapsedMs + "ms").isTrue();
    }

    @Test
    public void verifyImeExpandRetractZeroPtyReloadStickyBottomAndSmoothLiveTailFollowV424() {
        // 1. Zero PTY row resize / zero SIGWINCH across IME expand, multiline composer growth, and IME retract
        int sigThreshold = 288; // 96dp @ 3x
        int initialStable =
                ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        1900, 0, false, 0, sigThreshold);
        Assertions.assertThat(initialStable).isEqualTo(1900);

        // Keyboard animates open (frameHeight shrinks 1900 -> 1400 -> 850 while extraIme grows 0 -> 500 -> 1050)
        Assertions.assertThat(ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        1400, 500, true, initialStable, sigThreshold)).isEqualTo(1900);
        Assertions.assertThat(ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        850, 1050, true, initialStable, sigThreshold)).isEqualTo(1900);
        // Multiline composer grows by 132px (1 -> 4 lines) while IME is open: PTY rows MUST remain 1900px!
        Assertions.assertThat(ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        718, 1050, true, initialStable, sigThreshold)).isEqualTo(1900);
        // Fn tray expands by 144px with IME closed (< 288px threshold): PTY rows MUST remain 1900px!
        Assertions.assertThat(ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        1756, 0, false, initialStable, sigThreshold)).isEqualTo(1900);
        // Keyboard retracts back to 1900px: zero debounced PTY height resize at every step!
        Assertions.assertThat(ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, true, 1050, true, 850, initialStable, sigThreshold)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, true, 1900, initialStable, sigThreshold)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, false, 1780, initialStable, sigThreshold)).isFalse();

        // Genuine Android Split-Screen multi-window resize with IME closed (1900 -> 960) DOES update PTY height!
        Assertions.assertThat(ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, false, 960, initialStable, sigThreshold)).isTrue();
        Assertions.assertThat(ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        960, 0, false, initialStable, sigThreshold)).isEqualTo(960);

        // 2. Synchronous pre-onLayout sticky bottom-edge lock across IME open & close
        // 500 lines, padTop=18, padBottom=36, lastChild (idx 499) height=52px at oldViewportBottom=1864
        ViewportScrollAndZoomController.StickyResizeSelection openSel =
                ViewportScrollAndZoomController.computeStickyViewportResizeSelection(
                        500, 465, 35, 52, 1864, 1864, 814, 18, true, false);
        Assertions.assertThat(openSel).isNotNull();
        Assertions.assertThat(openSel.anchorPosition()).isEqualTo(499);
        // mSpecificTop = padTop (18) + selectionTopOffsetPx (744) = 762 -> bottom = 762 + 52 = 814 == newViewportBottom!
        Assertions.assertThat(openSel.selectionTopOffsetPx()).isEqualTo(744);

        // Dismiss keyboard (814 -> 1864): item 499 stays locked to expanding bottom edge (1864 - 52 - 18 = 1794)
        ViewportScrollAndZoomController.StickyResizeSelection closeSel =
                ViewportScrollAndZoomController.computeStickyViewportResizeSelection(
                        500, 484, 16, 52, 814, 814, 1864, 18, true, false);
        Assertions.assertThat(closeSel).isNotNull();
        Assertions.assertThat(closeSel.anchorPosition()).isEqualTo(499);
        Assertions.assertThat(closeSel.selectionTopOffsetPx()).isEqualTo(1794);

        // Mid-history reader (followingTail == false) must NOT be moved on keyboard open/close
        Assertions.assertThat(ViewportScrollAndZoomController.computeStickyViewportResizeSelection(
                        500, 220, 30, 52, 1850, 1864, 814, 18, false, false)).isNull();

        // Simultaneous keyboard slide-up + in-flight smooth scroll preserves exact relative pixel offset to keyboard top
        ViewportScrollAndZoomController.StickyResizeSelection midGlideSel =
                ViewportScrollAndZoomController.computeStickyViewportResizeSelection(
                        505, 470, 32, 52, 1480, 1500, 1300, 18, true, true);
        Assertions.assertThat(midGlideSel).isNotNull();
        Assertions.assertThat(midGlideSel.anchorPosition()).isEqualTo(501);
        // oldOffsetFromBottom = 1500 - 1480 = +20px -> newBottom = 1300 - 20 = 1280 -> top = 1228 -> offset = 1210
        Assertions.assertThat(midGlideSel.selectionTopOffsetPx()).isEqualTo(1210);

        // 3. Live terminal output smooth-scroll planning (keyboard open or closed)
        // Already at exact bottom -> 0px smooth scroll
        ViewportScrollAndZoomController.SmoothTailScrollPlan atBotPlan =
                ViewportScrollAndZoomController.computeSmoothTailScrollPlan(
                        120, 104, 16, 18, 814, 814, 48, 9);
        Assertions.assertThat(atBotPlan.alreadyAtBottom()).isTrue();
        Assertions.assertThat(atBotPlan.smoothDeltaPx()).isEqualTo(0);

        // 3 new lines arrived while keyboard is open (count=123, lastVis=119, 3 items below @ ~50px avg = 150px)
        ViewportScrollAndZoomController.SmoothTailScrollPlan live3Plan =
                ViewportScrollAndZoomController.computeSmoothTailScrollPlan(
                        123, 104, 16, 14, 814, 814, 48, 9);
        Assertions.assertThat(live3Plan.alreadyAtBottom()).isFalse();
        Assertions.assertThat(live3Plan.immediateExactSnap()).isFalse();
        Assertions.assertThat(live3Plan.prestageSelectionIndex()).isEqualTo(-1);
        Assertions.assertThat(live3Plan.smoothDeltaPx()).isEqualTo(150);
        Assertions.assertThat(live3Plan.durationMs() >= ViewportScrollAndZoomController.SMOOTH_SCROLL_MIN_DURATION_MS
                        && live3Plan.durationMs()
                                <= ViewportScrollAndZoomController.SMOOTH_SCROLL_MAX_DURATION_MS).isTrue();

        // 150-line output burst -> prestages cleanly to count - 1 - 8 (261) before gliding final 8 lines
        ViewportScrollAndZoomController.SmoothTailScrollPlan burstPlan =
                ViewportScrollAndZoomController.computeSmoothTailScrollPlan(
                        270, 104, 16, 14, 814, 814, 48, 9);
        Assertions.assertThat(burstPlan.prestageSelectionIndex()).isEqualTo(261);

        // 4. DeferredLayoutCommitMachine preserves smoothBottomFollow across mid-layout IME animation frames
        AtomicBoolean inLayout = new AtomicBoolean(true);
        Deque<Runnable> q = new ArrayDeque<>();
        AtomicBoolean observedSmoothOnDeferredFlush = new AtomicBoolean(false);
        TerminalSessionAdapter.DeferredLayoutCommitMachine machine =
                new TerminalSessionAdapter.DeferredLayoutCommitMachine(
                        new TerminalSessionAdapter.ScrollPauseCoordinator(),
                        new TerminalSessionAdapter.LayoutStateBridge() {
                            @Override public boolean isInLayout() { return inLayout.get(); }
                            @Override public boolean isAttachedToWindow() { return true; }
                            @Override public boolean postNextFrame(Runnable action) { q.addLast(action); return true; }
                        },
                        new TerminalSessionAdapter.DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public TerminalSessionAdapter.ScrollAnchor capturePreCommitAnchor(
                                    String sid, List<StyledLine> lines) {
                                return null;
                            }

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor anchor,
                                    List<StyledLine> lines,
                                    boolean wasSwitch,
                                    boolean wasDeferred) {}

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor anchor,
                                    List<StyledLine> lines,
                                    boolean wasSwitch,
                                    boolean wasDeferred,
                                    boolean smoothBottomFollow) {
                                observedSmoothOnDeferredFlush.set(wasDeferred && smoothBottomFollow);
                            }
                        });
        inLayout.set(false);
        machine.submitLines(
                "sid-1",
                List.of(new StyledLine(0L, Collections.emptyList(), false, "line-0")),
                false);
        inLayout.set(true);
        machine.submitLines(
                "sid-1",
                List.of(
                        new StyledLine(0L, Collections.emptyList(), false, "line-0"),
                        new StyledLine(1L, Collections.emptyList(), false, "line-1")),
                true);
        Assertions.assertThat(q.size()).isEqualTo(1);
        inLayout.set(false);
        q.pollFirst().run();
        Assertions.assertThat(observedSmoothOnDeferredFlush.get()).as("%s", "Deferred mid-layout live output commit must preserve smoothBottomFollow=true").isTrue();
    }

    @Test
    public void verifyLauncherAdaptiveIconPreservesQuantumMandateAndTerminalBadgeInsideSafeZone()
            throws Exception {
        Path resRoot = null;
        for (Path cand :
                List.of(
                        Path.of("src/main/res"),
                        Path.of("android-app/src/main/res"),
                        Path.of(
                                        NewTerminalAndroidLifecycleRegressionTest.class
                                                .getProtectionDomain()
                                                .getCodeSource()
                                                .getLocation()
                                                .toURI())
                                .getParent()
                                .getParent()
                                .getParent()
                                .resolve("src/main/res"))) {
            if (Files.isDirectory(cand)) {
                resRoot = cand;
                break;
            }
        }
        Assertions.assertThat(resRoot).as("%s", "Unable to locate android-app/src/main/res").isNotNull();
        String bgXml = Files.readString(resRoot.resolve("drawable/ic_launcher_background.xml"));
        String fgXml = Files.readString(resRoot.resolve("drawable/ic_launcher_foreground.xml"));
        String monoXml = Files.readString(resRoot.resolve("drawable/ic_launcher_monochrome.xml"));
        String statXml = Files.readString(resRoot.resolve("drawable/ic_stat_chaosterm.xml"));
        String tileXml = Files.readString(resRoot.resolve("drawable/ic_brand_caliber_tile.xml"));
        String launcherXml = Files.readString(resRoot.resolve("mipmap-anydpi-v26/ic_launcher.xml"));
        String roundXml = Files.readString(resRoot.resolve("mipmap-anydpi-v26/ic_launcher_round.xml"));

        Assertions.assertThat(bgXml.contains("#FFFFFF")).as("%s", "Adaptive icon background must be Calm Canvas #FFFFFF").isTrue();
        Assertions.assertThat(bgXml.contains("#06080D")).as("%s", "Legacy Deep Void #06080D must be removed").isFalse();
        Assertions.assertThat(fgXml.contains("caliber-v1")).isTrue();
        Assertions.assertThat(fgXml.contains("android:scaleX=\"0.0703125\"")).isTrue();
        Assertions.assertThat(fgXml.contains("android:scaleY=\"0.0703125\"")).isTrue();
        Assertions.assertThat(fgXml.contains("android:translateX=\"18\"")).isTrue();
        Assertions.assertThat(fgXml.contains("android:translateY=\"18\"")).isTrue();
        Assertions.assertThat(fgXml.contains("#526378")).as("%s", "Must use Anodized Titanium upper blade").isTrue();
        Assertions.assertThat(fgXml.contains("#00335C")).as("%s", "Must use Deep Navy lower blade").isTrue();
        Assertions.assertThat(fgXml.contains("#C4162A")).as("%s", "Must use Cyber Garnet cursor").isTrue();
        Assertions.assertThat(fgXml.contains("TERMINAL")).as("%s", "Pure-symbol Caliber icon must contain zero embedded text").isFalse();
        Assertions.assertThat(fgXml.contains("#005596")).as("%s", "Chaos* marks must contain 0% Krypton Sapphire #005596").isFalse();
        Assertions.assertThat(fgXml.contains("#06080D") || fgXml.contains("#10141C") || fgXml.contains("#FF3B4D")).as("%s", "Caliber icon must contain 0 legacy Quantum Mandate hexes").isFalse();
        Assertions.assertThat(monoXml.contains("#000000")).as("%s", "Monochrome layer must render #000000 silhouette").isTrue();
        Assertions.assertThat(monoXml.contains("TERMINAL")).as("%s", "Monochrome layer must contain zero embedded text").isFalse();
        Assertions.assertThat(statXml.contains("android:width=\"24dp\"") && statXml.contains("#FFFFFF")).as("%s", "Status bar icon must be 24dp #FFFFFF glyph").isTrue();
        Assertions.assertThat(tileXml.contains("#FFFFFF") && tileXml.contains("#C4162A")).as("%s", "In-app Caliber brand tile must include Calm Canvas plate and Cyber Garnet cursor").isTrue();
        Assertions.assertThat(launcherXml.contains("@drawable/ic_launcher_monochrome")).isTrue();
        Assertions.assertThat(roundXml.contains("@drawable/ic_launcher_monochrome")).isTrue();
    }
}
