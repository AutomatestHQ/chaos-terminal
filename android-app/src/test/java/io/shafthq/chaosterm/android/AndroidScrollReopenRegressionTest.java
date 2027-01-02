package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM Android regression tests for CT-SCROLL-REOPEN-E1 (#449):
 * BUG-1 scroll-paused submitLines return value, BUG-2 lazy history expansion anchor guard,
 * BUG-3 zero-SIGWINCH partial banner dismiss, BUG-4 per-session banner dismissal map,
 * and BUG-5 cold-reopen IME auto-pop suppression.
 */
public class AndroidScrollReopenRegressionTest {

    private static Path resolveAndroidMainRoot() {
        Path direct = Path.of("android-app/src/main");
        if (Files.isDirectory(direct)) {
            return direct;
        }
        return Path.of("src/main");
    }

    private static List<StyledLine> sampleLines(String text) {
        return List.of(new StyledLine(0L, Collections.emptyList(), false, text));
    }

    @Test
    public void deferredLayoutCommitMachineSubmitLinesReturnsFalseWhileScrollPaused() {
        TerminalSessionAdapter.ScrollPauseCoordinator coordinator =
                new TerminalSessionAdapter.ScrollPauseCoordinator();
        TerminalSessionAdapter.LayoutStateBridge bridge =
                new TerminalSessionAdapter.LayoutStateBridge() {
                    @Override
                    public boolean isInLayout() {
                        return false;
                    }

                    @Override
                    public boolean isAttachedToWindow() {
                        return true;
                    }

                    @Override
                    public boolean postNextFrame(Runnable action) {
                        action.run();
                        return true;
                    }
                };
        AtomicInteger commitCount = new AtomicInteger(0);
        TerminalSessionAdapter.DeferredLayoutCommitMachine machine =
                new TerminalSessionAdapter.DeferredLayoutCommitMachine(
                        coordinator,
                        bridge,
                        new TerminalSessionAdapter.DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public TerminalSessionAdapter.ScrollAnchor capturePreCommitAnchor(
                                    String committedSessionId, List<StyledLine> committedLines) {
                                return null;
                            }

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred) {
                                commitCount.incrementAndGet();
                            }
                        });

        // Initial unpaused submit commits and returns true.
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("line 1\r\n"))).isTrue();
        Assertions.assertThat(commitCount.get()).isEqualTo(1);

        // User scrolls up -> adapter is scroll-paused; spinner redraw ticks must return false.
        machine.setScrollPaused(true);
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("spinner tick 1\r\n")))
                .isFalse();
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("spinner tick 2\r\n")))
                .isFalse();
        Assertions.assertThat(commitCount.get()).isEqualTo(1);
        Assertions.assertThat(coordinator.hasPendingPausedUpdate()).isTrue();

        // Switching to another session breaks pause and commits immediately (returns true).
        Assertions.assertThat(machine.submitLines("orch", sampleLines("other session\r\n")))
                .isTrue();
        Assertions.assertThat(commitCount.get()).isEqualTo(2);
    }

    @Test
    public void unfrozenLazyFullHistoryExpansionCommitsOnceWhileKeepingReadingPauseActive() {
        TerminalSessionAdapter.ScrollPauseCoordinator coordinator =
                new TerminalSessionAdapter.ScrollPauseCoordinator();
        TerminalSessionAdapter.LayoutStateBridge bridge =
                new TerminalSessionAdapter.LayoutStateBridge() {
                    @Override
                    public boolean isInLayout() {
                        return false;
                    }

                    @Override
                    public boolean isAttachedToWindow() {
                        return true;
                    }

                    @Override
                    public boolean postNextFrame(Runnable action) {
                        action.run();
                        return true;
                    }
                };
        AtomicInteger commitCount = new AtomicInteger(0);
        TerminalSessionAdapter.DeferredLayoutCommitMachine machine =
                new TerminalSessionAdapter.DeferredLayoutCommitMachine(
                        coordinator,
                        bridge,
                        new TerminalSessionAdapter.DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public TerminalSessionAdapter.ScrollAnchor capturePreCommitAnchor(
                                    String committedSessionId, List<StyledLine> committedLines) {
                                return null;
                            }

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred) {
                                commitCount.incrementAndGet();
                            }
                        });

        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("tail-1"))).isTrue();
        machine.setScrollPaused(true);
        // Live spinner tick stays paused.
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("spinner"))).isFalse();
        Assertions.assertThat(commitCount.get()).isEqualTo(1);

        // Unfrozen lazy full-history expansion commits once while preserving scrollPaused==true.
        List<StyledLine> expanded =
                List.of(
                        new StyledLine(0L, Collections.emptyList(), false, "hist-1"),
                        new StyledLine(1L, Collections.emptyList(), false, "hist-2"),
                        new StyledLine(2L, Collections.emptyList(), false, "tail-1"));
        Assertions.assertThat(
                        machine.submitLinesBypassingReadingPause("hrsd", expanded, false))
                .isTrue();
        Assertions.assertThat(commitCount.get()).isEqualTo(2);
        Assertions.assertThat(machine.committedCount()).isEqualTo(3);
        Assertions.assertThat(coordinator.isScrollPaused()).isTrue();
        Assertions.assertThat(coordinator.hasPendingPausedUpdate()).isFalse();

        // Subsequent live spinner ticks remain deferred so no snap-back loop occurs.
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("spinner-2"))).isFalse();
        Assertions.assertThat(commitCount.get()).isEqualTo(2);
    }

    @Test
    public void interruptedReplayReplacedByAuthoritativeSnapshotResetsBufferAndRawTailWithoutPrematureSettle() {
        io.shafthq.chaosterm.core.AnsiTerminalBuffer serverBuf =
                new io.shafthq.chaosterm.core.AnsiTerminalBuffer(80, 6, 200);
        for (int i = 1; i <= 12; i++) {
            serverBuf.appendAnsi("AUTH_NEW_LINE_" + i + "\r\n");
        }
        byte[] authSnap = serverBuf.exportAuthoritativeAnsiSnapshot(16384);

        TerminalSessionModel model =
                new TerminalSessionModel(
                        "p12-sid",
                        "p12-tab",
                        "PTY",
                        "/tmp",
                        "/bin/sh",
                        true,
                        0,
                        false,
                        80,
                        6);

        // Chunk 0 of an interrupted earlier replay writes stale scrollback into buffer + rawTail.
        StringBuilder staleChunk0 = new StringBuilder();
        for (int i = 1; i <= 15; i++) {
            staleChunk0.append("STALE_OLD_CHUNK0_LINE_").append(i).append("\r\n");
        }
        byte[] staleBytes = staleChunk0.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                1L, staleBytes, "", true, false, false, 80, 6, false, 0L, (long) staleBytes.length);
        Assertions.assertThat(model.isReplayInProgress()).isTrue();

        // Replacement authoritative snapshot arrives directly (NO premature SESSION_REPLAY_COMPLETE).
        model.applySessionOutputFrame(
                1L, authSnap, "", true, true, false, 80, 6, false, -1L, 5000L);
        // Replay must remain continuously in progress until the single closing marker arrives.
        Assertions.assertThat(model.isReplayInProgress()).isTrue();

        // Closing authoritative SESSION_REPLAY_COMPLETE settles the replay cleanly.
        model.onWatermarkedReplayComplete(1L, true, 5000L, 80, 6, false);
        Assertions.assertThat(model.isReplayInProgress()).isFalse();

        String rendered =
                String.join(
                        "\n",
                        model.snapshotDisplayLines().stream().map(StyledLine::plainText).toList());
        Assertions.assertThat(rendered).contains("AUTH_NEW_LINE_12");
        Assertions.assertThat(rendered).doesNotContain("STALE_OLD_CHUNK0_LINE_");
        String rawTail =
                new String(
                        model.snapshotRecentRawAnsiTail(65536),
                        java.nio.charset.StandardCharsets.UTF_8);
        Assertions.assertThat(rawTail).doesNotContain("STALE_OLD_CHUNK0_LINE_");
    }

    @Test
    public void fastLanFullHistoryAttachSetsPendingPausedReplayCommitEvenWithoutFrozenFrame() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "hrsd",
                        "HRSD",
                        "PTY",
                        "/tmp",
                        "/bin/sh",
                        true,
                        0,
                        true,
                        80,
                        6);
        byte[] initialTail =
                "TAIL_1\r\nTAIL_2\r\nTAIL_3\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                1L, initialTail, "", true, true, true, 80, 6, false, 0L, (long) initialTail.length);
        model.clearPendingPausedReplayCommit();

        // Simulate fast <16ms LAN full-history attach completing before any UI frame observes holdingFrozen==true.
        model.armExplicitAttachReplay();
        StringBuilder fullHist = new StringBuilder();
        for (int i = 1; i <= 12; i++) {
            fullHist.append("FULL_HIST_ROW_").append(i).append("\r\n");
        }
        byte[] fullBytes = fullHist.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                1L, fullBytes, "", true, false, false, 80, 6, false, 0L, (long) fullBytes.length);
        model.onWatermarkedReplayComplete(1L, false, (long) fullBytes.length, 80, 6, false);

        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();
        Assertions.assertThat(model.hasPendingPausedReplayCommit()).isTrue();

        // Adapter is scroll-paused for reading in USER_BROWSED_UP; commit bypasses reading pause once.
        TerminalSessionAdapter.ScrollPauseCoordinator coordinator =
                new TerminalSessionAdapter.ScrollPauseCoordinator();
        TerminalSessionAdapter.LayoutStateBridge bridge =
                new TerminalSessionAdapter.LayoutStateBridge() {
                    @Override
                    public boolean isInLayout() {
                        return false;
                    }

                    @Override
                    public boolean isAttachedToWindow() {
                        return true;
                    }

                    @Override
                    public boolean postNextFrame(Runnable action) {
                        action.run();
                        return true;
                    }
                };
        AtomicInteger commitCount = new AtomicInteger(0);
        TerminalSessionAdapter.DeferredLayoutCommitMachine machine =
                new TerminalSessionAdapter.DeferredLayoutCommitMachine(
                        coordinator,
                        bridge,
                        new TerminalSessionAdapter.DeferredLayoutCommitMachine.CommitHooks() {
                            @Override
                            public TerminalSessionAdapter.ScrollAnchor capturePreCommitAnchor(
                                    String committedSessionId, List<StyledLine> committedLines) {
                                return null;
                            }

                            @Override
                            public void onDatasetCommitted(
                                    TerminalSessionAdapter.ScrollAnchor capturedAnchor,
                                    List<StyledLine> newCommittedLines,
                                    boolean wasSessionSwitch,
                                    boolean wasDeferred) {
                                commitCount.incrementAndGet();
                            }
                        });
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("TAIL_3"))).isTrue();
        machine.setScrollPaused(true);

        Assertions.assertThat(
                        machine.submitLinesBypassingReadingPause(
                                "hrsd", model.snapshotDisplayLines(), false))
                .isTrue();
        model.clearPendingPausedReplayCommit();

        Assertions.assertThat(model.hasPendingPausedReplayCommit()).isFalse();
        Assertions.assertThat(commitCount.get()).isEqualTo(2);
        Assertions.assertThat(machine.committedCount()).isGreaterThanOrEqualTo(12);
        Assertions.assertThat(coordinator.isScrollPaused()).isTrue();
        Assertions.assertThat(machine.submitLines("hrsd", sampleLines("SPINNER_TICK"))).isFalse();
    }

    @Test
    public void midGestureReplayCompletionDefersUntilGestureIdleUnderKeepPausedForReading() {
        io.shafthq.chaosterm.core.TerminalScrollController ctrl =
                new io.shafthq.chaosterm.core.TerminalScrollController();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        Assertions.assertThat(ctrl.isInteractionHold()).isTrue();
        Assertions.assertThat(ctrl.mode())
                .isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);

        TerminalSessionModel model =
                new TerminalSessionModel(
                        "hrsd",
                        "HRSD",
                        "PTY",
                        "/tmp",
                        "/bin/sh",
                        true,
                        0,
                        true,
                        80,
                        6);
        model.armExplicitAttachReplay();
        byte[] fullBytes =
                "HIST_A\r\nHIST_B\r\nHIST_C\r\nHIST_D\r\nHIST_E\r\nHIST_F\r\nHIST_G\r\n"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                1L, fullBytes, "", true, false, false, 80, 6, false, 0L, (long) fullBytes.length);
        model.onWatermarkedReplayComplete(1L, false, (long) fullBytes.length, 80, 6, false);

        // Replay completed while finger is still down (isInteractionHold()==true):
        // commit gate must NOT consume pendingPausedReplayCommit mid-gesture.
        Assertions.assertThat(model.hasPendingPausedReplayCommit()).isTrue();
        boolean canCommitMidGesture =
                model.hasPendingPausedReplayCommit() && !ctrl.isInteractionHold();
        Assertions.assertThat(canCommitMidGesture).isFalse();
        Assertions.assertThat(model.hasPendingPausedReplayCommit()).isTrue();

        // Gesture ends (ACTION_UP / SCROLL_STATE_IDLE) while browsed up (keepPausedForReading==true).
        io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction preFlush =
                ctrl.onGestureEndedBeforeFlush(false);
        Assertions.assertThat(preFlush)
                .isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
        Assertions.assertThat(ctrl.isInteractionHold()).isFalse();
        Assertions.assertThat(ctrl.mode())
                .isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);

        // Refresh triggered by handleGestureIdleUnpauseBeforeFlush now commits once and restores anchor.
        boolean canCommitAtIdle =
                model.hasPendingPausedReplayCommit() && !ctrl.isInteractionHold();
        Assertions.assertThat(canCommitAtIdle).isTrue();
        model.clearPendingPausedReplayCommit();
        Assertions.assertThat(model.hasPendingPausedReplayCommit()).isFalse();
        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(0, false))
                .isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
    }

    @Test
    public void partialBannerDismissalPersistsPerSessionAndReplayGeneration() throws Exception {
        TerminalUiKit.WorkspaceChromeViews chrome =
                new TerminalUiKit.WorkspaceChromeViews(null, null);

        // Session HRSD gen 1 starts undismissed.
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("hrsd", 1L)).isFalse();

        // Trigger autoDismissPartialBannerRunnable via reflection (simulates banner auto-dismiss).
        java.lang.reflect.Field f =
                TerminalUiKit.WorkspaceChromeViews.class.getDeclaredField(
                        "autoDismissPartialBannerRunnable");
        f.setAccessible(true);
        ((Runnable) f.get(chrome)).run();

        // HRSD gen 1 stays dismissed even after switching to Orchestrator and back.
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("hrsd", 1L)).isTrue();
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("orch", 1L)).isFalse();
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("hrsd", 1L)).isTrue();

        // Spawning a brand-new session resets only the new session, not HRSD.
        chrome.resetPartialBannerDismissedForSession("new-session");
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("hrsd", 1L)).isTrue();

        // A fresh reconnect replay generation on HRSD shows the banner again once.
        Assertions.assertThat(chrome.isPartialBannerDismissedForSession("hrsd", 2L)).isFalse();
    }

    @Test
    public void verifyColdReopenImeBannerAndLazyHistorySourceContracts() throws Exception {
        Path root = resolveAndroidMainRoot();
        String manifest = Files.readString(root.resolve("AndroidManifest.xml"));
        String mainSrc =
                Files.readString(
                        root.resolve("java/io/shafthq/chaosterm/android/MainActivity.java"));
        String dockSrc =
                Files.readString(
                        root.resolve(
                                "java/io/shafthq/chaosterm/android/TerminalKeyDockController.java"));
        String uiKitSrc =
                Files.readString(
                        root.resolve("java/io/shafthq/chaosterm/android/TerminalUiKit.java"));
        String viewportSrc =
                Files.readString(
                        root.resolve(
                                "java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java"));

        // BUG-5: IME auto-pop suppression on cold reopen.
        Assertions.assertThat(manifest)
                .contains("android:windowSoftInputMode=\"stateHidden|adjustResize\"");
        Assertions.assertThat(dockSrc).contains("void setRawInputModeWithoutFocus(boolean nextRaw)");
        Assertions.assertThat(dockSrc).contains("setRawInputModeWithoutFocus(targetRaw);");
        Assertions.assertThat(mainSrc)
                .contains("keyDockController.setRawInputModeWithoutFocus(defaultRaw);");

        // BUG-2: Lazy history expansion disarms post-replay pin, captures anchor,
        // and flushes pending paused replay commit when gesture goes idle.
        Assertions.assertThat(viewportSrc)
                .contains("expandCtrl.onLazyHistoryExpansionStarted();");
        Assertions.assertThat(viewportSrc)
                .contains("captureCurrentAnchorIfBrowsedUp(expandCtrl);");
        Assertions.assertThat(viewportSrc)
                .contains("if (host.hasPendingPausedReplayCommit()) {");
        Assertions.assertThat(viewportSrc)
                .contains("host.refreshActiveSessionViewport(false, false);");
        Assertions.assertThat(mainSrc)
                .contains("active.hasPendingPausedReplayCommit()");
        Assertions.assertThat(mainSrc)
                .contains("active.clearPendingPausedReplayCommit();");

        // BUG-3 & BUG-4: Zero-SIGWINCH latch on banner toggle + per-session dismissal map.
        Assertions.assertThat(uiKitSrc)
                .contains("boundViewportController.suppressNextHeaderHeightResizeForZeroSigwinchPill();");
        Assertions.assertThat(mainSrc)
                .contains("chromeViews.isPartialBannerDismissedForSession(");
        Assertions.assertThat(mainSrc).doesNotContain("chromeViews.resetPartialBannerDismissed();");
    }
}
