package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentQuestionPrompt;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.PromptOption;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo;
import io.shafthq.chaosterm.core.TuiClickableItemResolver;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class SubagentAndQuestionUiV430Test {

    @Test
    public void topSessionStatePillFormatsSubagentAndQuestionBadges() {
        TerminalSessionModel model =
                new TerminalSessionModel("s1", "Orchestrator", "tmux", "~", "/bin/bash", true, 0, false);
        Assert.assertEquals(TerminalUiKit.formatTopSessionStatePillText(model), "Idle");

        model.setActivityState(TerminalSessionModel.STATE_WORKING);
        model.updateSubagentRoster(
                2,
                1,
                List.of(
                        new SubagentInfo(
                                "Retro Routing Executor",
                                "Gemini 4 Hydrogen",
                                "Targeting the final reposito...",
                                "7m22s",
                                true)));
        Assert.assertEquals(
                TerminalUiKit.formatTopSessionStatePillText(model), "Running · 2 subagents");

        model.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assert.assertEquals(
                TerminalUiKit.formatTopSessionStatePillText(model), "Needs Input · 2 subagents ▾");

        model.updateSubagentRoster(0, 0, List.of());
        Assert.assertEquals(
                TerminalUiKit.formatTopSessionStatePillText(model), "Needs Input ▾");

        model.setActivityState(TerminalSessionModel.STATE_IDLE);
        model.updateSubagentRoster(
                0,
                0,
                List.of(
                        new SubagentInfo("ChaosCut Presenter", "", "finished", "", false),
                        new SubagentInfo("Retro Architect", "", "finished", "", false)));
        Assert.assertEquals(
                TerminalUiKit.formatTopSessionStatePillText(model), "Idle · 2 subagents");
    }

    @Test
    public void watchLifecyclePolicyHoldsConnectionOpenWhileAwaitingUserAnswer() {
        AtomicLong elapsed = new AtomicLong(10_000L);
        AtomicLong wall = new AtomicLong(1_760_000_000_000L);
        AtomicBoolean disconnected = new AtomicBoolean(false);
        List<WatchLifecyclePolicy.AlertSignal> posted = new ArrayList<>();

        WatchLifecyclePolicy.Actions actions =
                new WatchLifecyclePolicy.Actions() {
                    @Override
                    public void startWatchFgsImmediate(
                            List<String> watchedSessionIds, int workingCount, boolean pinned) {}

                    @Override
                    public void updateWatchFgsStatus(int workingCount, boolean pinned) {}

                    @Override
                    public void stopWatchFgsRemoveStatusOnly() {}

                    @Override
                    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {}

                    @Override
                    public void ensureSocketConnected() {}

                    @Override
                    public void disconnectSocket() {
                        disconnected.set(true);
                    }

                    @Override
                    public void postSessionAlertNotification(WatchLifecyclePolicy.AlertSignal alert) {
                        posted.add(alert);
                    }

                    @Override
                    public void postOsTimeoutNotification() {}

                    @Override
                    public void scheduleNextTimerCheck(long delayMs) {}

                    @Override
                    public void cancelScheduledTimerChecks() {}
                };

        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(elapsed::get, wall::get, actions);
        policy.updateServerClockSample(wall.get(), wall.get());
        policy.onActivityStopped(true, List.of("sid-1"));

        AgentQuestionPrompt qp =
                new AgentQuestionPrompt(
                        "Which deployment strategy should agy execute before merging the release branch?",
                        TerminalAgentStateDetector.PROMPT_KIND_TUI_MENU,
                        List.of(
                                new PromptOption(
                                        1,
                                        "Canary rollout (10%)",
                                        "Gradual traffic shift",
                                        true,
                                        TerminalAgentStateDetector.DISPATCH_RAW_KEYS,
                                        "1"),
                                new PromptOption(
                                        2,
                                        "Full production deploy",
                                        "Immediate cutover",
                                        false,
                                        TerminalAgentStateDetector.DISPATCH_RAW_KEYS,
                                        "2")));

        WatchLifecyclePolicy.AlertSignal needsInput =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-1",
                        "Orchestrator",
                        "NEEDS_INPUT",
                        qp.fullQuestion(),
                        wall.get(),
                        1L,
                        "1",
                        "NEEDS_INPUT",
                        "agy",
                        0,
                        qp);

        Assert.assertTrue(policy.onSessionAlert(needsInput, Collections.emptyList()));
        Assert.assertEquals(posted.size(), 1);
        Assert.assertNotNull(posted.get(0).questionPrompt());
        Assert.assertTrue(policy.hasAwaitingInputSessions());

        // Advance well past POST_ALERT_SHUTDOWN_GRACE_MS (3,000 ms): socket must STAY connected!
        elapsed.addAndGet(30_000L);
        wall.addAndGet(30_000L);
        policy.onTimerTick();
        Assert.assertFalse(
                disconnected.get(),
                "Watch socket must stay connected while session awaits NEEDS_INPUT answer");

        // Once the turn finishes after user reply, normal 3s grace shutdown applies cleanly.
        WatchLifecyclePolicy.AlertSignal finished =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-1",
                        "Orchestrator",
                        "TASK_FINISHED",
                        "Turn complete",
                        wall.get(),
                        2L,
                        "2",
                        "TASK_FINISHED",
                        "agy",
                        0,
                        null);
        Assert.assertTrue(policy.onSessionAlert(finished, Collections.emptyList()));
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        elapsed.addAndGet(WatchLifecyclePolicy.POST_ALERT_SHUTDOWN_GRACE_MS + 100L);
        policy.onTimerTick();
        Assert.assertTrue(disconnected.get());
    }

    @Test
    public void notificationBigTextDisplaysFullMultiLineQuestionAndOptions() {
        String longQuestion =
                "agy needs confirmation on the target release scope:\n"
                        + "Should we include the full multi-agent inspector drawer, stacked history arrows, "
                        + "and non-destructive append-aware Paste & Send in a single Mega PR (#55) targeting main, "
                        + "and immediately seal the v4.3.0 Android APK + workstation daemon bundle for Google Drive?";
        AgentQuestionPrompt qp =
                new AgentQuestionPrompt(
                        longQuestion,
                        TerminalAgentStateDetector.PROMPT_KIND_CHOICE_LIST,
                        List.of(
                                new PromptOption(
                                        1,
                                        "Yes — deliver all 4 in one Mega PR & seal v4.3.0",
                                        "",
                                        true,
                                        TerminalAgentStateDetector.DISPATCH_LINE_SUBMIT,
                                        "1"),
                                new PromptOption(
                                        2,
                                        "Split into separate PRs",
                                        "",
                                        false,
                                        TerminalAgentStateDetector.DISPATCH_LINE_SUBMIT,
                                        "2")));
        WatchLifecyclePolicy.AlertSignal sig =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-1",
                        "Orchestrator",
                        "NEEDS_INPUT",
                        longQuestion,
                        1_760_000_000_000L,
                        5L,
                        "5",
                        "NEEDS_INPUT",
                        "agy",
                        0,
                        qp);
        String bigText = TerminalWatchController.formatAlertNotificationBigText(sig);
        Assert.assertTrue(bigText.length() > 260, "Must exceed legacy 240-char truncation cap");
        Assert.assertTrue(bigText.contains("Options:"));
        Assert.assertTrue(bigText.contains("1. Yes — deliver all 4 in one Mega PR"));
        Assert.assertTrue(bigText.contains("2. Split into separate PRs"));
    }

    @Test
    public void awaitingInputClearsOnDisableSignoutAndReconciliationAndStartsUnpinned() {
        AtomicLong elapsed = new AtomicLong(1_000L);
        AtomicLong wall = new AtomicLong(1_760_000_000_000L);
        AtomicBoolean fgsRunning = new AtomicBoolean(false);
        AtomicBoolean disconnected = new AtomicBoolean(false);
        WatchLifecyclePolicy.Actions actions =
                new WatchLifecyclePolicy.Actions() {
                    @Override
                    public void startWatchFgsImmediate(
                            List<String> watchedSessionIds, int workingCount, boolean pinned) {
                        fgsRunning.set(true);
                    }

                    @Override
                    public void updateWatchFgsStatus(int workingCount, boolean pinned) {}

                    @Override
                    public void stopWatchFgsRemoveStatusOnly() {
                        fgsRunning.set(false);
                    }

                    @Override
                    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {}

                    @Override
                    public void ensureSocketConnected() {}

                    @Override
                    public void disconnectSocket() {
                        disconnected.set(true);
                    }

                    @Override
                    public void postSessionAlertNotification(
                            WatchLifecyclePolicy.AlertSignal alert) {}

                    @Override
                    public void postOsTimeoutNotification() {}

                    @Override
                    public void scheduleNextTimerCheck(long delayMs) {}

                    @Override
                    public void cancelScheduledTimerChecks() {}
                };

        WatchLifecyclePolicy policy = new WatchLifecyclePolicy(elapsed::get, wall::get, actions);
        // Unpinned backgrounding while a session is already NEEDS_INPUT must start watch FGS.
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assert.assertTrue(fgsRunning.get());
        Assert.assertTrue(policy.hasAwaitingInputSessions());

        // Answering on desktop reconciles awaitingInputSessionIds and auto-stops after grace (no 60m leak).
        policy.onSessionsStateChanged(Collections.emptyList(), Collections.emptyList());
        Assert.assertFalse(policy.hasAwaitingInputSessions());
        elapsed.addAndGet(WatchLifecyclePolicy.POST_ALERT_SHUTDOWN_GRACE_MS + 100L);
        policy.onTimerTick();
        Assert.assertTrue(disconnected.get(), "Unpinned watch started on NEEDS_INPUT must auto-stop after answer");
        Assert.assertFalse(fgsRunning.get());

        // Disabled notifications must NOT populate awaitingInputSessionIds.
        policy.setNotificationsEnabled(false);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assert.assertFalse(policy.hasAwaitingInputSessions());
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        // Re-enable and verify disable/timeout/signout clear awaitingInputSessionIds.
        policy.setNotificationsEnabled(true);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assert.assertTrue(policy.hasAwaitingInputSessions());
        policy.setNotificationsEnabled(false);
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        policy.setNotificationsEnabled(true);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assert.assertTrue(policy.hasAwaitingInputSessions());
        policy.onOsForegroundTimeout();
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assert.assertTrue(policy.hasAwaitingInputSessions());
        policy.onSignedOutOrLocked();
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        // Late onSessionsStateChanged while FGS is stopped must NOT repopulate awaitingInputSessionIds.
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assert.assertFalse(policy.hasAwaitingInputSessions());

        // Foreground onSessionsStateChanged must NOT populate awaitingInputSessionIds.
        policy.onActivityForegrounded(true, true);
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assert.assertFalse(policy.hasAwaitingInputSessions());
    }

    @Test
    public void notificationSanitizerRedactsSecretsStripsC1AndPreservesSurrogatePairs() {
        String redacted =
                TerminalWatchController.sanitizeTerminalPreview(
                        "Password for 'https://example.invalid': \u0085secret\u009B[31m", 200);
        Assert.assertEquals(redacted, "Authentication prompt waiting for input");
        Assert.assertEquals(
                TerminalWatchController.sanitizeTerminalPreview("Pass\u009B0mword: secret", 200),
                "Authentication prompt waiting for input");
        Assert.assertEquals(
                TerminalWatchController.sanitizeTerminalPreview("ok\u009B31m!", 200),
                "ok!");
        Assert.assertEquals(
                TerminalWatchController.sanitizeTerminalPreview("ok\u009D0;title\u009C!", 200),
                "ok!");

        String rawEmoji = "Hello 😀!";
        String cut = TerminalWatchController.sanitizeTerminalPreview(rawEmoji, 7);
        Assert.assertFalse(
                Character.isHighSurrogate(cut.charAt(cut.length() - 1)),
                "Must not split UTF-16 surrogate pairs on truncation");
        Assert.assertFalse(
                TerminalWatchController.sanitizeTerminalPreview("a\u0085b\u009Bc", 20)
                        .contains("\u0085"));
    }

    @Test
    public void exitedSessionModelClearsSubagentRosterAndQuestionPrompt() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "s1", "Agent", "PTY", "~", "/bin/bash", true, 0, false, 80, 24);
        model.updateSubagentRoster(
                1,
                0,
                List.of(
                        new TerminalAgentStateDetector.SubagentInfo(
                                "Reviewer", "m", "running", "1m", true)));
        model.setLatestQuestionPrompt(
                new AgentQuestionPrompt(
                        "Proceed?",
                        TerminalAgentStateDetector.PROMPT_KIND_YES_NO,
                        Collections.emptyList()));
        model.markExited(0);
        Assert.assertEquals(model.activeSubagentCount(), 0);
        Assert.assertTrue(model.subagents().isEmpty());
        Assert.assertNull(model.latestQuestionPrompt());
    }

    @Test
    public void clientBufferScannerExtractsWrappedRoleSubagentsOverflowCountAndTapTargets() {
        TerminalSessionModel model =
                new TerminalSessionModel("s2", "Orchestrator", "tmux", "~", "/bin/bash", true, 0, false);
        model.setActivityState(TerminalSessionModel.STATE_WORKING);

        String terminalFrame =
                "• Agent(code-explorer: Architecture Mapper) (ctrl+o to expand)\r\n"
                        + "3.7k in | 736 out | 673 thinking\r\n"
                        + "• Bash(rclone lsjson gdrive:chaos-terminal 2>&1 || true)\r\n"
                        + "(ctrl+o to expand)\r\n"
                        + "> \r\n"
                        + "────────────────────────────────────────────────────────\r\n"
                        + "  • Agent(adversarial-reviewer: Adversarial Reviewer R2)\r\n"
                        + "Reading file · 45s\r\n"
                        + "  ↑ 10 more\r\n"
                        + "────────────────────────────────────────────────────────\r\n"
                        + "esc to cancel          auto · Orchestrator · Gemini Neon\r\n"
                        + "· high · 11 subagent(s)\r\n";
        model.buffer().appendAnsi(terminalFrame);

        Assert.assertEquals(model.activeSubagentCount(), 11);
        Assert.assertEquals(model.hiddenSubagentCount(), 10);
        Assert.assertEquals(
                TerminalUiKit.formatTopSessionStatePillText(model), "Running · 11 subagents");

        List<SubagentInfo> discovered = model.cachedSubagentSnapshot().subagents();
        Assert.assertTrue(discovered.size() >= 2, "Expected active tray + scrollback subagents, got " + discovered);
        SubagentInfo lead = discovered.get(0);
        Assert.assertEquals(lead.name(), "Adversarial Reviewer R2");
        Assert.assertEquals(lead.status(), "Reading file");
        Assert.assertEquals(lead.elapsed(), "45s");
        Assert.assertTrue(lead.active());

        List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> lines = model.snapshotDisplayLines();
        List<String> plainLines = new ArrayList<>(lines.size());
        int moreIdx = -1;
        int bashExpandIdx = -1;
        for (int i = 0; i < lines.size(); i++) {
            String p = lines.get(i).plainText();
            plainLines.add(p);
            if (p.contains("10 more")) {
                moreIdx = i;
            } else if (p.trim().equals("(ctrl+o to expand)")) {
                bashExpandIdx = i;
            }
        }
        Assert.assertTrue(moreIdx >= 0 && bashExpandIdx >= 0);

        TuiClickableItemResolver.TuiShortcutPlan moreBusy =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        plainLines,
                        moreIdx + 1,
                        5,
                        AgentKind.AGY,
                        TuiClickableItemResolver.PromptSafetyState.BUSY_TURN,
                        false,
                        1,
                        0,
                        false);
        Assert.assertEquals(moreBusy.steps().get(0).wireBytes(), "\033[B");

        TuiClickableItemResolver.TuiShortcutPlan moreIdle =
                TuiClickableItemResolver.resolveDoubleTap(
                        plainLines,
                        moreIdx + 1,
                        5,
                        AgentKind.AGY,
                        TuiClickableItemResolver.PromptSafetyState.IDLE_EMPTY_PROMPT,
                        false,
                        1,
                        0,
                        false);
        Assert.assertEquals(moreIdle.steps().get(0).wireBytes(), "/agents\r");

        TuiClickableItemResolver.TuiShortcutPlan bashExpand =
                TuiClickableItemResolver.resolveDoubleTap(
                        plainLines,
                        bashExpandIdx + 1,
                        4,
                        AgentKind.AGY,
                        TuiClickableItemResolver.PromptSafetyState.IDLE_EMPTY_PROMPT,
                        false,
                        3,
                        0,
                        false);
        Assert.assertEquals(bashExpand.steps().get(0).wireBytes(), "\u000F");
    }

    @Test
    public void agentQuestionBannerPolicyPersistsDismissalAndMemoizesSanitizer() {
        AtomicInteger sanitizeCalls = new AtomicInteger(0);
        AtomicLong bannerClock = new AtomicLong(10_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(bannerClock::get);

        TerminalUiKit.AgentQuestionBannerPolicy.Decision first =
                bindAfterAppear(
                        policy,
                        bannerClock,
                        "s1",
                        true,
                        false,
                        true,
                        "Proceed?\n  Now",
                        2,
                        101,
                        raw -> {
                            sanitizeCalls.incrementAndGet();
                            return TerminalWatchController.sanitizeTerminalPreview(raw, 220);
                        });
        Assert.assertEquals(
                first.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertTrue(first.textChanged());
        Assert.assertTrue(first.themeChanged());
        Assert.assertEquals(first.displayText(), "❓ Question (2 options): Proceed? Now");
        Assert.assertEquals(sanitizeCalls.get(), 1);

        // Repeated binds with unchanged tuple must short-circuit in O(1) without calling sanitizer.
        for (int i = 0; i < 10; i++) {
            TerminalUiKit.AgentQuestionBannerPolicy.Decision dup =
                    policy.bind(
                            "s1",
                            true,
                            false,
                            true,
                            "Proceed?\n  Now",
                            2,
                            101,
                            raw -> {
                                sanitizeCalls.incrementAndGet();
                                return TerminalWatchController.sanitizeTerminalPreview(raw, 220);
                            });
            Assert.assertEquals(
                    dup.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        }
        Assert.assertEquals(sanitizeCalls.get(), 1);

        // Palette change updates theme without re-running sanitizer or setText.
        TerminalUiKit.AgentQuestionBannerPolicy.Decision retheme =
                policy.bind(
                        "s1",
                        true,
                        false,
                        true,
                        "Proceed?\n  Now",
                        2,
                        202,
                        raw -> {
                            sanitizeCalls.incrementAndGet();
                            return TerminalWatchController.sanitizeTerminalPreview(raw, 220);
                        });
        Assert.assertEquals(
                retheme.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertFalse(retheme.textChanged());
        Assert.assertTrue(retheme.themeChanged());
        Assert.assertEquals(sanitizeCalls.get(), 1);

        // Dismiss locks out duplicate NEEDS_INPUT alerts for the same normalized fingerprint.
        Assert.assertTrue(policy.onUserDismissed());
        Assert.assertEquals(policy.dismissedFingerprint(), "s1|Proceed? Now|2");
        Assert.assertFalse(policy.isVisible());

        Assert.assertFalse(
                policy.onNeedsInputAlert(
                        "s1",
                        "Proceed?   Now",
                        2,
                        raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220)));
        Assert.assertEquals(policy.dismissedFingerprint(), "s1|Proceed? Now|2");
        TerminalUiKit.AgentQuestionBannerPolicy.Decision stillDismissed =
                policy.bind(
                        "s1",
                        true,
                        false,
                        true,
                        "Proceed?\n  Now",
                        2,
                        202,
                        raw -> {
                            sanitizeCalls.incrementAndGet();
                            return TerminalWatchController.sanitizeTerminalPreview(raw, 220);
                        });
        Assert.assertEquals(
                stillDismissed.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        Assert.assertEquals(sanitizeCalls.get(), 1);

        // New prompt fingerprint clears dismissal and shows immediately.
        Assert.assertTrue(
                policy.onNeedsInputAlert(
                        "s1",
                        "Deploy canary now?",
                        3,
                        raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220)));
        Assert.assertNull(policy.dismissedFingerprint());
        TerminalUiKit.AgentQuestionBannerPolicy.Decision nextPrompt =
                bindAfterAppear(
                        policy,
                        bannerClock,
                        "s1",
                        true,
                        false,
                        true,
                        "Deploy canary now?",
                        3,
                        202,
                        raw -> {
                            sanitizeCalls.incrementAndGet();
                            return TerminalWatchController.sanitizeTerminalPreview(raw, 220);
                        });
        Assert.assertEquals(
                nextPrompt.action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertTrue(nextPrompt.textChanged());
        Assert.assertEquals(sanitizeCalls.get(), 2);

        // Submitting user input clears dismissal for that session.
        Assert.assertTrue(policy.onUserDismissed());
        Assert.assertNotNull(policy.dismissedFingerprint());
        policy.onUserInputSubmitted("s1");
        Assert.assertNull(policy.dismissedFingerprint());
    }

    @Test
    public void agentQuestionBannerPolicyDebouncesWorkingAndHidesImmediatelyOnInputOrExit() {
        AtomicLong bannerClock = new AtomicLong(20_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(bannerClock::get);

        Assert.assertEquals(
                bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertTrue(policy.isVisible());

        // Transient NEEDS_INPUT -> WORKING schedules vanish hysteresis instead of hiding immediately.
        Assert.assertEquals(TerminalUiKit.AGENT_QUESTION_HIDE_DEBOUNCE_MS, 1_200L);
        TerminalUiKit.AgentQuestionBannerPolicy.Decision debounce =
                policy.bind("s1", true, true, false, "", 0, 1, raw -> raw);
        Assert.assertEquals(
                debounce.action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SCHEDULE_DEBOUNCED_HIDE);
        Assert.assertTrue(policy.isPendingDebouncedHide());
        Assert.assertTrue(policy.isVisible());

        // Repeated WORKING frame leaves pending timer alone.
        Assert.assertEquals(
                policy.bind("s1", true, true, false, "", 0, 1, raw -> raw).action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        Assert.assertTrue(policy.isPendingDebouncedHide());

        // Re-show before debounce settles cancels pending hide cleanly.
        TerminalUiKit.AgentQuestionBannerPolicy.Decision reshow =
                bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw);
        Assert.assertEquals(
                reshow.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertTrue(reshow.cancelPendingHide());
        Assert.assertFalse(policy.isPendingDebouncedHide());
        Assert.assertTrue(policy.isVisible());

        // Firing debounce timer after WORKING hides banner.
        Assert.assertEquals(
                policy.bind("s1", true, true, false, "", 0, 1, raw -> raw).action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SCHEDULE_DEBOUNCED_HIDE);
        Assert.assertTrue(policy.onDebouncedHideTimerFired());
        Assert.assertFalse(policy.isVisible());
        Assert.assertFalse(policy.isPendingDebouncedHide());
        Assert.assertFalse(policy.onDebouncedHideTimerFired());

        // Re-show and submit user input: hides immediately with no debounce and suppresses stale frame.
        Assert.assertEquals(
                bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assert.assertTrue(policy.onUserInputSubmitted("s1"));
        Assert.assertFalse(policy.isVisible());
        Assert.assertFalse(policy.isPendingDebouncedHide());
        Assert.assertEquals(
                policy.bind("s1", true, false, true, "Pick option", 2, 1, raw -> raw).action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        // Server clearing prompt releases suppression so a later identical prompt can show.
        policy.bind("s1", true, true, false, "", 0, 1, raw -> raw);
        Assert.assertEquals(
                bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Exited session hides immediately without debounce.
        TerminalUiKit.AgentQuestionBannerPolicy.Decision exitHide =
                policy.bind("s1", false, false, false, "", 0, 1, raw -> raw);
        Assert.assertEquals(
                exitHide.action(), TerminalUiKit.AgentQuestionBannerPolicy.Action.HIDE_IMMEDIATE);
        Assert.assertFalse(policy.isVisible());
    }

    @Test
    public void agentQuestionBannerAlertResolutionPrefersActivePromptAndCollapsesWhitespace() {
        // Single \r and \t normalize to single spaces just like multiple spaces / newlines.
        Assert.assertEquals(
                TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "Pick\tone\rnow", raw -> raw),
                "Pick one now");
        Assert.assertEquals(
                TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "Pick  one\nnow", raw -> raw),
                "Pick one now");

        // Alert without questionPrompt prefers active session's structured prompt over preview msg.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromActive =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        null, 0, "preview line", "Full active question?", 3, "older preview");
        Assert.assertEquals(fromActive.rawQuestion(), "Full active question?");
        Assert.assertEquals(fromActive.optionCount(), 3);

        AtomicLong alertClock = new AtomicLong(30_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(alertClock::get);
        bindAfterAppear(
                policy, alertClock, "s1", true, false, true, "Full active question?", 3, 1, raw -> raw);
        Assert.assertTrue(policy.onUserDismissed());
        Assert.assertFalse(
                policy.onNeedsInputAlert(
                        "s1", fromActive.rawQuestion(), fromActive.optionCount(), raw -> raw));
        Assert.assertEquals(policy.dismissedFingerprint(), "s1|Full active question?|3");

        // Explicit alert questionPrompt wins over active session prompt.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromAlert =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        "New alert question?", 2, "preview", "Full active question?", 3, "old");
        Assert.assertEquals(fromAlert.rawQuestion(), "New alert question?");
        Assert.assertEquals(fromAlert.optionCount(), 2);
        Assert.assertTrue(
                policy.onNeedsInputAlert(
                        "s1", fromAlert.rawQuestion(), fromAlert.optionCount(), raw -> raw));
        Assert.assertNull(policy.dismissedFingerprint());

        // Fallback to alert message when neither side carries a structured prompt.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromMsg =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        null, 0, "msg fallback", "", 0, "preview fallback");
        Assert.assertEquals(fromMsg.rawQuestion(), "msg fallback");
        Assert.assertEquals(fromMsg.optionCount(), 0);
    }

    @Test
    public void androidIssue107And108SourceInvariantsHold() throws Exception {
        String uiKit = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assert.assertTrue(
                uiKit.contains("topViewportOverlay.addView(buildAgentQuestionBanner(pal), questionBannerLp);"));
        Assert.assertTrue(
                uiKit.contains("topViewportOverlay.addView(buildSyncSpinnerPill(pal), syncPillLp);"));
        Assert.assertTrue(uiKit.contains("viewportFrame.addView(topViewportOverlay, topOverlayLp);"));
        Assert.assertFalse(
                uiKit.contains("addHudChildWithBottomMargin(topHudHeaderSlot, buildAgentQuestionBanner(pal)"));
        Assert.assertTrue(uiKit.contains("if (!headerSlotSyncPosted) {"));
        Assert.assertTrue(uiKit.contains("topHudHeaderSlot.removeCallbacks(syncHeaderSlotVisibilityRunnable);"));
        Assert.assertTrue(uiKit.contains("agentQuestionBannerView.removeCallbacks(debouncedHideQuestionBannerRunnable);"));
        Assert.assertTrue(
                uiKit.contains(
                        "sanitized.replaceAll(\"[\\\\s\\\\p{Z}\\\\u0085]+\", \" \").trim();"));
        Assert.assertFalse(uiKit.contains("(?U)"));

        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assert.assertTrue(main.contains("activeSessionId.equals(session.sessionId())"));
        Assert.assertTrue(main.contains("hideSecurityWarningPillIfShown()"));
        Assert.assertTrue(main.contains("leasePillVisible"));
        Assert.assertTrue(main.contains("statusPillOverlay.hide()"));
        Assert.assertTrue(main.contains("resolveNeedsInputAlertPrompt("));
        Assert.assertTrue(main.contains("chromeViews.onNeedsInputAlert(sid, alertRawQ, alertOptCount);"));
        Assert.assertTrue(main.contains("chromeViews.onUserInputSubmittedForActiveSession(activeSessionId);"));
        Assert.assertTrue(main.contains("public void onQuestionAnswerDispatched(String sessionId)"));
        Assert.assertTrue(main.contains("detachActiveModalFocusListener(null);"));
        Assert.assertTrue(main.contains("detachActiveModalFocusListener(dialog);"));
        Assert.assertFalse(main.contains("chromeViews.unDismissAgentQuestionBanner();"));
        int catchIdx = main.indexOf("} catch (RuntimeException ignored) {\n            detachActiveModalFocusListener(dialog);");
        Assert.assertTrue(catchIdx >= 0);
        int nextClose = main.indexOf("    }\n", catchIdx);
        Assert.assertTrue(
                main.substring(catchIdx, nextClose).contains("settingsController.clearActiveSettingsRefreshHook();"));

        String copySheet =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java");
        Assert.assertTrue(copySheet.contains("host.onQuestionAnswerDispatched(session.sessionId());"));

        String settings =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java");
        Assert.assertFalse(
                settings.contains(
                        "headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));"));
        Assert.assertTrue(
                settings.contains(
                        "dp(TerminalUiKit.MIN_TOUCH_TARGET_DP),\n                        dp(TerminalUiKit.MIN_TOUCH_TARGET_DP)));"));
    }

    @Test
    public void agentQuestionBannerPolicyCollapsesUnicodeNbspAndSuppressesDuplicatePostSubmitAlerts() {
        Assert.assertEquals(
                TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "\u00A0Pick\u00A0\u00A0one\u202F\u202Fnow\u0085please\u00A0",
                        raw -> raw),
                "Pick one now please");
        String fpAscii =
                TerminalUiKit.AgentQuestionBannerPolicy.buildFingerprint(
                        "s1",
                        TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                                "Pick one now", raw -> raw),
                        2);
        String fpNbsp =
                TerminalUiKit.AgentQuestionBannerPolicy.buildFingerprint(
                        "s1",
                        TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                                "Pick\u00A0\u00A0one\u00A0now", raw -> raw),
                        2);
        Assert.assertEquals(fpNbsp, fpAscii);

        AtomicLong nowMs = new AtomicLong(1_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(nowMs::get);
        Assert.assertEquals(
                TerminalUiKit.AgentQuestionBannerPolicy.POST_SUBMIT_ALERT_SUPPRESSION_MS, 1_500L);
        Assert.assertEquals(
                bindAfterAppear(policy, nowMs, "s1", true, false, true, "Pick one now", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Submitting user answer starts 1.5s suppression window for the just-answered fingerprint.
        Assert.assertTrue(policy.onUserInputSubmitted("s1", nowMs.get()));
        Assert.assertFalse(policy.isVisible());

        // Same fingerprint (including NBSP variant) inside window is suppressed without flashing.
        nowMs.set(2_499L);
        Assert.assertFalse(policy.onNeedsInputAlert("s1", "Pick\u00A0\u00A0one now", 2, raw -> raw));
        Assert.assertEquals(
                policy.bind("s1", true, false, true, "Pick one now", 2, 1, raw -> raw).action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);

        // Distinct prompt within the window alerts immediately and clears suppression.
        nowMs.set(1_200L);
        Assert.assertTrue(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw));
        Assert.assertEquals(
                bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Re-submit and advance to exact boundary (1_500ms): genuine re-ask alerts immediately.
        Assert.assertTrue(policy.onUserInputSubmitted("s1", 5_000L));
        Assert.assertFalse(
                policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 6_499L));
        Assert.assertTrue(
                policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 6_500L));
        nowMs.set(6_500L);
        Assert.assertEquals(
                bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Non-monotonic negative delta does not wedge alerts indefinitely.
        Assert.assertTrue(policy.onUserInputSubmitted("s1", 5_000L));
        Assert.assertTrue(
                policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 4_999L));
        nowMs.set(4_999L);
        Assert.assertEquals(
                bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action(),
                TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Reset clears suppression window cleanly.
        Assert.assertTrue(policy.onUserInputSubmitted("s1", 9_000L));
        policy.reset();
        Assert.assertTrue(
                policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 9_100L));
    }

    @Test
    public void sessionListChromeTrackerSkipsUnchangedFrameBatchesAndDetectsStateChanges() {
        TerminalSessionModel s1 =
                new TerminalSessionModel("s1", "Active", "tmux", "~", "/bin/bash", true, 0, false);
        TerminalSessionModel s2 =
                new TerminalSessionModel("s2", "Bg", "tmux", "~", "/bin/bash", true, 0, false);
        List<TerminalSessionModel> sessions = new ArrayList<>(List.of(s1, s2));
        Set<String> alerted = new HashSet<>();
        Set<String> unread = new HashSet<>();
        Map<String, Long> lastSeen = new HashMap<>();
        lastSeen.put("s1", s1.buffer().outputRevision());
        lastSeen.put("s2", s2.buffer().outputRevision());

        TerminalUiKit.SessionListChromeTracker tracker =
                new TerminalUiKit.SessionListChromeTracker();
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, s1.buffer().outputRevision());

        // Steady-state frame batch on active session skips rebuild; active seen rev updates once per rev.
        s1.buffer().appendAnsi("hello active\r\n");
        long activeRev1 = s1.buffer().outputRevision();
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        Assert.assertTrue(tracker.shouldUpdateActiveSeenRevision(activeRev1));
        Assert.assertFalse(tracker.shouldUpdateActiveSeenRevision(activeRev1));

        // Palette change, active switch, and force=true trigger rebuild.
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 11, false));
        Assert.assertTrue(tracker.needsRebuild(sessions, "s2", alerted, lastSeen, null, 10, false));
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, true));

        // Background output transitioning unread false -> true triggers rebuild; repeated output while unread skips.
        s2.buffer().appendAnsi("bg line 1\r\n");
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        unread.add("s2");
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        s2.buffer().appendAnsi("bg line 2\r\n");
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));

        // Background needsInput / question / working / exit / alerted-while-working trigger rebuild.
        s2.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        AgentQuestionPrompt qp =
                new AgentQuestionPrompt(
                        "Continue?",
                        TerminalAgentStateDetector.PROMPT_KIND_TUI_MENU,
                        Collections.emptyList());
        s2.setLatestQuestionPrompt(qp);
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        s2.setActivityState(TerminalSessionModel.STATE_WORKING);
        alerted.add("s2");
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        alerted.remove("s2");
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        // Working session matching foreground alert HUD chip target forces rebuild so chip dismisses.
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, "s2", 10, false));
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, "s1", 10, false));
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));

        // Pre-packed snapshot prevents a volatile mutation between render and commit from poisoning cache.
        String[] preIds = new String[] {s1.sessionId(), s2.sessionId()};
        long[] preStates =
                new long[] {
                    packSessionState(s1, unread),
                    packSessionState(s2, unread)
                };
        s2.markExited(1);
        tracker.recordRebuilt(preIds, preStates, "s1", 10, activeRev1);
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));

        // Mutating caller-owned snapshot arrays after recordRebuilt must not mutate internal cache.
        String[] postIds = new String[] {s1.sessionId(), s2.sessionId()};
        long[] postStates =
                new long[] {
                    packSessionState(s1, unread),
                    packSessionState(s2, unread)
                };
        tracker.recordRebuilt(postIds, postStates, "s1", 10, activeRev1);
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        postIds[0] = "mutated";
        postStates[1] = 0L;
        Assert.assertFalse(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));

        // Session list membership change triggers rebuild.
        TerminalSessionModel s3 =
                new TerminalSessionModel("s3", "New", "tmux", "~", "/bin/bash", true, 0, false);
        sessions.add(s3);
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        sessions.remove(s3);
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        // Explicit invalidate forces rebuild.
        tracker.invalidate();
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));

        // Null pair records empty snapshot; mismatched lengths fail loudly.
        tracker.recordRebuilt(null, null, "s1", 10, activeRev1);
        Assert.assertFalse(
                tracker.needsRebuild(Collections.emptyList(), "s1", alerted, lastSeen, null, 10, false));
        Assert.assertTrue(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> tracker.recordRebuilt(new String[] {"s1"}, new long[0], "s1", 10, activeRev1));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> tracker.recordRebuilt(null, new long[] {1L}, "s1", 10, activeRev1));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> tracker.recordRebuilt(new String[] {"s1"}, null, "s1", 10, activeRev1));
    }

    private static long packSessionState(TerminalSessionModel s, Set<String> unread) {
        return TerminalUiKit.SessionListChromeTracker.packState(
                s.running(),
                s.isWorking(),
                s.needsInput(),
                s.isTaskFinished(),
                s.latestQuestionPrompt() != null,
                unread.contains(s.sessionId()),
                s.exitCode());
    }

    private static void recordRebuiltSnapshot(
            TerminalUiKit.SessionListChromeTracker tracker,
            List<TerminalSessionModel> sessions,
            String activeSessionId,
            Set<String> unreadSessionIds,
            int paletteKey,
            long activeRevision) {
        String[] ids = new String[sessions.size()];
        long[] states = new long[sessions.size()];
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            ids[i] = s.sessionId();
            states[i] = packSessionState(s, unreadSessionIds);
        }
        tracker.recordRebuilt(ids, states, activeSessionId, paletteKey, activeRevision);
    }

    private static TerminalUiKit.AgentQuestionBannerPolicy.Decision bindAfterAppear(
            TerminalUiKit.AgentQuestionBannerPolicy policy,
            AtomicLong clock,
            String sessionId,
            boolean running,
            boolean working,
            boolean offer,
            String question,
            int optCount,
            int paletteKey,
            java.util.function.Function<String, String> sanitizer) {
        TerminalUiKit.AgentQuestionBannerPolicy.Decision first =
                policy.bind(sessionId, running, working, offer, question, optCount, paletteKey, sanitizer);
        if (first.action()
                == TerminalUiKit.AgentQuestionBannerPolicy.Action.SCHEDULE_DEBOUNCED_SHOW) {
            clock.addAndGet(TerminalUiKit.AGENT_QUESTION_APPEAR_DEBOUNCE_MS);
            return policy.bind(
                    sessionId, running, working, offer, question, optCount, paletteKey, sanitizer);
        }
        return first;
    }

    private static String readAndroidSource(String relPath) throws Exception {
        Path direct = Path.of(relPath);
        Path candidate =
                Files.exists(direct) ? direct : Path.of("android-app").resolve(relPath);
        return new String(Files.readAllBytes(candidate), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
    }

    @Test
    public void scrolledUpAndAltScreenPreserveAuthoritativeServerSubagentCountAndScrollGuards()
            throws Exception {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "s-scroll", "Agent", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        model.setActivityState(TerminalSessionModel.STATE_WORKING);
        List<SubagentInfo> srvSubs =
                List.of(
                        new SubagentInfo("A1", "m", "running", "10s", true),
                        new SubagentInfo("A2", "m", "running", "12s", true),
                        new SubagentInfo("A3", "m", "running", "15s", true),
                        new SubagentInfo("A4", "m", "running", "20s", true));
        model.updateSubagentRoster(4, 0, srvSubs);
        model.buffer().appendAnsi("historical scrollback line without subagent footer\r\n");
        model.scrollController().onTouchDown();
        model.scrollController().onTouchDragUpPastSlop(true);
        model.scrollController().onGestureEndedBeforeFlush(false);
        Assert.assertEquals(
                model.scrollController().mode(),
                io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);
        Assert.assertEquals(model.activeSubagentCount(), 4);

        // Alt-screen TUI scroll must also preserve authoritative srvActive.
        model.scrollController().onJumpPillTapped();
        model.buffer().appendAnsi("\u001B[?1049hAlt screen historical view");
        Assert.assertTrue(model.buffer().isInAltScreen());
        Assert.assertEquals(model.activeSubagentCount(), 4);

        String vsc =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assert.assertTrue(vsc.contains("SCROLL_PINCH_LOCKOUT_MS"));
        Assert.assertTrue(vsc.contains("PINCH_MIN_SCALE_DELTA"));
        Assert.assertTrue(vsc.contains("altScreenWheelUpDepth"));
        Assert.assertTrue(vsc.contains("keepPausedForReading"));
        Assert.assertTrue(vsc.contains("applyBaseFontPinchStep(false)"));
        String adapter =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalSessionAdapter.java");
        Assert.assertTrue(adapter.contains("int clampedPos = Math.max(0, Math.min(newFirstPos, maxIdx))"));
    }
}
