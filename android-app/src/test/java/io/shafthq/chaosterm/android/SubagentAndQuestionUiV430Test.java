package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentQuestionPrompt;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.PromptOption;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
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
                TerminalUiKit.formatTopSessionStatePillText(model), "Running · 2 subagents ▾");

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
                TerminalUiKit.formatTopSessionStatePillText(model), "Idle · 2 subagents ▾");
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
}
