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
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class SubagentAndQuestionUiV430Test {

    @Test
    public void topSessionStatePillFormatsSubagentAndQuestionBadges() {
        TerminalSessionModel model =
                new TerminalSessionModel("s1", "Orchestrator", "tmux", "~", "/bin/bash", true, 0, false);
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Idle");

        model.setActivityState(TerminalSessionModel.STATE_WORKING);
        model.updateSubagentRoster(
                2,
                1,
                List.of(
                        new SubagentInfo(
                                "Retro Routing Executor",
                                "Claude Sonnet 4",
                                "Targeting the final reposito...",
                                "7m22s",
                                true)));
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Running · 2 subagents");

        model.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Needs Input · 2 subagents ▾");

        model.updateSubagentRoster(0, 0, List.of());
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Needs Input ▾");

        model.setActivityState(TerminalSessionModel.STATE_IDLE);
        model.updateSubagentRoster(
                0,
                0,
                List.of(
                        new SubagentInfo("ChaosCut Presenter", "", "finished", "", false),
                        new SubagentInfo("Retro Architect", "", "finished", "", false)));
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Idle · 2 subagents");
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

        Assertions.assertThat(policy.onSessionAlert(needsInput, Collections.emptyList())).isTrue();
        Assertions.assertThat(posted.size()).isEqualTo(1);
        Assertions.assertThat(posted.get(0).questionPrompt()).isNotNull();
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isTrue();

        // Advance well past POST_ALERT_SHUTDOWN_GRACE_MS (3,000 ms): socket must STAY connected!
        elapsed.addAndGet(30_000L);
        wall.addAndGet(30_000L);
        policy.onTimerTick();
        Assertions.assertThat(disconnected.get()).as("%s", "Watch socket must stay connected while session awaits NEEDS_INPUT answer").isFalse();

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
        Assertions.assertThat(policy.onSessionAlert(finished, Collections.emptyList())).isTrue();
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        elapsed.addAndGet(WatchLifecyclePolicy.POST_ALERT_SHUTDOWN_GRACE_MS + 100L);
        policy.onTimerTick();
        Assertions.assertThat(disconnected.get()).isTrue();
    }

    @Test
    public void notificationBigTextDisplaysFullMultiLineQuestionAndOptions() {
        String longQuestion =
                "agy needs confirmation on the target release scope:\n"
                        + "Should we include the full multi-agent inspector drawer, stacked history arrows, "
                        + "and non-destructive append-aware Paste & Send in a single Mega PR (#55) targeting main, "
                        + "and immediately seal the v4.3.0 Android APK + workstation daemon bundle for cloud Drive?";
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
        Assertions.assertThat(bigText.length() > 260).as("%s", "Must exceed legacy 240-char truncation cap").isTrue();
        Assertions.assertThat(bigText.contains("Options:")).isTrue();
        Assertions.assertThat(bigText.contains("1. Yes — deliver all 4 in one Mega PR")).isTrue();
        Assertions.assertThat(bigText.contains("2. Split into separate PRs")).isTrue();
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
        Assertions.assertThat(fgsRunning.get()).isTrue();
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isTrue();

        // Answering on desktop reconciles awaitingInputSessionIds and auto-stops after grace (no 60m leak).
        policy.onSessionsStateChanged(Collections.emptyList(), Collections.emptyList());
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();
        elapsed.addAndGet(WatchLifecyclePolicy.POST_ALERT_SHUTDOWN_GRACE_MS + 100L);
        policy.onTimerTick();
        Assertions.assertThat(disconnected.get()).as("%s", "Unpinned watch started on NEEDS_INPUT must auto-stop after answer").isTrue();
        Assertions.assertThat(fgsRunning.get()).isFalse();

        // Disabled notifications must NOT populate awaitingInputSessionIds.
        policy.setNotificationsEnabled(false);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        // Re-enable and verify disable/timeout/signout clear awaitingInputSessionIds.
        policy.setNotificationsEnabled(true);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isTrue();
        policy.setNotificationsEnabled(false);
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        policy.setNotificationsEnabled(true);
        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isTrue();
        policy.onOsForegroundTimeout();
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        policy.onActivityStopped(true, Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isTrue();
        policy.onSignedOutOrLocked();
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        // Late onSessionsStateChanged while FGS is stopped must NOT repopulate awaitingInputSessionIds.
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();

        // Foreground onSessionsStateChanged must NOT populate awaitingInputSessionIds.
        policy.onActivityForegrounded(true, true);
        policy.onSessionsStateChanged(Collections.emptyList(), List.of("sid-q"));
        Assertions.assertThat(policy.hasAwaitingInputSessions()).isFalse();
    }

    @Test
    public void notificationSanitizerRedactsSecretsStripsC1AndPreservesSurrogatePairs() {
        String redacted =
                TerminalWatchController.sanitizeTerminalPreview(
                        "Password for 'https://example.invalid': \u0085secret\u009B[31m", 200);
        Assertions.assertThat(redacted).isEqualTo("Authentication prompt waiting for input");
        Assertions.assertThat(TerminalWatchController.sanitizeTerminalPreview("Pass\u009B0mword: secret", 200)).isEqualTo("Authentication prompt waiting for input");
        Assertions.assertThat(TerminalWatchController.sanitizeTerminalPreview("ok\u009B31m!", 200)).isEqualTo("ok!");
        Assertions.assertThat(TerminalWatchController.sanitizeTerminalPreview("ok\u009D0;title\u009C!", 200)).isEqualTo("ok!");

        String rawEmoji = "Hello 😀!";
        String cut = TerminalWatchController.sanitizeTerminalPreview(rawEmoji, 7);
        Assertions.assertThat(Character.isHighSurrogate(cut.charAt(cut.length() - 1))).as("%s", "Must not split UTF-16 surrogate pairs on truncation").isFalse();
        Assertions.assertThat(TerminalWatchController.sanitizeTerminalPreview("a\u0085b\u009Bc", 20)
                        .contains("\u0085")).isFalse();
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
        Assertions.assertThat(model.activeSubagentCount()).isEqualTo(0);
        Assertions.assertThat(model.subagents().isEmpty()).isTrue();
        Assertions.assertThat(model.latestQuestionPrompt()).isNull();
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
                        + "esc to cancel          auto · Orchestrator · Agent\r\n"
                        + "· high · 11 subagent(s)\r\n";
        model.buffer().appendAnsi(terminalFrame);

        Assertions.assertThat(model.activeSubagentCount()).isEqualTo(11);
        Assertions.assertThat(model.hiddenSubagentCount()).isEqualTo(10);
        Assertions.assertThat(TerminalUiKit.formatTopSessionStatePillText(model)).isEqualTo("Running · 11 subagents");

        List<SubagentInfo> discovered = model.cachedSubagentSnapshot().subagents();
        Assertions.assertThat(discovered.size() >= 2).as("%s", "Expected active tray + scrollback subagents, got " + discovered).isTrue();
        SubagentInfo lead = discovered.get(0);
        Assertions.assertThat(lead.name()).isEqualTo("Adversarial Reviewer R2");
        Assertions.assertThat(lead.status()).isEqualTo("Reading file");
        Assertions.assertThat(lead.elapsed()).isEqualTo("45s");
        Assertions.assertThat(lead.active()).isTrue();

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
        Assertions.assertThat(moreIdx >= 0 && bashExpandIdx >= 0).isTrue();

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
        Assertions.assertThat(moreBusy.steps().get(0).wireBytes()).isEqualTo("\033[B");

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
        Assertions.assertThat(moreIdle.steps().get(0).wireBytes()).isEqualTo("/agents\r");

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
        Assertions.assertThat(bashExpand.steps().get(0).wireBytes()).isEqualTo("\u000F");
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
        Assertions.assertThat(first.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(first.textChanged()).isTrue();
        Assertions.assertThat(first.themeChanged()).isTrue();
        Assertions.assertThat(first.displayText()).isEqualTo("❓ Question (2 options): Proceed? Now");
        Assertions.assertThat(sanitizeCalls.get()).isEqualTo(1);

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
            Assertions.assertThat(dup.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        }
        Assertions.assertThat(sanitizeCalls.get()).isEqualTo(1);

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
        Assertions.assertThat(retheme.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(retheme.textChanged()).isFalse();
        Assertions.assertThat(retheme.themeChanged()).isTrue();
        Assertions.assertThat(sanitizeCalls.get()).isEqualTo(1);

        // Dismiss locks out duplicate NEEDS_INPUT alerts for the same normalized fingerprint.
        Assertions.assertThat(policy.onUserDismissed()).isTrue();
        Assertions.assertThat(policy.dismissedFingerprint()).isEqualTo("s1|Proceed? Now|2");
        Assertions.assertThat(policy.isVisible()).isFalse();

        Assertions.assertThat(policy.onNeedsInputAlert(
                        "s1",
                        "Proceed?   Now",
                        2,
                        raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220))).isFalse();
        Assertions.assertThat(policy.dismissedFingerprint()).isEqualTo("s1|Proceed? Now|2");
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
        Assertions.assertThat(stillDismissed.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        Assertions.assertThat(sanitizeCalls.get()).isEqualTo(1);

        // New prompt fingerprint clears dismissal and shows immediately.
        Assertions.assertThat(policy.onNeedsInputAlert(
                        "s1",
                        "Deploy canary now?",
                        3,
                        raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220))).isTrue();
        Assertions.assertThat(policy.dismissedFingerprint()).isNull();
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
        Assertions.assertThat(nextPrompt.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(nextPrompt.textChanged()).isTrue();
        Assertions.assertThat(sanitizeCalls.get()).isEqualTo(2);

        // Submitting user input clears dismissal for that session.
        Assertions.assertThat(policy.onUserDismissed()).isTrue();
        Assertions.assertThat(policy.dismissedFingerprint()).isNotNull();
        policy.onUserInputSubmitted("s1");
        Assertions.assertThat(policy.dismissedFingerprint()).isNull();
    }

    @Test
    public void agentQuestionBannerPolicyDebouncesWorkingAndHidesImmediatelyOnInputOrExit() {
        AtomicLong bannerClock = new AtomicLong(20_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(bannerClock::get);

        Assertions.assertThat(bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(policy.isVisible()).isTrue();

        // Transient NEEDS_INPUT -> WORKING schedules vanish hysteresis instead of hiding immediately.
        Assertions.assertThat(TerminalUiKit.AGENT_QUESTION_HIDE_DEBOUNCE_MS).isEqualTo(1_200L);
        TerminalUiKit.AgentQuestionBannerPolicy.Decision debounce =
                policy.bind("s1", true, true, false, "", 0, 1, raw -> raw);
        Assertions.assertThat(debounce.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SCHEDULE_DEBOUNCED_HIDE);
        Assertions.assertThat(policy.isPendingDebouncedHide()).isTrue();
        Assertions.assertThat(policy.isVisible()).isTrue();

        // Repeated WORKING frame leaves pending timer alone.
        Assertions.assertThat(policy.bind("s1", true, true, false, "", 0, 1, raw -> raw).action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        Assertions.assertThat(policy.isPendingDebouncedHide()).isTrue();

        // Re-show before debounce settles cancels pending hide cleanly.
        TerminalUiKit.AgentQuestionBannerPolicy.Decision reshow =
                bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw);
        Assertions.assertThat(reshow.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(reshow.cancelPendingHide()).isTrue();
        Assertions.assertThat(policy.isPendingDebouncedHide()).isFalse();
        Assertions.assertThat(policy.isVisible()).isTrue();

        // Firing debounce timer after WORKING hides banner.
        Assertions.assertThat(policy.bind("s1", true, true, false, "", 0, 1, raw -> raw).action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SCHEDULE_DEBOUNCED_HIDE);
        Assertions.assertThat(policy.onDebouncedHideTimerFired()).isTrue();
        Assertions.assertThat(policy.isVisible()).isFalse();
        Assertions.assertThat(policy.isPendingDebouncedHide()).isFalse();
        Assertions.assertThat(policy.onDebouncedHideTimerFired()).isFalse();

        // Re-show and submit user input: hides immediately with no debounce and suppresses stale frame.
        Assertions.assertThat(bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);
        Assertions.assertThat(policy.onUserInputSubmitted("s1")).isTrue();
        Assertions.assertThat(policy.isVisible()).isFalse();
        Assertions.assertThat(policy.isPendingDebouncedHide()).isFalse();
        Assertions.assertThat(policy.bind("s1", true, false, true, "Pick option", 2, 1, raw -> raw).action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);
        // Server clearing prompt releases suppression so a later identical prompt can show.
        policy.bind("s1", true, true, false, "", 0, 1, raw -> raw);
        Assertions.assertThat(bindAfterAppear(policy, bannerClock, "s1", true, false, true, "Pick option", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Exited session hides immediately without debounce.
        TerminalUiKit.AgentQuestionBannerPolicy.Decision exitHide =
                policy.bind("s1", false, false, false, "", 0, 1, raw -> raw);
        Assertions.assertThat(exitHide.action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.HIDE_IMMEDIATE);
        Assertions.assertThat(policy.isVisible()).isFalse();
    }

    @Test
    public void agentQuestionBannerAlertResolutionPrefersActivePromptAndCollapsesWhitespace() {
        // Single \r and \t normalize to single spaces just like multiple spaces / newlines.
        Assertions.assertThat(TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "Pick\tone\rnow", raw -> raw)).isEqualTo("Pick one now");
        Assertions.assertThat(TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "Pick  one\nnow", raw -> raw)).isEqualTo("Pick one now");

        // Alert without questionPrompt prefers active session's structured prompt over preview msg.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromActive =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        null, 0, "preview line", "Full active question?", 3, "older preview");
        Assertions.assertThat(fromActive.rawQuestion()).isEqualTo("Full active question?");
        Assertions.assertThat(fromActive.optionCount()).isEqualTo(3);

        AtomicLong alertClock = new AtomicLong(30_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(alertClock::get);
        bindAfterAppear(
                policy, alertClock, "s1", true, false, true, "Full active question?", 3, 1, raw -> raw);
        Assertions.assertThat(policy.onUserDismissed()).isTrue();
        Assertions.assertThat(policy.onNeedsInputAlert(
                        "s1", fromActive.rawQuestion(), fromActive.optionCount(), raw -> raw)).isFalse();
        Assertions.assertThat(policy.dismissedFingerprint()).isEqualTo("s1|Full active question?|3");

        // Explicit alert questionPrompt wins over active session prompt.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromAlert =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        "New alert question?", 2, "preview", "Full active question?", 3, "old");
        Assertions.assertThat(fromAlert.rawQuestion()).isEqualTo("New alert question?");
        Assertions.assertThat(fromAlert.optionCount()).isEqualTo(2);
        Assertions.assertThat(policy.onNeedsInputAlert(
                        "s1", fromAlert.rawQuestion(), fromAlert.optionCount(), raw -> raw)).isTrue();
        Assertions.assertThat(policy.dismissedFingerprint()).isNull();

        // Fallback to alert message when neither side carries a structured prompt.
        TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt fromMsg =
                TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                        null, 0, "msg fallback", "", 0, "preview fallback");
        Assertions.assertThat(fromMsg.rawQuestion()).isEqualTo("msg fallback");
        Assertions.assertThat(fromMsg.optionCount()).isEqualTo(0);
    }

    @Test
    public void androidIssue107And108SourceInvariantsHold() throws Exception {
        String uiKit = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java");
        Assertions.assertThat(uiKit.contains("topViewportOverlay.addView(buildAgentQuestionBanner(pal), questionBannerLp);")).isTrue();
        Assertions.assertThat(uiKit.contains("topViewportOverlay.addView(buildSyncSpinnerPill(pal), syncPillLp);")).isTrue();
        Assertions.assertThat(uiKit.contains("viewportFrame.addView(topViewportOverlay, topOverlayLp);")).isTrue();
        Assertions.assertThat(uiKit.contains("addHudChildWithBottomMargin(topHudHeaderSlot, buildAgentQuestionBanner(pal)")).isFalse();
        Assertions.assertThat(uiKit.contains("if (!headerSlotSyncPosted) {")).isTrue();
        Assertions.assertThat(uiKit.contains("topHudHeaderSlot.removeCallbacks(syncHeaderSlotVisibilityRunnable);")).isTrue();
        Assertions.assertThat(uiKit.contains("agentQuestionBannerView.removeCallbacks(debouncedHideQuestionBannerRunnable);")).isTrue();
        Assertions.assertThat(uiKit.contains(
                        "sanitized.replaceAll(\"[\\\\s\\\\p{Z}\\\\u0085]+\", \" \").trim();")).isTrue();
        Assertions.assertThat(uiKit.contains("(?U)")).isFalse();

        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(main.contains("activeSessionId.equals(session.sessionId())")).isTrue();
        Assertions.assertThat(main.contains("hideSecurityWarningPillIfShown()")).isTrue();
        Assertions.assertThat(main.contains("leasePillVisible")).isTrue();
        Assertions.assertThat(main.contains("statusPillOverlay.hide()")).isTrue();
        Assertions.assertThat(main.contains("resolveNeedsInputAlertPrompt(")).isTrue();
        Assertions.assertThat(main.contains("chromeViews.onNeedsInputAlert(sid, alertRawQ, alertOptCount);")).isTrue();
        Assertions.assertThat(main.contains("chromeViews.onUserInputSubmittedForActiveSession(activeSessionId);")).isTrue();
        Assertions.assertThat(main.contains("public void onQuestionAnswerDispatched(String sessionId)")).isTrue();
        Assertions.assertThat(main.contains("detachActiveModalFocusListener(null);")).isTrue();
        Assertions.assertThat(main.contains("detachActiveModalFocusListener(dialog);")).isTrue();
        Assertions.assertThat(main.contains("chromeViews.unDismissAgentQuestionBanner();")).isFalse();
        int catchIdx = main.indexOf("} catch (RuntimeException ignored) {\n            detachActiveModalFocusListener(dialog);");
        Assertions.assertThat(catchIdx >= 0).isTrue();
        int nextClose = main.indexOf("    }\n", catchIdx);
        Assertions.assertThat(main.substring(catchIdx, nextClose).contains("settingsController.clearActiveSettingsRefreshHook();")).isTrue();

        String copySheet =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java");
        Assertions.assertThat(copySheet.contains("host.onQuestionAnswerDispatched(session.sessionId());")).isTrue();

        String settings =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/WorkspaceSettingsController.java");
        Assertions.assertThat(settings.contains(
                        "headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));")).isFalse();
        Assertions.assertThat(settings.contains(
                        "dp(TerminalUiKit.MIN_TOUCH_TARGET_DP),\n                        dp(TerminalUiKit.MIN_TOUCH_TARGET_DP)));")).isTrue();
    }

    @Test
    public void agentQuestionBannerPolicyCollapsesUnicodeNbspAndSuppressesDuplicatePostSubmitAlerts() {
        Assertions.assertThat(TerminalUiKit.AgentQuestionBannerPolicy.normalizeQuestion(
                        "\u00A0Pick\u00A0\u00A0one\u202F\u202Fnow\u0085please\u00A0",
                        raw -> raw)).isEqualTo("Pick one now please");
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
        Assertions.assertThat(fpNbsp).isEqualTo(fpAscii);

        AtomicLong nowMs = new AtomicLong(1_000L);
        TerminalUiKit.AgentQuestionBannerPolicy policy =
                new TerminalUiKit.AgentQuestionBannerPolicy(nowMs::get);
        Assertions.assertThat(TerminalUiKit.AgentQuestionBannerPolicy.POST_SUBMIT_ALERT_SUPPRESSION_MS).isEqualTo(1_500L);
        Assertions.assertThat(bindAfterAppear(policy, nowMs, "s1", true, false, true, "Pick one now", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Submitting user answer starts 1.5s suppression window for the just-answered fingerprint.
        Assertions.assertThat(policy.onUserInputSubmitted("s1", nowMs.get())).isTrue();
        Assertions.assertThat(policy.isVisible()).isFalse();

        // Same fingerprint (including NBSP variant) inside window is suppressed without flashing.
        nowMs.set(2_499L);
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Pick\u00A0\u00A0one now", 2, raw -> raw)).isFalse();
        Assertions.assertThat(policy.bind("s1", true, false, true, "Pick one now", 2, 1, raw -> raw).action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.NOOP);

        // Distinct prompt within the window alerts immediately and clears suppression.
        nowMs.set(1_200L);
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw)).isTrue();
        Assertions.assertThat(bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Re-submit and advance to exact boundary (1_500ms): genuine re-ask alerts immediately.
        Assertions.assertThat(policy.onUserInputSubmitted("s1", 5_000L)).isTrue();
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 6_499L)).isFalse();
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 6_500L)).isTrue();
        nowMs.set(6_500L);
        Assertions.assertThat(bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Non-monotonic negative delta does not wedge alerts indefinitely.
        Assertions.assertThat(policy.onUserInputSubmitted("s1", 5_000L)).isTrue();
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 4_999L)).isTrue();
        nowMs.set(4_999L);
        Assertions.assertThat(bindAfterAppear(policy, nowMs, "s1", true, false, true, "Different prompt?", 2, 1, raw -> raw)
                        .action()).isEqualTo(TerminalUiKit.AgentQuestionBannerPolicy.Action.SHOW_OR_UPDATE);

        // Reset clears suppression window cleanly.
        Assertions.assertThat(policy.onUserInputSubmitted("s1", 9_000L)).isTrue();
        policy.reset();
        Assertions.assertThat(policy.onNeedsInputAlert("s1", "Different prompt?", 2, raw -> raw, 9_100L)).isTrue();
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
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, s1.buffer().outputRevision());

        // Steady-state frame batch on active session skips rebuild; active seen rev updates once per rev.
        s1.buffer().appendAnsi("hello active\r\n");
        long activeRev1 = s1.buffer().outputRevision();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();
        Assertions.assertThat(tracker.shouldUpdateActiveSeenRevision(activeRev1)).isTrue();
        Assertions.assertThat(tracker.shouldUpdateActiveSeenRevision(activeRev1)).isFalse();

        // Palette change, active switch, and force=true trigger rebuild.
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 11, false)).isTrue();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s2", alerted, lastSeen, null, 10, false)).isTrue();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, true)).isTrue();

        // Background output transitioning unread false -> true triggers rebuild; repeated output while unread skips.
        s2.buffer().appendAnsi("bg line 1\r\n");
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        unread.add("s2");
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        s2.buffer().appendAnsi("bg line 2\r\n");
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();

        // Background needsInput / question / working / exit / alerted-while-working trigger rebuild.
        s2.setActivityState(TerminalSessionModel.STATE_NEEDS_INPUT);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        AgentQuestionPrompt qp =
                new AgentQuestionPrompt(
                        "Continue?",
                        TerminalAgentStateDetector.PROMPT_KIND_TUI_MENU,
                        Collections.emptyList());
        s2.setLatestQuestionPrompt(qp);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        s2.setActivityState(TerminalSessionModel.STATE_WORKING);
        alerted.add("s2");
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        alerted.remove("s2");
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        // Working session matching foreground alert HUD chip target forces rebuild so chip dismisses.
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, "s2", 10, false)).isTrue();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, "s1", 10, false)).isFalse();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();

        // Pre-packed snapshot prevents a volatile mutation between render and commit from poisoning cache.
        String[] preIds = new String[] {s1.sessionId(), s2.sessionId()};
        long[] preStates =
                new long[] {
                    packSessionState(s1, unread),
                    packSessionState(s2, unread)
                };
        s2.markExited(1);
        tracker.recordRebuilt(preIds, preStates, "s1", 10, activeRev1);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();

        // Mutating caller-owned snapshot arrays after recordRebuilt must not mutate internal cache.
        String[] postIds = new String[] {s1.sessionId(), s2.sessionId()};
        long[] postStates =
                new long[] {
                    packSessionState(s1, unread),
                    packSessionState(s2, unread)
                };
        tracker.recordRebuilt(postIds, postStates, "s1", 10, activeRev1);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();
        postIds[0] = "mutated";
        postStates[1] = 0L;
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isFalse();

        // Session list membership change triggers rebuild.
        TerminalSessionModel s3 =
                new TerminalSessionModel("s3", "New", "tmux", "~", "/bin/bash", true, 0, false);
        sessions.add(s3);
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        sessions.remove(s3);
        recordRebuiltSnapshot(tracker, sessions, "s1", unread, 10, activeRev1);

        // Explicit invalidate forces rebuild.
        tracker.invalidate();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();

        // Null pair records empty snapshot; mismatched lengths fail loudly.
        tracker.recordRebuilt(null, null, "s1", 10, activeRev1);
        Assertions.assertThat(tracker.needsRebuild(Collections.emptyList(), "s1", alerted, lastSeen, null, 10, false)).isFalse();
        Assertions.assertThat(tracker.needsRebuild(sessions, "s1", alerted, lastSeen, null, 10, false)).isTrue();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> tracker.recordRebuilt(new String[] {"s1"}, new long[0], "s1", 10, activeRev1));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> tracker.recordRebuilt(null, new long[] {1L}, "s1", 10, activeRev1));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> tracker.recordRebuilt(new String[] {"s1"}, null, "s1", 10, activeRev1));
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
        Assertions.assertThat(model.scrollController().mode()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);
        Assertions.assertThat(model.activeSubagentCount()).isEqualTo(4);

        // Alt-screen TUI scroll must also preserve authoritative srvActive.
        model.scrollController().onJumpPillTapped();
        model.buffer().appendAnsi("\u001B[?1049hAlt screen historical view");
        Assertions.assertThat(model.buffer().isInAltScreen()).isTrue();
        Assertions.assertThat(model.activeSubagentCount()).isEqualTo(4);

        String vsc =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assertions.assertThat(vsc.contains("SCROLL_PINCH_LOCKOUT_MS")).isTrue();
        Assertions.assertThat(vsc.contains("PINCH_MIN_SCALE_DELTA")).isTrue();
        Assertions.assertThat(vsc.contains("altScreenWheelUpDepth")).isTrue();
        Assertions.assertThat(vsc.contains("keepPausedForReading")).isTrue();
        Assertions.assertThat(vsc.contains("applyBaseFontPinchStep(false)")).isTrue();
        String adapter =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalSessionAdapter.java");
        Assertions.assertThat(adapter.contains("int clampedPos = Math.max(0, Math.min(newFirstPos, maxIdx))")).isTrue();
    }
}
