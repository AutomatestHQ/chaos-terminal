package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 3 permanent regression suite for {@link TerminalAgentStateDetector}
 * covering findings F1, F2, F3, F4, F6, and F8.
 */
public final class Pdca3NotificationRegressionTest {

    // F1: Stale upper-viewport Braille spinners, completed past-tense task prose, and scrolled-up footers
    // must NOT trap WORKING or block turn_complete hooks; live animating spinners 14 lines above ❯ stay WORKING.
    @Test
    public void f1_staleUpperViewportAndCompletedProseNeverTrapWorking_liveUpperSpinnerStillWorks() {
        ProcSnapshot claudeIdle = new ProcSnapshot(
                500L, 500L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 1A: Frozen Braille spinner 15 lines above finished summary prose + clean ❯ expires cleanly
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run audit\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("⠋ Running initial scan...\r\n", 1_100L);
            Assertions.assertThat(det.evaluate(claudeIdle, 1_200L).currentState()).isEqualTo(ActivityState.WORKING);
            StringBuilder sb = new StringBuilder("\u001B[2J\u001B[H");
            sb.append("⠋ Running initial scan...\r\n");
            for (int i = 1; i <= 15; i++) {
                sb.append("Audit finding line ").append(i).append(": verified cleanly.\r\n");
            }
            sb.append("All checks completed cleanly.\r\n");
            sb.append("❯ \r\n");
            sb.append("? for shortcuts · 90% context left\r\n");
            det.onPtyOutput(sb.toString(), 3_500L);

            Assertions.assertThat(det.evaluate(claudeIdle, 4_000L).currentState()).isEqualTo(ActivityState.WORKING);

            // After W2 TTL (12s) + 6s settle, frozen upper Braille spinner must expire and fire TASK_FINISHED
            StepEvaluation after60s = det.evaluate(claudeIdle, 60_000L);
            Assertions.assertThat(after60s.currentState()).as("%s", "F1: Frozen Braille spinner 15 lines above finished prose must NOT trap WORKING at 60s").isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(after60s.alert()).isNotNull();
            Assertions.assertThat(after60s.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        }

        // 1A-hook: Deterministic turn_complete hook must NOT be blocked by frozen upper Braille spinner
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run audit\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            StringBuilder sb = new StringBuilder("\u001B[2J\u001B[H");
            sb.append("⠋ Old spinner left in scrollback\r\n");
            for (int i = 1; i <= 15; i++) {
                sb.append("Completed check ").append(i).append(".\r\n");
            }
            sb.append("❯ \r\n");
            det.onPtyOutput(sb.toString(), 1_200L);
            Assertions.assertThat(det.evaluate(claudeIdle, 1_500L).currentState()).isEqualTo(ActivityState.WORKING);

            HookSignal done = new HookSignal("turn_complete", 0, "Audit finished cleanly", 20_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, done, 20_100L);
            Assertions.assertThat(ev.currentState()).as("%s", "F1: Stale upper Braille spinner must NOT block deterministic turn_complete hook").isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(ev.alert()).isNotNull();
            Assertions.assertThat(ev.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        }

        // 1B: Completed / past-tense summary prose must NEVER match ACTIVE_BACKGROUND_TASKS_PATTERN
        String[] completedProseLines = new String[]{
                "Summary: 2 task(s) completed successfully.",
                "Fixed race where 2 background tasks leaked handles.",
                "2 background tasks finished with zero errors.",
                "Delegating to the pool solved the throughput bottleneck.",
                "3 subagent(s) passed all verification checks."
        };
        for (String prose : completedProseLines) {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("summarize\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_100L);
            Assertions.assertThat(det.evaluate(claudeIdle, 1_200L).currentState()).isEqualTo(ActivityState.WORKING);

            det.onPtyOutput(
                    "\u001B[2J\u001B[H" + prose + "\r\n❯ \r\n? for shortcuts · 91% context left\r\n",
                    3_000L);
            StepEvaluation fin = det.evaluate(claudeIdle, 20_000L);
            Assertions.assertThat(fin.currentState()).as("%s", "F1: Completed prose must NOT trap WORKING: " + prose).isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(fin.alert()).as("%s", "F1: Must fire TASK_FINISHED for prose: " + prose).isNotNull();
            Assertions.assertThat(fin.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        }

        // 1C: Scrolled-up historical footer (`esc to interrupt` / `esc to cancel`) above finished prose
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("fix bug\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_100L);
            Assertions.assertThat(det.evaluate(claudeIdle, 1_200L).currentState()).isEqualTo(ActivityState.WORKING);

            det.onPtyOutput(
                    "\u001B[2J\u001B[H"
                            + "42% context left · esc to interrupt\r\n"
                            + "esc to cancel\r\n"
                            + "All unit tests pass with 0 failures.\r\n"
                            + "❯ \r\n"
                            + "? for shortcuts · 88% context left\r\n",
                    3_000L);
            StepEvaluation fin = det.evaluate(claudeIdle, 16_000L);
            Assertions.assertThat(fin.currentState()).as("%s", "F1: Scrolled-up footer above finished prose must NOT trap WORKING").isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(fin.alert()).isNotNull();
            Assertions.assertThat(fin.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        }

        // 1D: Live animating Braille spinner 14 lines above always-visible ❯ STILL stays WORKING
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("build all\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            StringBuilder sb = new StringBuilder("\u001B[2J\u001B[H");
            sb.append("⠋ Running tool: mvn test\r\n");
            for (int i = 1; i <= 14; i++) {
                sb.append("  output line ").append(i).append("\r\n");
            }
            sb.append("❯ \r\n? for shortcuts\r\n");
            det.onPtyOutput(sb.toString(), 1_200L);
            Assertions.assertThat(det.evaluate(claudeIdle, 1_500L).currentState()).isEqualTo(ActivityState.WORKING);

            char[] frames = new char[]{'⠙', '⠹', '⠸', '⠼', '⠴'};
            for (int k = 0; k < frames.length; k++) {
                long t = 5_000L + k * 8_000L;
                det.onPtyOutput("\u001B[1;1H" + frames[k] + " Running tool: mvn test", t - 500L);
                StepEvaluation step = det.evaluate(claudeIdle, t);
                Assertions.assertThat(step.currentState()).as("%s", "F1: Live animating spinner 14 lines above ❯ must stay WORKING at t=" + t).isEqualTo(ActivityState.WORKING);
                Assertions.assertThat(step.alert()).isNull();
            }
        }
    }

    // F2: OSC 133;D from a mid-turn bash sub-command inside an agentic CLI must NOT bypass
    // hasPositiveIdleAgentPrompt or slash settle time to 1s.
    @Test
    public void f2_osc133SubcommandInsideAgentNeverBypassesIdlePromptOrSlashesSettle() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeWorking = new ProcSnapshot(
                500L, 500L, "claude", AgentKind.CLAUDE, "claude", 1, "bash", false, 1_000L);
        ProcSnapshot claudeNoChild = new ProcSnapshot(
                500L, 500L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.onUserInput("run diagnostics\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("✻ Running bash tool...\r\n\u001B]133;C\u0007", 1_100L);
        Assertions.assertThat(det.evaluate(claudeWorking, 1_500L).currentState()).isEqualTo(ActivityState.WORKING);

        // Sub-command finishes and emits OSC 133;D;0 with NO idle agent prompt yet
        det.onPtyOutput("\u001B[2J\u001B[Hdiagnostic output ok\r\n\u001B]133;D;0\u0007", 4_000L);

        // At +1.1s, +3s, +10s with NO idle prompt: MUST stay WORKING with zero premature TASK_FINISHED
        for (long t : new long[]{5_100L, 7_000L, 14_000L}) {
            StepEvaluation mid = det.evaluate(claudeNoChild, t);
            Assertions.assertThat(mid.currentState()).as("%s", "F2: Mid-turn OSC 133;D without idle prompt must NOT finish agent turn at t=" + t).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(mid.alert()).isNull();
        }

        // Even when an idle prompt appears, OSC 133;D must NOT slash settle to 1s (must wait 6s)
        det.onPtyOutput("Diagnostics complete.\r\n❯ ", 15_000L);
        Assertions.assertThat(det.evaluate(claudeNoChild, 16_500L).alert()).as("%s", "F2: OSC 133;D must NOT slash agent settle window to 1s").isNull();
        Assertions.assertThat(det.evaluate(claudeNoChild, 20_999L).alert()).isNull();
        StepEvaluation fin = det.evaluate(claudeNoChild, 21_000L);
        Assertions.assertThat(fin.currentState()).isEqualTo(ActivityState.TASK_FINISHED);
        Assertions.assertThat(fin.alert()).isNotNull();
        Assertions.assertThat(fin.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
    }

    // F3: Stale Turn-1 hooks must be ignored in Turn 2, active working chrome blocks premature turn_complete hooks,
    // and crashed activeSubagents=1 locks expire immediately on Ctrl+C or after ~60s of clean-prompt silence.
    @Test
    public void f3_staleHooksIgnoredAcrossTurns_andCrashedSubagentLockExpiresOnCtrlCOr60sSilence() {
        ProcSnapshot claudeIdle = new ProcSnapshot(
                600L, 600L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 3A: Stale Turn-1 turn_complete and needs_input hooks ignored after Turn-2 submit
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);

            // Turn 2 user submit at T2 = 10_000L invalidates any hook <= 10_000L
            det.onUserInput("start turn 2\r".getBytes(StandardCharsets.UTF_8), 10_000L);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 10_100L);
            Assertions.assertThat(det.evaluate(claudeIdle, 10_200L).currentState()).isEqualTo(ActivityState.WORKING);

            // Stale Turn-1 turn_complete hook (ts = 5_000L < 10_000L)
            HookSignal staleTurn1Done = new HookSignal("turn_complete", 0, "Turn 1 done", 5_000L);
            StepEvaluation ev1 = det.evaluate(claudeIdle, staleTurn1Done, 10_500L);
            Assertions.assertThat(ev1.currentState()).as("%s", "F3: Stale Turn-1 turn_complete hook must be ignored in Turn 2").isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(ev1.alert()).isNull();

            // Stale Turn-1 needs_input hook (ts = 8_000L < 10_000L)
            HookSignal staleTurn1Input = new HookSignal("needs_input", 0, "Old Turn 1 prompt", 8_000L);
            StepEvaluation ev2 = det.evaluate(claudeIdle, staleTurn1Input, 10_600L);
            Assertions.assertThat(ev2.currentState()).as("%s", "F3: Stale Turn-1 needs_input hook must be ignored in Turn 2").isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(ev2.alert()).isNull();

            // Even a fresh-timestamp premature turn_complete hook while Thinking... is live on screen must be blocked
            HookSignal prematureDone = new HookSignal("turn_complete", 0, "Premature", 10_700L);
            StepEvaluation ev3 = det.evaluate(claudeIdle, prematureDone, 10_800L);
            Assertions.assertThat(ev3.currentState()).as("%s", "F3: Premature turn_complete hook must be blocked while w2.hardWorkingChrome is live").isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(ev3.alert()).isNull();
        }

        // 3B: Crashed activeSubagents=1 cleared immediately on Ctrl+C
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("launch worker\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("\u001B[2J\u001B[H❯ \r\n", 1_200L);

            HookSignal crashedSub = new HookSignal("working", 1, "Worker running", 2_000L);
            Assertions.assertThat(det.evaluate(claudeIdle, crashedSub, 2_500L).currentState()).isEqualTo(ActivityState.WORKING);

            // User presses Ctrl+C at t=5_000L
            det.onUserInput(new byte[]{0x03}, 5_000L);
            StepEvaluation afterCtrlC = det.evaluate(claudeIdle, crashedSub, 5_500L);
            Assertions.assertThat(afterCtrlC.currentState()).as("%s", "F3: Ctrl+C must invalidate crashed activeSubagents=1 hook immediately").isEqualTo(ActivityState.IDLE);
            Assertions.assertThat(afterCtrlC.alert()).isNull();
        }

        // 3C: Crashed activeSubagents=1 without Ctrl+C expires after ~60s of clean-prompt silence
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("launch worker\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("\u001B[2J\u001B[HWorker started.\r\n❯ \r\n", 1_200L);

            HookSignal crashedSub = new HookSignal("working", 1, "Worker running", 2_000L);
            Assertions.assertThat(det.evaluate(claudeIdle, crashedSub, 30_000L).currentState()).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(det.evaluate(claudeIdle, crashedSub, 61_000L).currentState()).isEqualTo(ActivityState.WORKING);

            // At t=62_500L (>= 60s after hook ts=2_000L & output ts=1_200L), crashed subagent lock expires
            // and detector transitions out of permanent WORKING lock cleanly (no 10-minute hang!)
            StepEvaluation unlocked = det.evaluate(claudeIdle, crashedSub, 75_000L);
            Assertions.assertThat(unlocked.currentState()).as("%s", "F3: Crashed activeSubagents=1 must NOT lock session in WORKING for 10 minutes").isNotEqualTo(ActivityState.WORKING);
        }
    }

    // F4: Code fences, single quotes, Markdown prose during Thinking..., and bare Markdown blockquotes
    // must NOT false-fire NEEDS_INPUT; genuine cursor-focused pickers and sudo/SSH prompts STILL fire.
    @Test
    public void f4_codeMarkdownQuotesAndBlockquotesNeverFalseFireNeedsInput() {
        ProcSnapshot claudeIdle = new ProcSnapshot(
                700L, 700L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 4A: Active Thinking... + non-interactive prose/code heuristics must NOT preempt WORKING
        String[] falsePreemptScreens = new String[]{
                "✻ Thinking... (esc to interrupt)\r\nHow would you like to proceed?\r\n",
                "✻ Thinking... (esc to interrupt)\r\n    Continue? [y/N]\r\n",
                "✻ Thinking... (esc to interrupt)\r\nThe dialog displays Allow once when needed.\r\n",
                "✻ Thinking... (esc to interrupt)\r\nChoose an option:\r\n1. Option A\r\n2. Option B\r\n"
        };
        for (String screen : falsePreemptScreens) {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("\u001B[2J\u001B[H" + screen, 1_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, 1_700L);
            Assertions.assertThat(ev.currentState()).as("%s", "F4: Prose/code during active Thinking... must NOT preempt WORKING: " + screen).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(ev.alert()).isNull();
        }

        // 4B: Open Markdown fenced code block suppresses matchNeedsInputTail even without Thinking...
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "\u001B[2J\u001B[HExample script:\r\n```bash\r\nread -p 'Continue? [y/N] '\r\nDo you want to proceed? [Y/n]\r\n",
                    1_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, 1_800L);
            Assertions.assertThat(ev.currentState()).as("%s", "F4: Open Markdown code fence must suppress NEEDS_INPUT").isNotEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNull();
        }

        // 4C: Single-quoted 'Allow once' is stripped by stripInlineCodeAndDoubleQuotes
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("Click 'Allow once' or 'Do you want to proceed?' in the UI.\r\n", 1_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, 1_800L);
            Assertions.assertThat(ev.currentState()).as("%s", "F4: Single-quoted approval text must be stripped and never fire NEEDS_INPUT").isNotEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNull();
        }

        // 4D: Bare Markdown blockquote `> 1. Option A\n2. Option B` above clean `❯` must NOT fire NEEDS_INPUT
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "\u001B[2J\u001B[HHere are the quoted items:\r\n> 1. Option A\r\n2. Option B\r\n❯ \r\n",
                    1_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, 1_800L);
            Assertions.assertThat(ev.currentState()).as("%s", "F4: Markdown blockquote above idle ❯ must NOT fire NEEDS_INPUT").isNotEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNull();
        }

        // 4E: Genuine cursor-focused picker STILL preempts active working chrome
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "\u001B[2J\u001B[H⠋ Running subagent\r\nDo you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n",
                    1_000L);
            StepEvaluation ev = det.evaluate(claudeIdle, 1_700L);
            Assertions.assertThat(ev.currentState()).as("%s", "F4: Genuine ❯ cursor-focused picker must STILL preempt WORKING").isEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNotNull();
            Assertions.assertThat(ev.alert().alertKind()).isEqualTo(AlertKind.NEEDS_INPUT);
        }
    }

    // F6: Post-approval duplicate NEEDS_INPUT re-fire before TUI redraw must be suppressed.
    @Test
    public void f6_postApprovalRedrawGraceSuppressesDuplicateNeedsInputBeforeTuiErasesModal() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyIdle = new ProcSnapshot(
                800L, 800L, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        // Prompt #1 fires NEEDS_INPUT
        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to run `rm -rf build`?\r\n❯ 1. Yes\r\n  2. No\r\n",
                1_000L);
        StepEvaluation p1 = det.evaluate(agyIdle, 1_700L);
        Assertions.assertThat(p1.currentState()).isEqualTo(ActivityState.NEEDS_INPUT);
        Assertions.assertThat(p1.alert()).isNotNull();
        Assertions.assertThat(p1.alert().alertKind()).isEqualTo(AlertKind.NEEDS_INPUT);

        // User approves Prompt #1 at t=2_000L
        det.onUserInput("1\r".getBytes(StandardCharsets.UTF_8), 2_000L);
        Assertions.assertThat(det.currentState()).isEqualTo(ActivityState.WORKING);

        // 500ms and 1_500ms later, TUI has NOT erased Prompt #1 yet -> MUST stay WORKING with ZERO duplicate alert!
        StepEvaluation after500ms = det.evaluate(agyIdle, 2_500L);
        Assertions.assertThat(after500ms.currentState()).as("%s", "F6: Must NOT bounce back to NEEDS_INPUT 500ms after user approval before TUI redraw").isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(after500ms.alert()).as("%s", "F6: Duplicate NEEDS_INPUT must NOT fire before TUI redraw").isNull();

        StepEvaluation after1500ms = det.evaluate(agyIdle, 3_500L);
        Assertions.assertThat(after1500ms.currentState()).isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(after1500ms.alert()).isNull();

        // Now TUI actually erases Prompt #1 and prints live work
        det.onPtyOutput("\u001B[2J\u001B[H✻ Cleaning build directory... (esc to interrupt)\r\n", 3_800L);
        Assertions.assertThat(det.evaluate(agyIdle, 4_000L).currentState()).isEqualTo(ActivityState.WORKING);

        // Later a genuinely new Prompt #2 with identical text appears -> MUST fire NEEDS_INPUT!
        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to run `rm -rf build`?\r\n❯ 1. Yes\r\n  2. No\r\n",
                5_000L);
        StepEvaluation p2 = det.evaluate(agyIdle, 5_700L);
        Assertions.assertThat(p2.currentState()).isEqualTo(ActivityState.NEEDS_INPUT);
        Assertions.assertThat(p2.alert()).as("%s", "F6: Genuine new Prompt #2 after redraw must still fire NEEDS_INPUT").isNotNull();
        Assertions.assertThat(p2.alert().alertKind()).isEqualTo(AlertKind.NEEDS_INPUT);
    }

    // F8: Persistent always-visible bottom `❯` + `? for shortcuts` TUI must NOT fire premature
    // TASK_FINISHED during an 8-10s silent LLM reasoning pause between tool calls.
    @Test
    public void f8_persistentBottomPromptSilentLlmThink8sBetweenToolsEmitsZeroPrematureTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeTool1 = new ProcSnapshot(
                900L, 900L, "claude", AgentKind.CLAUDE, "claude", 1, "mvn", false, 1_000L);
        ProcSnapshot claudeNoChild = new ProcSnapshot(
                900L, 900L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);
        ProcSnapshot claudeTool2 = new ProcSnapshot(
                900L, 900L, "claude", AgentKind.CLAUDE, "claude", 1, "git", false, 1_000L);

        // Turn starts with persistent bottom boxed `❯` + `? for shortcuts` ALREADY visible on screen
        det.onUserInput("audit and patch\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HRunning mvn test...\r\n"
                        + "╭──────────────────────────────────────────────╮\r\n"
                        + "│ ❯                                            │\r\n"
                        + "╰──────────────────────────────────────────────╯\r\n"
                        + "  ? for shortcuts · 92% context left\r\n",
                1_200L);
        Assertions.assertThat(det.evaluate(claudeTool1, 2_000L).currentState()).isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(det.evaluate(claudeTool1, 4_000L).currentState()).isEqualTo(ActivityState.WORKING);

        // Tool 1 exits at t=4_500L; LLM silently thinks for 9 seconds with persistent `❯` still on screen
        for (long t = 5_000L; t <= 13_500L; t += 1_000L) {
            StepEvaluation mid = det.evaluate(claudeNoChild, t);
            Assertions.assertThat(mid.currentState()).as("%s", "F8: Persistent bottom ❯ TUI must stay WORKING during 9s silent LLM think at t=" + t).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(mid.alert()).as("%s", "F8: Zero premature TASK_FINISHED allowed during 9s silent LLM think at t=" + t).isNull();
        }

        // Tool 2 starts at t=14_000L
        Assertions.assertThat(det.evaluate(claudeTool2, 14_000L).currentState()).isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(det.currentTurnId()).isEqualTo(1L);

        // Tool 2 finishes at t=16_000L and agent prints substantive final assistant summary at t=16_500L
        Assertions.assertThat(det.evaluate(claudeNoChild, 16_000L).currentState()).isEqualTo(ActivityState.WORKING);
        det.onPtyOutput(
                "\u001B[2J\u001B[HAll 9 audit fixes applied and verified.\r\n"
                        + "╭──────────────────────────────────────────────╮\r\n"
                        + "│ ❯                                            │\r\n"
                        + "╰──────────────────────────────────────────────╯\r\n"
                        + "  ? for shortcuts · 89% context left\r\n",
                16_500L);
        Assertions.assertThat(det.evaluate(claudeNoChild, 22_499L).alert()).isNull();
        StepEvaluation fin = det.evaluate(claudeNoChild, 22_500L);
        Assertions.assertThat(fin.currentState()).as("%s", "F8: Genuine completion with substantive new assistant output must finish cleanly after 6s").isEqualTo(ActivityState.TASK_FINISHED);
        Assertions.assertThat(fin.alert()).isNotNull();
        Assertions.assertThat(fin.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        Assertions.assertThat(fin.alert().message().contains("All 9 audit fixes applied and verified.")).isTrue();
    }

    @Test
    public void videoProducerScreenshot45575_subagentTrayBelowPromptStaysWorkingUntilSubagentCompletes() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 36, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        // Simulate CLI Agent / Orchestrator running inside node/shell where subagent runs in-process (0 child PIDs)
        ProcSnapshot orchestratorNoChild = new ProcSnapshot(
                700L, 700L, "node", AgentKind.NONE, "", 0, "", false, 1_000L);

        det.onUserInput("approved to proceed and implement selfie cam restore\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        String screenWithSubagentTray =
                "\u001B[2J\u001B[H"
                        + "> approved to track upstream Chaos Engine enhancement.\r\n"
                        + "87.3k in | 6.7k out | 3.6k thinking\r\n"
                        + "● ManageSubagents(list) (ctrl+o to expand)\r\n"
                        + "The Video Editing Specialist subagent is finalizing its audit of the Sonic v3 contact sheets.\r\n"
                        + "Once its v4 product decisions arrive, I will finalize the execution plan:\r\n"
                        + "1. Filing the upstream AutomatestHQ/chaos-engine issue.\r\n"
                        + "2. Implementing skills/selfie-cam-restore/ in a clean worktree.\r\n"
                        + "3. Producing Sonic v4 using skills/selfie-cam-restore/.\r\n"
                        + "────────────────────────────────────────────────────────────────────\r\n"
                        + "> \r\n"
                        + "────────────────────────────────────────────────────────────────────\r\n"
                        + "  ● Agent(research: Video Editing Specialist)  BGM l... · 7m35s\r\n"
                        + "────────────────────────────────────────────────────────────────────\r\n"
                        + "? for shortcuts      auto · Orchestrator · Claude Sonnet · high";
        det.onPtyOutput(screenWithSubagentTray, 2_500L);

        // Must recognize Orchestrator / shortcuts chrome as agent and hold WORKING
        StepEvaluation ev0 = det.evaluate(orchestratorNoChild, 3_000L);
        Assertions.assertThat(ev0.currentState()).isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(ev0.alert()).isNull();

        // Premature OSC 9 "Turn complete" while subagent is in bottom tray MUST be suppressed
        det.onPtyOutput("\u001B]9;Turn complete\u0007", 4_000L);
        StepEvaluation evOsc = det.evaluate(orchestratorNoChild, 4_050L);
        Assertions.assertThat(evOsc.currentState()).as("%s", "Premature OSC Turn complete must NOT mark session done while subagent tray is active").isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(evOsc.alert()).isNull();

        // Premature parent Stop hook (activeSubagents=0 from a naive parent-only stop hook) MUST be suppressed
        HookSignal prematureParentStop = new HookSignal("stop", 0, "Orchestrator yielded", 5_000L);
        StepEvaluation evHook = det.evaluate(orchestratorNoChild, prematureParentStop, 5_100L);
        Assertions.assertThat(evHook.currentState()).as("%s", "Premature parent Stop hook must NOT mark session done while subagent tray is active").isEqualTo(ActivityState.WORKING);
        Assertions.assertThat(evHook.alert()).isNull();

        // Across 10s, 30s, 90s, and 300s of silent subagent LLM reasoning (even without timer redraws),
        // session MUST remain WORKING (never TASK_FINISHED and never NEEDS_INPUT on numbered deliverable list!)
        for (long t : new long[]{12_000L, 30_000L, 90_000L, 300_000L}) {
            StepEvaluation mid = det.evaluate(orchestratorNoChild, prematureParentStop, t);
            Assertions.assertThat(mid.currentState()).as("%s", "Session must stay WORKING while subagent tray is present at t=" + t).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(mid.alert()).as("%s", "Must emit ZERO push notifications while subagent works at t=" + t).isNull();
        }

        // Now subagent finishes, tray clears, final summary prints above `> `, while upper `● ManageSubagents(list) (ctrl+o to expand)` remains in scrollback
        String finalScreen =
                "\u001B[2J\u001B[H"
                        + "● ManageSubagents(list) (ctrl+o to expand)\r\n"
                        + "All three deliverables completed: PR opened and Sonic v4 uploaded to Drive.\r\n"
                        + "────────────────────────────────────────────────────────────────────\r\n"
                        + "> \r\n"
                        + "────────────────────────────────────────────────────────────────────\r\n"
                        + "? for shortcuts      auto · Orchestrator · Claude Sonnet · high";
        det.onPtyOutput(finalScreen, 310_000L);

        // Before 6s settle window: still WORKING, zero premature alert
        Assertions.assertThat(det.evaluate(orchestratorNoChild, 315_900L).alert()).isNull();

        // At +6,000ms continuous idle-prompt stability with zero active tasks/subagents: fires TASK_FINISHED once!
        StepEvaluation done = det.evaluate(orchestratorNoChild, 316_000L);
        Assertions.assertThat(done.currentState()).isEqualTo(ActivityState.TASK_FINISHED);
        Assertions.assertThat(done.alert()).isNotNull();
        Assertions.assertThat(done.alert().alertKind()).isEqualTo(AlertKind.TASK_FINISHED);
        Assertions.assertThat(done.alert().message().contains("All three deliverables completed")).as("%s", "Unexpected preview: " + done.alert().message()).isTrue();
    }

    @Test
    public void activeBashesAndChildTasksSuppressPrematureOscAndLowConfidencePrompts_butAllowRealFocusedApproval() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeNoChild = new ProcSnapshot(
                800L, 800L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.onUserInput("run background suite\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        // Footer shows `· 2 bashes ·` and prose contains a non-focused rhetorical question `How would you like to proceed?`
        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "Background test suite started. We will ask: How would you like to proceed? once results arrive.\r\n"
                        + "❯ \r\n"
                        + "? for shortcuts · 2 bashes · 84% context left",
                2_000L);
        for (long t : new long[]{2_800L, 10_000L, 25_000L}) {
            StepEvaluation step = det.evaluate(claudeNoChild, t);
            Assertions.assertThat(step.currentState()).as("%s", "Active `2 bashes` in status bar must hold WORKING at t=" + t).isEqualTo(ActivityState.WORKING);
            Assertions.assertThat(step.alert()).isNull();
        }

        // Genuine cursor-focused approval picker (`❯ 1. Yes / 2. No`) while subagent paused for permission MUST notify NEEDS_INPUT
        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "Subagent needs permission to run `ffmpeg`:\r\n"
                        + "Do you want to proceed?\r\n"
                        + "❯ 1. Yes\r\n"
                        + "  2. No\r\n"
                        + "Enter to confirm · Esc to cancel",
                30_000L);
        StepEvaluation approval = det.evaluate(claudeNoChild, 30_700L);
        Assertions.assertThat(approval.currentState()).isEqualTo(ActivityState.NEEDS_INPUT);
        Assertions.assertThat(approval.alert()).isNotNull();
        Assertions.assertThat(approval.alert().alertKind()).isEqualTo(AlertKind.NEEDS_INPUT);
    }
}
