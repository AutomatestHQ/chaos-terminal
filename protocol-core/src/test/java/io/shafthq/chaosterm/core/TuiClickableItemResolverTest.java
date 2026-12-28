package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.PromptSafetyState;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.TuiShortcutPlan;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class TuiClickableItemResolverTest {

    @Test
    public void hiddenMorePatternAndViewportInferenceCoverAllEightProviders() {
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("  ↑ 10 more")).isEqualTo(10);
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("  ↓ 4 more")).isEqualTo(4);
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("  +7 more tasks")).isEqualTo(7);
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("  .. 3 more items")).isEqualTo(3);
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("12 more...")).isEqualTo(12);
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("plain prose 10 more words")).isEqualTo(-1);

        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("auto · Orchestrator · Agent"), "")).isEqualTo(AgentKind.AGY);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Claude Code v2.1"), "")).isEqualTo(AgentKind.CLAUDE);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("CLI Agent — cli-agent loaded"), "")).isEqualTo(AgentKind.CLI_AGENT);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("82% context left"), "")).isEqualTo(AgentKind.CODEX);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Grok CLI ready"), "")).isEqualTo(AgentKind.GROK);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("GitHub Copilot CLI"), "")).isEqualTo(AgentKind.COPILOT);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("OpenCode  Build · Plan"), "")).isEqualTo(AgentKind.OPENCODE);
        Assertions.assertThat(TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Cursor Agent"), "")).isEqualTo(AgentKind.CURSOR);
        Assertions.assertThat(AgentKind.fromWireName("antigravity")).isEqualTo(AgentKind.AGY);
        Assertions.assertThat(AgentKind.fromWireName("grok-build")).isEqualTo(AgentKind.GROK);
        Assertions.assertThat(AgentKind.fromWireName("opencode-ai")).isEqualTo(AgentKind.OPENCODE);
        Assertions.assertThat(AgentKind.fromWireName("@github/copilot")).isEqualTo(AgentKind.COPILOT);
        Assertions.assertThat(AgentKind.fromWireName("cursor-agent")).isEqualTo(AgentKind.CURSOR);
    }

    @Test
    public void agyEnforcesRawC0OverKittyAndBtwPreDismissAndPromptSafetyGuard() {
        List<String> lines = List.of(
                "• Bash(ls -la) (ctrl+o to expand)",
                "/btw side question open",
                "> ",
                "  • Agent(self: First Worker) · 12s",
                "  • Agent(self: Second Worker) · 45s",
                "  ↑ 10 more",
                "auto · Orchestrator · Agent");

        // AGY raw C0 override even when kittyFlags == 3
        TuiShortcutPlan expand =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 1, 20, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 3, 0, false);
        Assertions.assertThat(expand.steps().size()).isEqualTo(1);
        Assertions.assertThat(expand.steps().get(0).wireBytes()).isEqualTo("\u000F");

        // /btw pre-dismiss + 40ms gap + 2x Down (35ms gap) + Enter (35ms gap)
        TuiShortcutPlan trayRow =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 5, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, true, 3, 0, false);
        Assertions.assertThat(trayRow.steps().size()).isEqualTo(4);
        Assertions.assertThat(trayRow.steps().get(0).wireBytes()).isEqualTo("\033");
        Assertions.assertThat(trayRow.steps().get(1).wireBytes()).isEqualTo("\033OB");
        Assertions.assertThat(trayRow.steps().get(1).gapAfterPrevMs()).isEqualTo(40L);
        Assertions.assertThat(trayRow.steps().get(2).wireBytes()).isEqualTo("\033OB");
        Assertions.assertThat(trayRow.steps().get(2).gapAfterPrevMs()).isEqualTo(35L);
        Assertions.assertThat(trayRow.steps().get(3).wireBytes()).isEqualTo("\r");
        Assertions.assertThat(trayRow.steps().get(3).gapAfterPrevMs()).isEqualTo(35L);

        // Iron Safety Invariant: /agents\r only when IDLE_EMPTY_PROMPT
        TuiShortcutPlan moreIdle =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 3, 0, false);
        Assertions.assertThat(moreIdle.steps().get(0).wireBytes()).isEqualTo("/agents\r");

        TuiShortcutPlan moreDraft =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.NON_EMPTY_PROMPT, true, 3, 0, false);
        Assertions.assertThat(moreDraft.steps().get(0).wireBytes()).isEqualTo("\033OB");

        TuiShortcutPlan moreBusy =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.BUSY_TURN, false, 3, 0, false);
        Assertions.assertThat(moreBusy.steps().get(0).wireBytes()).isEqualTo("\033[B");

        // Help '?' strictly gated on IDLE_EMPTY_PROMPT
        List<String> helpLines = List.of("? for shortcuts", "> draft in progress");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.AGY, PromptSafetyState.NON_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("?");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u0018");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.OPENCODE, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u0010");
    }

    @Test
    public void coversSiblingProvidersMatrixLeaderTimingAndHorizontalButtons() {
        // Tray overflow across all 7 sibling providers
        List<String> overflow = List.of("  ↑ 5 more");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .steps().get(0).wireBytes()).isEqualTo("\033[<0;3;1M");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("/tasks\r");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CLI_AGENT, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u000C");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CODEX, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u0014");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u0007");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.COPILOT, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("/tasks\r");
        TuiShortcutPlan ocOverflow =
                TuiClickableItemResolver.resolveDoubleTap(
                        overflow, 1, 3, AgentKind.OPENCODE, PromptSafetyState.BUSY_TURN, false, 0, 0, false);
        Assertions.assertThat(ocOverflow.steps().get(0).wireBytes()).isEqualTo("\u0018");
        Assertions.assertThat(ocOverflow.steps().get(1).wireBytes()).isEqualTo("l");
        Assertions.assertThat(ocOverflow.steps().get(1).gapAfterPrevMs()).isEqualTo(60L);
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("Grok CLI", "  ↑ 5 more"), 2, 3, AgentKind.CURSOR, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\u0007");

        // OPENCODE horizontal buttons with DECCKM
        List<String> buttons = List.of("[ Allow ]   Deny");
        TuiShortcutPlan ocDeny =
                TuiClickableItemResolver.resolveDoubleTap(
                        buttons, 1, 14, AgentKind.OPENCODE, PromptSafetyState.MODAL_OR_PICKER, true, 0, 0, false);
        Assertions.assertThat(ocDeny.steps().get(0).wireBytes()).isEqualTo("\033OC");
        Assertions.assertThat(ocDeny.steps().get(1).wireBytes()).isEqualTo("\r");

        // CLI_AGENT direct digit radio
        List<String> radio = List.of("1. Allow once", "2. Deny");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                radio, 2, 4, AgentKind.CLI_AGENT, PromptSafetyState.MODAL_OR_PICKER, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("2");

        // Status badge mode cycle
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("Build · Plan"), 1, 3, AgentKind.OPENCODE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\t");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("plan mode"), 1, 3, AgentKind.CODEX, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\033[1;2B");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("auto · Orchestrator · Agent"), 1, 3, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("\033[Z");
    }

    @Test
    public void stage1ColumnDisambiguationAndStage3MouseFallback() {
        List<String> multiZone = List.of("esc to cancel        (ctrl+o to expand)");
        TuiShortcutPlan left =
                TuiClickableItemResolver.resolveDoubleTap(
                        multiZone, 1, 5, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false);
        Assertions.assertThat(left.steps().get(0).wireBytes()).isEqualTo("\u0003");
        Assertions.assertThat(left.steps().get(0).isInterrupt()).isTrue();

        TuiShortcutPlan right =
                TuiClickableItemResolver.resolveDoubleTap(
                        multiZone, 1, 28, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false);
        Assertions.assertThat(right.steps().get(0).wireBytes()).isEqualTo("\u000F");

        // Inline [y/n] column pick
        List<String> yn = List.of("Proceed? [y/n]");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                yn, 1, 13, AgentKind.CLAUDE, PromptSafetyState.MODAL_OR_PICKER, false, 0, 0, false)
                        .steps().get(0).wireBytes()).isEqualTo("n");

        // Stage 3 SGR & X10 + UTF-8 byte-length bounds (cap <= 95 for X10)
        List<String> plain = List.of("click target widget");
        TuiShortcutPlan sgr =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, true);
        Assertions.assertThat(sgr.steps().get(0).wireBytes()).isEqualTo("\033[<0;7;1M");
        Assertions.assertThat(sgr.steps().get(1).wireBytes()).isEqualTo("\033[<0;7;1m");
        Assertions.assertThat(sgr.steps().get(1).gapAfterPrevMs()).isEqualTo(25L);

        String[] sgrHigh = TerminalKeyEncoder.encodeMouseLeftClick(120, 45, true);
        Assertions.assertThat(sgrHigh).isEqualTo(new String[] {"\033[<0;120;45M", "\033[<0;120;45m"});

        TuiShortcutPlan x10 =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, false);
        Assertions.assertThat(x10.steps().get(0).wireBytes()).isEqualTo("\033[M '\041");
        Assertions.assertThat(x10.steps().get(1).wireBytes()).isEqualTo("\033[M#'\041");

        String[] x10Max = TerminalKeyEncoder.encodeMouseLeftClick(95, 95, false);
        Assertions.assertThat(x10Max.length).isEqualTo(2);
        Assertions.assertThat(x10Max[0].getBytes(java.nio.charset.StandardCharsets.UTF_8).length).isEqualTo(6);
        Assertions.assertThat(x10Max[1].getBytes(java.nio.charset.StandardCharsets.UTF_8).length).isEqualTo(6);
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseLeftClick(96, 1, false).length).isEqualTo(0);
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseLeftClick(100, 1, false).length).isEqualTo(0);
        Assertions.assertThat(TerminalKeyEncoder.encodeMouseLeftClick(1, 96, false).length).isEqualTo(0);
    }

    @Test
    public void advR1PromptSafetyStagePrecedenceOpenCodeAndWideGlyphs() {
        // Boxed overflow glyph
        Assertions.assertThat(TerminalAgentStateDetector.extractHiddenMoreCount("│ ↑ 10 more")).isEqualTo(10);

        // detectPromptSafetyState hardening
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("❯ echo ok", "output line", "❯ "), -1, -1, false)).isEqualTo(PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("1. prose item", "2. second item", "❯ draft here"), -1, -1, false)).isEqualTo(PromptSafetyState.NON_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("> message queue timeout"), -1, -1, false)).isEqualTo(PromptSafetyState.NON_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("prose mentioning esc to cancel", "user@host:~$ "), -1, -1, false)).isEqualTo(PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("❯ only a echoed command"), -1, -1, false)).isEqualTo(PromptSafetyState.NON_EMPTY_PROMPT);

        // ctrl+c to exit prose ignored
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("press ctrl+c to exit"),
                                1,
                                8,
                                AgentKind.CLAUDE,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();

        // Non-busy esc to cancel must NOT flag isInterrupt
        TuiShortcutPlan escIdle =
                TuiClickableItemResolver.resolveDoubleTap(
                        List.of("esc to cancel"),
                        1,
                        4,
                        AgentKind.AGY,
                        PromptSafetyState.IDLE_EMPTY_PROMPT,
                        false,
                        0,
                        0,
                        false);
        Assertions.assertThat(escIdle.steps().get(0).wireBytes()).isEqualTo("\033");
        Assertions.assertThat(escIdle.steps().get(0).isInterrupt()).isFalse();

        // Stage-2 tapped widget beats non-tapped Stage-1 hint on same line
        List<String> overflowWithHelp = List.of("  ↑ 10 more   (? for shortcuts)");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                overflowWithHelp,
                                1,
                                5,
                                AgentKind.AGY,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("/agents\r");

        // OPENCODE horizontal button tapped beats non-tapped (esc to cancel)
        List<String> ocButtonsWithCancel = List.of("[ Allow ]   Deny   (esc to cancel)");
        TuiShortcutPlan ocAllow =
                TuiClickableItemResolver.resolveDoubleTap(
                        ocButtonsWithCancel,
                        1,
                        4,
                        AgentKind.OPENCODE,
                        PromptSafetyState.MODAL_OR_PICKER,
                        false,
                        0,
                        0,
                        false);
        Assertions.assertThat(ocAllow.actionId()).isEqualTo("menu_opencode_button");
        Assertions.assertThat(ocAllow.steps().get(0).wireBytes()).isEqualTo("\r");

        // OPENCODE double-bracketed buttons & prose rejected
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("[ Allow ]   [ Deny ]"),
                                1,
                                4,
                                AgentKind.OPENCODE,
                                PromptSafetyState.MODAL_OR_PICKER,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                List.of("No changes needed; Allow fallback"),
                                1,
                                21,
                                AgentKind.OPENCODE,
                                PromptSafetyState.MODAL_OR_PICKER,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();

        // Interactive menu/digits blocked under NON_EMPTY_PROMPT & BUSY_TURN
        List<String> numbered = List.of("1. Allow once", "2. Deny");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                numbered,
                                1,
                                4,
                                AgentKind.CLI_AGENT,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                numbered,
                                2,
                                4,
                                AgentKind.CLAUDE,
                                PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();

        // Wide glyph/emoji display-column tracking
        // "🚀" = 2 cells (cols 1-2), "  " = cols 3-4, "(ctrl+o to expand)" starts at col 5
        List<String> emojiLine = List.of("🚀  (ctrl+o to expand)   plain");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                emojiLine,
                                1,
                                5,
                                AgentKind.AGY,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                3,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("\u000F");

        // Blockquote '> quote' does NOT reset tray ordinal
        List<String> trayWithQuote =
                List.of(
                        "> ",
                        "  • Agent(self: Worker One) · 10s",
                        "> markdown quote",
                        "  • Agent(self: Worker Two) · 20s");
        TuiShortcutPlan secondWorker =
                TuiClickableItemResolver.resolveDoubleTap(
                        trayWithQuote,
                        4,
                        8,
                        AgentKind.AGY,
                        PromptSafetyState.IDLE_EMPTY_PROMPT,
                        false,
                        0,
                        0,
                        false);
        Assertions.assertThat(secondWorker.label()).isEqualTo("Open subagent #2");
        Assertions.assertThat(secondWorker.steps().size()).isEqualTo(3); // Down, Down, Enter
    }

    @Test
    public void advR2BlockerRegressions_copilotEnter_inlineEnterCtrlX_staleModalAndSingleSpaceSpans() {
        // BLOCKER 1: COPILOT focused tray row must NOT emit '\r' under NON_EMPTY_PROMPT or BUSY_TURN
        List<String> copilotTray = List.of("  ▸ Agent(worker) · 12s");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                copilotTray,
                                1,
                                8,
                                AgentKind.COPILOT,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                copilotTray,
                                1,
                                8,
                                AgentKind.COPILOT,
                                PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                copilotTray,
                                1,
                                8,
                                AgentKind.COPILOT,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("\r");

        // BLOCKER 2: inline "enter to confirm" & non-arrow "ctrl+x e" gated on safe prompt state
        List<String> enterTip = List.of("Tip: press enter to confirm", "> draft");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                enterTip,
                                1,
                                15,
                                AgentKind.CLAUDE,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                enterTip,
                                1,
                                15,
                                AgentKind.CLAUDE,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("\r");

        List<String> ctrlXEdit = List.of("Use ctrl+x e to edit", "> draft");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                ctrlXEdit,
                                1,
                                8,
                                AgentKind.AGY,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty()).isTrue();
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                ctrlXEdit,
                                1,
                                8,
                                AgentKind.AGY,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .size()).isEqualTo(2);

        // BLOCKER 3: stale modal cues above draft, plain shell, or active spinner
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Proceed? [y/n]", "❯ git commit -m wip"), -1, -1, false)).isEqualTo(PromptSafetyState.NON_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("enter to submit", "user@host:~$ "), -1, -1, false)).isEqualTo(PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Allow once / Deny", "⠋ Thinking..."), -1, -1, false)).isEqualTo(PromptSafetyState.BUSY_TURN);
        Assertions.assertThat(TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Do you want to proceed?", "❯ 1. Yes", "  2. No"), -1, -1, false)).isEqualTo(PromptSafetyState.MODAL_OR_PICKER);

        // MINOR: single-space separated parenthesized hints split into distinct zones
        List<String> singleSpaceHints = List.of("(ctrl+o) (ctrl+t)");
        Assertions.assertThat(TuiClickableItemResolver.resolveDoubleTap(
                                singleSpaceHints,
                                1,
                                12,
                                AgentKind.CLAUDE,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .steps()
                        .get(0)
                        .wireBytes()).isEqualTo("\u0014");

        // MINOR: echoed "/btw foo" transcript does NOT emit spurious Esc pre-dismiss
        List<String> echoedBtw =
                List.of("> /btw check logs", "> ", "  • Agent(self: Worker) · 5s");
        TuiShortcutPlan noEsc =
                TuiClickableItemResolver.resolveDoubleTap(
                        echoedBtw,
                        3,
                        8,
                        AgentKind.AGY,
                        PromptSafetyState.IDLE_EMPTY_PROMPT,
                        false,
                        0,
                        0,
                        false);
        Assertions.assertThat(noEsc.steps().get(0).wireBytes()).isEqualTo("\033[B");
    }

    @Test
    public void wsEnvelopeAndSessionSummaryAgentKindRemainBackwardCompatible() {
        String legacyJson = "{\"type\":\"SESSION_LIST\",\"sessions\":[{\"id\":\"s1\",\"title\":\"sh\",\"alive\":true}]}";
        WsEnvelope legacy = WsEnvelopeCodec.decode(legacyJson);
        Assertions.assertThat(legacy.agentKind()).isNull();
        Assertions.assertThat(legacy.sessions().get(0).agentKind()).isEqualTo("");
        Assertions.assertThat(WsEnvelopeCodec.encode(legacy).contains("\"agentKind\"")).isFalse();

        SessionSummary agySummary =
                new SessionSummary(
                        "s2", "agy", "/tmp", 80, 24, "PTY", true, 0, "", 100L,
                        SessionSummary.STATE_WORKING, "agy", 0L, 0L, false, 0, 0, List.of(), null, "agy");
        WsEnvelope env =
                WsEnvelope.sessionActivityState(
                        "s2", SessionSummary.STATE_WORKING, "agy", 100L, 0, 0, List.of(), null, "agy")
                        .toBuilder()
                        .sessions(List.of(agySummary))
                        .build();
        WsEnvelope decoded = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(env));
        Assertions.assertThat(decoded.agentKind()).isEqualTo("agy");
        Assertions.assertThat(decoded.sessions().get(0).agentKind()).isEqualTo("agy");
    }
}
