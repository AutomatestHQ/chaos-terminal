package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.PromptSafetyState;
import io.shafthq.chaosterm.core.TuiClickableItemResolver.TuiShortcutPlan;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class TuiClickableItemResolverTest {

    @Test
    public void hiddenMorePatternAndViewportInferenceCoverAllEightProviders() {
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("  ↑ 10 more"), 10);
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("  ↓ 4 more"), 4);
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("  +7 more tasks"), 7);
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("  .. 3 more items"), 3);
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("12 more..."), 12);
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("plain prose 10 more words"), -1);

        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("auto · Orchestrator · Gemini Neon"), ""),
                AgentKind.AGY);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Claude Code v2.1"), ""),
                AgentKind.CLAUDE);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Gemini CLI — GEMINI.md loaded"), ""),
                AgentKind.GEMINI);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("82% context left"), ""),
                AgentKind.CODEX);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Grok CLI ready"), ""),
                AgentKind.GROK);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("GitHub Copilot CLI"), ""),
                AgentKind.COPILOT);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("OpenCode  Build · Plan"), ""),
                AgentKind.OPENCODE);
        Assert.assertEquals(
                TerminalAgentStateDetector.inferAgentKindFromViewport(
                        List.of("Cursor Agent"), ""),
                AgentKind.CURSOR);
        Assert.assertEquals(AgentKind.fromWireName("antigravity"), AgentKind.AGY);
        Assert.assertEquals(AgentKind.fromWireName("grok-build"), AgentKind.GROK);
        Assert.assertEquals(AgentKind.fromWireName("opencode-ai"), AgentKind.OPENCODE);
        Assert.assertEquals(AgentKind.fromWireName("@github/copilot"), AgentKind.COPILOT);
        Assert.assertEquals(AgentKind.fromWireName("cursor-agent"), AgentKind.CURSOR);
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
                "auto · Orchestrator · Gemini Neon");

        // AGY raw C0 override even when kittyFlags == 3
        TuiShortcutPlan expand =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 1, 20, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 3, 0, false);
        Assert.assertEquals(expand.steps().size(), 1);
        Assert.assertEquals(expand.steps().get(0).wireBytes(), "\u000F");

        // /btw pre-dismiss + 40ms gap + 2x Down (35ms gap) + Enter (35ms gap)
        TuiShortcutPlan trayRow =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 5, 10, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, true, 3, 0, false);
        Assert.assertEquals(trayRow.steps().size(), 4);
        Assert.assertEquals(trayRow.steps().get(0).wireBytes(), "\033");
        Assert.assertEquals(trayRow.steps().get(1).wireBytes(), "\033OB");
        Assert.assertEquals(trayRow.steps().get(1).gapAfterPrevMs(), 40L);
        Assert.assertEquals(trayRow.steps().get(2).wireBytes(), "\033OB");
        Assert.assertEquals(trayRow.steps().get(2).gapAfterPrevMs(), 35L);
        Assert.assertEquals(trayRow.steps().get(3).wireBytes(), "\r");
        Assert.assertEquals(trayRow.steps().get(3).gapAfterPrevMs(), 35L);

        // Iron Safety Invariant: /agents\r only when IDLE_EMPTY_PROMPT
        TuiShortcutPlan moreIdle =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 3, 0, false);
        Assert.assertEquals(moreIdle.steps().get(0).wireBytes(), "/agents\r");

        TuiShortcutPlan moreDraft =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.NON_EMPTY_PROMPT, true, 3, 0, false);
        Assert.assertEquals(moreDraft.steps().get(0).wireBytes(), "\033OB");

        TuiShortcutPlan moreBusy =
                TuiClickableItemResolver.resolveDoubleTap(
                        lines, 6, 4, AgentKind.AGY, PromptSafetyState.BUSY_TURN, false, 3, 0, false);
        Assert.assertEquals(moreBusy.steps().get(0).wireBytes(), "\033[B");

        // Help '?' strictly gated on IDLE_EMPTY_PROMPT
        List<String> helpLines = List.of("? for shortcuts", "> draft in progress");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.AGY, PromptSafetyState.NON_EMPTY_PROMPT, false, 0, 0, false)
                        .isEmpty());
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "?");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u0018");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                helpLines, 1, 3, AgentKind.OPENCODE, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u0010");
    }

    @Test
    public void coversSiblingProvidersMatrixLeaderTimingAndHorizontalButtons() {
        // Tray overflow across all 7 sibling providers
        List<String> overflow = List.of("  ↑ 5 more");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 1000, true)
                        .steps().get(0).wireBytes(),
                "\033[<0;3;1M");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "/tasks\r");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.GEMINI, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u000C");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.CODEX, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u0014");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u0007");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                overflow, 1, 3, AgentKind.COPILOT, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "/tasks\r");
        TuiShortcutPlan ocOverflow =
                TuiClickableItemResolver.resolveDoubleTap(
                        overflow, 1, 3, AgentKind.OPENCODE, PromptSafetyState.BUSY_TURN, false, 0, 0, false);
        Assert.assertEquals(ocOverflow.steps().get(0).wireBytes(), "\u0018");
        Assert.assertEquals(ocOverflow.steps().get(1).wireBytes(), "l");
        Assert.assertEquals(ocOverflow.steps().get(1).gapAfterPrevMs(), 60L);
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("Grok CLI", "  ↑ 5 more"), 2, 3, AgentKind.CURSOR, PromptSafetyState.BUSY_TURN, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\u0007");

        // OPENCODE horizontal buttons with DECCKM
        List<String> buttons = List.of("[ Allow ]   Deny");
        TuiShortcutPlan ocDeny =
                TuiClickableItemResolver.resolveDoubleTap(
                        buttons, 1, 14, AgentKind.OPENCODE, PromptSafetyState.MODAL_OR_PICKER, true, 0, 0, false);
        Assert.assertEquals(ocDeny.steps().get(0).wireBytes(), "\033OC");
        Assert.assertEquals(ocDeny.steps().get(1).wireBytes(), "\r");

        // GEMINI direct digit radio
        List<String> radio = List.of("1. Allow once", "2. Deny");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                radio, 2, 4, AgentKind.GEMINI, PromptSafetyState.MODAL_OR_PICKER, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "2");

        // Status badge mode cycle
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("Build · Plan"), 1, 3, AgentKind.OPENCODE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\t");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("plan mode"), 1, 3, AgentKind.CODEX, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\033[1;2B");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("auto · Orchestrator · Gemini Neon"), 1, 3, AgentKind.AGY, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "\033[Z");
    }

    @Test
    public void stage1ColumnDisambiguationAndStage3MouseFallback() {
        List<String> multiZone = List.of("esc to cancel        (ctrl+o to expand)");
        TuiShortcutPlan left =
                TuiClickableItemResolver.resolveDoubleTap(
                        multiZone, 1, 5, AgentKind.GROK, PromptSafetyState.BUSY_TURN, false, 0, 0, false);
        Assert.assertEquals(left.steps().get(0).wireBytes(), "\u0003");
        Assert.assertTrue(left.steps().get(0).isInterrupt());

        TuiShortcutPlan right =
                TuiClickableItemResolver.resolveDoubleTap(
                        multiZone, 1, 28, AgentKind.CLAUDE, PromptSafetyState.IDLE_EMPTY_PROMPT, false, 0, 0, false);
        Assert.assertEquals(right.steps().get(0).wireBytes(), "\u000F");

        // Inline [y/n] column pick
        List<String> yn = List.of("Proceed? [y/n]");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
                                yn, 1, 13, AgentKind.CLAUDE, PromptSafetyState.MODAL_OR_PICKER, false, 0, 0, false)
                        .steps().get(0).wireBytes(),
                "n");

        // Stage 3 SGR & X10 + UTF-8 byte-length bounds (cap <= 95 for X10)
        List<String> plain = List.of("click target widget");
        TuiShortcutPlan sgr =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, true);
        Assert.assertEquals(sgr.steps().get(0).wireBytes(), "\033[<0;7;1M");
        Assert.assertEquals(sgr.steps().get(1).wireBytes(), "\033[<0;7;1m");
        Assert.assertEquals(sgr.steps().get(1).gapAfterPrevMs(), 25L);

        String[] sgrHigh = TerminalKeyEncoder.encodeMouseLeftClick(120, 45, true);
        Assert.assertEquals(sgrHigh, new String[] {"\033[<0;120;45M", "\033[<0;120;45m"});

        TuiShortcutPlan x10 =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, false);
        Assert.assertEquals(x10.steps().get(0).wireBytes(), "\033[M '\041");
        Assert.assertEquals(x10.steps().get(1).wireBytes(), "\033[M#'\041");

        String[] x10Max = TerminalKeyEncoder.encodeMouseLeftClick(95, 95, false);
        Assert.assertEquals(x10Max.length, 2);
        Assert.assertEquals(
                x10Max[0].getBytes(java.nio.charset.StandardCharsets.UTF_8).length, 6);
        Assert.assertEquals(
                x10Max[1].getBytes(java.nio.charset.StandardCharsets.UTF_8).length, 6);
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseLeftClick(96, 1, false).length, 0);
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseLeftClick(100, 1, false).length, 0);
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseLeftClick(1, 96, false).length, 0);
    }

    @Test
    public void advR1PromptSafetyStagePrecedenceOpenCodeAndWideGlyphs() {
        // Boxed overflow glyph
        Assert.assertEquals(TerminalAgentStateDetector.extractHiddenMoreCount("│ ↑ 10 more"), 10);

        // detectPromptSafetyState hardening
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("❯ echo ok", "output line", "❯ "), -1, -1, false),
                PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("1. prose item", "2. second item", "❯ draft here"), -1, -1, false),
                PromptSafetyState.NON_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("> message queue timeout"), -1, -1, false),
                PromptSafetyState.NON_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("prose mentioning esc to cancel", "user@host:~$ "), -1, -1, false),
                PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("❯ only a echoed command"), -1, -1, false),
                PromptSafetyState.NON_EMPTY_PROMPT);

        // ctrl+c to exit prose ignored
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("press ctrl+c to exit"),
                                1,
                                8,
                                AgentKind.CLAUDE,
                                PromptSafetyState.IDLE_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());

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
        Assert.assertEquals(escIdle.steps().get(0).wireBytes(), "\033");
        Assert.assertFalse(escIdle.steps().get(0).isInterrupt());

        // Stage-2 tapped widget beats non-tapped Stage-1 hint on same line
        List<String> overflowWithHelp = List.of("  ↑ 10 more   (? for shortcuts)");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes(),
                "/agents\r");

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
        Assert.assertEquals(ocAllow.actionId(), "menu_opencode_button");
        Assert.assertEquals(ocAllow.steps().get(0).wireBytes(), "\r");

        // OPENCODE double-bracketed buttons & prose rejected
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("[ Allow ]   [ Deny ]"),
                                1,
                                4,
                                AgentKind.OPENCODE,
                                PromptSafetyState.MODAL_OR_PICKER,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                List.of("No changes needed; Allow fallback"),
                                1,
                                21,
                                AgentKind.OPENCODE,
                                PromptSafetyState.MODAL_OR_PICKER,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());

        // Interactive menu/digits blocked under NON_EMPTY_PROMPT & BUSY_TURN
        List<String> numbered = List.of("1. Allow once", "2. Deny");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                numbered,
                                1,
                                4,
                                AgentKind.GEMINI,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                numbered,
                                2,
                                4,
                                AgentKind.CLAUDE,
                                PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());

        // Wide glyph/emoji display-column tracking
        // "🚀" = 2 cells (cols 1-2), "  " = cols 3-4, "(ctrl+o to expand)" starts at col 5
        List<String> emojiLine = List.of("🚀  (ctrl+o to expand)   plain");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes(),
                "\u000F");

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
        Assert.assertEquals(secondWorker.label(), "Open subagent #2");
        Assert.assertEquals(secondWorker.steps().size(), 3); // Down, Down, Enter
    }

    @Test
    public void advR2BlockerRegressions_copilotEnter_inlineEnterCtrlX_staleModalAndSingleSpaceSpans() {
        // BLOCKER 1: COPILOT focused tray row must NOT emit '\r' under NON_EMPTY_PROMPT or BUSY_TURN
        List<String> copilotTray = List.of("  ▸ Agent(worker) · 12s");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                copilotTray,
                                1,
                                8,
                                AgentKind.COPILOT,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                copilotTray,
                                1,
                                8,
                                AgentKind.COPILOT,
                                PromptSafetyState.BUSY_TURN,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes(),
                "\r");

        // BLOCKER 2: inline "enter to confirm" & non-arrow "ctrl+x e" gated on safe prompt state
        List<String> enterTip = List.of("Tip: press enter to confirm", "> draft");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                enterTip,
                                1,
                                15,
                                AgentKind.CLAUDE,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes(),
                "\r");

        List<String> ctrlXEdit = List.of("Use ctrl+x e to edit", "> draft");
        Assert.assertTrue(
                TuiClickableItemResolver.resolveDoubleTap(
                                ctrlXEdit,
                                1,
                                8,
                                AgentKind.AGY,
                                PromptSafetyState.NON_EMPTY_PROMPT,
                                false,
                                0,
                                0,
                                false)
                        .isEmpty());
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .size(),
                2);

        // BLOCKER 3: stale modal cues above draft, plain shell, or active spinner
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Proceed? [y/n]", "❯ git commit -m wip"), -1, -1, false),
                PromptSafetyState.NON_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("enter to submit", "user@host:~$ "), -1, -1, false),
                PromptSafetyState.IDLE_EMPTY_PROMPT);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Allow once / Deny", "⠋ Thinking..."), -1, -1, false),
                PromptSafetyState.BUSY_TURN);
        Assert.assertEquals(
                TuiClickableItemResolver.detectPromptSafetyState(
                        List.of("Do you want to proceed?", "❯ 1. Yes", "  2. No"), -1, -1, false),
                PromptSafetyState.MODAL_OR_PICKER);

        // MINOR: single-space separated parenthesized hints split into distinct zones
        List<String> singleSpaceHints = List.of("(ctrl+o) (ctrl+t)");
        Assert.assertEquals(
                TuiClickableItemResolver.resolveDoubleTap(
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
                        .wireBytes(),
                "\u0014");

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
        Assert.assertEquals(noEsc.steps().get(0).wireBytes(), "\033[B");
    }

    @Test
    public void wsEnvelopeAndSessionSummaryAgentKindRemainBackwardCompatible() {
        String legacyJson = "{\"type\":\"SESSION_LIST\",\"sessions\":[{\"id\":\"s1\",\"title\":\"sh\",\"alive\":true}]}";
        WsEnvelope legacy = WsEnvelopeCodec.decode(legacyJson);
        Assert.assertNull(legacy.agentKind());
        Assert.assertEquals(legacy.sessions().get(0).agentKind(), "");
        Assert.assertFalse(WsEnvelopeCodec.encode(legacy).contains("\"agentKind\""));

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
        Assert.assertEquals(decoded.agentKind(), "agy");
        Assert.assertEquals(decoded.sessions().get(0).agentKind(), "agy");
    }
}
