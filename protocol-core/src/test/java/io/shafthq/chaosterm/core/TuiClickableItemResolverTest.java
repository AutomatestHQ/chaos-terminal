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

        // Stage 3 SGR & X10 + out-of-bounds X10 safety
        List<String> plain = List.of("click target widget");
        TuiShortcutPlan sgr =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, true);
        Assert.assertEquals(sgr.steps().get(0).wireBytes(), "\033[<0;7;1M");
        Assert.assertEquals(sgr.steps().get(1).wireBytes(), "\033[<0;7;1m");
        Assert.assertEquals(sgr.steps().get(1).gapAfterPrevMs(), 25L);

        TuiShortcutPlan x10 =
                TuiClickableItemResolver.resolveDoubleTap(
                        plain, 1, 7, AgentKind.NONE, PromptSafetyState.BUSY_TURN, false, 0, 1000, false);
        Assert.assertEquals(x10.steps().get(0).wireBytes(), "\033[M '\041");
        Assert.assertEquals(x10.steps().get(1).wireBytes(), "\033[M#'\041");
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseLeftClick(224, 1, false).length, 0);
        Assert.assertEquals(TerminalKeyEncoder.encodeMouseLeftClick(1, 224, false).length, 0);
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
