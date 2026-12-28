package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link TerminalAgentLineClassifier}.
 */
public final class TerminalAgentLineClassifierTest {

    @Test
    public void hiddenCountAndNonEmptyCollectionHandleEdgeCases() {
        Assert.assertEquals(TerminalAgentLineClassifier.extractHiddenMoreCount("↓ 3 more subagents"), 3);
        Assert.assertEquals(TerminalAgentLineClassifier.extractHiddenMoreCount("... and 3 more"), -1);
        Assert.assertEquals(TerminalAgentLineClassifier.extractHiddenMoreCount(""), -1);
        Assert.assertEquals(TerminalAgentLineClassifier.extractHiddenMoreCount(null), -1);
        Assert.assertEquals(
                TerminalAgentLineClassifier.collectNonEmptyLines(Arrays.asList("a", "   ", null, "b")),
                Arrays.asList("a", "b"));
    }

    @Test
    public void stripSelfPrefixAndParseActiveTraySubagentExtractFields() {
        Assert.assertEquals(TerminalAgentLineClassifier.stripSelfPrefix(null), "");
        Assert.assertEquals(
                TerminalAgentLineClassifier.stripSelfPrefix("self: reviewer"),
                "reviewer");
        Assert.assertEquals(
                TerminalAgentLineClassifier.stripSelfPrefix("self: impl: Builder"),
                "Builder (impl)");

        SubagentInfo info = TerminalAgentLineClassifier.parseActiveTraySubagent(
                "Builder", " · Claude 3.7 Sonnet · Running tests · 12s");
        Assert.assertEquals(info.name(), "Builder");
        Assert.assertEquals(info.model(), "Claude 3.7 Sonnet");
        Assert.assertEquals(info.status(), "Running tests");
        Assert.assertEquals(info.elapsed(), "12s");
        Assert.assertTrue(info.active());

        Assert.assertEquals(TerminalAgentLineClassifier.findSeparatorIndex("a · b"), 2);
        Assert.assertEquals(TerminalAgentLineClassifier.findSeparatorIndex("a | b"), 2);
        Assert.assertEquals(TerminalAgentLineClassifier.findSeparatorIndex("plain"), -1);
    }

    @Test
    public void idlePromptAndTrayContinuationClassificationWork() {
        List<String> lines = Arrays.asList(
                "Done summary.",
                "❯",
                "• Agent(self: Reviewer) · running",
                "↓ 2 more");
        int promptIdx = TerminalAgentLineClassifier.findBottomIdlePromptIndex(lines);
        Assert.assertEquals(promptIdx, 1);
        Assert.assertTrue(TerminalAgentLineClassifier.hasPositiveIdleAgentPrompt(lines));
        Assert.assertTrue(TerminalAgentLineClassifier.isActiveSubagentOrTaskTrayLine(lines.get(2), true));
        Assert.assertTrue(TerminalAgentLineClassifier.isWrappedSubagentContinuationLine("checking diffs · 4s"));
        Assert.assertFalse(TerminalAgentLineClassifier.isWrappedSubagentContinuationLine("❯"));
        List<String> wrappedLines = Arrays.asList(
                "• Agent(self: Reviewer) · running",
                "checking diffs · 4s");
        Assert.assertEquals(
                TerminalAgentLineClassifier.peekWrappedSubagentContinuation(wrappedLines, 1, true),
                "checking diffs · 4s");

        String fp = TerminalAgentLineClassifier.computeSubstantiveViewportFingerprint(lines);
        Assert.assertTrue(fp.contains("done summary."));
        Assert.assertFalse(fp.contains("2 more"));

        Assert.assertTrue(TerminalAgentLineClassifier.isIdlePromptLineForTray("❯"));
        Assert.assertTrue(TerminalAgentLineClassifier.isRawIdleShellPromptLine("user@host:~$"));
        Assert.assertFalse(TerminalAgentLineClassifier.isRawIdleShellPromptLine("plain prose"));
        Assert.assertTrue(TerminalAgentLineClassifier.isPassiveTuiFooterOrChromeLine("────────"));
        Assert.assertTrue(TerminalAgentLineClassifier.isCompletedToolHintLine("Read(file) (ctrl+o to expand)"));
    }

    @Test
    public void inferAgentKindDetectsTitleAndViewportChrome() {
        Assert.assertEquals(
                TerminalAgentLineClassifier.inferAgentKindFromViewport(Collections.emptyList(), "claude-code"),
                AgentKind.CLAUDE);
        Assert.assertEquals(
                TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("GitHub Copilot CLI ready"), ""),
                AgentKind.COPILOT);
        Assert.assertEquals(
                TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("OpenAI Codex · 90% context left"), ""),
                AgentKind.CODEX);
        Assert.assertEquals(
                TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("plain bash output"), "bash"),
                AgentKind.NONE);
    }
}
