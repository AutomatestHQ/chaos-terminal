package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link TerminalAgentLineClassifier}.
 */
public final class TerminalAgentLineClassifierTest {

    @Test
    public void hiddenCountAndNonEmptyCollectionHandleEdgeCases() {
        Assertions.assertThat(TerminalAgentLineClassifier.extractHiddenMoreCount("↓ 3 more subagents")).isEqualTo(3);
        Assertions.assertThat(TerminalAgentLineClassifier.extractHiddenMoreCount("... and 3 more")).isEqualTo(-1);
        Assertions.assertThat(TerminalAgentLineClassifier.extractHiddenMoreCount("")).isEqualTo(-1);
        Assertions.assertThat(TerminalAgentLineClassifier.extractHiddenMoreCount(null)).isEqualTo(-1);
        Assertions.assertThat(TerminalAgentLineClassifier.collectNonEmptyLines(Arrays.asList("a", "   ", null, "b"))).isEqualTo(Arrays.asList("a", "b"));
    }

    @Test
    public void stripSelfPrefixAndParseActiveTraySubagentExtractFields() {
        Assertions.assertThat(TerminalAgentLineClassifier.stripSelfPrefix(null)).isEqualTo("");
        Assertions.assertThat(TerminalAgentLineClassifier.stripSelfPrefix("self: reviewer")).isEqualTo("reviewer");
        Assertions.assertThat(TerminalAgentLineClassifier.stripSelfPrefix("self: impl: Builder")).isEqualTo("Builder (impl)");

        SubagentInfo info = TerminalAgentLineClassifier.parseActiveTraySubagent(
                "Builder", " · Claude 3.7 Sonnet · Running tests · 12s");
        Assertions.assertThat(info.name()).isEqualTo("Builder");
        Assertions.assertThat(info.model()).isEqualTo("Claude 3.7 Sonnet");
        Assertions.assertThat(info.status()).isEqualTo("Running tests");
        Assertions.assertThat(info.elapsed()).isEqualTo("12s");
        Assertions.assertThat(info.active()).isTrue();

        Assertions.assertThat(TerminalAgentLineClassifier.findSeparatorIndex("a · b")).isEqualTo(2);
        Assertions.assertThat(TerminalAgentLineClassifier.findSeparatorIndex("a | b")).isEqualTo(2);
        Assertions.assertThat(TerminalAgentLineClassifier.findSeparatorIndex("plain")).isEqualTo(-1);
    }

    @Test
    public void idlePromptAndTrayContinuationClassificationWork() {
        List<String> lines = Arrays.asList(
                "Done summary.",
                "❯",
                "• Agent(self: Reviewer) · running",
                "↓ 2 more");
        int promptIdx = TerminalAgentLineClassifier.findBottomIdlePromptIndex(lines);
        Assertions.assertThat(promptIdx).isEqualTo(1);
        Assertions.assertThat(TerminalAgentLineClassifier.hasPositiveIdleAgentPrompt(lines)).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isActiveSubagentOrTaskTrayLine(lines.get(2), true)).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isWrappedSubagentContinuationLine("checking diffs · 4s")).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isWrappedSubagentContinuationLine("❯")).isFalse();
        List<String> wrappedLines = Arrays.asList(
                "• Agent(self: Reviewer) · running",
                "checking diffs · 4s");
        Assertions.assertThat(TerminalAgentLineClassifier.peekWrappedSubagentContinuation(wrappedLines, 1, true)).isEqualTo("checking diffs · 4s");

        String fp = TerminalAgentLineClassifier.computeSubstantiveViewportFingerprint(lines);
        Assertions.assertThat(fp.contains("done summary.")).isTrue();
        Assertions.assertThat(fp.contains("2 more")).isFalse();

        Assertions.assertThat(TerminalAgentLineClassifier.isIdlePromptLineForTray("❯")).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isRawIdleShellPromptLine("user@host:~$")).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isRawIdleShellPromptLine("plain prose")).isFalse();
        Assertions.assertThat(TerminalAgentLineClassifier.isPassiveTuiFooterOrChromeLine("────────")).isTrue();
        Assertions.assertThat(TerminalAgentLineClassifier.isCompletedToolHintLine("Read(file) (ctrl+o to expand)")).isTrue();
    }

    @Test
    public void inferAgentKindDetectsTitleAndViewportChrome() {
        Assertions.assertThat(TerminalAgentLineClassifier.inferAgentKindFromViewport(Collections.emptyList(), "claude-code")).isEqualTo(AgentKind.CLAUDE);
        Assertions.assertThat(TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("GitHub Copilot CLI ready"), "")).isEqualTo(AgentKind.COPILOT);
        Assertions.assertThat(TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("OpenAI Codex · 90% context left"), "")).isEqualTo(AgentKind.CODEX);
        Assertions.assertThat(TerminalAgentLineClassifier.inferAgentKindFromViewport(
                        Collections.singletonList("plain bash output"), "bash")).isEqualTo(AgentKind.NONE);
    }
}
