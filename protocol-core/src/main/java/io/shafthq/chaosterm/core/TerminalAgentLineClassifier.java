package io.shafthq.chaosterm.core;

import static io.shafthq.chaosterm.core.TerminalAgentPatterns.*;
import static io.shafthq.chaosterm.core.TerminalAgentTextSanitizer.normalizePromptFingerprint;
import static io.shafthq.chaosterm.core.TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure package-private viewport line, prompt, subagent tray, and agent-kind classification helpers
 * extracted from {@link TerminalAgentStateDetector} with zero behavior change.
 */
final class TerminalAgentLineClassifier {

    private TerminalAgentLineClassifier() {
    }

    static int extractHiddenMoreCount(String line) {
        if (line == null || line.isEmpty()) {
            return -1;
        }
        Matcher m = HIDDEN_SUBAGENTS_MORE_PATTERN.matcher(line);
        if (!m.find()) {
            return -1;
        }
        String digits = m.group(1) != null ? m.group(1) : m.group(2);
        if (digits == null) {
            return -1;
        }
        try {
            int parsed = Integer.parseInt(digits);
            return parsed > 0 ? parsed : -1;
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    static List<String> collectNonEmptyLines(List<String> lines) {
        List<String> out = new ArrayList<>(lines.size());
        for (String ln : lines) {
            if (ln != null && !ln.trim().isEmpty()) {
                out.add(ln);
            }
        }
        return out;
    }

    static boolean isActiveSubagentOrTaskTrayLine(String rawLine, boolean isBelowIdlePrompt) {
        if (rawLine == null || rawLine.isEmpty()) {
            return false;
        }
        if (HIDDEN_SUBAGENTS_MORE_PATTERN.matcher(rawLine).find()) {
            return true;
        }
        if (COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(rawLine).find()) {
            return false;
        }
        String unquoted = stripInlineCodeAndDoubleQuotes(rawLine);
        String trimmed = unquoted.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        if (ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquoted).find()) {
            return true;
        }
        boolean hasSubagentOrTaskCallout = SUBAGENT_OR_TASK_CALLOUT_TOKEN_PATTERN.matcher(rawLine).find();
        boolean hasLiveElapsedTimer = LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rawLine).find();
        if (hasSubagentOrTaskCallout) {
            if (isBelowIdlePrompt || hasLiveElapsedTimer) {
                return true;
            }
            String low = trimmed.toLowerCase(Locale.ROOT);
            if (low.contains("...")
                    || low.contains("…")
                    || low.contains("running")
                    || low.contains("working")
                    || low.contains("thinking")
                    || low.contains("executing")
                    || low.contains("in progress")) {
                return true;
            }
        }
        if (isBelowIdlePrompt && !TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()) {
            if (hasLiveElapsedTimer && TRAY_STATUS_LED_PREFIX_PATTERN.matcher(rawLine).find()) {
                return true;
            }
            if (TRAY_STATUS_LED_PREFIX_PATTERN.matcher(rawLine).find()
                    && (WORKING_VERB_PATTERN.matcher(unquoted).find()
                            || AGENT_ACTIVE_TURN_STATUS_PATTERN.matcher(unquoted).find())) {
                return true;
            }
        }
        return false;
    }

    static int findBottomIdlePromptIndex(List<String> nonEmptyLines) {
        if (nonEmptyLines == null || nonEmptyLines.isEmpty()) {
            return -1;
        }
        int n = nonEmptyLines.size();
        int minIdx = Math.max(0, n - 20);
        for (int i = n - 1; i >= minIdx; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            if (BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(trimmed).matches()) {
                return i;
            }
            if (TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    || BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    || ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()
                    || INTERACTIVE_NAV_HINT_LINE.matcher(trimmed).find()
                    || TUI_SUB_ITEM_TREE_LINE.matcher(line).find()
                    || isActiveSubagentOrTaskTrayLine(line, true)) {
                continue;
            }
            return -1;
        }
        return -1;
    }

    static String computeSubstantiveViewportFingerprint(List<String> nonEmptyLines) {
        if (nonEmptyLines == null || nonEmptyLines.isEmpty()) {
            return "";
        }
        int bottomPromptIdx = findBottomIdlePromptIndex(nonEmptyLines);
        StringBuilder sb = new StringBuilder(256);
        for (int i = 0; i < nonEmptyLines.size(); i++) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            boolean belowPrompt = bottomPromptIdx >= 0 && i > bottomPromptIdx;
            if (trimmed.isEmpty()
                    || BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || isPassiveTuiFooterOrChromeLine(line)
                    || isActiveSubagentOrTaskTrayLine(line, belowPrompt)) {
                continue;
            }
            sb.append(normalizePromptFingerprint(trimmed)).append('\n');
        }
        return sb.toString();
    }

    static boolean hasPositiveIdleAgentPrompt(List<String> nonEmptyLines) {
        if (nonEmptyLines == null || nonEmptyLines.isEmpty()) {
            return false;
        }
        int start = Math.max(0, nonEmptyLines.size() - 6);
        for (int i = nonEmptyLines.size() - 1; i >= start; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            if (BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(trimmed).matches()
                    || IDLE_SHORTCUTS_FOOTER_PATTERN.matcher(trimmed).find()) {
                return true;
            }
        }
        return false;
    }

    static String stripSelfPrefix(String rawName) {
        if (rawName == null) {
            return "";
        }
        String trimmed = rawName.trim();
        String withoutSelf = SELF_PREFIX_STRIP_PATTERN.matcher(trimmed).replaceFirst("").trim();
        Matcher rm = ROLE_SLUG_PREFIX_EXTRACT_PATTERN.matcher(withoutSelf);
        if (rm.matches()) {
            String roleSlug = rm.group(1).trim();
            String display = rm.group(2).trim();
            if (!display.isEmpty()) {
                String normSlug = roleSlug.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "");
                String normDisp = display.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "");
                if (normDisp.startsWith(normSlug) || normDisp.contains(normSlug)) {
                    return display;
                }
                return display + " (" + roleSlug + ")";
            }
        }
        return withoutSelf;
    }

    static String peekWrappedSubagentContinuation(
            List<String> nonEmptyLines, int nextIdx, boolean belowPrompt) {
        if (nextIdx < 0 || nextIdx >= nonEmptyLines.size()) {
            return "";
        }
        String nextLine = nonEmptyLines.get(nextIdx);
        if (!isWrappedSubagentContinuationLine(nextLine)) {
            return "";
        }
        if (LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(" · " + nextLine.trim()).find()
                || LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(nextLine).find()
                || belowPrompt) {
            return nextLine.trim();
        }
        return "";
    }

    static boolean isWrappedSubagentContinuationLine(String line) {
        if (line == null) {
            return false;
        }
        String trimmed = line.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        if (SUBAGENT_HEADER_LINE_PATTERN.matcher(line).matches()
                || HIDDEN_SUBAGENTS_MORE_PATTERN.matcher(line).find()
                || BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                || TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                || ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()
                || SOFT_CANCEL_HINT_PATTERN.matcher(trimmed).find()
                || HARD_INTERRUPT_HINT_PATTERN.matcher(trimmed).find()
                || FOOTER_SUBAGENT_COUNT_EXTRACT.matcher(trimmed).find()) {
            return false;
        }
        return true;
    }

    static SubagentInfo parseActiveTraySubagent(String cleanName, String rawRest) {
        String rest = rawRest == null ? "" : rawRest;
        boolean hadLeadingDot = LEADING_DOT_SEP_PATTERN.matcher(rest).find();
        String elapsed = "";
        String body = rest.trim();

        Matcher tm = TRAILING_ELAPSED_TIMER_EXTRACT.matcher(body);
        if (tm.matches()) {
            body = tm.group(1).trim();
            elapsed = tm.group(2).replaceAll("\\s+", "");
        }
        body = LEADING_DOT_SEP_PATTERN.matcher(body).replaceFirst("").trim();
        while (body.endsWith("·") || body.endsWith("|") || body.endsWith("•")) {
            body = body.substring(0, body.length() - 1).trim();
        }

        String model = "";
        String status = "";
        if (!body.isEmpty()) {
            int dotSepIdx = findSeparatorIndex(body);
            if (dotSepIdx >= 0 && hadLeadingDot) {
                model = body.substring(0, dotSepIdx).trim();
                status = LEADING_DOT_SEP_PATTERN.matcher(body.substring(dotSepIdx)).replaceFirst("").trim();
            } else if (hadLeadingDot) {
                String[] twoSpaceParts = body.split("\\s{2,}", 2);
                if (twoSpaceParts.length == 2) {
                    model = twoSpaceParts[0].trim();
                    status = twoSpaceParts[1].trim();
                } else if (KNOWN_MODEL_NAME_PREFIX.matcher(body).find()
                        && !body.endsWith("...")
                        && !body.endsWith("…")) {
                    model = body;
                } else {
                    status = body;
                }
            } else {
                status = body;
            }
        }
        return new SubagentInfo(cleanName, model, status, elapsed, true);
    }

    static int findSeparatorIndex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '·' || c == '|') {
                return i;
            }
        }
        return -1;
    }

    static AgentKind inferAgentKindFromViewport(
            List<String> nonEmptyLines, String latestTitle) {
        if (latestTitle != null && !latestTitle.isEmpty()) {
            if (AGY_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.AGY;
            if (CLAUDE_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CLAUDE;
            if (CODEX_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CODEX;
            if (GROK_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.GROK;
            if (COPILOT_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.COPILOT;
            if (OPENCODE_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.OPENCODE;
            if (CRUSH_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CRUSH;
            if (CURSOR_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CURSOR;
            if (GROK_BOT_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.GROK_BOT;
            if (OPENBOT_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.OPENBOT;
            if (CLI_AGENT_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CLI_AGENT;
        }
        if (nonEmptyLines != null && !nonEmptyLines.isEmpty()) {
            int start = Math.max(0, nonEmptyLines.size() - 12);
            for (int i = nonEmptyLines.size() - 1; i >= start; i--) {
                String line = nonEmptyLines.get(i);
                if (line == null || line.isEmpty()) continue;
                if (AGY_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.AGY;
                if (CLAUDE_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CLAUDE;
                if (GROK_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.GROK;
                if (COPILOT_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.COPILOT;
                if (OPENCODE_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.OPENCODE;
                if (CRUSH_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CRUSH;
                if (CURSOR_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CURSOR;
                if (CLI_AGENT_MODE_BADGE_PATTERN.matcher(line).find()) return AgentKind.CLI_AGENT;
                if (GROK_BOT_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.GROK_BOT;
                if (OPENBOT_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.OPENBOT;
                if (CODEX_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CODEX;
                if (CLI_AGENT_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CLI_AGENT;
            }
            for (int i = nonEmptyLines.size() - 1; i >= Math.max(0, nonEmptyLines.size() - 10); i--) {
                String line = nonEmptyLines.get(i);
                if (line != null && !line.isEmpty() && REMOTE_AGENT_CHROME_PATTERN.matcher(line).find()) {
                    return AgentKind.OTHER_AGENT;
                }
            }
        }
        if (latestTitle != null && !latestTitle.isEmpty()
                && REMOTE_AGENT_CHROME_PATTERN.matcher(latestTitle).find()) {
            return AgentKind.OTHER_AGENT;
        }
        return AgentKind.NONE;
    }

    static boolean isSubagentHeaderLine(String line) {
        return line != null && SUBAGENT_HEADER_LINE_PATTERN.matcher(line).matches();
    }

    static boolean isCompletedToolHintLine(String line) {
        return line != null && COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(line).find();
    }

    static boolean isIdlePromptLineForTray(String line) {
        if (line == null) {
            return false;
        }
        String trimmed = line.trim();
        return BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                || IDLE_AGENT_PLACEHOLDER_LINE.matcher(trimmed).matches();
    }

    static boolean isRawIdleShellPromptLine(String line) {
        if (line == null) return false;
        String t = line.trim();
        if (t.isEmpty()) return false;
        return t.endsWith("$") || t.endsWith("#") || t.endsWith("%")
                || Pattern.matches("^\\S+@\\S+.*[$#%❯›]\\s*$", t);
    }

    static boolean isPassiveTuiFooterOrChromeLine(String line) {
        String trimmed = line == null ? "" : line.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                || ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()
                || INTERACTIVE_NAV_HINT_LINE.matcher(trimmed).find()) {
            return true;
        }
        return TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                && !NI1_APPROVAL_QUESTION.matcher(trimmed).find()
                && !NI1_KEY_CHORD.matcher(trimmed).find();
    }
}
