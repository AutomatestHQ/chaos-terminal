package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-config terminal session & AI CLI agent ({@code agy}, {@code claude}, {@code gemini},
 * {@code codex}, {@code grok}, {@code copilot}, {@code opencode}, {@code cursor}) activity
 * state machine combining kernel {@code /proc} snapshots, a lightweight shadow {@link AnsiTerminalBuffer},
 * standalone {@code BEL} storm-debounced signals, and {@code OSC 9 / 99 / 777} notifications.
 */
public final class TerminalAgentStateDetector {

    public static final long SHELL_MIN_WORKING_DURATION_MS = 5_000L;
    public static final long AGENT_MIN_WORKING_DURATION_MS = 1_500L;
    public static final long NEEDS_INPUT_QUIESCENCE_MS = 600L;
    public static final long NEEDS_INPUT_BELL_FAST_QUIESCENCE_MS = 150L;
    public static final long TASK_FINISHED_QUIESCENCE_MS = 3_000L;
    public static final long TASK_FINISHED_FAST_QUIESCENCE_MS = 1_000L;
    public static final long AGENT_TURN_END_SETTLE_MS = 6_000L;
    public static final long AGENT_PERSISTENT_PROMPT_THINK_SETTLE_MS = 12_000L;
    public static final long POST_APPROVAL_REDRAW_GRACE_MS = 2_000L;
    public static final long USER_INPUT_ECHO_GUARD_MS = 250L;
    public static final long USER_INPUT_RESET_WINDOW_MS = 1_500L;
    public static final long BELL_COALESCE_WINDOW_MS = 2_000L;
    public static final int BELL_STORM_MAX_PER_SEC = 5;
    public static final int MAX_ALERT_PREVIEW_CHARS = 240;
    public static final int MAX_FULL_QUESTION_CHARS = 2_400;
    public static final int MAX_TRACKED_SUBAGENTS = 16;

    public static final String DISPATCH_RAW_KEYS = "RAW_KEYS";
    public static final String DISPATCH_LINE_SUBMIT = "LINE_SUBMIT";
    public static final String PROMPT_KIND_TUI_MENU = "TUI_MENU";
    public static final String PROMPT_KIND_CHOICE_LIST = "CHOICE_LIST";
    public static final String PROMPT_KIND_YES_NO = "YES_NO";
    public static final String PROMPT_KIND_FREE_TEXT = "FREE_TEXT";

    public static final long W2_SCREEN_CHROME_TTL_MS = 12_000L;
    public static final long RESIZE_REDRAW_GUARD_MS = 1_500L;
    public static final long BOOTSTRAP_SETTLE_GUARD_MS = 1_500L;
    public static final long TASK_FINISHED_COOLDOWN_MS = 8_000L;
    public static final long STREAMING_ONLY_MIN_WORKING_DURATION_MS = 3_500L;
    public static final long HOOK_SIGNAL_MAX_AGE_MS = 600_000L;
    public static final long HOOK_SIGNAL_FUTURE_SKEW_MS = 60_000L;
    public static final long HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS = 60_000L;
    private static final long OSC_PROGRESS_TTL_MS = 30_000L;
    private static final long SPINNER_ANIM_TTL_MS = 3_000L;
    private static final long STREAMING_OUTPUT_ACTIVE_WINDOW_MS = 3_000L;
    private static final long USER_TYPING_QUIESCENCE_MS = 400L;
    private static final long BELL_STORM_SUPPRESS_MS = 3_000L;
    private static final long BRACKETED_PASTE_ECHO_GUARD_MS = 1_200L;
    private static final long BRACKETED_PASTE_STALE_TIMEOUT_MS = 15_000L;

    public enum AgentKind {
        NONE(""),
        AGY("agy"),
        CLAUDE("claude"),
        GEMINI("gemini"),
        CODEX("codex"),
        GROK("grok"),
        COPILOT("copilot"),
        OPENCODE("opencode"),
        CURSOR("cursor"),
        OTHER_AGENT("other");

        private final String wireName;

        AgentKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static AgentKind fromWireName(String raw) {
            if (isBlankString(raw)) {
                return NONE;
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT);
            if (norm.startsWith("@github/copilot")) {
                return COPILOT;
            }
            if (norm.startsWith("@google/gemini-cli")) {
                return GEMINI;
            }
            if (norm.startsWith("@anthropic-ai/claude-code")) {
                return CLAUDE;
            }
            if (norm.startsWith("@openai/codex")) {
                return CODEX;
            }
            return switch (norm) {
                case "agy", "agy-cli", "antigravity", "antigravity-cli" -> AGY;
                case "claude", "claude-code" -> CLAUDE;
                case "gemini", "gemini-cli" -> GEMINI;
                case "codex", "codex-cli" -> CODEX;
                case "grok", "grok-cli", "grok-build" -> GROK;
                case "copilot", "gh-copilot", "github-copilot" -> COPILOT;
                case "opencode", "opencode-ai" -> OPENCODE;
                case "cursor", "cursor-agent" -> CURSOR;
                case "other", "other_agent" -> OTHER_AGENT;
                default -> NONE;
            };
        }
    }

    public enum ActivityState { IDLE, WORKING, NEEDS_INPUT, TASK_FINISHED }

    public enum AlertKind { NEEDS_INPUT, TASK_FINISHED, SESSION_EXITED }

    public record ProcSnapshot(
            long rootPid,
            long foregroundPgid,
            String foregroundCommand,
            AgentKind agentKind,
            String agentCommand,
            int activeToolChildCount,
            String activeToolCommand,
            boolean manualAltTuiActive,
            long sampledAtMillis) {
        public ProcSnapshot {
            foregroundCommand = foregroundCommand == null ? "" : foregroundCommand;
            agentKind = agentKind == null ? AgentKind.NONE : agentKind;
            agentCommand = agentCommand == null ? "" : agentCommand;
            activeToolCommand = activeToolCommand == null ? "" : activeToolCommand;
        }

        public static ProcSnapshot empty(long nowMillis) {
            return new ProcSnapshot(0L, 0L, "", AgentKind.NONE, "", 0, "", false, nowMillis);
        }
    }

    public record HookSignal(
            String state,
            int activeSubagents,
            String preview,
            long timestampMs,
            String agentKind) {
        public HookSignal {
            state = state == null ? "" : state.trim().toLowerCase(Locale.ROOT);
            activeSubagents = Math.max(0, activeSubagents);
            preview = preview == null ? "" : preview;
            agentKind = agentKind == null ? "" : AgentKind.fromWireName(agentKind).wireName();
        }

        public HookSignal(
                String state,
                int activeSubagents,
                String preview,
                long timestampMs) {
            this(state, activeSubagents, preview, timestampMs, "");
        }

        public static HookSignal none() {
            return new HookSignal("", 0, "", 0L, "");
        }

        public AgentKind resolvedAgentKind() {
            return AgentKind.fromWireName(agentKind);
        }

        public boolean isPresent() {
            return timestampMs > 0L && (!state.isEmpty() || activeSubagents > 0);
        }
    }

    public record AlertEmission(
            AlertKind alertKind,
            ActivityState state,
            String activeCommand,
            String message,
            long turnId,
            long timestampMs) {}

    public record SubagentInfo(
            String name,
            String model,
            String status,
            String elapsed,
            boolean active) {
        public SubagentInfo {
            name = name == null ? "" : name;
            model = model == null ? "" : model;
            status = status == null ? "" : status;
            elapsed = elapsed == null ? "" : elapsed;
        }
    }

    public record ClientSubagentSnapshot(
            int activeCount,
            int hiddenCount,
            List<SubagentInfo> subagents) {
        public ClientSubagentSnapshot {
            activeCount = Math.max(0, activeCount);
            hiddenCount = Math.max(0, hiddenCount);
            subagents =
                    subagents == null
                            ? Collections.emptyList()
                            : Collections.unmodifiableList(new ArrayList<>(subagents));
        }
    }

    public record PromptOption(
            int number,
            String label,
            String description,
            boolean focused,
            String dispatchMode,
            String wireValue) {
        public PromptOption {
            label = label == null ? "" : label;
            description = description == null ? "" : description;
            dispatchMode = dispatchMode == null ? "" : dispatchMode;
            wireValue = wireValue == null ? "" : wireValue;
        }
    }

    public record AgentQuestionPrompt(
            String fullQuestion,
            String promptKind,
            List<PromptOption> options) {
        public AgentQuestionPrompt {
            fullQuestion = fullQuestion == null ? "" : fullQuestion;
            promptKind = promptKind == null ? "" : promptKind;
            options = options == null ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(options));
        }
    }

    public record StepEvaluation(
            ActivityState previousState,
            ActivityState currentState,
            AgentKind effectiveAgentKind,
            String activeCommand,
            boolean stateChanged,
            AlertEmission alert,
            int activeSubagentCount,
            int hiddenSubagentCount,
            List<SubagentInfo> subagents,
            AgentQuestionPrompt questionPrompt) {
        public StepEvaluation {
            activeCommand = activeCommand == null ? "" : activeCommand;
            activeSubagentCount = Math.max(0, activeSubagentCount);
            hiddenSubagentCount = Math.max(0, hiddenSubagentCount);
            subagents = subagents == null ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(subagents));
        }

        public StepEvaluation(
                ActivityState previousState,
                ActivityState currentState,
                AgentKind effectiveAgentKind,
                String activeCommand,
                boolean stateChanged,
                AlertEmission alert) {
            this(previousState, currentState, effectiveAgentKind, activeCommand, stateChanged, alert,
                    0, 0, Collections.emptyList(), null);
        }
    }

    private static final Pattern WORKING_VERB_PATTERN = Pattern.compile(
            "(?i)(?:^|\\s|[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])"
                    + "(Thinking|Generating|Working|Analyzing|Searching|Reading|Writing|Editing|Updating|"
                    + "Running|Executing|Compiling|Building|Testing|Planning|Synthesizing|Reasoning|"
                    + "Pondering|Forging|Crunching|Cogitating|Brewing|Clauding|Compacting|"
                    + "Calling|Evaluating|Delegating|Waiting|Spawning|Dispatching|Polling|"
                    + "Streaming|Fetching|Installing|Downloading)"
                    + "(?:\\s*(?:\\.\\.\\.|…|\\([0-9]+[sm]))");

    private static final Pattern AGENT_ACTIVE_TURN_STATUS_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*)?"
                    + "(?:Running(?:\\s+(?:tool|command|bash|shell|tests?|task|sub-?agent|agent))?|"
                    + "Thinking|Working|Executing|Calling|Planning|Reading|Writing|"
                    + "Searching|Generating|Evaluating|Analyzing|Compiling|Building|Testing|"
                    + "Delegating|Waiting|Spawning|Dispatching|Polling|Streaming|Fetching)"
                    + "(?:\\s*(?:\\.\\.\\.|…|:|\\([0-9]+\\s*[sm]\\)|$))|"
                    + "\\bRunning\\s+(?:tool|command|sub-?agent)\\b)");

    private static final Pattern BRAILLE_SPINNER_PATTERN = Pattern.compile(
            "[\\u2801-\\u28FF]");

    private static final Pattern ACTIVE_CTRL_C_HINT_PATTERN = Pattern.compile(
            "(?i)\\bctrl\\s*[+\\-]\\s*c\\b(?!\\s+to\\s+(?:exit|quit)\\b)");

    private static final Pattern STATIC_PROSE_BULLET_LINE = Pattern.compile(
            "^\\s*[●•]\\s+\\S+");

    private static final Pattern BOXED_PROMPT_TOP_BORDER_LINE = Pattern.compile(
            "^\\s*[╭┌┏][─━═\\-]{2,}[╮┐┓]\\s*$");

    private static final Pattern SPINNER_GLYPH_TOKEN_PATTERN = Pattern.compile(
            "(?:^|\\s)([\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])\\s+\\S+");

    private static final Pattern SPINNER_COMPANION_PATTERN = Pattern.compile(
            "(?:\\.\\.\\.|…|\\([0-9]+\\s*[sm]\\))");

    private static final Pattern HARD_INTERRUPT_HINT_PATTERN = Pattern.compile(
            "(?i)(\\besc\\s+to\\s+(?:interrupt|stop|abort)\\b|\\bctrl[+\\-]c\\s+to\\s+(?:interrupt|stop|abort)\\b)");

    private static final Pattern SOFT_CANCEL_HINT_PATTERN = Pattern.compile(
            "(?i)\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b");

    private static final String PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD =
            "(?!\\s+(?:completed|finished|done|passed|failed|succeeded|leaked|stopped|cancelled|canceled|exited|closed|resolved|were|had|have)\\b)";

    private static final Pattern COMPLETED_TOOL_CALL_LOG_HINT_PATTERN = Pattern.compile(
            "(?i)\\(\\s*(?:ctrl|cmd|alt)\\s*[+\\-]\\s*[a-z0-9]\\s+to\\s+(?:expand|collapse|view|open|toggle)\\s*\\)");

    private static final Pattern LIVE_TRAY_ELAPSED_TIMER_PATTERN = Pattern.compile(
            "(?i)(?:[·•|]\\s*|\\(\\s*|\\[\\s*)(?:\\d+\\s*h\\s*)?(?:\\d+\\s*m\\s*)?\\d+(?:\\.\\d+)?\\s*s(?:\\s*[\\)\\]])?(?=\\s*(?:$|[·•|]))");

    private static final Pattern SUBAGENT_OR_TASK_CALLOUT_TOKEN_PATTERN = Pattern.compile(
            "(?i)^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s*)?"
                    + "(?:Sub-?agents?|Agents?|Tasks?|Background(?:\\s+(?:Tasks?|Shells?|Commands?|Jobs?|Agents?))?|Workers?|Bash(?:es)?|Shells?)"
                    + "\\s*\\([^)\\n]{1,160}\\)");

    private static final Pattern TRAY_STATUS_LED_PREFIX_PATTERN = Pattern.compile(
            "^\\s*[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s+\\S+");

    private static final Pattern ACTIVE_BACKGROUND_TASKS_PATTERN = Pattern.compile(
            "(?i)(?:\\b[1-9]\\d*\\s+task\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active)\\s+tasks?\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:background|bg)\\s+(?:tasks?|shells?|commands?|jobs?|processes|sub-?agents?|agents?)(?:\\s+(?:running|active|working|in\\s+progress|pending)\\b|\\s*(?:·|•|\\||$))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+tasks?\\s+(?:running|active|in\\s+progress|pending)\\b"
                    + "|\\b[1-9]\\d*\\s+(?:agent|sub-?agent)\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active|background|delegated)\\s+(?:sub-?agents?|agents?)\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:sub-?agents?|agents?)\\s+(?:running|active|working|in\\s+progress|pending)\\b"
                    + "|(?:^\\s*[●•\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*|[·•|]\\s*)[1-9]\\d*\\s+(?:local\\s+|remote\\s+)?(?:sub-?agents?|agents?|bashes|shells|bg\\s+tasks?)(?=\\s*(?:$|[·•|]|running\\b|active\\b|working\\b))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b(?:active\\s+sub-?agents?|running\\s+sub-?agents?|sub-?agents?|background\\s+tasks?|bg\\s+tasks?)\\s*:\\s*[1-9]\\d*\\b"
                    + "|\\bWAITING_FOR_SUBAGENTS\\b"
                    + "|\\b(?:sub-?agents?|agents?|background\\s+(?:tasks?|shells?|commands?|jobs?|agents?))\\s+(?:running|active|working|in\\s+progress)\\b"
                    + "|^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒•·]\\s*)?Delegating(?:\\s+to\\s+\\S+|\\s*(?:\\.\\.\\.|…))\\s*(?:\\.\\.\\.|…)?\\s*$"
                    + "|\\bRunning\\s+in\\s+background\\b"
                    + "|\\bBackground\\s+(?:task|shell|command|job|agent)\\s+running\\b)");

    private static final Pattern REMOTE_AGENT_CHROME_PATTERN = Pattern.compile(
            "(?i)(\\bClaude\\s+Code\\b|\\bOpenAI\\s+Codex\\b|\\bCodex\\s+CLI\\b|\\bAntigravity\\b|"
                    + "\\bGemini\\s+CLI\\b|\\bGrok\\s+(?:CLI|Build)\\b|\\bGitHub\\s+Copilot\\b|"
                    + "\\bOpenCode\\b|\\bCursor\\s+Agent\\b|\\bOrchestrator\\s*[·•|]\\s*Gemini\\b|"
                    + "\\b(?:esc|ctrl\\s*[+\\-]\\s*c)\\s+to\\s+(?:interrupt|cancel)\\b|"
                    + "\\?\\s+for\\s+shortcuts\\b|(?:^|\\s)/(?:model|tasks)\\b|"
                    + "\\b[0-9]{1,3}%\\s+context\\s+left\\b|"
                    + "\\b(?:Gemini|Claude|GPT[-\\s]?[45o])\\b.*\\b(?:tokens?|context)\\b)");

    private static final Pattern AGY_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bAntigravity\\b|\\bOrchestrator\\s*[·•|]\\s*Gemini\\b|"
                    + "\\bauto\\s*[·•|]\\s*Orchestrator\\b|•\\s*Agent\\(self\\s*:)");
    private static final Pattern AGY_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*agy(?:-cli)?\\s*$|\\bantigravity\\b)");
    private static final Pattern CLAUDE_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bClaude\\s+Code\\b|\\bbypass\\s+permissions\\b)");
    private static final Pattern CLAUDE_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*claude(?:-code)?\\s*$|\\bclaude\\s+code\\b)");
    private static final Pattern GEMINI_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGemini\\s+CLI\\b|\\bgemini-cli\\b|\\bGEMINI\\.md\\b)");
    private static final Pattern GEMINI_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*gemini(?:-cli)?\\s*$|\\bgemini\\s+cli\\b)");
    private static final Pattern CODEX_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bOpenAI\\s+Codex\\b|\\bCodex\\s+CLI\\b|\\b[0-9]{1,3}%\\s+context\\s+left\\b)");
    private static final Pattern CODEX_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*codex(?:-cli)?\\s*$|\\b(?:openai\\s+)?codex\\s+cli\\b)");
    private static final Pattern GROK_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGrok\\s+(?:CLI|Build)\\b|\\bgrok-(?:cli|build)\\b)");
    private static final Pattern GROK_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*grok(?:-cli|-build)?\\s*$|\\bgrok\\s+(?:cli|build)\\b)");
    private static final Pattern COPILOT_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGitHub\\s+Copilot\\b|\\bgh[-\\s]copilot\\b)");
    private static final Pattern COPILOT_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:gh-)?copilot\\s*$|\\bgithub\\s+copilot\\b)");
    private static final Pattern OPENCODE_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bOpenCode\\b|\\bopencode-ai\\b|\\bBuild\\s*[·•|]\\s*Plan\\b)");
    private static final Pattern OPENCODE_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*opencode(?:-ai)?\\s*$|\\bopencode\\b)");
    private static final Pattern CURSOR_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bCursor\\s+Agent\\b|\\bcursor-agent\\b)");
    private static final Pattern CURSOR_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*cursor(?:-agent)?\\s*$|\\bcursor\\s+agent\\b)");

    private static final Pattern OSC_NEEDS_INPUT_PATTERN = Pattern.compile(
            "(?i)\\b(allow|approve|approval|permission|confirm|input|waiting|proceed|"
                    + "password|passphrase|choice|select|question|action\\s+required|needs\\s+your)\\b");

    private static final Pattern OSC_TASK_FINISHED_PATTERN = Pattern.compile(
            "(?i)\\b(complete|completed|finished|done|ready|succeeded|failed|idle)\\b");

    private static final Pattern NI1_APPROVAL_QUESTION = Pattern.compile(
            "(?i)(?:\\b(?:Do you want to (?:proceed|make this edit|create|delete|run|execute|allow|modify)|"
                    + "Would you like to (?:proceed|run|apply)|"
                    + "How would you like to proceed\\??|"
                    + "Choose\\s+(?:one|an\\s+option)\\b|"
                    + "Select\\s+(?:one|an\\s+option)\\b|"
                    + "Allow\\s+(?:once|always|for this session|tool|command|execution|access)\\b|"
                    + "Always\\s+allow\\b|"
                    + "Approve\\s+(?:this|command|tool|action|once|always|edit)\\b|"
                    + "Confirm\\s+(?:this|action|command|execution|deployment|changes?|delete|overwrite|proceed)\\b|"
                    + "Permission\\s+required\\b|"
                    + "Action\\s+required\\b|"
                    + "Confirm\\?)|"
                    + "\\bApply\\s+this\\s+change\\?|\\bRun\\s+this\\s+command\\?)");

    private static final Pattern NI1_UNNUMBERED_OPT1 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:Yes|Allow\\s+once|Allow\\s+for\\s+this\\s+session|Always\\s+allow|Allow\\s+always|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_UNNUMBERED_OPT2 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:No|Deny|Reject|Cancel|Skip|Don't\\s+allow|Abort)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern UNNUMBERED_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*[❯>›\\*]\\s+\\S+");

    private static final Pattern INTERACTIVE_NAV_HINT_LINE = Pattern.compile(
            "(?i)(?:\\buse\\s+arrow\\s+keys\\b|\\benter\\s+to\\s+(?:select|confirm|submit)\\b|"
                    + "(?:↑/↓|up/down)\\s+to\\s+(?:navigate|move|select)\\b|\\bspace\\s+to\\s+toggle\\b)");

    private static final Pattern NI1_MENU_OPT1 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?1[\\.\\)]\\s*(Yes|Allow|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_MENU_OPT2 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?[23][\\.\\)]\\s*(No|Deny|Reject|Cancel|Skip|Don't\\s+allow)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_MENU_INTERMEDIATE_OPT = Pattern.compile(
            "^\\s*(?:(?:[❯>›▸\\*]|\\(\\s*[*xX•]?\\s*\\)|\\[\\s*[*xX•]?\\s*\\])\\s*)?[1-9][\\.\\)]\\s+\\S+",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern MENU_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*(?:[❯>›▸\\*]|\\(\\s*[*xX•]\\s*\\)|\\[\\s*[xX\\*•]\\s*\\])\\s*[1-9][\\.\\)]");

    private static final Pattern STRICT_CURSOR_FOCUS_PREFIX = Pattern.compile(
            "^\\s*(?:[❯›▸]|\\(\\s*[*xX•]?\\s*\\)|\\[\\s*[xX\\*•]?\\s*\\])\\s*(?:[1-9][\\.\\)]|\\S+)");

    private static final Pattern HIDDEN_SUBAGENTS_MORE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[│┃|]\\s*)?(?:[↑↓▴▾▲▼+]|\\.\\.)\\s*(\\d{1,3})\\s+more(?:\\s+(?:sub-?agents?|agents?|tasks?|items?))?(?:\\.{2,3}|…)?\\b"
                    + "|^\\s*(?:[│┃|]\\s*)?(\\d{1,3})\\s+more(?:\\.{2,3}|…)\\s*(?:[│┃|]\\s*)?$)");

    public static int extractHiddenMoreCount(String line) {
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

    private static final Pattern SUBAGENT_HEADER_LINE_PATTERN = Pattern.compile(
            "^\\s*[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s*(?:Sub-?agent|Agent|Task)\\s*\\(([^)\\n]{1,160})\\)(.*)$",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern SUBAGENT_LIFECYCLE_LINE_PATTERN = Pattern.compile(
            "^\\s*(?:[●•◦◉▶▸\\-*]\\s*)?([A-Za-z0-9][A-Za-z0-9 _\\-./:]{0,80}?)\\s+\\(([A-Za-z0-9_\\-]{6,64})\\)\\s+has\\s+been\\s+(launched|finished|completed)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern SELF_PREFIX_STRIP_PATTERN = Pattern.compile(
            "(?i)^self\\s*:\\s*");

    private static final Pattern ROLE_SLUG_PREFIX_EXTRACT_PATTERN = Pattern.compile(
            "^([a-z0-9][a-z0-9_\\-./]{1,48})\\s*:\\s*(\\S.*)$");

    private static final Pattern LEADING_DOT_SEP_PATTERN = Pattern.compile(
            "^\\s*[·•|]\\s*");

    private static final Pattern TRAILING_ELAPSED_TIMER_EXTRACT = Pattern.compile(
            "^(.*?)(?:\\s*[·•|]\\s*|\\s+\\(|\\s+\\[)((?:\\d+\\s*h\\s*)?(?:\\d+\\s*m\\s*)?\\d+(?:\\.\\d+)?\\s*s)[\\)\\]]?\\s*$",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern KNOWN_MODEL_NAME_PREFIX = Pattern.compile(
            "(?i)^(?:Gemini|Claude|GPT|o[134]|Sonnet|Opus|Haiku|Qwen|Llama|DeepSeek|Mistral|Grok)\\b");

    private static final Pattern FOOTER_SUBAGENT_COUNT_EXTRACT = Pattern.compile(
            "(?i)(?:\\b([1-9]\\d{0,2})\\s+(?:sub-?agent|agent|task)\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b([1-9]\\d{0,2})\\s+(?:(?:running|active|delegated)\\s+)?(?:background\\s+|bg\\s+)?(?:sub-?agents?|agents?|tasks?|bashes|shells)(?:\\s+(?:running|active|working|in\\s+progress|pending)\\b|(?=\\s*(?:$|[·•|])))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b(?:active\\s+sub-?agents?|running\\s+sub-?agents?|sub-?agents?|background\\s+tasks?|bg\\s+tasks?)\\s*:\\s*([1-9]\\d{0,2})\\b)");

    private static final Pattern TUI_NUMBERED_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:([❯›▸\\*])|\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])?\\s*([1-9])[.)]\\s+(\\S.*)$");

    private static final Pattern TUI_RADIO_OR_CHECKBOX_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:([❯›▸])\\s*)?(?:\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])\\s+(\\S.*)$");

    private static final Pattern TUI_CURSOR_UNNUMBERED_FOCUSED_PARSE = Pattern.compile(
            "^\\s*([❯›▸])\\s+(\\S.*)$");

    private static final Pattern INLINE_ALLOW_DENY_PAIR_PATTERN = Pattern.compile(
            "(?i)\\bAllow\\s+once\\s*/\\s*Deny\\b");

    private static final Pattern DECISION_UNBLOCK_HEADER_PATTERN = Pattern.compile(
            "(?i)\\b(?:To\\s+Unblock|Next\\s+Action\\s+Needed|Action\\s+Required|Decision\\s+Needed|Please\\s+choose|Which\\s+option)\\b");

    private static final Pattern CONVERSATIONAL_EXPLICIT_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:[-*•]\\s*)?(?:\\*\\*)?(?:Option\\s+([A-Ia-i1-9])(?:\\*\\*)?(?:\\s*[:—–\\-.)]\\s*|\\s+)|([A-Ia-i])(?:\\*\\*)?[.)]\\s+|([1-9])(?:\\*\\*)?[.)]\\s+)(?:\\*\\*)?\\s*(\\S.*)$");

    private static final Pattern CONVERSATIONAL_BULLET_OPTION_PARSE = Pattern.compile(
            "^\\s*[-*•]\\s+(?:\\*\\*)?([^:*\\n]{2,120}?)(?:\\*\\*)?(?:\\s*[:—–\\-]\\s*(.*))?$");

    private static final Pattern BINARY_YES_NO_QUESTION_CUE = Pattern.compile(
            "(?i)(?:^\\s*(?:Should|Shall|Can|Could|May|Would|Do|Does|Did|Is|Are|Will)\\s+(?:I|we|you|it|this|that)\\b"
                    + "|\\b(?:yes\\s+or\\s+no|confirm|proceed|approve|continue|go\\s+ahead|okay\\s+to|want\\s+me\\s+to)\\b)");

    private static final Pattern OPEN_WH_QUESTION_PREFIX = Pattern.compile(
            "(?i)^\\s*(?:Which|What|How|Where|When|Why|Who)\\b");

    private static final Pattern URL_STRIP_PATTERN = Pattern.compile(
            "https?://\\S+");

    private static final Pattern ECHOED_USER_PROMPT_LINE = Pattern.compile(
            "^\\s*[❯>›]\\s+\\S+");

    private static final Pattern TOOL_CALL_TRANSCRIPT_HEADER_LINE = Pattern.compile(
            "^\\s*[●•◦◉▶▸✦]\\s*[A-Z][A-Za-z0-9_]*\\s*\\(");

    private static final Pattern TOKEN_TELEMETRY_HEADER_LINE = Pattern.compile(
            "(?i)^\\s*\\d+(?:\\.\\d+)?[kKmM]?\\s+in\\s*\\|\\s*\\d+(?:\\.\\d+)?[kKmM]?\\s+out\\b");

    private static final Pattern MARKDOWN_CODE_FENCE_LINE = Pattern.compile(
            "^\\s*(?:```|~~~)");

    private static final Pattern NI1_KEY_CHORD = Pattern.compile(
            "(?i)(\\[y\\]\\s*(?:yes|allow|approve)\\b.*\\[n\\]\\s*(?:no|deny|reject)\\b|"
                    + "\\(\\s*y\\s*/\\s*n(?:\\s*/\\s*[a-z]+)?\\s*\\)|"
                    + "\\bpress\\s+y\\s+to\\s+(?:approve|allow|confirm)\\b)");

    private static final Pattern NI2_HEADER = Pattern.compile(
            "(?i)^\\s*(?:Choose\\s+(?:one|an\\s+option)|Select\\s+(?:one|an\\s+option)|"
                    + "How\\s+would\\s+you\\s+like\\s+to\\s+proceed|"
                    + "Which\\s+option\\s+do\\s+you\\s+prefer|"
                    + "Please\\s+(?:choose|select|confirm)(?:\\s+[^:\\?]{1,40})?)[:\\?]?\\s*$");

    private static final Pattern NI2_OPTION_LINE = Pattern.compile(
            "^\\s*(?:[❯>›\\*\\-]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])?\\s*(?:[1-9][\\.\\)]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])\\s+\\S+");

    private static final Pattern NI3_YN_TAIL = Pattern.compile(
            "(?i)(\\[Y/n\\]|\\[y/N\\]|\\(y/n\\)|\\(Y/N\\)|\\[yes/no\\]|\\(yes/no\\))\\s*:?\\s*$");

    private static final Pattern NI3_AUTH_TAIL = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|(?:^|\\s)Password\\s*:|"
                    + "Enter\\s+passphrase(?:\\s+for\\s+(?:key\\s+)?[^:]+)?\\s*:|"
                    + "Enter\\s+PIN\\s*:|Verification\\s+code\\s*:)\\s*$");

    private static final Pattern NI3_SSH_TAIL = Pattern.compile(
            "(?i)Are you sure you want to continue connecting\\s*\\(yes/no(?:/\\[fingerprint\\])?\\)\\?\\s*$");

    private static final Pattern NI3_PAUSE_OVERWRITE_TAIL = Pattern.compile(
            "(?i)(?:Press\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue|"
                    + "Overwrite\\s+.+\\?\\s*(?:\\[y/n[^\\]]*\\]|\\(y/n[^\\)]*\\))?)\\s*$");

    public static final int MAX_PROMPT_OPTIONS = 12;
    public static final String REDACTED_AUTH_PROMPT_MSG =
            "Authentication prompt waiting for input";

    private static final Pattern SECRET_PROMPT_REDACT_PATTERN = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|password\\s+for\\s+[^:\\n]{1,128}:|"
                    + "(?:^|[^a-z0-9])[a-z0-9_\\-]{0,32}password\\s*:|"
                    + "(?:enter\\s+)?passphrase(?:\\s+for\\s+(?:key\\s+)?[^:\\n]{1,128})?\\s*:|"
                    + "enter\\s+pin(?:\\s+for\\s+[^:\\n]{1,64})?\\s*:|"
                    + "(?:^|[^a-z0-9])(?:verification|2fa)\\s+code\\s*:|"
                    + "(?:^|[^a-z0-9])(?:otp|passcode|client[\\s_\\-]?secret)\\s*:|"
                    + "(?:^|[^a-z0-9])(?:access|auth|enter)[\\s_\\-]?token\\s*:|"
                    + "(?:^|[^a-z0-9])[a-z0-9_\\-]{0,32}api[\\s_\\-]?key\\s*:)");

    private static final Pattern SAFE_RAW_KEY_SEQUENCE_PATTERN = Pattern.compile(
            "^(?:[yYnN1-9]\\r?|\\r|(?:\u001B\\[[AB]){1,16}\\r?)$");

    private static final Pattern BARE_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*(?:[❯>›λ]|(?:\\([^\\n]{1,32}\\)\\s*)?(?:[\\w@.\\-]+[:~][^\\n]{0,120})?[$#%]"
                    + "|(?:[~./\\w\\-][^\\n]{0,120}\\s+)?[❯➜λ]"
                    + "|[❯>›λ]\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?"
                    + "|[❯>›λ]\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:\\n]{1,48}(?:\\.\\.\\.|…))\\s*$");

    private static final Pattern BOXED_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*[│┃|]\\s*(?:[❯>›λ](?:\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?|"
                    + "\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:│┃|]{1,48}(?:\\.\\.\\.|…))?|"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?)?\\s*[│┃|]\\s*$");

    private static final Pattern IDLE_AGENT_PLACEHOLDER_LINE = Pattern.compile(
            "(?i)^\\s*(?:[│┃|]\\s*)?(?:[❯>›λ]\\s*)?"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)"
                    + "(?:\\s*(?:\\.\\.\\.|…))?\\s*(?:[│┃|]\\s*)?$");

    private static final Pattern IDLE_SHORTCUTS_FOOTER_PATTERN = Pattern.compile(
            "(?i)\\?\\s+for\\s+shortcuts\\b");

    private static final Pattern TUI_DIVIDER_OR_BOX_BORDER_LINE = Pattern.compile(
            "^\\s*(?:[─━═\\-]{4,}|[╭┌┏╰└┗][─━═\\-]{2,}[╮┐┓╯┘┛])\\s*$");

    private static final Pattern TUI_PASSIVE_FOOTER_LINE = Pattern.compile(
            "(?i)(?:\\?\\s+for\\s+shortcuts\\b|\\b[0-9]{1,3}%\\s+context\\s+left\\b|^\\s*/model\\b|"
                    + "\\bshift\\+tab\\b|\\bctrl[+\\-][a-z]\\s+to\\s+(?:exit|quit|clear|toggle|open|show)\\b|"
                    + "(?:·|•)\\s*(?:/tasks\\b|[0-9]+(?:\\.[0-9]+)?[kKmM]?\\s*tokens?\\b|\\$[0-9]+\\.[0-9]+|"
                    + "(?:high|medium|low|auto)\\b))");

    private static final Pattern ONLY_CANCEL_HINTS_LINE = Pattern.compile(
            "(?i)^\\s*(?:\\(?\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b\\)?|[·•|,/\\-\\s])+\\s*$");

    private static final Pattern TUI_SUB_ITEM_TREE_LINE = Pattern.compile(
            "^\\s*[⎿└├│]\\s+\\S+");

    private static final Pattern CLI_HELP_OPTION_LINE = Pattern.compile(
            "^\\s*(?:-[a-zA-Z0-9](?:,\\s*--[a-zA-Z0-9][a-zA-Z0-9\\-]*)?|--[a-zA-Z0-9][a-zA-Z0-9\\-]*)\\s{2,}\\S+");

    // RETRO-CARBON-03: Preserve intra-word English contractions while stripping standalone single-quoted spans
    private static final Pattern INLINE_CODE_OR_DOUBLE_QUOTED_SPAN = Pattern.compile(
            "`[^`]*`|\"[^\"]*\"|(?<!\\p{L})'[^'\\r\\n]+'(?!\\p{L})");

    private static final Pattern PAUSE_ANY_KEY_PROMPT_PATTERN = Pattern.compile(
            "(?i)\\bPress\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue\\b");

    /**
     * Single-pass linear-time O(N) ANSI/C1 escape stripper (zero regex backtracking).
     * Strips 7-bit and 8-bit OSC (incl. unterminated), DCS/SOS/PM/APC (incl. unterminated),
     * CSI, and 2-byte ESC Fe sequences.
     */
    private static String stripAnsiSequences(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        final int n = rawText.length();
        boolean needsStrip = false;
        for (int i = 0; i < n; i++) {
            char c = rawText.charAt(i);
            if (c == '\u001B' || c == '\u0090' || c == '\u0098'
                    || c == '\u009B' || c == '\u009D' || c == '\u009E' || c == '\u009F') {
                needsStrip = true;
                break;
            }
        }
        if (!needsStrip) {
            return rawText;
        }
        StringBuilder sb = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = rawText.charAt(i);
            if (c == '\u001B' && i + 1 < n) {
                char next = rawText.charAt(i + 1);
                if (next == ']') {
                    i += 2;
                    while (i < n) {
                        char sc = rawText.charAt(i);
                        if (sc == '\u0007' || sc == '\u009C') {
                            i++;
                            break;
                        }
                        if (sc == '\u001B' && i + 1 < n && rawText.charAt(i + 1) == '\\') {
                            i += 2;
                            break;
                        }
                        if (sc == '\u001B') {
                            break;
                        }
                        i++;
                    }
                    continue;
                }
                if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i += 2;
                    while (i < n) {
                        char sc = rawText.charAt(i);
                        if (sc == '\u009C') {
                            i++;
                            break;
                        }
                        if (sc == '\u001B' && i + 1 < n && rawText.charAt(i + 1) == '\\') {
                            i += 2;
                            break;
                        }
                        if (sc == '\u001B') {
                            break;
                        }
                        i++;
                    }
                    continue;
                }
                if (next == '[') {
                    i += 2;
                    while (i < n && rawText.charAt(i) >= 0x30 && rawText.charAt(i) <= 0x3F) {
                        i++;
                    }
                    while (i < n && rawText.charAt(i) >= 0x20 && rawText.charAt(i) <= 0x2F) {
                        i++;
                    }
                    if (i < n && rawText.charAt(i) >= 0x40 && rawText.charAt(i) <= 0x7E) {
                        i++;
                    }
                    continue;
                }
                if ((next >= '@' && next <= 'Z') || (next >= '\\' && next <= '_')) {
                    i += 2;
                    continue;
                }
            } else if (c == '\u009D') {
                i++;
                while (i < n) {
                    char sc = rawText.charAt(i);
                    if (sc == '\u0007' || sc == '\u009C') {
                        i++;
                        break;
                    }
                    if (sc == '\u001B' && i + 1 < n && rawText.charAt(i + 1) == '\\') {
                        i += 2;
                        break;
                    }
                    if (sc == '\u001B') {
                        break;
                    }
                    i++;
                }
                continue;
            } else if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i++;
                while (i < n) {
                    char sc = rawText.charAt(i);
                    if (sc == '\u009C') {
                        i++;
                        break;
                    }
                    if (sc == '\u001B' && i + 1 < n && rawText.charAt(i + 1) == '\\') {
                        i += 2;
                        break;
                    }
                    if (sc == '\u001B') {
                        break;
                    }
                    i++;
                }
                continue;
            } else if (c == '\u009B') {
                i++;
                while (i < n && rawText.charAt(i) >= 0x30 && rawText.charAt(i) <= 0x3F) {
                    i++;
                }
                while (i < n && rawText.charAt(i) >= 0x20 && rawText.charAt(i) <= 0x2F) {
                    i++;
                }
                if (i < n && rawText.charAt(i) >= 0x40 && rawText.charAt(i) <= 0x7E) {
                    i++;
                }
                continue;
            }
            sb.append(c);
            i++;
        }
        return sb.toString();
    }

    private static final Pattern BOX_DRAWING_STRIP = Pattern.compile(
            "[╭╮╰╯┌┐└┘┏┓┗┛─━═│┃├┤┬┴┼⎿]+");

    private static final Pattern INLINE_TUI_CHROME_STRIP = Pattern.compile(
            "(?i)(?:\\s*[·•|]\\s*)?(?:"
                    + "\\?\\s+for\\s+shortcuts\\b"
                    + "|\\b(?:esc|ctrl\\s*[+\\-]\\s*c)\\s+to\\s+(?:cancel|interrupt|stop|abort|exit|quit)\\b"
                    + "|\\b[0-9]{1,3}%\\s+context\\s+left\\b"
                    + "|\\b[0-9]+(?:\\.[0-9]+)?[kKmM]?\\s*tokens?\\b"
                    + "|\\$[0-9]+\\.[0-9]+"
                    + "|\\buse\\s+arrow\\s+keys\\b"
                    + "|\\benter\\s+to\\s+(?:select|confirm|submit)\\b"
                    + "|(?:^|\\s)/(?:tasks|model)\\b"
                    + ")");

    private record ByteSample(long tsMs, int bytes) {}

    private final AnsiTerminalBuffer shadowBuffer;

    private ActivityState state = ActivityState.IDLE;
    private AgentKind stickyRemoteAgentKind = AgentKind.NONE;
    private String activeCommand = "";

    private long currentTurnId = 0L;
    private long lastFinishedAlertedTurnId = -1L;
    private long lastFinishedAlertAtMs = -1L;
    private long lastNeedsInputTurnId = -1L;
    private String lastAlertedPromptFingerprint = "";
    private boolean resumedWorkingSinceLastPrompt = false;
    private boolean awaitingPostApprovalRedraw = false;
    private boolean pausePromptLatched = false;
    private long lastApprovalInputAtMs = -1L;
    private long approvalViewportRevision = -1L;

    private boolean approxInEsc = false;
    private boolean approxInCsi = false;
    private boolean approxInOsc = false;
    private boolean approxOscSawEsc = false;
    private int approxEscapeLen = 0;

    private long turnStartedAtMs = -1L;
    private boolean turnSawExplicitWork = false;
    private boolean turnSawScreenExplicitWork = false;
    private boolean turnSawSubstantiveViewportChange = false;
    private long lastExplicitWorkAtMs = -1L;
    private long lastExplicitProcActiveAtMs = -1L;
    private boolean lastEvalProcActive = false;
    private boolean lastEvalScreenActive = false;
    private long explicitWorkEndedAtMs = -1L;
    private long lastNonEchoOutputInTurnAtMs = -1L;
    private long agentIdlePromptStableSinceMs = -1L;
    private boolean persistentPromptObservedDuringTurn = false;
    private boolean turnLastExplicitWorkWasProc = false;
    private String lastExplicitWorkSubstantiveFp = "";

    private long lastResizeAtMs = -1L;
    private boolean bootstrapped = false;
    private long bootstrappedAtMs = -1L;
    private boolean hasObservedLiveActivitySinceBootstrap = false;
    private String idleSubstantiveViewportFingerprint = "";

    private long lastOutputMillis = -1L;
    private long lastNonEchoOutputMillis = -1L;
    private long firstStreamingCandidateAtMs = -1L;
    private int streamingPrintableChars = 0;

    private long lastUserInputMillis = -1L;
    private boolean userInputSubmittedLine = false;
    private long lastCommandSubmitAtMs = -1L;
    private boolean inBracketedPaste = false;
    private int pasteSeqState = 0;
    private long lastPasteInputAtMs = -1L;

    private final ArrayDeque<Long> recentBellTimestamps = new ArrayDeque<>(16);
    private final ArrayDeque<ByteSample> recentByteSamples = new ArrayDeque<>(32);
    private int recentBytesIn1s = 0;
    private long bellStormSuppressedUntilMs = -1L;
    private long lastAcceptedBellMs = -1L;
    private boolean cleanBellPending = false;

    private long lastProcessedOscNotifSeq = 0L;
    private long lastProcessedOscProgressSeq = 0L;
    private int activeOscProgressState = 0;
    private long activeOscProgressUpdatedAtMs = -1L;
    private boolean oscProgressClearedFastTrack = false;

    private long lastProcessedOscShellMarkSeq = 0L;
    private boolean osc133CommandActive = false;
    private boolean osc133CommandEndedFastTrack = false;

    private long lastProcessedHookNeedsInputTsMs = -1L;
    private long lastProcessedHookCompleteTsMs = -1L;
    private long hookInvalidatedBeforeTsMs = -1L;

    private char lastSpinnerGlyph = 0;
    private long lastSpinnerChangeAtMs = -1L;

    private long cachedViewportRevision = -1L;
    private List<String> cachedViewportLines = Collections.emptyList();
    private long cachedSubstantiveFpRevision = -1L;
    private String cachedSubstantiveFp = "";
    private long cachedW2Revision = -1L;
    private String cachedW2Title = null;
    private W2ViewportRaw cachedW2Raw = null;
    private long cachedPromptRevision = -1L;
    private AgentKind cachedPromptAgentKind = AgentKind.NONE;
    private boolean cachedPromptHasActiveSubagents = false;
    private boolean cachedPromptHardSpinnerBusy = false;
    private PromptMatch cachedPromptMatch = null;

    private long cachedSubagentRevision = -1L;
    private SubagentRawScan cachedSubagentRawScan = null;

    private int lastActiveSubagentCount = 0;
    private int lastHiddenSubagentCount = 0;
    private List<SubagentInfo> lastSubagents = Collections.emptyList();
    private AgentQuestionPrompt currentQuestionPrompt = null;

    public TerminalAgentStateDetector(AnsiTerminalBuffer shadowBuffer) {
        this.shadowBuffer = Objects.requireNonNull(shadowBuffer, "shadowBuffer must not be null");
    }

    public synchronized void onPtyOutput(String utf8Text, long nowMillis) {
        if (utf8Text == null || utf8Text.isEmpty()) {
            return;
        }
        byte[] bytes = utf8Text.getBytes(StandardCharsets.UTF_8);
        onPtyOutput(bytes, 0, bytes.length, nowMillis);
    }

    public synchronized void onPtyOutput(byte[] rawChunk, long nowMillis) {
        if (rawChunk == null) {
            return;
        }
        onPtyOutput(rawChunk, 0, rawChunk.length, nowMillis);
    }

    public synchronized void onPtyOutput(byte[] rawChunk, int offset, int length, long nowMillis) {
        if (rawChunk == null || length <= 0) {
            return;
        }
        pruneSliding1sWindows(nowMillis);
        recentByteSamples.addLast(new ByteSample(nowMillis, length));
        recentBytesIn1s += length;

        long bellsBefore = shadowBuffer.standaloneBellCount();
        shadowBuffer.feedBytes(rawChunk, offset, length);
        long bellsAfter = shadowBuffer.standaloneBellCount();
        long bellDelta = Math.max(0L, bellsAfter - bellsBefore);

        if (bellDelta > 0L) {
            handleStandaloneBells(bellDelta, nowMillis);
        }

        AnsiTerminalBuffer.OscProgressState prog = shadowBuffer.latestOscProgressState();
        if (prog != null && prog.sequence() > lastProcessedOscProgressSeq) {
            lastProcessedOscProgressSeq = prog.sequence();
            int prevProgState = activeOscProgressState;
            activeOscProgressState = prog.state();
            activeOscProgressUpdatedAtMs = nowMillis;
            if (prog.state() == 0 && (prevProgState == 1 || prevProgState == 3)) {
                oscProgressClearedFastTrack = true;
            }
        }

        AnsiTerminalBuffer.OscShellMark shellMark = shadowBuffer.latestOscShellMark();
        if (shellMark != null && shellMark.sequence() > lastProcessedOscShellMarkSeq) {
            lastProcessedOscShellMarkSeq = shellMark.sequence();
            char m = shellMark.marker();
            if (m == 'C') {
                osc133CommandActive = true;
                osc133CommandEndedFastTrack = false;
            } else if (m == 'D') {
                boolean wasActive = osc133CommandActive;
                osc133CommandActive = false;
                if (wasActive || state == ActivityState.WORKING) {
                    osc133CommandEndedFastTrack = true;
                }
            } else if (m == 'A') {
                osc133CommandActive = false;
            }
        }

        if (inBracketedPaste
                && lastPasteInputAtMs >= 0L
                && (nowMillis - lastPasteInputAtMs) > BRACKETED_PASTE_STALE_TIMEOUT_MS) {
            inBracketedPaste = false;
            pasteSeqState = 0;
        }
        int printableCount = countApproxPrintableBytes(rawChunk, offset, length);
        boolean pasteEchoActive = !userInputSubmittedLine
                && (inBracketedPaste
                        || (lastPasteInputAtMs >= 0L
                                && (nowMillis - lastPasteInputAtMs) >= 0L
                                && (nowMillis - lastPasteInputAtMs) <= BRACKETED_PASTE_ECHO_GUARD_MS));
        boolean isEcho = pasteEchoActive
                || (lastUserInputMillis >= 0L
                        && !userInputSubmittedLine
                        && (nowMillis - lastUserInputMillis) <= 150L);

        boolean inResizeRedrawGuard = state != ActivityState.WORKING
                && lastResizeAtMs >= 0L
                && (nowMillis - lastResizeAtMs) >= 0L
                && (nowMillis - lastResizeAtMs) <= RESIZE_REDRAW_GUARD_MS;
        boolean inBootstrapSettleGuard = state != ActivityState.WORKING
                && bootstrappedAtMs >= 0L
                && !hasObservedLiveActivitySinceBootstrap
                && (nowMillis - bootstrappedAtMs) >= 0L
                && (nowMillis - bootstrappedAtMs) <= BOOTSTRAP_SETTLE_GUARD_MS;
        boolean suppressRedrawOutput = inResizeRedrawGuard || inBootstrapSettleGuard;

        if (!suppressRedrawOutput && (printableCount > 0 || bellDelta > 0L || length >= 4)) {
            lastOutputMillis = nowMillis;
        }
        if (!suppressRedrawOutput && (printableCount > 0 || bellDelta > 0L)) {
            agentIdlePromptStableSinceMs = -1L;
        }

        if (!isEcho && !suppressRedrawOutput && printableCount > 0) {
            if (bootstrapped) {
                hasObservedLiveActivitySinceBootstrap = true;
            }
            if (lastNonEchoOutputMillis < 0L
                    || (nowMillis - lastNonEchoOutputMillis) >= STREAMING_OUTPUT_ACTIVE_WINDOW_MS) {
                firstStreamingCandidateAtMs = nowMillis;
                streamingPrintableChars = 0;
            }
            lastNonEchoOutputMillis = nowMillis;
            streamingPrintableChars += printableCount;
            if (state == ActivityState.WORKING) {
                lastNonEchoOutputInTurnAtMs = nowMillis;
            }
        }
    }

    private static boolean isSingleActionKey(int v) {
        return v == 'y' || v == 'Y' || v == 'n' || v == 'N' || (v >= '1' && v <= '9');
    }

    public synchronized void onUserInput(byte[] inputBytes, long nowMillis) {
        if (inputBytes == null || inputBytes.length == 0) {
            return;
        }
        if (inBracketedPaste
                && lastPasteInputAtMs >= 0L
                && (nowMillis - lastPasteInputAtMs) > BRACKETED_PASTE_STALE_TIMEOUT_MS) {
            inBracketedPaste = false;
            pasteSeqState = 0;
        }
        boolean wasInPasteAtStart = inBracketedPaste;
        boolean touchedBracketedPaste = inBracketedPaste;
        lastUserInputMillis = nowMillis;
        agentIdlePromptStableSinceMs = -1L;
        boolean hasCtrlC = false;
        boolean hasSubmittedNewline = false;

        for (byte b : inputBytes) {
            int v = b & 0xFF;
            switch (pasteSeqState) {
                case 1 -> pasteSeqState = (v == '[') ? 2 : (v == 0x1B ? 1 : 0);
                case 2 -> pasteSeqState = (v == '2') ? 3 : (v == 0x1B ? 1 : 0);
                case 3 -> pasteSeqState = (v == '0') ? 4 : (v == 0x1B ? 1 : 0);
                case 4 -> pasteSeqState = (v == '0') ? 50 : (v == '1' ? 51 : (v == 0x1B ? 1 : 0));
                case 50 -> {
                    if (v == '~') {
                        inBracketedPaste = true;
                        touchedBracketedPaste = true;
                        lastPasteInputAtMs = nowMillis;
                        pasteSeqState = 0;
                        continue;
                    }
                    pasteSeqState = (v == 0x1B) ? 1 : 0;
                }
                case 51 -> {
                    if (v == '~') {
                        inBracketedPaste = false;
                        touchedBracketedPaste = true;
                        lastPasteInputAtMs = nowMillis;
                        pasteSeqState = 0;
                        continue;
                    }
                    pasteSeqState = (v == 0x1B) ? 1 : 0;
                }
                default -> pasteSeqState = (v == 0x1B) ? 1 : 0;
            }

            if (v == 0x03) {
                hasCtrlC = true;
                inBracketedPaste = false;
                pasteSeqState = 0;
            } else if (!inBracketedPaste && (v == '\r' || v == '\n')) {
                hasSubmittedNewline = true;
            }
        }

        if (touchedBracketedPaste || inBracketedPaste) {
            lastPasteInputAtMs = nowMillis;
        }

        boolean hasEscOrActionChord = false;
        if (!wasInPasteAtStart && !touchedBracketedPaste && !inBracketedPaste) {
            int b0 = inputBytes[0] & 0xFF;
            if (inputBytes.length == 1) {
                hasEscOrActionChord = (b0 == 0x1B)
                        || isSingleActionKey(b0)
                        || (b0 == 0x20 && isActivePausePromptLatched());
            } else if (inputBytes.length == 2) {
                int b1 = inputBytes[1] & 0xFF;
                hasEscOrActionChord = isSingleActionKey(b0) && (b1 == '\r' || b1 == '\n');
            } else if (isKittyEscapeCsiU(inputBytes)) {
                hasEscOrActionChord = true;
            } else if (isKittyEnterCsiU(inputBytes, 0)) {
                hasSubmittedNewline = true;
            } else if (isSingleActionKey(b0) && isKittyEnterCsiU(inputBytes, 1)) {
                hasEscOrActionChord = true;
                hasSubmittedNewline = true;
            }
        }

        userInputSubmittedLine = hasSubmittedNewline;
        if (hasSubmittedNewline || hasEscOrActionChord) {
            hasObservedLiveActivitySinceBootstrap = true;
            lastFinishedAlertAtMs = -1L;
        }
        if (hasSubmittedNewline) {
            lastCommandSubmitAtMs = nowMillis;
            firstStreamingCandidateAtMs = -1L;
            streamingPrintableChars = 0;
            hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        }
        if (hasCtrlC) {
            hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        }

        if (state == ActivityState.TASK_FINISHED) {
            state = ActivityState.IDLE;
            currentQuestionPrompt = null;
            cleanBellPending = false;
            oscProgressClearedFastTrack = false;
            osc133CommandEndedFastTrack = false;
        } else if (state == ActivityState.NEEDS_INPUT) {
            if (hasCtrlC) {
                state = ActivityState.IDLE;
                currentQuestionPrompt = null;
                awaitingPostApprovalRedraw = false;
                pausePromptLatched = false;
                cleanBellPending = false;
            } else if (hasSubmittedNewline || hasEscOrActionChord) {
                state = ActivityState.WORKING;
                currentQuestionPrompt = null;
                awaitingPostApprovalRedraw = true;
                pausePromptLatched = false;
                lastApprovalInputAtMs = nowMillis;
                approvalViewportRevision = shadowBuffer.outputRevision();
                explicitWorkEndedAtMs = -1L;
                lastNonEchoOutputInTurnAtMs = nowMillis;
                cleanBellPending = false;
            }
        } else if (hasCtrlC && state == ActivityState.WORKING) {
            state = ActivityState.IDLE;
            currentQuestionPrompt = null;
            awaitingPostApprovalRedraw = false;
            cleanBellPending = false;
        }
    }

    public synchronized void seedHistoricalBootstrapBytes(byte[] rawBytes) {
        seedHistoricalBootstrapBytes(rawBytes, System.currentTimeMillis());
    }

    public synchronized void seedHistoricalBootstrapBytes(byte[] rawBytes, long nowMillis) {
        if (rawBytes == null || rawBytes.length == 0) {
            return;
        }
        shadowBuffer.feedBytes(rawBytes, 0, rawBytes.length);
        AnsiTerminalBuffer.OscProgressState prog = shadowBuffer.latestOscProgressState();
        if (prog != null) {
            lastProcessedOscProgressSeq = prog.sequence();
        }
        long latestShellMarkSeq = shadowBuffer.latestOscShellMarkSequence();
        if (latestShellMarkSeq > lastProcessedOscShellMarkSeq) {
            lastProcessedOscShellMarkSeq = latestShellMarkSeq;
        }
        long latestOscSeq = shadowBuffer.latestOscNotificationSequence();
        if (latestOscSeq > lastProcessedOscNotifSeq) {
            lastProcessedOscNotifSeq = latestOscSeq;
        }
        bootstrapped = true;
        bootstrappedAtMs = nowMillis;
        hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        hasObservedLiveActivitySinceBootstrap = false;
        firstStreamingCandidateAtMs = -1L;
        streamingPrintableChars = 0;
        resetApproxEscapeCounterState();
        cachedViewportRevision = -1L;
        cachedW2Revision = -1L;
        cachedPromptRevision = -1L;
        cachedSubagentRevision = -1L;
        List<String> nonEmpty = collectNonEmptyLines(getViewportPlainLines());
        idleSubstantiveViewportFingerprint = computeSubstantiveViewportFingerprint(nonEmpty);
        PromptMatch baselinePrompt = matchNeedsInputTail(nonEmpty, AgentKind.NONE, false, false);
        if (baselinePrompt != null) {
            lastAlertedPromptFingerprint = normalizePromptFingerprint(baselinePrompt.fingerprintSource);
            lastNeedsInputTurnId = currentTurnId;
        }
    }

    public synchronized boolean hasUnprocessedOscNotifications() {
        return shadowBuffer.latestOscNotificationSequence() > lastProcessedOscNotifSeq;
    }

    public synchronized void onResize(int cols, int rows) {
        onResize(cols, rows, System.currentTimeMillis());
    }

    public synchronized void onResize(int cols, int rows, long nowMillis) {
        shadowBuffer.resize(cols, rows);
        cachedViewportRevision = -1L;
        cachedW2Revision = -1L;
        cachedPromptRevision = -1L;
        cachedSubagentRevision = -1L;
        lastResizeAtMs = nowMillis;
        if (state != ActivityState.WORKING) {
            firstStreamingCandidateAtMs = -1L;
            streamingPrintableChars = 0;
        }
    }

    public synchronized StepEvaluation evaluate(ProcSnapshot procSnapshot, long nowMillis) {
        return evaluate(procSnapshot, null, nowMillis);
    }

    public synchronized StepEvaluation evaluate(
            ProcSnapshot procSnapshot, HookSignal hookSignal, long nowMillis) {
        ProcSnapshot proc = procSnapshot == null ? ProcSnapshot.empty(nowMillis) : procSnapshot;
        ActivityState prevState = this.state;

        List<String> viewportLines = getViewportPlainLines();
        List<String> nonEmptyLines = collectNonEmptyLines(viewportLines);
        String latestTitle = shadowBuffer.latestTitle();
        boolean inAltScreen = shadowBuffer.isInAltScreen();

        if (!inAltScreen && proc.agentKind() != AgentKind.NONE) {
            stickyRemoteAgentKind = AgentKind.NONE;
        }

        AgentKind effectiveAgent = proc.agentKind();
        if (!proc.manualAltTuiActive()
                && effectiveAgent == AgentKind.NONE
                && hookSignal != null
                && hookSignal.isPresent()
                && hookSignal.resolvedAgentKind() != AgentKind.NONE) {
            long preAge = nowMillis - hookSignal.timestampMs();
            if (preAge <= HOOK_SIGNAL_MAX_AGE_MS
                    && preAge >= -HOOK_SIGNAL_FUTURE_SKEW_MS
                    && hookSignal.timestampMs() >= hookInvalidatedBeforeTsMs) {
                effectiveAgent = hookSignal.resolvedAgentKind();
            }
        }
        if (!proc.manualAltTuiActive() && effectiveAgent == AgentKind.NONE) {
            AgentKind inferredViewportAgent = inferAgentKindFromViewport(nonEmptyLines, latestTitle);
            if (inferredViewportAgent != AgentKind.NONE) {
                stickyRemoteAgentKind = inferredViewportAgent;
                effectiveAgent = inferredViewportAgent;
            } else if (inAltScreen && stickyRemoteAgentKind != AgentKind.NONE) {
                effectiveAgent = stickyRemoteAgentKind;
            } else if (!inAltScreen && proc.agentKind() == AgentKind.NONE) {
                stickyRemoteAgentKind = AgentKind.NONE;
            }
        }

        this.activeCommand = resolveActiveCommandLabel(proc, effectiveAgent, latestTitle);

        // 1. Manual Full-Screen TUI Override (vim CLAUDE.md, htop, less, or claude -> nvim)
        if (proc.manualAltTuiActive() || (inAltScreen && effectiveAgent == AgentKind.NONE)) {
            this.state = ActivityState.IDLE;
            this.cleanBellPending = false;
            this.agentIdlePromptStableSinceMs = -1L;
            this.lastActiveSubagentCount = 0;
            this.lastHiddenSubagentCount = 0;
            this.lastSubagents = Collections.emptyList();
            this.currentQuestionPrompt = null;
            return buildStepEvaluation(prevState, effectiveAgent, null);
        }

        // 1b. Deterministic Hook Signal Fusion (age-capped, future-skew-capped, turn-fresh)
        long hookAgeMs = (hookSignal != null && hookSignal.isPresent())
                ? (nowMillis - hookSignal.timestampMs())
                : Long.MAX_VALUE;
        HookSignal activeHook = (hookSignal != null
                && hookSignal.isPresent()
                && hookAgeMs <= HOOK_SIGNAL_MAX_AGE_MS
                && hookAgeMs >= -HOOK_SIGNAL_FUTURE_SKEW_MS
                && hookSignal.timestampMs() >= hookInvalidatedBeforeTsMs)
                ? hookSignal
                : null;
        boolean hookHasActiveSubagents = activeHook != null && activeHook.activeSubagents() > 0;
        boolean hookSaysNeedsInput = activeHook != null && isHookNeedsInput(activeHook.state());
        boolean hookSaysWorking = activeHook != null
                && (hookHasActiveSubagents || isHookWorking(activeHook.state()));
        boolean hookSaysTurnComplete = activeHook != null
                && !hookHasActiveSubagents
                && isHookTurnComplete(activeHook.state());

        refreshSubagentState(nonEmptyLines, hookHasActiveSubagents ? activeHook.activeSubagents() : 0);

        if (hookSaysNeedsInput && activeHook.timestampMs() > lastProcessedHookNeedsInputTsMs) {
            lastProcessedHookNeedsInputTsMs = activeHook.timestampMs();
            ensureTurnStarted(nowMillis);
            String preview = sanitizeAlertPreview(activeHook.preview());
            String fpSource = !preview.isEmpty() ? preview : ("hook:" + activeHook.state() + ":" + activeHook.timestampMs());
            PromptMatch tailMatch = getCachedPromptMatch(
                    nonEmptyLines, effectiveAgent, this.lastActiveSubagentCount > 0, false);
            AgentQuestionPrompt qp = tailMatch != null ? tailMatch.questionPrompt : null;
            String alertMsg = preview;
            if (preview.isEmpty() && tailMatch != null) {
                preview = tailMatch.sanitizedPreview;
                alertMsg = tailMatch.alertMessage;
                fpSource = tailMatch.fingerprintSource;
            }
            if (qp == null && !preview.isEmpty()) {
                qp = fallbackQuestionPromptFromPreview(preview);
            }
            return transitionAndMaybeEmitNeedsInput(
                    prevState, effectiveAgent, alertMsg, fpSource, qp, nowMillis, true);
        }

        // 2. Evaluate Active Working & Subagent/Task Indicators Up Front (W1..W4 for Agent, S1..S2 for Shell)
        //    so premature OSC 9/99/777 or parent Stop hooks never emit Turn Done while subagents/tasks are still running.
        String currentSubstantiveFp = getCachedSubstantiveViewportFingerprint(nonEmptyLines);
        boolean settlingAttachOrResize =
                (bootstrapped && !hasObservedLiveActivitySinceBootstrap
                        && bootstrappedAtMs >= 0L && (nowMillis - bootstrappedAtMs) <= BOOTSTRAP_SETTLE_GUARD_MS)
                || (this.state != ActivityState.WORKING
                        && lastResizeAtMs >= 0L && (nowMillis - lastResizeAtMs) <= RESIZE_REDRAW_GUARD_MS);
        if (settlingAttachOrResize) {
            idleSubstantiveViewportFingerprint = currentSubstantiveFp;
        }
        boolean substantiveViewportChanged = !settlingAttachOrResize
                && !currentSubstantiveFp.equals(idleSubstantiveViewportFingerprint);

        W2Scan w2Raw = scanW2Chrome(nonEmptyLines, latestTitle, nowMillis);
        boolean agentKnownAlive = effectiveAgent != AgentKind.NONE;
        boolean w2Fresh = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) <= W2_SCREEN_CHROME_TTL_MS;
        boolean persistentFooterAllowed = agentKnownAlive || w2Fresh;
        W2Scan w2 = new W2Scan(
                (w2Fresh && w2Raw.hardWorkingChrome)
                        || (persistentFooterAllowed && (w2Raw.hardInterruptFooter || w2Raw.brailleSpinner)),
                persistentFooterAllowed && w2Raw.hardInterruptFooter,
                persistentFooterAllowed && w2Raw.softEscToCancel,
                persistentFooterAllowed && w2Raw.activeBackgroundTasks,
                persistentFooterAllowed && w2Raw.brailleSpinner);
        boolean w3OscProgress = (activeOscProgressState == 1 || activeOscProgressState == 3)
                && activeOscProgressUpdatedAtMs >= 0L
                && (nowMillis - activeOscProgressUpdatedAtMs) <= OSC_PROGRESS_TTL_MS;

        boolean hasActiveTasksOrSubagentsForOscGate =
                proc.activeToolChildCount() > 0
                        || hookHasActiveSubagents
                        || hookSaysWorking
                        || w2.activeBackgroundTasks;

        // 3. Immediate OSC 9 / 99 / 777 Notification Queue Drain (gated on zero running tasks/subagents for TASK_FINISHED)
        List<AnsiTerminalBuffer.OscNotification> pendingOscList =
                shadowBuffer.drainOscNotificationsAfter(lastProcessedOscNotifSeq);
        for (AnsiTerminalBuffer.OscNotification oscNotif : pendingOscList) {
            lastProcessedOscNotifSeq = oscNotif.sequence();
            String combinedOsc = (oscNotif.title() + " " + oscNotif.body()).trim();
            if (OSC_NEEDS_INPUT_PATTERN.matcher(combinedOsc).find()) {
                boolean subagentWaitFalseAlarm =
                        (w2.activeBackgroundTasks || hookHasActiveSubagents)
                                && combinedOsc.toLowerCase(Locale.ROOT).contains("waiting")
                                && !combinedOsc.toLowerCase(Locale.ROOT).contains("input")
                                && !combinedOsc.toLowerCase(Locale.ROOT).contains("approv")
                                && !combinedOsc.toLowerCase(Locale.ROOT).contains("permiss")
                                && !combinedOsc.toLowerCase(Locale.ROOT).contains("confirm");
                if (!subagentWaitFalseAlarm) {
                    ensureTurnStarted(nowMillis);
                    String preview = sanitizeAlertPreview(
                            oscNotif.body().isEmpty() ? combinedOsc : oscNotif.body());
                    PromptMatch tailMatch = getCachedPromptMatch(
                            nonEmptyLines, effectiveAgent, this.lastActiveSubagentCount > 0, false);
                    AgentQuestionPrompt qp = (tailMatch != null && tailMatch.questionPrompt != null)
                            ? tailMatch.questionPrompt
                            : fallbackQuestionPromptFromPreview(preview);
                    return transitionAndMaybeEmitNeedsInput(
                            prevState, effectiveAgent, preview, combinedOsc, qp, nowMillis, true);
                }
            }
            if (this.state == ActivityState.WORKING
                    && !hasActiveTasksOrSubagentsForOscGate
                    && OSC_TASK_FINISHED_PATTERN.matcher(combinedOsc).find()) {
                this.state = ActivityState.TASK_FINISHED;
                this.currentQuestionPrompt = null;
                this.cleanBellPending = false;
                this.oscProgressClearedFastTrack = false;
                AlertEmission alert = null;
                boolean cooldownElapsed = lastFinishedAlertAtMs < 0L
                        || (nowMillis - lastFinishedAlertAtMs) >= TASK_FINISHED_COOLDOWN_MS;
                if (currentTurnId > lastFinishedAlertedTurnId && cooldownElapsed) {
                    lastFinishedAlertedTurnId = currentTurnId;
                    lastFinishedAlertAtMs = nowMillis;
                    String preview = sanitizeAlertPreview(
                            oscNotif.body().isEmpty() ? combinedOsc : oscNotif.body());
                    if (preview.isEmpty()) {
                        preview = extractTaskFinishedPreview(nonEmptyLines);
                    }
                    alert = new AlertEmission(
                            AlertKind.TASK_FINISHED,
                            ActivityState.TASK_FINISHED,
                            this.activeCommand,
                            preview,
                            currentTurnId,
                            nowMillis);
                }
                return buildStepEvaluation(prevState, effectiveAgent, alert);
            }
        }

        // F3: Expire crashed-subagent hook lock after ~60s of complete silence at a clean idle prompt
        if (hookHasActiveSubagents
                && proc.activeToolChildCount() == 0
                && !w2.hardWorkingChrome
                && !w2.softEscToCancel
                && !w2.activeBackgroundTasks
                && !w2.brailleSpinner
                && !w3OscProgress
                && hasPositiveIdleAgentPrompt(nonEmptyLines)) {
            long lastSubagentActivityMs = Math.max(
                    activeHook.timestampMs(),
                    Math.max(lastOutputMillis, lastUserInputMillis));
            if ((nowMillis - lastSubagentActivityMs) >= HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS) {
                hookHasActiveSubagents = false;
                hookSaysWorking = isHookWorking(activeHook.state())
                        && (nowMillis - activeHook.timestampMs()) < HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS;
                refreshSubagentState(nonEmptyLines, 0);
            }
        }

        boolean procExplicitActive;
        boolean screenExplicitActive;
        boolean streamingActive;
        boolean shellConfirmedIdleAtPrompt = false;
        if (effectiveAgent != AgentKind.NONE) {
            procExplicitActive = proc.activeToolChildCount() > 0;
            // F2: osc133CommandActive is scoped strictly to plain shells (AgentKind.NONE)
            screenExplicitActive =
                    w2.hardWorkingChrome
                            || w2.softEscToCancel
                            || w2.activeBackgroundTasks
                            || w2.brailleSpinner
                            || w3OscProgress
                            || hookSaysWorking;
            boolean streamingCandidate = streamingPrintableChars >= 128
                    && lastNonEchoOutputMillis >= 0L
                    && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS;
            streamingActive = streamingCandidate
                    && (this.state == ActivityState.WORKING || substantiveViewportChanged);
        } else {
            boolean fgJobOwnsTty = proc.foregroundPgid() > 0L
                    && proc.rootPid() > 0L
                    && proc.foregroundPgid() != proc.rootPid();
            shellConfirmedIdleAtPrompt = proc.rootPid() > 0L
                    && proc.foregroundPgid() == proc.rootPid()
                    && proc.activeToolChildCount() == 0
                    && !osc133CommandActive
                    && !hookSaysWorking;
            procExplicitActive = fgJobOwnsTty || proc.activeToolChildCount() > 0;
            screenExplicitActive = w3OscProgress || osc133CommandActive || hookSaysWorking;
            streamingActive = !shellConfirmedIdleAtPrompt
                    && lastCommandSubmitAtMs >= 0L
                    && lastNonEchoOutputMillis >= lastCommandSubmitAtMs
                    && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS;
        }
        boolean explicitActive = procExplicitActive || screenExplicitActive;

        // 3b. Deterministic Hook Signal Turn Completion (when activeSubagents == 0 and no live work remains)
        if (hookSaysTurnComplete
                && activeHook.timestampMs() > lastProcessedHookCompleteTsMs
                && (proc.activeToolChildCount() > 0 || w2.activeBackgroundTasks || w3OscProgress)) {
            // Parent orchestrator emitted a turn-end hook while child tasks or TUI subagents remain active;
            // consume this intermediate hook timestamp so it never fires mid-subagent.
            lastProcessedHookCompleteTsMs = activeHook.timestampMs();
        }
        if (hookSaysTurnComplete
                && activeHook.timestampMs() > lastProcessedHookCompleteTsMs
                && (this.state != ActivityState.WORKING || activeHook.timestampMs() >= turnStartedAtMs)
                && proc.activeToolChildCount() == 0
                && !w2.hardWorkingChrome
                && !w2.softEscToCancel
                && !w2.activeBackgroundTasks
                && !w2.brailleSpinner
                && !w2.hardInterruptFooter
                && !w3OscProgress
                && !streamingActive
                && (effectiveAgent != AgentKind.NONE || !osc133CommandActive)) {
            lastProcessedHookCompleteTsMs = activeHook.timestampMs();
            if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                startNewTurn(nowMillis);
            }
            this.cleanBellPending = false;
            this.oscProgressClearedFastTrack = false;
            this.osc133CommandEndedFastTrack = false;
            this.agentIdlePromptStableSinceMs = -1L;
            this.lastCommandSubmitAtMs = -1L;
            this.streamingPrintableChars = 0;
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;
            this.state = ActivityState.TASK_FINISHED;
            this.currentQuestionPrompt = null;
            AlertEmission alert = null;
            if (currentTurnId > lastFinishedAlertedTurnId) {
                lastFinishedAlertedTurnId = currentTurnId;
                lastFinishedAlertAtMs = nowMillis;
                String preview = sanitizeAlertPreview(activeHook.preview());
                if (preview.isEmpty()) {
                    preview = extractTaskFinishedPreview(nonEmptyLines);
                }
                alert = new AlertEmission(
                        AlertKind.TASK_FINISHED,
                        ActivityState.TASK_FINISHED,
                        this.activeCommand,
                        preview,
                        currentTurnId,
                        nowMillis);
            }
            return buildStepEvaluation(prevState, effectiveAgent, alert);
        }

        // 4. Visual Blocker / Approval Heuristics (NEEDS_INPUT)
        boolean typingSettled = lastUserInputMillis < 0L
                || userInputSubmittedLine
                || (nowMillis - lastUserInputMillis) >= USER_TYPING_QUIESCENCE_MS;
        long requiredInputQuiescence = cleanBellPending
                ? NEEDS_INPUT_BELL_FAST_QUIESCENCE_MS
                : NEEDS_INPUT_QUIESCENCE_MS;
        boolean outputQuiescentForPrompt = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) >= requiredInputQuiescence;

        boolean hardForegroundSpinnerBusy = w2.hardWorkingChrome || w2.brailleSpinner;
        boolean hasActiveSubagentsNow = this.lastActiveSubagentCount > 0;

        if (awaitingPostApprovalRedraw) {
            boolean viewportChangedSinceApproval = shadowBuffer.outputRevision() != approvalViewportRevision
                    && lastOutputMillis > lastApprovalInputAtMs;
            boolean graceElapsed = lastApprovalInputAtMs >= 0L
                    && (nowMillis - lastApprovalInputAtMs) >= POST_APPROVAL_REDRAW_GRACE_MS;
            if (viewportChangedSinceApproval || graceElapsed) {
                PromptMatch curPrompt = getCachedPromptMatch(
                        nonEmptyLines, effectiveAgent, hasActiveSubagentsNow, hardForegroundSpinnerBusy);
                String curFp = curPrompt == null ? "" : normalizePromptFingerprint(curPrompt.fingerprintSource);
                boolean stillSamePrompt = !curFp.isEmpty() && curFp.equals(lastAlertedPromptFingerprint);
                if (!stillSamePrompt || (graceElapsed && viewportChangedSinceApproval)) {
                    awaitingPostApprovalRedraw = false;
                    resumedWorkingSinceLastPrompt = true;
                }
            }
        }

        boolean agentBusyWithRunningTasksOrSubagents =
                w2.hardWorkingChrome
                        || w2.brailleSpinner
                        || w2.activeBackgroundTasks
                        || w2.softEscToCancel
                        || hookSaysWorking
                        || (effectiveAgent != AgentKind.NONE && proc.activeToolChildCount() > 0);
        if (!shellConfirmedIdleAtPrompt && typingSettled && outputQuiescentForPrompt) {
            PromptMatch promptMatch = getCachedPromptMatch(
                    nonEmptyLines, effectiveAgent, hasActiveSubagentsNow, hardForegroundSpinnerBusy);
            if (promptMatch != null
                    && (!agentBusyWithRunningTasksOrSubagents || promptMatch.highConfidenceInteractive)) {
                String matchFp = normalizePromptFingerprint(promptMatch.fingerprintSource);
                boolean sameAsJustApproved = awaitingPostApprovalRedraw
                        && !matchFp.isEmpty()
                        && matchFp.equals(lastAlertedPromptFingerprint);
                if (!sameAsJustApproved) {
                    if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                        startNewTurn(nowMillis);
                    }
                    this.cleanBellPending = false;
                    return transitionAndMaybeEmitNeedsInput(
                            prevState,
                            effectiveAgent,
                            promptMatch.alertMessage,
                            promptMatch.fingerprintSource,
                            promptMatch.questionPrompt,
                            nowMillis,
                            false);
                }
            }
        }

        if (this.state == ActivityState.NEEDS_INPUT) {
            boolean confirmedResume = proc.activeToolChildCount() > 0
                    || w2.hardWorkingChrome
                    || w3OscProgress
                    || (streamingPrintableChars >= 128
                            && lastNonEchoOutputMillis > lastOutputMillis - 500L
                            && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS);
            if (!confirmedResume) {
                return buildStepEvaluation(prevState, effectiveAgent, null);
            }
            this.state = ActivityState.WORKING;
            this.currentQuestionPrompt = null;
            this.resumedWorkingSinceLastPrompt = true;
            this.explicitWorkEndedAtMs = -1L;
        }

        // 5. Transition into WORKING or maintain WORKING
        if (explicitActive || streamingActive) {
            if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                long startAnchor = (!explicitActive && firstStreamingCandidateAtMs >= 0L)
                        ? firstStreamingCandidateAtMs
                        : nowMillis;
                startNewTurn(startAnchor);
            }
            if (effectiveAgent != AgentKind.NONE && hasPositiveIdleAgentPrompt(nonEmptyLines)) {
                this.persistentPromptObservedDuringTurn = true;
            }
            if (substantiveViewportChanged) {
                this.turnSawSubstantiveViewportChange = true;
            }
            if (explicitActive) {
                this.turnSawExplicitWork = true;
                if (screenExplicitActive) {
                    this.turnSawScreenExplicitWork = true;
                }
                this.lastExplicitWorkAtMs = nowMillis;
                if (procExplicitActive) {
                    this.lastExplicitProcActiveAtMs = nowMillis;
                }
                this.lastEvalProcActive = procExplicitActive;
                this.lastEvalScreenActive = screenExplicitActive;
                this.turnLastExplicitWorkWasProc = procExplicitActive;
                this.lastExplicitWorkSubstantiveFp = currentSubstantiveFp;
                this.explicitWorkEndedAtMs = -1L;
            }
            this.agentIdlePromptStableSinceMs = -1L;
            this.state = ActivityState.WORKING;
            this.currentQuestionPrompt = null;
            return buildStepEvaluation(prevState, effectiveAgent, null);
        }

        // 6. Quiescence & Completion Check when in WORKING and all active indicators cleared
        if (this.state == ActivityState.WORKING) {
            if (substantiveViewportChanged) {
                this.turnSawSubstantiveViewportChange = true;
            }
            if (lastExplicitWorkAtMs >= turnStartedAtMs && explicitWorkEndedAtMs < 0L) {
                if (lastEvalProcActive) {
                    if ((nowMillis - lastExplicitProcActiveAtMs) > 1_500L
                            && lastNonEchoOutputInTurnAtMs > lastExplicitProcActiveAtMs) {
                        explicitWorkEndedAtMs = lastNonEchoOutputInTurnAtMs;
                    } else {
                        explicitWorkEndedAtMs = nowMillis;
                    }
                } else if (lastEvalScreenActive) {
                    explicitWorkEndedAtMs = Math.max(
                            turnStartedAtMs,
                            lastOutputMillis >= 0L ? lastOutputMillis : nowMillis);
                } else {
                    explicitWorkEndedAtMs = nowMillis;
                }
                lastEvalProcActive = false;
                lastEvalScreenActive = false;
            }
            long effectiveWorkEndAtMs = Math.max(explicitWorkEndedAtMs, lastNonEchoOutputInTurnAtMs);
            if (effectiveWorkEndAtMs < turnStartedAtMs) {
                effectiveWorkEndAtMs = Math.max(turnStartedAtMs, lastNonEchoOutputMillis);
            }

            if (effectiveAgent != AgentKind.NONE) {
                boolean hasIdlePrompt = hasPositiveIdleAgentPrompt(nonEmptyLines);
                boolean hasActiveIndicators = proc.activeToolChildCount() > 0
                        || w2.hardWorkingChrome
                        || w2.softEscToCancel
                        || w2.activeBackgroundTasks
                        || w2.brailleSpinner
                        || w3OscProgress
                        || hookSaysWorking;
                if (!hasIdlePrompt || hasActiveIndicators) {
                    this.agentIdlePromptStableSinceMs = -1L;
                    return buildStepEvaluation(prevState, effectiveAgent, null);
                }
                long agentSilenceAnchorMs = Math.max(
                        effectiveWorkEndAtMs,
                        Math.max(lastNonEchoOutputMillis, lastOutputMillis));
                if (this.agentIdlePromptStableSinceMs < 0L) {
                    this.agentIdlePromptStableSinceMs = Math.min(
                            nowMillis,
                            Math.max(turnStartedAtMs, agentSilenceAnchorMs));
                }
                boolean substantiveOutputAfterExplicitWork =
                        !currentSubstantiveFp.equals(lastExplicitWorkSubstantiveFp)
                                && (!turnLastExplicitWorkWasProc
                                        || (explicitWorkEndedAtMs >= 0L
                                                && lastNonEchoOutputInTurnAtMs > explicitWorkEndedAtMs));
                boolean isBootstrappedIdleSidecar = bootstrapped && !hasObservedLiveActivitySinceBootstrap;
                long requiredAgentSettleMs = (persistentPromptObservedDuringTurn
                        && !substantiveOutputAfterExplicitWork
                        && !isBootstrappedIdleSidecar)
                        ? AGENT_PERSISTENT_PROMPT_THINK_SETTLE_MS
                        : AGENT_TURN_END_SETTLE_MS;
                long stableElapsedMs = nowMillis - this.agentIdlePromptStableSinceMs;
                if (stableElapsedMs < requiredAgentSettleMs) {
                    return buildStepEvaluation(prevState, effectiveAgent, null);
                }
            } else {
                long silenceAnchorMs = Math.max(effectiveWorkEndAtMs, lastNonEchoOutputMillis);
                long requiredFinishQuiescence = (cleanBellPending || oscProgressClearedFastTrack || osc133CommandEndedFastTrack)
                        ? TASK_FINISHED_FAST_QUIESCENCE_MS
                        : TASK_FINISHED_QUIESCENCE_MS;
                long quietElapsedMs = nowMillis - silenceAnchorMs;

                if (quietElapsedMs < requiredFinishQuiescence) {
                    return buildStepEvaluation(prevState, effectiveAgent, null);
                }
            }

            long workDurationMs = effectiveWorkEndAtMs - turnStartedAtMs;
            long minWorkingDurationMs;
            if (effectiveAgent != AgentKind.NONE) {
                minWorkingDurationMs = turnSawExplicitWork
                        ? AGENT_MIN_WORKING_DURATION_MS
                        : STREAMING_ONLY_MIN_WORKING_DURATION_MS;
            } else {
                minWorkingDurationMs = SHELL_MIN_WORKING_DURATION_MS;
            }

            boolean silentBootstrappedSidecarGraduation = bootstrapped
                    && !hasObservedLiveActivitySinceBootstrap
                    && !turnSawScreenExplicitWork
                    && !turnSawSubstantiveViewportChange;
            boolean unsubstantiatedStreamingOnly = !turnSawExplicitWork
                    && !turnSawSubstantiveViewportChange;

            this.cleanBellPending = false;
            this.oscProgressClearedFastTrack = false;
            this.osc133CommandEndedFastTrack = false;
            this.agentIdlePromptStableSinceMs = -1L;
            this.lastCommandSubmitAtMs = -1L;
            this.streamingPrintableChars = 0;
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;
            this.currentQuestionPrompt = null;

            if (workDurationMs < minWorkingDurationMs
                    || silentBootstrappedSidecarGraduation
                    || unsubstantiatedStreamingOnly) {
                this.state = ActivityState.IDLE;
                return buildStepEvaluation(prevState, effectiveAgent, null);
            }

            this.state = ActivityState.TASK_FINISHED;
            AlertEmission alert = null;
            boolean cooldownElapsed = lastFinishedAlertAtMs < 0L
                    || (nowMillis - lastFinishedAlertAtMs) >= TASK_FINISHED_COOLDOWN_MS;
            if (currentTurnId > lastFinishedAlertedTurnId && cooldownElapsed) {
                lastFinishedAlertedTurnId = currentTurnId;
                lastFinishedAlertAtMs = nowMillis;
                String preview = extractTaskFinishedPreview(nonEmptyLines);
                alert = new AlertEmission(
                        AlertKind.TASK_FINISHED,
                        ActivityState.TASK_FINISHED,
                        this.activeCommand,
                        preview,
                        currentTurnId,
                        nowMillis);
            }
            return buildStepEvaluation(prevState, effectiveAgent, alert);
        }

        if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;
            this.currentQuestionPrompt = null;
        }
        return buildStepEvaluation(prevState, effectiveAgent, null);
    }

    public synchronized AlertEmission onSessionExited(int exitCode, long nowMillis) {
        this.state = ActivityState.IDLE;
        this.lastActiveSubagentCount = 0;
        this.lastHiddenSubagentCount = 0;
        this.lastSubagents = Collections.emptyList();
        this.currentQuestionPrompt = null;
        String msg = sanitizeAlertPreview("Session exited (code " + exitCode + ")");
        return new AlertEmission(
                AlertKind.SESSION_EXITED,
                ActivityState.IDLE,
                this.activeCommand,
                msg,
                this.currentTurnId,
                nowMillis);
    }

    public synchronized ActivityState currentState() {
        return state;
    }

    public synchronized String activeCommand() {
        return activeCommand;
    }

    public synchronized long currentTurnId() {
        return currentTurnId;
    }

    public synchronized int activeSubagentCount() {
        return lastActiveSubagentCount;
    }

    public synchronized int hiddenSubagentCount() {
        return lastHiddenSubagentCount;
    }

    public synchronized List<SubagentInfo> subagents() {
        return lastSubagents;
    }

    public synchronized AgentQuestionPrompt questionPrompt() {
        return currentQuestionPrompt;
    }

    public static boolean isSafeRawKeySequence(String wireValue) {
        return wireValue != null
                && !wireValue.isEmpty()
                && wireValue.length() <= 64
                && SAFE_RAW_KEY_SEQUENCE_PATTERN.matcher(wireValue).matches();
    }

    public static String truncateCodePointSafe(String text, int maxChars, boolean withEllipsis) {
        if (text == null || maxChars <= 0) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        int limit = (withEllipsis && maxChars > 1) ? (maxChars - 1) : maxChars;
        int end = limit;
        if (end > 0
                && end < text.length()
                && Character.isHighSurrogate(text.charAt(end - 1))
                && Character.isLowSurrogate(text.charAt(end))) {
            end--;
        }
        String head = text.substring(0, Math.max(0, end));
        return (withEllipsis && maxChars > 1) ? (head + "…") : head;
    }

    public static String stripControlsPreservingText(String rawText, int maxChars) {
        if (rawText == null || rawText.isEmpty() || maxChars <= 0) {
            return "";
        }
        String stripped = stripAnsiSequences(rawText);
        StringBuilder sb = new StringBuilder(Math.min(stripped.length(), maxChars));
        for (int i = 0; i < stripped.length(); ) {
            int cp = stripped.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\n' || cp == '\t') {
                sb.appendCodePoint(cp);
            } else if (cp == '\r') {
                continue;
            } else if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            } else {
                sb.appendCodePoint(cp);
            }
        }
        return truncateCodePointSafe(sb.toString(), maxChars, true);
    }

    public static String sanitizeAndRedact(String rawText, int maxChars) {
        if (rawText == null || rawText.isEmpty() || maxChars <= 0) {
            return "";
        }
        String clean = stripControlsPreservingText(rawText, Integer.MAX_VALUE);
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(clean).find()
                || SECRET_PROMPT_REDACT_PATTERN.matcher(
                        BOX_DRAWING_STRIP.matcher(clean).replaceAll(" ")).find()) {
            return truncateCodePointSafe(REDACTED_AUTH_PROMPT_MSG, maxChars, true);
        }
        return truncateCodePointSafe(clean, maxChars, true);
    }

    public static String redactSecretsIfPresent(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return rawText;
        }
        return sanitizeAndRedact(rawText, Integer.MAX_VALUE);
    }

    public static String sanitizeMultilineAlertMessage(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        String s = stripAnsiSequences(rawText);
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(s).find()) {
            return "Authentication prompt waiting for input";
        }
        String[] rawLines = s.split("\\r?\\n");
        StringBuilder out = new StringBuilder(Math.min(s.length(), MAX_FULL_QUESTION_CHARS));
        for (String rawLine : rawLines) {
            String line = BOX_DRAWING_STRIP.matcher(rawLine).replaceAll(" ");
            line = INLINE_TUI_CHROME_STRIP.matcher(line).replaceAll(" ");
            StringBuilder lb = new StringBuilder(line.length());
            boolean prevSpace = false;
            for (int i = 0; i < line.length(); ) {
                int cp = line.codePointAt(i);
                i += Character.charCount(cp);
                if (cp == '\t' || cp == ' ') {
                    if (!prevSpace && lb.length() > 0) {
                        lb.append(' ');
                        prevSpace = true;
                    }
                    continue;
                }
                if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                    continue;
                }
                lb.appendCodePoint(cp);
                prevSpace = false;
            }
            String cleaned = lb.toString().trim();
            while (!cleaned.isEmpty() && (cleaned.charAt(0) == '·' || cleaned.charAt(0) == '|')) {
                cleaned = cleaned.substring(1).trim();
            }
            while (!cleaned.isEmpty()
                    && (cleaned.charAt(cleaned.length() - 1) == '·' || cleaned.charAt(cleaned.length() - 1) == '|')) {
                cleaned = cleaned.substring(0, cleaned.length() - 1).trim();
            }
            if (!cleaned.isEmpty()) {
                if (out.length() > 0) {
                    out.append('\n');
                }
                out.append(cleaned);
            }
        }
        String joined = out.toString().trim();
        if (joined.isEmpty()) {
            return "";
        }
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(joined).find()) {
            return "Authentication prompt waiting for input";
        }
        if (joined.length() > MAX_FULL_QUESTION_CHARS) {
            return truncateCodePointSafe(joined, MAX_FULL_QUESTION_CHARS, true);
        }
        return joined;
    }

    public static String sanitizeAlertPreview(String rawLine) {
        if (rawLine == null || rawLine.isEmpty()) {
            return "";
        }
        String s = stripAnsiSequences(rawLine);
        s = BOX_DRAWING_STRIP.matcher(s).replaceAll(" ");
        s = INLINE_TUI_CHROME_STRIP.matcher(s).replaceAll(" ");

        StringBuilder sb = new StringBuilder(s.length());
        boolean prevSpace = false;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\r' || cp == '\n' || cp == '\t' || cp == ' ') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
                continue;
            }
            if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            }
            sb.appendCodePoint(cp);
            prevSpace = false;
        }
        String cleaned = sb.toString().trim();
        while (!cleaned.isEmpty() && (cleaned.charAt(0) == '·' || cleaned.charAt(0) == '|')) {
            cleaned = cleaned.substring(1).trim();
        }
        while (!cleaned.isEmpty() && (cleaned.charAt(cleaned.length() - 1) == '·' || cleaned.charAt(cleaned.length() - 1) == '|')) {
            cleaned = cleaned.substring(0, cleaned.length() - 1).trim();
        }
        if (cleaned.isEmpty()) {
            return "";
        }
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(cleaned).find()) {
            return "Authentication prompt waiting for input";
        }
        if (cleaned.length() > MAX_ALERT_PREVIEW_CHARS) {
            return truncateCodePointSafe(cleaned, MAX_ALERT_PREVIEW_CHARS, true);
        }
        return cleaned;
    }

    private void startNewTurn(long startAtMs) {
        currentTurnId++;
        turnStartedAtMs = startAtMs;
        turnSawExplicitWork = false;
        turnSawScreenExplicitWork = false;
        turnSawSubstantiveViewportChange = false;
        lastExplicitWorkAtMs = -1L;
        lastExplicitProcActiveAtMs = -1L;
        lastEvalProcActive = false;
        lastEvalScreenActive = false;
        explicitWorkEndedAtMs = -1L;
        agentIdlePromptStableSinceMs = -1L;
        lastNonEchoOutputInTurnAtMs = (lastNonEchoOutputMillis >= startAtMs) ? lastNonEchoOutputMillis : -1L;
        resumedWorkingSinceLastPrompt = false;
        awaitingPostApprovalRedraw = false;
        pausePromptLatched = false;
        lastApprovalInputAtMs = -1L;
        approvalViewportRevision = -1L;
        persistentPromptObservedDuringTurn = false;
        turnLastExplicitWorkWasProc = false;
        lastExplicitWorkSubstantiveFp = "";
        oscProgressClearedFastTrack = false;
        osc133CommandEndedFastTrack = false;
    }

    private void ensureTurnStarted(long nowMillis) {
        if (currentTurnId == 0L || state == ActivityState.IDLE || state == ActivityState.TASK_FINISHED) {
            startNewTurn(nowMillis);
        }
    }

    private StepEvaluation buildStepEvaluation(
            ActivityState prevState,
            AgentKind effectiveAgent,
            AlertEmission alert) {
        return new StepEvaluation(
                prevState,
                this.state,
                effectiveAgent,
                this.activeCommand,
                prevState != this.state,
                alert,
                this.lastActiveSubagentCount,
                this.lastHiddenSubagentCount,
                this.lastSubagents,
                this.state == ActivityState.NEEDS_INPUT ? this.currentQuestionPrompt : null);
    }

    private StepEvaluation transitionAndMaybeEmitNeedsInput(
            ActivityState prevState,
            AgentKind effectiveAgent,
            String alertMessage,
            String rawFingerprintText,
            AgentQuestionPrompt questionPrompt,
            long nowMillis,
            boolean forceOscImmediate) {
        String fingerprint = normalizePromptFingerprint(rawFingerprintText);
        boolean samePromptAsLast = !fingerprint.isEmpty() && fingerprint.equals(lastAlertedPromptFingerprint);
        boolean shouldEmit = (prevState != ActivityState.NEEDS_INPUT || forceOscImmediate)
                && (!samePromptAsLast || resumedWorkingSinceLastPrompt);

        this.state = ActivityState.NEEDS_INPUT;
        this.currentQuestionPrompt = questionPrompt;
        this.pausePromptLatched = (rawFingerprintText != null
                        && PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(rawFingerprintText).find())
                || (alertMessage != null
                        && PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(alertMessage).find());
        this.agentIdlePromptStableSinceMs = -1L;
        AlertEmission alert = null;
        if (shouldEmit) {
            lastNeedsInputTurnId = currentTurnId;
            lastAlertedPromptFingerprint = fingerprint;
            resumedWorkingSinceLastPrompt = false;
            String msg = (alertMessage == null || alertMessage.isEmpty())
                    ? "Session waiting for input"
                    : alertMessage;
            msg = redactSecretsIfPresent(msg);
            if (msg.length() > MAX_FULL_QUESTION_CHARS) {
                msg = msg.substring(0, MAX_FULL_QUESTION_CHARS - 1).trim() + "…";
            }
            alert = new AlertEmission(
                    AlertKind.NEEDS_INPUT,
                    ActivityState.NEEDS_INPUT,
                    this.activeCommand,
                    msg,
                    currentTurnId,
                    nowMillis);
        }
        return buildStepEvaluation(prevState, effectiveAgent, alert);
    }

    private static String normalizePromptFingerprint(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        boolean prevWs = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '❯' || c == '›') {
                continue;
            }
            if (Character.isWhitespace(c)) {
                if (!prevWs && sb.length() > 0) {
                    sb.append(' ');
                    prevWs = true;
                }
            } else if (Character.isDigit(c)) {
                sb.append('#');
                prevWs = false;
            } else {
                sb.append(Character.toLowerCase(c));
                prevWs = false;
            }
        }
        return sb.toString().trim();
    }

    private void handleStandaloneBells(long bellDelta, long nowMillis) {
        if (lastUserInputMillis >= 0L && (nowMillis - lastUserInputMillis) <= USER_INPUT_ECHO_GUARD_MS) {
            return;
        }
        for (long i = 0; i < bellDelta; i++) {
            recentBellTimestamps.addLast(nowMillis);
        }
        int bellsIn1s = recentBellTimestamps.size();
        if (bellsIn1s > BELL_STORM_MAX_PER_SEC || (recentBytesIn1s > 4096 && bellsIn1s > 2)) {
            bellStormSuppressedUntilMs = nowMillis + BELL_STORM_SUPPRESS_MS;
            cleanBellPending = false;
            return;
        }
        if (nowMillis < bellStormSuppressedUntilMs) {
            return;
        }
        if (!cleanBellPending || lastAcceptedBellMs < 0L || (nowMillis - lastAcceptedBellMs) >= BELL_COALESCE_WINDOW_MS) {
            cleanBellPending = true;
            lastAcceptedBellMs = nowMillis;
        }
    }

    private void pruneSliding1sWindows(long nowMillis) {
        long cutoff = nowMillis - 1_000L;
        while (!recentBellTimestamps.isEmpty() && recentBellTimestamps.peekFirst() < cutoff) {
            recentBellTimestamps.pollFirst();
        }
        while (!recentByteSamples.isEmpty() && recentByteSamples.peekFirst().tsMs < cutoff) {
            ByteSample old = recentByteSamples.pollFirst();
            recentBytesIn1s = Math.max(0, recentBytesIn1s - old.bytes);
        }
    }

    private List<String> getViewportPlainLines() {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedViewportRevision) {
            return cachedViewportLines;
        }
        List<String> snap = shadowBuffer.snapshotViewportPlainLines();
        cachedViewportLines = snap;
        cachedViewportRevision = rev;
        return snap;
    }

    private static List<String> collectNonEmptyLines(List<String> lines) {
        List<String> out = new ArrayList<>(lines.size());
        for (String ln : lines) {
            if (ln != null && !ln.trim().isEmpty()) {
                out.add(ln);
            }
        }
        return out;
    }

    private String getCachedSubstantiveViewportFingerprint(List<String> nonEmptyLines) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedSubstantiveFpRevision) {
            return cachedSubstantiveFp;
        }
        String fp = computeSubstantiveViewportFingerprint(nonEmptyLines);
        cachedSubstantiveFp = fp;
        cachedSubstantiveFpRevision = rev;
        return fp;
    }

    private static boolean isActiveSubagentOrTaskTrayLine(String rawLine, boolean isBelowIdlePrompt) {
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

    private static int findBottomIdlePromptIndex(List<String> nonEmptyLines) {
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

    private static String computeSubstantiveViewportFingerprint(List<String> nonEmptyLines) {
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

    private record W2Scan(
            boolean hardWorkingChrome,
            boolean hardInterruptFooter,
            boolean softEscToCancel,
            boolean activeBackgroundTasks,
            boolean brailleSpinner) {}

    private static boolean hasPositiveIdleAgentPrompt(List<String> nonEmptyLines) {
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

    private record W2ViewportRaw(
            boolean hard,
            boolean hardInterrupt,
            boolean softCancel,
            boolean activeBgTasks,
            boolean brailleSpinnerInBottomChrome,
            boolean upperBrailleSpinner,
            char observedSpinner,
            boolean spinnerPairedWithCompanion) {}

    private record TranscriptSubagentCandidate(
            String name,
            String status,
            boolean tentativelyLaunched) {}

    private record SubagentRawScan(
            List<SubagentInfo> activeTrayItems,
            List<TranscriptSubagentCandidate> transcriptCandidates,
            int hiddenCount,
            int footerCount) {}

    private void refreshSubagentState(List<String> viewportNonEmptyLines, int hookActiveSubagents) {
        long rev = shadowBuffer.outputRevision();
        SubagentRawScan raw;
        if (rev == cachedSubagentRevision && cachedSubagentRawScan != null) {
            raw = cachedSubagentRawScan;
        } else {
            raw = scanSubagentsFromViewportAndHistory(viewportNonEmptyLines);
            cachedSubagentRawScan = raw;
            cachedSubagentRevision = rev;
        }
        int activeCount = Math.max(
                raw.activeTrayItems.size() + raw.hiddenCount,
                Math.max(raw.footerCount, Math.max(0, hookActiveSubagents)));
        this.lastActiveSubagentCount = activeCount;
        this.lastHiddenSubagentCount = raw.hiddenCount;

        if (raw.activeTrayItems.isEmpty() && raw.transcriptCandidates.isEmpty()) {
            this.lastSubagents = Collections.emptyList();
            return;
        }
        Map<String, SubagentInfo> dedup = new LinkedHashMap<>();
        for (SubagentInfo trayItem : raw.activeTrayItems) {
            String key = trayItem.name().toLowerCase(Locale.ROOT);
            if (!key.isEmpty() && dedup.size() < MAX_TRACKED_SUBAGENTS) {
                dedup.put(key, trayItem);
            }
        }
        List<TranscriptSubagentCandidate> tcList = raw.transcriptCandidates;
        for (int i = tcList.size() - 1; i >= 0 && dedup.size() < MAX_TRACKED_SUBAGENTS; i--) {
            TranscriptSubagentCandidate tc = tcList.get(i);
            String key = tc.name.toLowerCase(Locale.ROOT);
            if (key.isEmpty() || dedup.containsKey(key)) {
                continue;
            }
            boolean isActive = tc.tentativelyLaunched && activeCount > raw.activeTrayItems.size();
            dedup.put(key, new SubagentInfo(tc.name, "", tc.status, "", isActive));
        }
        this.lastSubagents = dedup.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(dedup.values()));
    }

    private SubagentRawScan scanSubagentsFromViewportAndHistory(List<String> viewportNonEmptyLines) {
        List<SubagentInfo> activeTray = new ArrayList<>(4);
        int hiddenCount = 0;
        int footerCount = 0;
        int n = viewportNonEmptyLines.size();
        int bottomPromptIdx = findBottomIdlePromptIndex(viewportNonEmptyLines);
        boolean sawFinishedProseBelow = false;

        for (int i = n - 1; i >= 0; i--) {
            String line = viewportNonEmptyLines.get(i);
            String trimmed = line.trim();
            boolean belowPrompt = bottomPromptIdx >= 0 && i > bottomPromptIdx;

            int moreCount = extractHiddenMoreCount(line);
            if (moreCount > 0 && (belowPrompt || !sawFinishedProseBelow)) {
                hiddenCount = Math.max(hiddenCount, moreCount);
                continue;
            }

            if (belowPrompt || !sawFinishedProseBelow) {
                String unquoted = stripInlineCodeAndDoubleQuotes(line);
                Matcher fm = FOOTER_SUBAGENT_COUNT_EXTRACT.matcher(unquoted);
                while (fm.find()) {
                    for (int g = 1; g <= fm.groupCount(); g++) {
                        String ds = fm.group(g);
                        if (ds != null) {
                            try {
                                footerCount = Math.max(footerCount, Integer.parseInt(ds));
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                }
            }

            Matcher hm = SUBAGENT_HEADER_LINE_PATTERN.matcher(line);
            if (hm.matches()) {
                String cleanName = stripSelfPrefix(hm.group(1));
                String rest = hm.group(2) == null ? "" : hm.group(2);
                if (!LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find() && i + 1 < n) {
                    String wrappedContinuation = peekWrappedSubagentContinuation(viewportNonEmptyLines, i + 1, belowPrompt);
                    if (!wrappedContinuation.isEmpty()) {
                        rest = rest.trim().isEmpty()
                                ? (" · " + wrappedContinuation)
                                : (rest + " · " + wrappedContinuation);
                    }
                }
                boolean isCompletedToolHeader = COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(rest).find()
                        || rest.trim().startsWith("(");
                boolean hasLiveTimer = LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find();
                boolean hasDotDetails = LEADING_DOT_SEP_PATTERN.matcher(rest).find();
                if (!cleanName.isEmpty()
                        && !isCompletedToolHeader
                        && (belowPrompt || hasLiveTimer || (!sawFinishedProseBelow && hasDotDetails))) {
                    activeTray.add(parseActiveTraySubagent(cleanName, rest));
                    continue;
                }
            }

            if (belowPrompt && i > bottomPromptIdx + 1 && isWrappedSubagentContinuationLine(line)) {
                Matcher prevHm = SUBAGENT_HEADER_LINE_PATTERN.matcher(viewportNonEmptyLines.get(i - 1));
                if (prevHm.matches()) {
                    continue;
                }
            }

            if (!belowPrompt
                    && !BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    && !BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    && !BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                    && !TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    && !TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    && !ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()) {
                sawFinishedProseBelow = true;
            }
        }
        Collections.reverse(activeTray);

        Map<String, TranscriptSubagentCandidate> transcriptByKey = new LinkedHashMap<>();
        List<AnsiTerminalBuffer.StyledLine> allStyled = shadowBuffer.snapshotLines();
        for (AnsiTerminalBuffer.StyledLine sl : allStyled) {
            String line = sl.plainText();
            if (line == null || line.trim().isEmpty()) {
                continue;
            }
            Matcher lm = SUBAGENT_LIFECYCLE_LINE_PATTERN.matcher(line);
            if (lm.find()) {
                String name = stripSelfPrefix(lm.group(1));
                String verb = lm.group(3).toLowerCase(Locale.ROOT);
                if (!name.isEmpty()) {
                    String key = name.toLowerCase(Locale.ROOT);
                    boolean launched = "launched".equals(verb);
                    transcriptByKey.remove(key);
                    transcriptByKey.put(key, new TranscriptSubagentCandidate(name, verb, launched));
                }
                continue;
            }
            Matcher hm = SUBAGENT_HEADER_LINE_PATTERN.matcher(line);
            if (hm.matches()) {
                String name = stripSelfPrefix(hm.group(1));
                String rest = hm.group(2) == null ? "" : hm.group(2);
                if (name.isEmpty()) {
                    continue;
                }
                boolean hasExpandHint = COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(rest).find();
                boolean hasLiveTimer = LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find();
                if (hasExpandHint || rest.trim().startsWith("(") || !hasLiveTimer) {
                    String key = name.toLowerCase(Locale.ROOT);
                    transcriptByKey.remove(key);
                    transcriptByKey.put(key, new TranscriptSubagentCandidate(
                            name, hasExpandHint ? "completed" : "", false));
                }
            }
        }

        return new SubagentRawScan(
                activeTray,
                new ArrayList<>(transcriptByKey.values()),
                hiddenCount,
                footerCount);
    }

    public static String stripSelfPrefix(String rawName) {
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

    private static String peekWrappedSubagentContinuation(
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

    private static boolean isWrappedSubagentContinuationLine(String line) {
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

    public static ClientSubagentSnapshot scanClientBufferSubagents(
            List<AnsiTerminalBuffer.StyledLine> displayLines,
            int maxHistoryLines,
            int serverActiveCount,
            int serverHiddenCount,
            List<SubagentInfo> serverSubagents) {
        int safeSrvActive = Math.max(0, serverActiveCount);
        int safeSrvHidden = Math.max(0, serverHiddenCount);
        List<SubagentInfo> safeSrvList =
                serverSubagents == null ? Collections.emptyList() : serverSubagents;
        if (displayLines == null || displayLines.isEmpty()) {
            return new ClientSubagentSnapshot(safeSrvActive, safeSrvHidden, safeSrvList);
        }

        int totalLines = displayLines.size();
        List<String> tailNonEmpty = new ArrayList<>(40);
        for (int i = totalLines - 1; i >= 0 && tailNonEmpty.size() < 40; i--) {
            AnsiTerminalBuffer.StyledLine sl = displayLines.get(i);
            String plain = (sl != null && sl.plainText() != null) ? sl.plainText() : "";
            if (!plain.trim().isEmpty()) {
                tailNonEmpty.add(plain);
            }
        }
        Collections.reverse(tailNonEmpty);

        List<SubagentInfo> activeTray = new ArrayList<>(6);
        int hiddenCount = 0;
        int footerCount = 0;
        int n = tailNonEmpty.size();
        int bottomPromptIdx = -1;
        for (int i = n - 1; i >= 0; i--) {
            String cand = tailNonEmpty.get(i);
            String cTrim = cand.trim();
            if (BARE_IDLE_PROMPT_LINE.matcher(cand).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(cTrim).matches()
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(cTrim).matches()) {
                bottomPromptIdx = i;
                break;
            }
        }

        boolean sawFinishedProseBelow = false;
        for (int i = n - 1; i >= 0; i--) {
            String line = tailNonEmpty.get(i);
            String trimmed = line.trim();
            boolean belowPrompt = bottomPromptIdx >= 0 && i > bottomPromptIdx;

            int moreCount = extractHiddenMoreCount(line);
            if (moreCount > 0 && (belowPrompt || !sawFinishedProseBelow)) {
                hiddenCount = Math.max(hiddenCount, moreCount);
                continue;
            }

            if (belowPrompt || !sawFinishedProseBelow) {
                String unquoted = INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(line).replaceAll(" ");
                Matcher fm = FOOTER_SUBAGENT_COUNT_EXTRACT.matcher(unquoted);
                while (fm.find()) {
                    for (int g = 1; g <= fm.groupCount(); g++) {
                        String ds = fm.group(g);
                        if (ds != null) {
                            try {
                                footerCount = Math.max(footerCount, Integer.parseInt(ds));
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                }
            }

            Matcher hm = SUBAGENT_HEADER_LINE_PATTERN.matcher(line);
            if (hm.matches()) {
                String cleanName = stripSelfPrefix(hm.group(1));
                String rest = hm.group(2) == null ? "" : hm.group(2);
                if (!LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find() && i + 1 < n) {
                    String cont = peekWrappedSubagentContinuation(tailNonEmpty, i + 1, belowPrompt);
                    if (!cont.isEmpty()) {
                        rest = rest.trim().isEmpty() ? (" · " + cont) : (rest + " · " + cont);
                    }
                }
                boolean isCompletedToolHeader =
                        COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(rest).find()
                                || rest.trim().startsWith("(");
                boolean hasLiveTimer = LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find();
                boolean hasDotDetails = LEADING_DOT_SEP_PATTERN.matcher(rest).find();
                if (!cleanName.isEmpty()
                        && !isCompletedToolHeader
                        && (belowPrompt || hasLiveTimer || (!sawFinishedProseBelow && hasDotDetails))) {
                    activeTray.add(parseActiveTraySubagent(cleanName, rest));
                    continue;
                }
            }

            if (belowPrompt && i > bottomPromptIdx + 1 && isWrappedSubagentContinuationLine(line)) {
                Matcher prevHm = SUBAGENT_HEADER_LINE_PATTERN.matcher(tailNonEmpty.get(i - 1));
                if (prevHm.matches()) {
                    continue;
                }
            }

            if (!belowPrompt
                    && !BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    && !BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    && !BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                    && !TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    && !TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    && !ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()) {
                sawFinishedProseBelow = true;
            }
        }
        Collections.reverse(activeTray);

        int clientActiveCount = Math.max(activeTray.size() + hiddenCount, footerCount);
        int effectiveActiveCount = Math.max(safeSrvActive, clientActiveCount);

        int safeHistoryCap = Math.max(64, maxHistoryLines);
        int histStart = Math.max(0, totalLines - safeHistoryCap);
        Map<String, TranscriptSubagentCandidate> transcriptByKey = new LinkedHashMap<>();
        for (int i = histStart; i < totalLines; i++) {
            AnsiTerminalBuffer.StyledLine sl = displayLines.get(i);
            String line = (sl != null && sl.plainText() != null) ? sl.plainText() : "";
            if (line.trim().isEmpty()) {
                continue;
            }
            Matcher lm = SUBAGENT_LIFECYCLE_LINE_PATTERN.matcher(line);
            if (lm.find()) {
                String name = stripSelfPrefix(lm.group(1));
                String verb = lm.group(3).toLowerCase(Locale.ROOT);
                if (!name.isEmpty()) {
                    String key = name.toLowerCase(Locale.ROOT);
                    boolean launched = "launched".equals(verb);
                    transcriptByKey.remove(key);
                    transcriptByKey.put(key, new TranscriptSubagentCandidate(name, verb, launched));
                }
                continue;
            }
            Matcher hm = SUBAGENT_HEADER_LINE_PATTERN.matcher(line);
            if (hm.matches()) {
                String name = stripSelfPrefix(hm.group(1));
                String rest = hm.group(2) == null ? "" : hm.group(2);
                if (name.isEmpty()) {
                    continue;
                }
                String nextPlain = "";
                if (i + 1 < totalLines) {
                    AnsiTerminalBuffer.StyledLine nsl = displayLines.get(i + 1);
                    nextPlain = (nsl != null && nsl.plainText() != null) ? nsl.plainText().trim() : "";
                }
                boolean hasExpandHint =
                        COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(rest).find()
                                || COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(nextPlain).find();
                boolean hasLiveTimer =
                        LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(rest).find()
                                || LIVE_TRAY_ELAPSED_TIMER_PATTERN.matcher(" · " + nextPlain).find();
                if (hasExpandHint || rest.trim().startsWith("(") || !hasLiveTimer) {
                    String key = name.toLowerCase(Locale.ROOT);
                    transcriptByKey.remove(key);
                    String statusNote = hasExpandHint ? "completed" : rest.trim();
                    transcriptByKey.put(
                            key, new TranscriptSubagentCandidate(name, statusNote, !hasExpandHint));
                }
            }
        }

        int maxMerged = 24;
        Map<String, SubagentInfo> merged = new LinkedHashMap<>();
        for (int i = 0; i < activeTray.size() && merged.size() < maxMerged; i++) {
            SubagentInfo ti = activeTray.get(i);
            String key = ti.name().toLowerCase(Locale.ROOT);
            if (!key.isEmpty()) {
                merged.put(key, ti);
            }
        }
        for (int i = 0; i < safeSrvList.size() && merged.size() < maxMerged; i++) {
            SubagentInfo si = safeSrvList.get(i);
            String cleanName = stripSelfPrefix(si.name());
            String key = cleanName.toLowerCase(Locale.ROOT);
            if (!key.isEmpty() && !merged.containsKey(key)) {
                boolean keepActive = si.active() && effectiveActiveCount > 0;
                merged.put(
                        key,
                        new SubagentInfo(
                                cleanName, si.model(), si.status(), si.elapsed(), keepActive));
            }
        }
        List<TranscriptSubagentCandidate> tcList = new ArrayList<>(transcriptByKey.values());
        int activeListedSoFar = 0;
        for (SubagentInfo v : merged.values()) {
            if (v.active()) {
                activeListedSoFar++;
            }
        }
        for (int i = tcList.size() - 1; i >= 0 && merged.size() < maxMerged; i--) {
            TranscriptSubagentCandidate tc = tcList.get(i);
            String key = tc.name.toLowerCase(Locale.ROOT);
            if (key.isEmpty() || merged.containsKey(key)) {
                continue;
            }
            boolean markActive = tc.tentativelyLaunched && activeListedSoFar < effectiveActiveCount;
            if (markActive) {
                activeListedSoFar++;
            }
            merged.put(key, new SubagentInfo(tc.name, "", tc.status, "", markActive));
        }

        int effectiveHidden =
                Math.max(
                        safeSrvHidden,
                        Math.max(hiddenCount, Math.max(0, effectiveActiveCount - activeListedSoFar)));
        return new ClientSubagentSnapshot(
                effectiveActiveCount, effectiveHidden, new ArrayList<>(merged.values()));
    }

    private static SubagentInfo parseActiveTraySubagent(String cleanName, String rawRest) {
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

    private static int findSeparatorIndex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '·' || c == '|') {
                return i;
            }
        }
        return -1;
    }

    private PromptMatch getCachedPromptMatch(
            List<String> nonEmptyLines,
            AgentKind effectiveAgent,
            boolean hasActiveSubagents,
            boolean hardSpinnerBusy) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedPromptRevision
                && effectiveAgent == cachedPromptAgentKind
                && hasActiveSubagents == cachedPromptHasActiveSubagents
                && hardSpinnerBusy == cachedPromptHardSpinnerBusy) {
            return cachedPromptMatch;
        }
        PromptMatch m = matchNeedsInputTail(
                nonEmptyLines, effectiveAgent, hasActiveSubagents, hardSpinnerBusy);
        cachedPromptMatch = m;
        cachedPromptRevision = rev;
        cachedPromptAgentKind = effectiveAgent;
        cachedPromptHasActiveSubagents = hasActiveSubagents;
        cachedPromptHardSpinnerBusy = hardSpinnerBusy;
        return m;
    }

    private W2ViewportRaw getCachedW2ViewportRaw(List<String> nonEmptyLines, String latestTitle) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedW2Revision && Objects.equals(cachedW2Title, latestTitle) && cachedW2Raw != null) {
            return cachedW2Raw;
        }
        boolean hard = false;
        boolean hardInterrupt = false;
        boolean softCancel = false;
        boolean activeBgTasks = false;
        boolean brailleSpinnerInBottomChrome = false;
        boolean upperBrailleSpinner = false;
        char observedSpinner = 0;
        boolean spinnerPairedWithCompanion = false;
        boolean sawFinishedProseBelow = false;
        boolean sawIdlePromptAtBottom = false;

        int n = nonEmptyLines.size();
        int bottomPromptIdx = findBottomIdlePromptIndex(nonEmptyLines);
        for (int i = n - 1; i >= 0; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            boolean isBelowIdlePrompt = bottomPromptIdx >= 0 && i > bottomPromptIdx;
            boolean isIdlePromptLine = BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || BARE_IDLE_PROMPT_LINE.matcher(line).matches();
            if (isIdlePromptLine && !sawFinishedProseBelow) {
                sawIdlePromptAtBottom = true;
            }
            if (isActiveSubagentOrTaskTrayLine(line, isBelowIdlePrompt)) {
                activeBgTasks = true;
                if (isBelowIdlePrompt || !sawFinishedProseBelow) {
                    if (BRAILLE_SPINNER_PATTERN.matcher(line).find()) {
                        hard = true;
                        brailleSpinnerInBottomChrome = true;
                    }
                    continue;
                }
            }
            if (isIdlePromptLine
                    || BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    || TUI_SUB_ITEM_TREE_LINE.matcher(line).find()) {
                // F1: Only inspect passive footers in the active bottom chrome region (!sawFinishedProseBelow);
                // scrolled-up historical footers above finished summary prose must NOT trap WORKING forever.
                String unquotedFooter = stripInlineCodeAndDoubleQuotes(line);
                if (!sawFinishedProseBelow) {
                    if (ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedFooter).find()
                            || isActiveSubagentOrTaskTrayLine(line, isBelowIdlePrompt)) {
                        activeBgTasks = true;
                    }
                    if (SOFT_CANCEL_HINT_PATTERN.matcher(unquotedFooter).find()
                            || ACTIVE_CTRL_C_HINT_PATTERN.matcher(unquotedFooter).find()) {
                        softCancel = true;
                    }
                    if (HARD_INTERRUPT_HINT_PATTERN.matcher(unquotedFooter).find()) {
                        hard = true;
                        hardInterrupt = true;
                    }
                } else if (!IDLE_SHORTCUTS_FOOTER_PATTERN.matcher(trimmed).find()
                        && !trimmed.toLowerCase(Locale.ROOT).contains("% context left")
                        && ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedFooter).find()) {
                    activeBgTasks = true;
                }
                continue;
            }

            boolean isStaticProseBullet = !isBelowIdlePrompt && STATIC_PROSE_BULLET_LINE.matcher(line).find();
            String unquotedLine = stripInlineCodeAndDoubleQuotes(line);
            boolean hasHardInterrupt = HARD_INTERRUPT_HINT_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBraille = !isStaticProseBullet && BRAILLE_SPINNER_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBgTasks = (!isStaticProseBullet
                            && ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedLine).find())
                    || isActiveSubagentOrTaskTrayLine(line, isBelowIdlePrompt);
            boolean lineHasSoft = SOFT_CANCEL_HINT_PATTERN.matcher(unquotedLine).find()
                    || ACTIVE_CTRL_C_HINT_PATTERN.matcher(unquotedLine).find();

            // F1: Braille spinners in the active bottom chrome bar remain persistent while agent is alive;
            // Braille spinners above finished prose require live animation or fresh output in scanW2Chrome().
            if (lineHasBraille) {
                if (!sawFinishedProseBelow) {
                    hard = true;
                    brailleSpinnerInBottomChrome = true;
                } else {
                    upperBrailleSpinner = true;
                }
            }
            if (lineHasBgTasks) {
                activeBgTasks = true;
            }

            boolean lineHasWorkingVerb = !isStaticProseBullet
                    && (WORKING_VERB_PATTERN.matcher(unquotedLine).find()
                            || AGENT_ACTIVE_TURN_STATUS_PATTERN.matcher(unquotedLine).find());
            Matcher sm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(line);
            boolean hasSpinner = !isStaticProseBullet && sm.find();
            boolean spinnerHasCompanion = hasSpinner && SPINNER_COMPANION_PATTERN.matcher(line).find();

            if (hasHardInterrupt || lineHasWorkingVerb || lineHasSoft || spinnerHasCompanion) {
                if (!sawFinishedProseBelow) {
                    if (hasHardInterrupt || lineHasWorkingVerb) {
                        hard = true;
                    }
                    if (hasHardInterrupt) {
                        hardInterrupt = true;
                    }
                    if (lineHasSoft) {
                        softCancel = true;
                    }
                    if (hasSpinner && observedSpinner == 0) {
                        observedSpinner = sm.group(1).charAt(0);
                        if (spinnerHasCompanion) {
                            spinnerPairedWithCompanion = true;
                        }
                    }
                } else {
                    // Active streaming prose below a live Thinking.../esc-to-interrupt header (no idle prompt below)
                    // still marks TTL-bounded `hard` so 650ms streaming pauses do not false-preempt NEEDS_INPUT.
                    if (!sawIdlePromptAtBottom && (hasHardInterrupt || lineHasWorkingVerb)) {
                        hard = true;
                    }
                    if (lineHasBraille && hasSpinner && observedSpinner == 0) {
                        observedSpinner = sm.group(1).charAt(0);
                    }
                }
                continue;
            }

            if (lineHasBraille || lineHasBgTasks) {
                if (hasSpinner && observedSpinner == 0) {
                    observedSpinner = sm.group(1).charAt(0);
                }
                continue;
            }

            if (!sawFinishedProseBelow && hasSpinner && observedSpinner == 0) {
                observedSpinner = sm.group(1).charAt(0);
            }
            if (NI1_MENU_OPT1.matcher(line).find()
                    || NI1_MENU_OPT2.matcher(line).find()
                    || NI1_MENU_INTERMEDIATE_OPT.matcher(line).find()) {
                continue;
            }
            sawFinishedProseBelow = true;
        }

        if (latestTitle != null && !latestTitle.isEmpty()) {
            if (WORKING_VERB_PATTERN.matcher(latestTitle).find()) {
                hard = true;
            }
            if (HARD_INTERRUPT_HINT_PATTERN.matcher(latestTitle).find()) {
                hard = true;
                hardInterrupt = true;
            }
            Matcher tm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(latestTitle);
            if (tm.find()) {
                observedSpinner = tm.group(1).charAt(0);
                if (SPINNER_COMPANION_PATTERN.matcher(latestTitle).find()) {
                    spinnerPairedWithCompanion = true;
                }
            }
        }

        W2ViewportRaw raw = new W2ViewportRaw(
                hard, hardInterrupt, softCancel, activeBgTasks,
                brailleSpinnerInBottomChrome, upperBrailleSpinner,
                observedSpinner, spinnerPairedWithCompanion);
        cachedW2Raw = raw;
        cachedW2Revision = rev;
        cachedW2Title = latestTitle;
        return raw;
    }

    private W2Scan scanW2Chrome(List<String> nonEmptyLines, String latestTitle, long nowMillis) {
        W2ViewportRaw raw = getCachedW2ViewportRaw(nonEmptyLines, latestTitle);
        boolean hard = raw.hard;
        char observedSpinner = raw.observedSpinner;
        boolean spinnerAnimatedRecently = false;
        if (observedSpinner != 0) {
            if (lastSpinnerGlyph != 0 && lastSpinnerGlyph != observedSpinner) {
                lastSpinnerChangeAtMs = nowMillis;
            }
            lastSpinnerGlyph = observedSpinner;
            spinnerAnimatedRecently = lastSpinnerChangeAtMs >= 0L
                    && (nowMillis - lastSpinnerChangeAtMs) <= SPINNER_ANIM_TTL_MS;
            if (raw.spinnerPairedWithCompanion || spinnerAnimatedRecently) {
                hard = true;
            }
        } else {
            lastSpinnerGlyph = 0;
        }
        boolean w2Fresh = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) <= W2_SCREEN_CHROME_TTL_MS;
        boolean effectiveBraille = raw.brailleSpinnerInBottomChrome
                || (raw.upperBrailleSpinner && (spinnerAnimatedRecently || w2Fresh));
        if (effectiveBraille) {
            hard = true;
        }

        return new W2Scan(hard, raw.hardInterrupt, raw.softCancel, raw.activeBgTasks, effectiveBraille);
    }

    public static AgentKind inferAgentKindFromViewport(
            List<String> nonEmptyLines, String latestTitle) {
        if (latestTitle != null && !latestTitle.isEmpty()) {
            if (AGY_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.AGY;
            if (CLAUDE_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CLAUDE;
            if (CODEX_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CODEX;
            if (GROK_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.GROK;
            if (COPILOT_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.COPILOT;
            if (OPENCODE_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.OPENCODE;
            if (CURSOR_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.CURSOR;
            if (GEMINI_TITLE_PATTERN.matcher(latestTitle).find()) return AgentKind.GEMINI;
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
                if (CURSOR_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CURSOR;
                if (CODEX_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.CODEX;
                if (GEMINI_VIEWPORT_CHROME_PATTERN.matcher(line).find()) return AgentKind.GEMINI;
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

    static boolean isWrappedSubagentContinuationPublic(String line) {
        return isWrappedSubagentContinuationLine(line);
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

    private record PromptMatch(
            String sanitizedPreview,
            String alertMessage,
            String fingerprintSource,
            boolean highConfidenceInteractive,
            AgentQuestionPrompt questionPrompt) {}

    private static AgentQuestionPrompt fallbackQuestionPromptFromPreview(String preview) {
        String safe = redactSecretsIfPresent(preview == null ? "" : preview);
        if ("Authentication prompt waiting for input".equals(safe)) {
            return new AgentQuestionPrompt(safe, PROMPT_KIND_FREE_TEXT, Collections.emptyList());
        }
        if (NI3_YN_TAIL.matcher(safe).find()
                || NI1_APPROVAL_QUESTION.matcher(safe).find()
                || INLINE_ALLOW_DENY_PAIR_PATTERN.matcher(safe).find()) {
            return new AgentQuestionPrompt(
                    safe,
                    PROMPT_KIND_YES_NO,
                    Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", true, DISPATCH_RAW_KEYS, "y"),
                            new PromptOption(2, "No", "", false, DISPATCH_RAW_KEYS, "n"))));
        }
        return new AgentQuestionPrompt(safe, PROMPT_KIND_FREE_TEXT, Collections.emptyList());
    }

    private static boolean isHookNeedsInput(String state) {
        return "needs_input".equals(state)
                || "permission".equals(state)
                || "approval".equals(state)
                || "waiting_input".equals(state)
                || "notification_input".equals(state)
                || "input_required".equals(state);
    }

    private static boolean isHookWorking(String state) {
        return "working".equals(state)
                || "running".equals(state)
                || "subagent_start".equals(state)
                || "subagents_running".equals(state)
                || "busy".equals(state)
                || "in_progress".equals(state)
                || "delegating".equals(state);
    }

    private static boolean isHookTurnComplete(String state) {
        return "turn_complete".equals(state)
                || "stop".equals(state)
                || "done".equals(state)
                || "finished".equals(state)
                || "completed".equals(state)
                || "idle".equals(state)
                || "subagent_stop".equals(state);
    }

    private static String stripInlineCodeAndDoubleQuotes(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        if (line.indexOf('`') < 0 && line.indexOf('"') < 0 && line.indexOf('\'') < 0) {
            return line;
        }
        return INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(line).replaceAll(" ");
    }

    private static boolean isPassiveTuiFooterOrChromeLine(String line) {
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

    private static boolean isQuestionWalkBoundaryLine(String line, boolean inFence) {
        if (inFence || line == null) {
            return true;
        }
        String trimmed = line.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                || BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                || BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                || IDLE_AGENT_PLACEHOLDER_LINE.matcher(trimmed).matches()
                || ECHOED_USER_PROMPT_LINE.matcher(line).find()
                || COMPLETED_TOOL_CALL_LOG_HINT_PATTERN.matcher(line).find()
                || TOOL_CALL_TRANSCRIPT_HEADER_LINE.matcher(line).find()
                || TOKEN_TELEMETRY_HEADER_LINE.matcher(trimmed).find()
                || TUI_SUB_ITEM_TREE_LINE.matcher(line).find()
                || isPassiveTuiFooterOrChromeLine(line)
                || isActiveSubagentOrTaskTrayLine(line, false)) {
            return true;
        }
        Matcher sm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(line);
        if (sm.find() && (WORKING_VERB_PATTERN.matcher(line).find()
                || HARD_INTERRUPT_HINT_PATTERN.matcher(line).find()
                || SPINNER_COMPANION_PATTERN.matcher(line).find())) {
            return true;
        }
        return false;
    }

    private static String walkQuestionAboveOption(
            List<String> nonEmptyLines,
            boolean[] inCodeFence,
            int option1AbsIdx,
            int maxWalkLines) {
        int minIdx = Math.max(0, option1AbsIdx - maxWalkLines);
        List<String> collected = new ArrayList<>(maxWalkLines);
        for (int k = option1AbsIdx - 1; k >= minIdx; k--) {
            String ln = nonEmptyLines.get(k);
            if (isQuestionWalkBoundaryLine(ln, inCodeFence[k])) {
                break;
            }
            collected.add(ln);
        }
        if (collected.isEmpty()) {
            return "";
        }
        Collections.reverse(collected);
        return sanitizeMultilineAlertMessage(String.join("\n", collected));
    }

    private static boolean isIndentedOptionDescriptionLine(String line, boolean inFence) {
        if (inFence || line == null || line.isEmpty()) {
            return false;
        }
        String trimmed = line.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        if (!line.startsWith("  ") && !line.startsWith("\t")) {
            return false;
        }
        char firstChar = trimmed.charAt(0);
        if (firstChar == '•' || firstChar == '●' || firstChar == '❯' || firstChar == '›'
                || firstChar == '▸' || firstChar == '>' || firstChar == '$' || firstChar == '#') {
            return false;
        }
        if (TUI_NUMBERED_OPTION_PARSE.matcher(line).matches()
                || TUI_RADIO_OR_CHECKBOX_OPTION_PARSE.matcher(line).matches()
                || TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                || BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                || CLI_HELP_OPTION_LINE.matcher(line).find()
                || isPassiveTuiFooterOrChromeLine(line)
                || isActiveSubagentOrTaskTrayLine(line, false)) {
            return false;
        }
        return true;
    }

    private record ParsedRawOption(
            int number,
            String label,
            String description,
            boolean focused,
            boolean strictFocusMarker) {}

    private static PromptMatch buildPromptMatch(
            String rawFingerprintSource,
            boolean highConfidence,
            AgentQuestionPrompt qp,
            String fallbackPreviewText) {
        String preview = sanitizeAlertPreview(fallbackPreviewText);
        String alertMsg = preview;
        if (qp != null && !qp.fullQuestion().isEmpty()) {
            StringBuilder fullAlert = new StringBuilder(qp.fullQuestion());
            for (PromptOption opt : qp.options()) {
                if (PROMPT_KIND_TUI_MENU.equals(qp.promptKind())
                        || PROMPT_KIND_CHOICE_LIST.equals(qp.promptKind())) {
                    fullAlert.append('\n');
                    if (opt.number() > 0 && !opt.label().startsWith(opt.number() + ".")
                            && !opt.label().startsWith(opt.number() + ")")) {
                        fullAlert.append(opt.number()).append(". ");
                    }
                    fullAlert.append(opt.label());
                }
            }
            String multi = sanitizeMultilineAlertMessage(fullAlert.toString());
            if (!multi.isEmpty()) {
                alertMsg = multi;
            }
        }
        return new PromptMatch(preview, alertMsg, rawFingerprintSource, highConfidence, qp);
    }

    private static PromptMatch matchNeedsInputTail(
            List<String> nonEmptyLines,
            AgentKind effectiveAgent,
            boolean hasActiveSubagents,
            boolean hardSpinnerBusy) {
        if (nonEmptyLines.isEmpty()) {
            return null;
        }
        int effEnd = nonEmptyLines.size();
        boolean sawBareIdlePromptAtBottom = false;
        boolean sawBoxedIdlePromptBoundary = false;
        boolean sawInteractiveNavHintBelow = false;
        boolean sawCancelHintBelow = false;

        while (effEnd > 0) {
            String cand = nonEmptyLines.get(effEnd - 1);
            String trimmed = cand.trim();
            if (INTERACTIVE_NAV_HINT_LINE.matcher(trimmed).find()) {
                sawInteractiveNavHintBelow = true;
            }
            if (ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()
                    || SOFT_CANCEL_HINT_PATTERN.matcher(trimmed).find()) {
                sawCancelHintBelow = true;
            }
            if (isPassiveTuiFooterOrChromeLine(cand) || isActiveSubagentOrTaskTrayLine(cand, true)) {
                effEnd--;
                continue;
            }
            if (BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()) {
                sawBoxedIdlePromptBoundary = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    String prev = nonEmptyLines.get(effEnd - 1);
                    if (INTERACTIVE_NAV_HINT_LINE.matcher(prev).find()) {
                        sawInteractiveNavHintBelow = true;
                    }
                    if (ONLY_CANCEL_HINTS_LINE.matcher(prev.trim()).matches()) {
                        sawCancelHintBelow = true;
                    }
                    effEnd--;
                }
                break;
            }
            if (BARE_IDLE_PROMPT_LINE.matcher(cand).matches()) {
                sawBareIdlePromptAtBottom = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    String prev = nonEmptyLines.get(effEnd - 1);
                    if (INTERACTIVE_NAV_HINT_LINE.matcher(prev).find()) {
                        sawInteractiveNavHintBelow = true;
                    }
                    if (ONLY_CANCEL_HINTS_LINE.matcher(prev.trim()).matches()) {
                        sawCancelHintBelow = true;
                    }
                    effEnd--;
                }
                break;
            }
            break;
        }

        if (effEnd <= 0) {
            return null;
        }

        boolean[] inCodeFence = new boolean[effEnd];
        boolean fenceOpen = false;
        for (int i = 0; i < effEnd; i++) {
            if (MARKDOWN_CODE_FENCE_LINE.matcher(nonEmptyLines.get(i)).find()) {
                inCodeFence[i] = true;
                fenceOpen = !fenceOpen;
            } else {
                inCodeFence[i] = fenceOpen;
            }
        }

        int tailStart = Math.max(0, effEnd - 32);
        List<String> tail = nonEmptyLines.subList(tailStart, effEnd);
        int tLen = tail.size();

        // 1. Numbered TUI menus 1..9 (allowing up to 3 wrapped description/continuation lines per option)
        if (!sawBoxedIdlePromptBoundary) {
            for (int i = 0; i < tLen; i++) {
                if (inCodeFence[tailStart + i]) {
                    continue;
                }
                String firstLine = tail.get(i);
                if (firstLine.trim().startsWith(">")) {
                    continue;
                }
                Matcher m1 = TUI_NUMBERED_OPTION_PARSE.matcher(firstLine);
                if (!m1.matches() || Integer.parseInt(m1.group(4)) != 1) {
                    continue;
                }
                List<ParsedRawOption> parsedOpts = new ArrayList<>(6);
                boolean anyFocused = false;
                boolean strictFocused = false;
                boolean hasApprovalVerb1 = NI1_MENU_OPT1.matcher(firstLine).find();
                boolean hasApprovalVerb2 = false;

                int cursor = i;
                int expectedNum = 1;
                int lastConsumedIdx = i;
                while (cursor < tLen && expectedNum <= 9) {
                    if (inCodeFence[tailStart + cursor]) {
                        break;
                    }
                    String optLine = tail.get(cursor);
                    if (optLine.trim().startsWith(">")) {
                        break;
                    }
                    Matcher om = TUI_NUMBERED_OPTION_PARSE.matcher(optLine);
                    if (!om.matches()) {
                        break;
                    }
                    int num = Integer.parseInt(om.group(4));
                    if (num != expectedNum) {
                        break;
                    }
                    String glyph = om.group(1);
                    String radioMark = om.group(2);
                    String checkMark = om.group(3);
                    boolean hasRadioOrCheckToken = STRICT_CURSOR_FOCUS_PREFIX.matcher(optLine).find();
                    boolean optStrict = (glyph != null && !"*".equals(glyph)) || hasRadioOrCheckToken;
                    boolean optFocused = (glyph != null)
                            || (radioMark != null && !radioMark.isEmpty())
                            || (checkMark != null && !checkMark.isEmpty());
                    if (optFocused) {
                        anyFocused = true;
                    }
                    if (optStrict) {
                        strictFocused = true;
                    }
                    if (num >= 2 && NI1_MENU_OPT2.matcher(optLine).find()) {
                        hasApprovalVerb2 = true;
                    }
                    String label = sanitizeAlertPreview(om.group(5));
                    lastConsumedIdx = cursor;
                    cursor++;

                    List<String> descLines = new ArrayList<>(3);
                    int contCount = 0;
                    while (cursor < tLen && contCount < 3
                            && isIndentedOptionDescriptionLine(tail.get(cursor), inCodeFence[tailStart + cursor])) {
                        String cleanDesc = sanitizeAlertPreview(tail.get(cursor).trim());
                        if (!cleanDesc.isEmpty()) {
                            descLines.add(cleanDesc);
                        }
                        lastConsumedIdx = cursor;
                        cursor++;
                        contCount++;
                    }
                    parsedOpts.add(new ParsedRawOption(
                            num,
                            label,
                            String.join(" ", descLines),
                            optFocused,
                            optStrict));
                    expectedNum++;
                }

                if (parsedOpts.size() >= 2 && lastConsumedIdx >= tLen - 2) {
                    String fullQuestion = walkQuestionAboveOption(nonEmptyLines, inCodeFence, tailStart + i, 14);
                    String unquotedQ = stripInlineCodeAndDoubleQuotes(fullQuestion);
                    String urlStrippedQ = URL_STRIP_PATTERN.matcher(unquotedQ).replaceAll("");
                    boolean questionHasCue = !isBlankString(unquotedQ)
                            && (NI1_APPROVAL_QUESTION.matcher(unquotedQ).find()
                                    || NI2_HEADER.matcher(lastLineOf(unquotedQ)).matches()
                                    || urlStrippedQ.contains("?"));
                    boolean isApprovalPair = hasApprovalVerb1 && hasApprovalVerb2;

                    boolean validTuiMenu;
                    if (sawBareIdlePromptAtBottom) {
                        validTuiMenu = strictFocused
                                || (anyFocused && (sawInteractiveNavHintBelow || sawCancelHintBelow || questionHasCue || isApprovalPair));
                    } else {
                        validTuiMenu = strictFocused
                                || sawInteractiveNavHintBelow
                                || (anyFocused && (questionHasCue || isApprovalPair || sawCancelHintBelow))
                                || (questionHasCue && (!hardSpinnerBusy || sawCancelHintBelow))
                                || (isApprovalPair && questionHasCue);
                    }

                    if (validTuiMenu) {
                        List<PromptOption> options = new ArrayList<>(parsedOpts.size());
                        for (ParsedRawOption ro : parsedOpts) {
                            options.add(new PromptOption(
                                    ro.number,
                                    ro.label,
                                    ro.description,
                                    ro.focused,
                                    DISPATCH_RAW_KEYS,
                                    String.valueOf(ro.number)));
                        }
                        String qText = fullQuestion.isEmpty() ? "Select an option" : fullQuestion;
                        AgentQuestionPrompt qp = new AgentQuestionPrompt(qText, PROMPT_KIND_TUI_MENU, options);
                        StringBuilder fpSb = new StringBuilder(qText);
                        for (ParsedRawOption ro : parsedOpts) {
                            fpSb.append("  ").append(ro.number).append(". ").append(ro.label);
                        }
                        String combined = fpSb.toString();
                        boolean highConf = strictFocused
                                || sawInteractiveNavHintBelow
                                || (!hardSpinnerBusy && (questionHasCue || isApprovalPair));
                        return buildPromptMatch(combined, highConf, qp, combined);
                    }
                }
            }
        }

        // 1b. Unnumbered radio/checkbox (`( )` / `(*)` / `[ ]` / `[x]`) or cursor selector (`❯` / `›` / `▸`)
        if (!sawBoxedIdlePromptBoundary) {
            PromptMatch cursorMenuMatch = matchUnnumberedCursorOrRadioMenu(
                    nonEmptyLines,
                    inCodeFence,
                    tail,
                    tailStart,
                    sawBareIdlePromptAtBottom,
                    sawInteractiveNavHintBelow,
                    sawCancelHintBelow,
                    hardSpinnerBusy);
            if (cursorMenuMatch != null) {
                return cursorMenuMatch;
            }
        }

        // 2. Conversational / structured agent question above bare/boxed idle `> ` prompt
        if (sawBareIdlePromptAtBottom || sawBoxedIdlePromptBoundary) {
            if (effectiveAgent != AgentKind.NONE) {
                return matchConversationalQuestionAboveIdlePrompt(
                        nonEmptyLines, inCodeFence, effEnd, hasActiveSubagents, hardSpinnerBusy);
            }
            return null;
        }

        // 3. Tail single-line / key-chord / Y-N / auth / SSH prompts (no bare idle prompt below)
        String bottomLine = tail.get(tLen - 1);
        if (!inCodeFence[tailStart + tLen - 1]) {
            String unquotedBottom = stripInlineCodeAndDoubleQuotes(bottomLine);
            boolean isAuth = NI3_AUTH_TAIL.matcher(unquotedBottom).find();
            boolean isSsh = !isAuth && NI3_SSH_TAIL.matcher(unquotedBottom).find();
            boolean isCodeIndented = bottomLine.startsWith("    ") || bottomLine.startsWith("\t");
            if (isAuth) {
                String redacted = "Authentication prompt waiting for input";
                AgentQuestionPrompt qp = new AgentQuestionPrompt(redacted, PROMPT_KIND_FREE_TEXT, Collections.emptyList());
                return new PromptMatch(redacted, redacted, bottomLine, true, qp);
            }
            if (isSsh) {
                String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, effEnd, 6);
                if (fullQ.isEmpty()) {
                    fullQ = sanitizeAlertPreview(bottomLine);
                }
                AgentQuestionPrompt qp = new AgentQuestionPrompt(
                        fullQ,
                        PROMPT_KIND_YES_NO,
                        Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", false, DISPATCH_LINE_SUBMIT, "yes"),
                                new PromptOption(2, "No", "", false, DISPATCH_LINE_SUBMIT, "no"))));
                return buildPromptMatch(bottomLine, true, qp, bottomLine);
            }
            if (!isCodeIndented && NI3_YN_TAIL.matcher(unquotedBottom).find()) {
                String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, effEnd, 14);
                if (fullQ.isEmpty()) {
                    fullQ = sanitizeAlertPreview(bottomLine);
                }
                boolean defaultYes = unquotedBottom.contains("[Y/n]") || unquotedBottom.contains("(Y/N)");
                boolean defaultNo = unquotedBottom.contains("[y/N]");
                AgentQuestionPrompt qp = new AgentQuestionPrompt(
                        fullQ,
                        PROMPT_KIND_YES_NO,
                        Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", defaultYes, DISPATCH_RAW_KEYS, "y"),
                                new PromptOption(2, "No", "", defaultNo, DISPATCH_RAW_KEYS, "n"))));
                return buildPromptMatch(bottomLine, sawInteractiveNavHintBelow, qp, bottomLine);
            }
            if (!isCodeIndented && NI3_PAUSE_OVERWRITE_TAIL.matcher(unquotedBottom).find()) {
                String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, effEnd, 14);
                if (fullQ.isEmpty()) {
                    fullQ = sanitizeAlertPreview(bottomLine);
                }
                boolean isOverwriteYn = unquotedBottom.toLowerCase(Locale.ROOT).contains("overwrite");
                AgentQuestionPrompt qp = isOverwriteYn
                        ? new AgentQuestionPrompt(
                                fullQ,
                                PROMPT_KIND_YES_NO,
                                Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", false, DISPATCH_RAW_KEYS, "y"),
                                        new PromptOption(2, "No", "", false, DISPATCH_RAW_KEYS, "n"))))
                        : new AgentQuestionPrompt(
                                fullQ,
                                PROMPT_KIND_TUI_MENU,
                                Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Continue", "", true, DISPATCH_RAW_KEYS, "\r"))));
                return buildPromptMatch(bottomLine, sawInteractiveNavHintBelow, qp, bottomLine);
            }
        }

        for (int i = Math.max(0, tLen - 4); i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String line = tail.get(i);
            if (CLI_HELP_OPTION_LINE.matcher(line).find()
                    || line.startsWith("    ")
                    || line.startsWith("\t")) {
                continue;
            }
            String unquoted = stripInlineCodeAndDoubleQuotes(line);
            if (NI1_APPROVAL_QUESTION.matcher(unquoted).find()
                    || NI1_KEY_CHORD.matcher(unquoted).find()
                    || INLINE_ALLOW_DENY_PAIR_PATTERN.matcher(unquoted).find()) {
                if (i >= tLen - 3) {
                    StringBuilder preview = new StringBuilder(line.trim());
                    if (i + 1 < tLen) {
                        preview.append(' ').append(tail.get(i + 1).trim());
                    }
                    String raw = preview.toString();
                    String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, effEnd, 14);
                    if (fullQ.isEmpty()) {
                        fullQ = sanitizeAlertPreview(raw);
                    }
                    AgentQuestionPrompt qp = new AgentQuestionPrompt(
                            fullQ,
                            PROMPT_KIND_YES_NO,
                            Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", true, DISPATCH_RAW_KEYS, "y"),
                                    new PromptOption(2, "No", "", false, DISPATCH_RAW_KEYS, "n"))));
                    return buildPromptMatch(raw, sawInteractiveNavHintBelow, qp, raw);
                }
            }
        }

        return null;
    }

    private static PromptMatch matchUnnumberedCursorOrRadioMenu(
            List<String> nonEmptyLines,
            boolean[] inCodeFence,
            List<String> tail,
            int tailStart,
            boolean sawBareIdlePromptAtBottom,
            boolean sawInteractiveNavHintBelow,
            boolean sawCancelHintBelow,
            boolean hardSpinnerBusy) {
        int tLen = tail.size();
        for (int i = 0; i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            Matcher rm1 = TUI_RADIO_OR_CHECKBOX_OPTION_PARSE.matcher(tail.get(i));
            if (!rm1.matches()) {
                continue;
            }
            List<ParsedRawOption> radioOpts = new ArrayList<>(6);
            int cursor = i;
            int lastIdx = i;
            while (cursor < tLen && radioOpts.size() < 9) {
                if (inCodeFence[tailStart + cursor]) {
                    break;
                }
                Matcher rm = TUI_RADIO_OR_CHECKBOX_OPTION_PARSE.matcher(tail.get(cursor));
                if (!rm.matches()) {
                    break;
                }
                boolean focused = rm.group(1) != null
                        || (rm.group(2) != null && !rm.group(2).isEmpty())
                        || (rm.group(3) != null && !rm.group(3).isEmpty());
                String label = sanitizeAlertPreview(rm.group(4));
                lastIdx = cursor;
                cursor++;
                List<String> desc = new ArrayList<>(3);
                int cont = 0;
                while (cursor < tLen && cont < 3
                        && isIndentedOptionDescriptionLine(tail.get(cursor), inCodeFence[tailStart + cursor])) {
                    String cd = sanitizeAlertPreview(tail.get(cursor).trim());
                    if (!cd.isEmpty()) {
                        desc.add(cd);
                    }
                    lastIdx = cursor;
                    cursor++;
                    cont++;
                }
                radioOpts.add(new ParsedRawOption(
                        radioOpts.size() + 1, label, String.join(" ", desc), focused, true));
            }
            if (radioOpts.size() >= 2 && lastIdx >= tLen - 2) {
                String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, tailStart + i, 14);
                return buildRelativeArrowMenuMatch(fullQ, radioOpts, true);
            }
        }

        int focusRelIdx = -1;
        for (int i = tLen - 1; i >= 0; i--) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String ln = tail.get(i);
            if (TUI_NUMBERED_OPTION_PARSE.matcher(ln).matches()) {
                continue;
            }
            if (TUI_CURSOR_UNNUMBERED_FOCUSED_PARSE.matcher(ln).matches()) {
                focusRelIdx = i;
                break;
            }
        }
        if (focusRelIdx >= 0) {
            int startIdx = focusRelIdx;
            while (startIdx > 0 && (focusRelIdx - startIdx) < 8) {
                int cand = startIdx - 1;
                if (inCodeFence[tailStart + cand]
                        || !isPlausibleUnnumberedSiblingOption(tail.get(cand))) {
                    break;
                }
                startIdx = cand;
            }
            int endIdx = focusRelIdx;
            while (endIdx + 1 < tLen && (endIdx - startIdx) < 8) {
                int cand = endIdx + 1;
                if (inCodeFence[tailStart + cand]
                        || !isPlausibleUnnumberedSiblingOption(tail.get(cand))) {
                    break;
                }
                endIdx = cand;
            }
            if ((endIdx - startIdx + 1) >= 2 && endIdx >= tLen - 2) {
                List<ParsedRawOption> cursorOpts = new ArrayList<>(endIdx - startIdx + 1);
                boolean hasApprovalPositive = false;
                boolean hasApprovalNegative = false;
                for (int k = startIdx; k <= endIdx; k++) {
                    String rawOpt = tail.get(k);
                    if (NI1_UNNUMBERED_OPT1.matcher(rawOpt).find()) {
                        hasApprovalPositive = true;
                    }
                    if (NI1_UNNUMBERED_OPT2.matcher(rawOpt).find()) {
                        hasApprovalNegative = true;
                    }
                    Matcher fm = TUI_CURSOR_UNNUMBERED_FOCUSED_PARSE.matcher(rawOpt);
                    boolean isFocused = fm.matches();
                    String lbl = sanitizeAlertPreview(isFocused ? fm.group(2) : rawOpt.trim());
                    cursorOpts.add(new ParsedRawOption(
                            cursorOpts.size() + 1, lbl, "", isFocused, isFocused));
                }
                String fullQ = walkQuestionAboveOption(nonEmptyLines, inCodeFence, tailStart + startIdx, 14);
                String unquotedQ = stripInlineCodeAndDoubleQuotes(fullQ);
                boolean hasQuestionCue = !isBlankString(unquotedQ)
                        && (NI1_APPROVAL_QUESTION.matcher(unquotedQ).find()
                                || NI2_HEADER.matcher(lastLineOf(unquotedQ)).matches()
                                || URL_STRIP_PATTERN.matcher(unquotedQ).replaceAll("").contains("?"));
                boolean isApprovalPicker = hasApprovalPositive && hasApprovalNegative;
                boolean allowed = isApprovalPicker
                        || (!sawBareIdlePromptAtBottom
                                && (sawInteractiveNavHintBelow || sawCancelHintBelow || hasQuestionCue));
                if (allowed) {
                    boolean highConf = isApprovalPicker || sawInteractiveNavHintBelow || !hardSpinnerBusy;
                    return buildRelativeArrowMenuMatch(fullQ, cursorOpts, highConf);
                }
            }
        }
        return null;
    }

    private static boolean isPlausibleUnnumberedSiblingOption(String line) {
        if (line == null || line.isEmpty()) {
            return false;
        }
        if (TUI_CURSOR_UNNUMBERED_FOCUSED_PARSE.matcher(line).matches()) {
            return true;
        }
        if (NI1_UNNUMBERED_OPT1.matcher(line).find() || NI1_UNNUMBERED_OPT2.matcher(line).find()) {
            return true;
        }
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.length() > 90) {
            return false;
        }
        if (!line.startsWith("  ")) {
            return false;
        }
        if (trimmed.endsWith("?") || trimmed.endsWith(":")) {
            return false;
        }
        char c0 = trimmed.charAt(0);
        if (c0 == '•' || c0 == '●' || c0 == '>' || c0 == '-' || c0 == '*' || c0 == '$') {
            return false;
        }
        return !TUI_NUMBERED_OPTION_PARSE.matcher(line).matches()
                && !TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                && !isPassiveTuiFooterOrChromeLine(line)
                && !isActiveSubagentOrTaskTrayLine(line, false);
    }

    private static PromptMatch buildRelativeArrowMenuMatch(
            String fullQuestion,
            List<ParsedRawOption> rawOpts,
            boolean highConfidence) {
        int focusedIdx = 0;
        for (int i = 0; i < rawOpts.size(); i++) {
            if (rawOpts.get(i).focused) {
                focusedIdx = i;
                break;
            }
        }
        List<PromptOption> options = new ArrayList<>(rawOpts.size());
        StringBuilder fpSb = new StringBuilder(fullQuestion);
        for (int i = 0; i < rawOpts.size(); i++) {
            ParsedRawOption ro = rawOpts.get(i);
            int delta = i - focusedIdx;
            String wire = (delta < 0
                    ? repeatAsciiSeq("\u001B[A", -delta)
                    : (delta > 0 ? repeatAsciiSeq("\u001B[B", delta) : ""))
                    + "\r";
            options.add(new PromptOption(
                    i + 1,
                    ro.label,
                    ro.description,
                    i == focusedIdx,
                    DISPATCH_RAW_KEYS,
                    wire));
            fpSb.append("  ").append(ro.label);
        }
        String qText = fullQuestion.isEmpty() ? "Select an option" : fullQuestion;
        AgentQuestionPrompt qp = new AgentQuestionPrompt(qText, PROMPT_KIND_TUI_MENU, options);
        String fp = fpSb.toString().trim();
        return buildPromptMatch(fp, highConfidence, qp, fp);
    }

    private static PromptMatch matchConversationalQuestionAboveIdlePrompt(
            List<String> nonEmptyLines,
            boolean[] inCodeFence,
            int effEnd,
            boolean hasActiveSubagents,
            boolean hardSpinnerBusy) {
        if (effEnd <= 0 || inCodeFence[effEnd - 1]) {
            return null;
        }
        int minIdx = Math.max(0, effEnd - 24);
        List<String> block = new ArrayList<>(24);
        for (int k = effEnd - 1; k >= minIdx; k--) {
            String ln = nonEmptyLines.get(k);
            if (isQuestionWalkBoundaryLine(ln, inCodeFence[k])) {
                break;
            }
            block.add(ln);
        }
        if (block.isEmpty()) {
            return null;
        }
        Collections.reverse(block);

        boolean hasDecisionHeader = false;
        int decisionHeaderIdx = -1;
        boolean anyQuestionMarkInBlock = false;
        int firstOptionIdx = -1;
        int lastOptionIdx = -1;
        List<PromptOption> explicitOptions = new ArrayList<>(6);

        for (int i = 0; i < block.size(); i++) {
            String raw = block.get(i);
            String trimmed = raw.trim();
            if (trimmed.startsWith(">") || CLI_HELP_OPTION_LINE.matcher(raw).find()) {
                continue;
            }
            String unquoted = URL_STRIP_PATTERN.matcher(stripInlineCodeAndDoubleQuotes(raw)).replaceAll("");
            if (DECISION_UNBLOCK_HEADER_PATTERN.matcher(unquoted).find()) {
                hasDecisionHeader = true;
                if (decisionHeaderIdx < 0) {
                    decisionHeaderIdx = i;
                }
            }
            if (unquoted.contains("?")) {
                anyQuestionMarkInBlock = true;
            }

            Matcher optM = CONVERSATIONAL_EXPLICIT_OPTION_PARSE.matcher(raw);
            if (optM.matches()) {
                String gOptKey = optM.group(1);
                String gLetter = optM.group(2);
                String gDigit = optM.group(3);
                String gBody = optM.group(4);
                String wireKey;
                String displayPrefix;
                if (gOptKey != null) {
                    wireKey = gOptKey.toUpperCase(Locale.ROOT);
                    displayPrefix = "Option " + wireKey + ": ";
                } else if (gLetter != null) {
                    wireKey = gLetter.toUpperCase(Locale.ROOT);
                    displayPrefix = wireKey + ") ";
                } else {
                    wireKey = gDigit;
                    displayPrefix = wireKey + ") ";
                }
                String cleanBody = sanitizeAlertPreview(gBody.replace("**", "").trim());
                String label = displayPrefix + cleanBody;
                if (firstOptionIdx < 0) {
                    firstOptionIdx = i;
                }
                lastOptionIdx = i;
                explicitOptions.add(new PromptOption(
                        explicitOptions.size() + 1,
                        label,
                        "",
                        false,
                        DISPATCH_LINE_SUBMIT,
                        wireKey));
            }
        }

        if (hasDecisionHeader && explicitOptions.size() < 2 && decisionHeaderIdx >= 0) {
            List<PromptOption> bulletOpts = new ArrayList<>(6);
            for (int i = decisionHeaderIdx + 1; i < block.size() && bulletOpts.size() < 6; i++) {
                Matcher bm = CONVERSATIONAL_BULLET_OPTION_PARSE.matcher(block.get(i));
                if (bm.matches()) {
                    String title = sanitizeAlertPreview(bm.group(1).replace("**", "").trim());
                    String desc = bm.group(2) == null ? "" : sanitizeAlertPreview(bm.group(2).trim());
                    if (!title.isEmpty()) {
                        bulletOpts.add(new PromptOption(
                                bulletOpts.size() + 1,
                                title,
                                desc,
                                false,
                                DISPATCH_LINE_SUBMIT,
                                title));
                        lastOptionIdx = i;
                    }
                }
            }
            if (bulletOpts.size() >= 2) {
                explicitOptions = bulletOpts;
            }
        }

        boolean pairedMultiChoice = false;
        if (explicitOptions.size() >= 2 && lastOptionIdx >= block.size() - 3) {
            if (hasDecisionHeader) {
                pairedMultiChoice = true;
            } else if (anyQuestionMarkInBlock) {
                boolean questionNearOptions = false;
                int checkStart = Math.max(0, firstOptionIdx - 4);
                for (int k = checkStart; k < firstOptionIdx; k++) {
                    String uq = URL_STRIP_PATTERN
                            .matcher(stripInlineCodeAndDoubleQuotes(block.get(k)))
                            .replaceAll("");
                    if (uq.trim().endsWith("?")) {
                        questionNearOptions = true;
                        break;
                    }
                }
                if (!questionNearOptions) {
                    for (int k = lastOptionIdx + 1; k < block.size(); k++) {
                        String uq = URL_STRIP_PATTERN
                                .matcher(stripInlineCodeAndDoubleQuotes(block.get(k)))
                                .replaceAll("");
                        if (uq.trim().endsWith("?")) {
                            questionNearOptions = true;
                            break;
                        }
                    }
                }
                pairedMultiChoice = questionNearOptions;
            }
        }

        boolean conditionA = hasDecisionHeader || pairedMultiChoice;

        String tailRawLine = block.get(block.size() - 1);
        String tailTrimmed = tailRawLine.trim();
        String tailUnquoted = URL_STRIP_PATTERN
                .matcher(stripInlineCodeAndDoubleQuotes(tailRawLine))
                .replaceAll("")
                .trim();
        boolean tailIsCleanAgentQuestion = !tailTrimmed.startsWith(">")
                && !tailTrimmed.startsWith("❯")
                && !tailTrimmed.startsWith("›")
                && !CLI_HELP_OPTION_LINE.matcher(tailRawLine).find()
                && !tailTrimmed.startsWith("--")
                && !IDLE_SHORTCUTS_FOOTER_PATTERN.matcher(tailTrimmed).find()
                && tailUnquoted.endsWith("?");
        boolean conditionB = hasActiveSubagents && tailIsCleanAgentQuestion;

        if (!conditionA && !conditionB) {
            return null;
        }

        int sliceStart = Math.max(0, block.size() - 16);
        if (decisionHeaderIdx >= 0) {
            sliceStart = Math.min(sliceStart, Math.max(0, decisionHeaderIdx - 2));
        }
        String fullQuestion = sanitizeMultilineAlertMessage(
                String.join("\n", block.subList(sliceStart, block.size())));
        if (fullQuestion.isEmpty()) {
            return null;
        }

        String promptKind;
        List<PromptOption> finalOptions;
        if (explicitOptions.size() >= 2) {
            promptKind = PROMPT_KIND_CHOICE_LIST;
            finalOptions = explicitOptions;
        } else if (isBinaryConversationalQuestion(tailUnquoted)) {
            promptKind = PROMPT_KIND_YES_NO;
            finalOptions = Collections.unmodifiableList(Arrays.asList(new PromptOption(1, "Yes", "", false, DISPATCH_LINE_SUBMIT, "Yes"),
                    new PromptOption(2, "No", "", false, DISPATCH_LINE_SUBMIT, "No")));
        } else {
            promptKind = PROMPT_KIND_FREE_TEXT;
            finalOptions = Collections.emptyList();
        }

        AgentQuestionPrompt qp = new AgentQuestionPrompt(fullQuestion, promptKind, finalOptions);
        boolean highConf = !hardSpinnerBusy;
        return new PromptMatch(
                sanitizeAlertPreview(fullQuestion),
                fullQuestion,
                fullQuestion,
                highConf,
                qp);
    }

    private static boolean isBinaryConversationalQuestion(String questionLine) {
        if (questionLine == null || !questionLine.endsWith("?")) {
            return false;
        }
        if (OPEN_WH_QUESTION_PREFIX.matcher(questionLine).find()) {
            return false;
        }
        return BINARY_YES_NO_QUESTION_CUE.matcher(questionLine).find();
    }

    private static String lastLineOf(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int nl = text.lastIndexOf('\n');
        return nl < 0 ? text : text.substring(nl + 1);
    }

    private static String extractTaskFinishedPreview(List<String> nonEmptyLines) {
        for (int i = nonEmptyLines.size() - 1; i >= 0; i--) {
            String raw = nonEmptyLines.get(i);
            String ln = raw.trim();
            if (ln.isEmpty()
                    || BARE_IDLE_PROMPT_LINE.matcher(raw).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(ln).matches()
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(ln).matches()
                    || isPassiveTuiFooterOrChromeLine(raw)) {
                continue;
            }
            if (SOFT_CANCEL_HINT_PATTERN.matcher(ln).find()
                    || HARD_INTERRUPT_HINT_PATTERN.matcher(ln).find()
                    || ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(ln).find()
                    || isActiveSubagentOrTaskTrayLine(raw, true)
                    || BRAILLE_SPINNER_PATTERN.matcher(ln).find()) {
                continue;
            }
            String clean = sanitizeAlertPreview(ln);
            if (!clean.isEmpty()) {
                return clean;
            }
        }
        return "Task finished";
    }

    private static String resolveActiveCommandLabel(ProcSnapshot proc, AgentKind effectiveAgent, String latestTitle) {
        if (proc.agentKind() != AgentKind.NONE && !isBlankString(proc.agentCommand())) {
            return proc.agentCommand();
        }
        if (effectiveAgent == AgentKind.AGY) return "agy";
        if (effectiveAgent == AgentKind.CLAUDE) return "claude";
        if (effectiveAgent == AgentKind.GEMINI) return "gemini";
        if (effectiveAgent == AgentKind.CODEX) return "codex";
        if (effectiveAgent == AgentKind.GROK) return "grok";
        if (effectiveAgent == AgentKind.COPILOT) return "copilot";
        if (effectiveAgent == AgentKind.OPENCODE) return "opencode";
        if (effectiveAgent == AgentKind.CURSOR) return "cursor";
        if (effectiveAgent == AgentKind.OTHER_AGENT) {
            if (latestTitle != null) {
                String low = latestTitle.toLowerCase(Locale.ROOT);
                if (low.contains("antigravity")) return "agy";
                if (low.contains("claude")) return "claude";
                if (low.contains("codex")) return "codex";
                if (low.contains("grok")) return "grok";
                if (low.contains("copilot")) return "copilot";
                if (low.contains("opencode")) return "opencode";
                if (low.contains("cursor")) return "cursor";
                if (low.contains("gemini")) return "gemini";
            }
            return !isBlankString(proc.foregroundCommand()) ? proc.foregroundCommand() : "agent";
        }
        if (!isBlankString(proc.activeToolCommand())) {
            return proc.activeToolCommand();
        }
        if (!isBlankString(proc.foregroundCommand())) {
            return proc.foregroundCommand();
        }
        return "";
    }

    static boolean isBlankString(String s) {
        if (s == null || s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (!Character.isWhitespace(cp)) {
                return false;
            }
            i += Character.charCount(cp);
        }
        return true;
    }

    private boolean isActivePausePromptLatched() {
        if (state != ActivityState.NEEDS_INPUT) {
            return false;
        }
        if (pausePromptLatched) {
            return true;
        }
        List<String> nonEmpty = collectNonEmptyLines(getViewportPlainLines());
        int start = Math.max(0, nonEmpty.size() - 4);
        for (int i = start; i < nonEmpty.size(); i++) {
            if (PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(nonEmpty.get(i)).find()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isKittyEscapeCsiU(byte[] b) {
        return matchesKittyCsiUCode(b, 0, "27");
    }

    private static boolean isKittyEnterCsiU(byte[] b, int offset) {
        return matchesKittyCsiUCode(b, offset, "13");
    }

    private static boolean matchesKittyCsiUCode(byte[] b, int offset, String codeDigits) {
        int codeLen = codeDigits.length();
        // Minimum: ESC [ <codeDigits> u
        if (b == null || b.length - offset < codeLen + 3) {
            return false;
        }
        if ((b[offset] & 0xFF) != 0x1B || (b[offset + 1] & 0xFF) != '[') {
            return false;
        }
        for (int i = 0; i < codeLen; i++) {
            if ((b[offset + 2 + i] & 0xFF) != codeDigits.charAt(i)) {
                return false;
            }
        }
        int idx = offset + 2 + codeLen;
        if (idx == b.length - 1 && (b[idx] & 0xFF) == 'u') {
            return true;
        }
        if ((b[idx] & 0xFF) != ';' && (b[idx] & 0xFF) != ':') {
            return false;
        }
        idx++;
        if (idx >= b.length - 1 || (b[b.length - 1] & 0xFF) != 'u') {
            return false;
        }
        for (int i = idx; i < b.length - 1; i++) {
            int c = b[i] & 0xFF;
            boolean ok = (c >= '0' && c <= '9') || c == ';' || c == ':';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private void resetApproxEscapeCounterState() {
        approxInEsc = false;
        approxInCsi = false;
        approxInOsc = false;
        approxOscSawEsc = false;
        approxEscapeLen = 0;
    }

    int countApproxPrintableBytes(byte[] chunk, int offset, int length) {
        int count = 0;
        int end = offset + length;
        for (int i = offset; i < end; i++) {
            int b = chunk[i] & 0xFF;
            if (approxInOsc) {
                if (approxOscSawEsc) {
                    approxOscSawEsc = false;
                    approxInOsc = false;
                    approxEscapeLen = 0;
                    if (b == '\\') {
                        continue;
                    }
                    if (b == '[') {
                        approxInCsi = true;
                    } else if (b == ']') {
                        approxInOsc = true;
                    }
                    continue;
                }
                if (b == 0x07 || b == 0x9C || b == 0x18 || b == 0x1A) {
                    approxInOsc = false;
                    approxEscapeLen = 0;
                } else if (b == 0x1B) {
                    approxOscSawEsc = true;
                } else if (++approxEscapeLen >= 4096) {
                    approxInOsc = false;
                    approxEscapeLen = 0;
                }
                continue;
            }
            if (approxInCsi) {
                if (b == 0x18 || b == 0x1A) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                } else if (b == 0x1B) {
                    approxInCsi = false;
                    approxInEsc = true;
                    approxEscapeLen = 0;
                } else if (b >= 0x40 && b <= 0x7E) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                } else if (b >= 0x20 && b <= 0x3F) {
                    if (++approxEscapeLen >= 256) {
                        approxInCsi = false;
                        approxEscapeLen = 0;
                    }
                } else if (b >= 0x20 && b != 0x7F) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                }
                continue;
            }
            if (approxInEsc) {
                approxInEsc = false;
                approxEscapeLen = 0;
                if (b == '[') {
                    approxInCsi = true;
                } else if (b == ']') {
                    approxInOsc = true;
                }
                continue;
            }
            if (b == 0x1B) {
                approxInEsc = true;
            } else if (b >= 0x20 && b != 0x7F && (b & 0xC0) != 0x80) {
                count++;
            }
        }
        return count;
    }

    private static String repeatAsciiSeq(String token, int count) {
        if (token == null || token.isEmpty() || count <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(token.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(token);
        }
        return sb.toString();
    }
}
