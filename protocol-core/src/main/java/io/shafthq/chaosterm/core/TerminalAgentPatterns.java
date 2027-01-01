package io.shafthq.chaosterm.core;

import java.util.regex.Pattern;

/**
 * Pure package-private compiled regex patterns and single-pass linear-time ANSI/C1 escape stripper
 * extracted from {@link TerminalAgentStateDetector} with zero behavior change.
 */
final class TerminalAgentPatterns {

    private TerminalAgentPatterns() {
    }

    static final Pattern WORKING_VERB_PATTERN = Pattern.compile(
            "(?i)(?:^|\\s|[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])"
                    + "(Thinking|Generating|Working|Analyzing|Searching|Reading|Writing|Editing|Updating|"
                    + "Running|Executing|Compiling|Building|Testing|Planning|Synthesizing|Reasoning|"
                    + "Pondering|Forging|Crunching|Cogitating|Brewing|Clauding|Compacting|"
                    + "Calling|Evaluating|Delegating|Waiting|Spawning|Dispatching|Polling|"
                    + "Streaming|Fetching|Installing|Downloading)"
                    + "(?:\\s*(?:\\.\\.\\.|…|\\([0-9]+[sm]))");

    static final Pattern AGENT_ACTIVE_TURN_STATUS_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*)?"
                    + "(?:Running(?:\\s+(?:tool|command|bash|shell|tests?|task|sub-?agent|agent))?|"
                    + "Thinking|Working|Executing|Calling|Planning|Reading|Writing|"
                    + "Searching|Generating|Evaluating|Analyzing|Compiling|Building|Testing|"
                    + "Delegating|Waiting|Spawning|Dispatching|Polling|Streaming|Fetching)"
                    + "(?:\\s*(?:\\.\\.\\.|…|:|\\([0-9]+\\s*[sm]\\)|$))|"
                    + "\\bRunning\\s+(?:tool|command|sub-?agent)\\b)");

    static final Pattern BRAILLE_SPINNER_PATTERN = Pattern.compile(
            "[\\u2801-\\u28FF]");

    static final Pattern ACTIVE_CTRL_C_HINT_PATTERN = Pattern.compile(
            "(?i)\\bctrl\\s*[+\\-]\\s*c\\b(?!\\s+to\\s+(?:exit|quit)\\b)");

    static final Pattern STATIC_PROSE_BULLET_LINE = Pattern.compile(
            "^\\s*[●•]\\s+\\S+");

    static final Pattern BOXED_PROMPT_TOP_BORDER_LINE = Pattern.compile(
            "^\\s*[╭┌┏][─━═\\-]{2,}[╮┐┓]\\s*$");

    static final Pattern SPINNER_GLYPH_TOKEN_PATTERN = Pattern.compile(
            "(?:^|\\s)([\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])\\s+\\S+");

    static final Pattern SPINNER_COMPANION_PATTERN = Pattern.compile(
            "(?:\\.\\.\\.|…|\\([0-9]+\\s*[sm]\\))");

    static final Pattern HARD_INTERRUPT_HINT_PATTERN = Pattern.compile(
            "(?i)(\\besc\\s+to\\s+(?:interrupt|stop|abort)\\b|\\bctrl[+\\-]c\\s+to\\s+(?:interrupt|stop|abort)\\b|"
                    + "\\bctrl\\+c:cancel\\b|\\[(?:↓)?stop\\]|\\bctrl\\+x:stop\\b)");

    static final Pattern SOFT_CANCEL_HINT_PATTERN = Pattern.compile(
            "(?i)(?:\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b|\\bctrl\\+c:cancel\\b)");

    static final String PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD =
            "(?!\\s+(?:completed|finished|done|passed|failed|succeeded|leaked|stopped|cancelled|canceled|exited|closed|resolved|were|had|have)\\b)";

    static final Pattern COMPLETED_TOOL_CALL_LOG_HINT_PATTERN = Pattern.compile(
            "(?i)\\(\\s*(?:ctrl|cmd|alt)\\s*[+\\-]\\s*[a-z0-9]\\s+to\\s+(?:expand|collapse|view|open|toggle)\\s*\\)");

    static final Pattern LIVE_TRAY_ELAPSED_TIMER_PATTERN = Pattern.compile(
            "(?i)(?:[·•|]\\s*|\\(\\s*|\\[\\s*)(?:\\d+\\s*h\\s*)?(?:\\d+\\s*m\\s*)?\\d+(?:\\.\\d+)?\\s*s(?:\\s*[\\)\\]])?(?=\\s*(?:$|[·•|]))");

    static final Pattern SUBAGENT_OR_TASK_CALLOUT_TOKEN_PATTERN = Pattern.compile(
            "(?i)^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s*)?"
                    + "(?:Sub-?agents?|Agents?|Tasks?|Background(?:\\s+(?:Tasks?|Shells?|Commands?|Jobs?|Agents?))?|Workers?|Bash(?:es)?|Shells?)"
                    + "\\s*\\([^)\\n]{1,160}\\)");

    static final Pattern TRAY_STATUS_LED_PREFIX_PATTERN = Pattern.compile(
            "^\\s*[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s+\\S+");

    static final Pattern ACTIVE_BACKGROUND_TASKS_PATTERN = Pattern.compile(
            "(?i)(?:\\b[1-9]\\d*\\s+task\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active)\\s+tasks?\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:background|bg)\\s+(?:tasks?|shells?|commands?|jobs?|processes|sub-?agents?|agents?)(?:\\s+(?:running|active|working|in\\s+progress|pending)\\b|\\s*(?:·|•|\\||$))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+tasks?\\s+(?:running|active|in\\s+progress|pending)\\b"
                    + "|\\b[1-9]\\d*\\s+(?:agent|sub-?agent)\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active|background|delegated)\\s+(?:sub-?agents?|agents?)\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:sub-?agents?|agents?)\\s+(?:running|active|working|in\\s+progress|pending)\\b"
                    + "|(?:^\\s*[●•\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*|[·•|]\\s*)[1-9]\\d*\\s+(?:local\\s+|remote\\s+)?(?:sub-?agents?|agents?|bashes|shells|bg\\s+tasks?)(?=\\s*(?:$|[·•|]|running\\b|active\\b|working\\b))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|^\\s*[1-9]\\d*\\s+(?:local\\s+|remote\\s+)?(?:sub-?agents?|agents?|bashes|shells|bg\\s+tasks?)(?=[ \\t]*(?:$|[·•|]|running\\b|active\\b|working\\b|in\\s+background\\b))(?!\\r?\\n[ \\t]*(?-i:[a-z]))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b(?:active\\s+sub-?agents?|running\\s+sub-?agents?|sub-?agents?|background\\s+tasks?|bg\\s+tasks?)\\s*:\\s*[1-9]\\d*\\b"
                    + "|\\bWAITING_FOR_SUBAGENTS\\b"
                    + "|\\b(?:sub-?agents?|agents?|background\\s+(?:tasks?|shells?|commands?|jobs?|agents?))\\s+(?:running|active|working|in\\s+progress)\\b"
                    + "|^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒•·]\\s*)?Delegating(?:\\s+to\\s+\\S+|\\s*(?:\\.\\.\\.|…))\\s*(?:\\.\\.\\.|…)?\\s*$"
                    + "|\\bRunning\\s+in\\s+background\\b"
                    + "|\\bBackground\\s+(?:task|shell|command|job|agent)\\s+running\\b)");

    static final Pattern REMOTE_AGENT_CHROME_PATTERN = Pattern.compile(
            "(?i)(\\bClaude\\s+Code\\b|\\bOpenAI\\s+Codex\\b|\\bCodex\\s+CLI\\b|\\bAntigravity\\b|"
                    + "\\bCLI\\s+Agent\\b|\\bGrok\\s+(?:CLI|Build)\\b|\\bGitHub\\s+Copilot\\b|"
                    + "\\bOpenCode\\b|\\bCrush\\b|\\bCursor\\s+Agent\\b|\\bGrok\\s+Bot\\b|\\bOpenBot\\b|\\bOrchestrator\\s*[·•|]\\s*Agent\\b|"
                    + "\\b(?:esc|ctrl\\s*[+\\-]\\s*c)\\s+to\\s+(?:interrupt|cancel)\\b|"
                    + "\\?\\s+for\\s+shortcuts\\b|(?:^|\\s)/(?:model|tasks)\\b|"
                    + "\\b[0-9]{1,3}%\\s+context\\s+left\\b|"
                    + "\\b(?:Claude|GPT[-\\s]?[45o]|Codex)\\b.*\\b(?:tokens?|context)\\b)");

    static final Pattern AGY_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bAntigravity\\b|\\bOrchestrator\\s*[·•|]\\s*Agent\\b|"
                    + "\\bauto\\s*[·•|]\\s*Orchestrator\\b|•\\s*Agent\\(self\\s*:)");
    static final Pattern AGY_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*agy(?:-cli)?\\s*$|\\bantigravity\\b)");
    static final Pattern CLAUDE_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bClaude\\s+Code\\b|\\bbypass\\s+permissions\\b)");
    static final Pattern CLAUDE_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*claude(?:-code)?\\s*$|\\bclaude\\s+code\\b)");
    static final Pattern CLI_AGENT_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bCLI\\s+Agent\\b|\\bcli-agent\\b)");
    static final Pattern CLI_AGENT_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*cli-agent\\s*$|\\bcli\\s+agent\\b)");
    static final Pattern CODEX_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bOpenAI\\s+Codex\\b|\\bCodex\\s+CLI\\b|\\b[0-9]{1,3}%\\s+context\\s+left\\b)");
    static final Pattern CODEX_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*codex(?:-cli)?\\s*$|\\b(?:openai\\s+)?codex\\s+cli\\b)");
    static final Pattern GROK_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGrok\\s+(?:CLI|Build)\\b|\\bgrok-(?:cli|build)\\b)");
    static final Pattern GROK_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*grok(?:-cli|-build)?\\s*$|\\bgrok\\s+(?:cli|build)\\b)");
    static final Pattern COPILOT_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGitHub\\s+Copilot\\b|\\bgh[-\\s]copilot\\b)");
    static final Pattern COPILOT_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:gh-)?copilot\\s*$|\\bgithub\\s+copilot\\b)");
    static final Pattern OPENCODE_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bOpenCode\\b|\\bopencode-(?:ai|native)\\b|@opencode\\b|\\bBuild\\s*[·•|]\\s*Plan\\b|"
                    + "\\[(?:build|plan)\\]|\\bctrl\\+x\\b|\\bCompacting(?:\\s+session)?\\b|"
                    + "\\bAllow once\\b|\\bAlways allow\\b)");
    static final Pattern OPENCODE_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*opencode(?:-(?:ai|native))?\\s*$|\\bopencode(?:-native)?\\b)");
    static final Pattern CRUSH_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bCrush\\b|\\bAllow for session\\b|\\bCompacting\\b)");
    static final Pattern CRUSH_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*crush\\s*$|\\bcrush\\b)");
    static final Pattern CLI_AGENT_MODE_BADGE_PATTERN = Pattern.compile(
            "(?i)\\[(?:plan|default|autoEdit|yolo)\\]");
    static final Pattern CLI_AGENT_SANDBOX_EXPANSION_PATTERN = Pattern.compile(
            "(?i)sandbox\\s+expansion");
    static final Pattern CODEX_OSC_APPROVAL_PATTERN = Pattern.compile(
            "(?i)(?:approval-requested|plan-mode-prompt)");
    static final Pattern CODEX_OSC_TURN_COMPLETE_PATTERN = Pattern.compile(
            "(?i)agent-turn-complete");
    static final Pattern CURSOR_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bCursor\\s+Agent\\b|\\bcursor-agent\\b)");
    static final Pattern CURSOR_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*cursor(?:-agent)?\\s*$|\\bcursor\\s+agent\\b)");
    static final Pattern GROK_BOT_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bGrok\\s+Bot\\b|\\bgrok-bot\\b)");
    static final Pattern GROK_BOT_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*grok-bot\\s*$|\\bgrok\\s+bot\\b)");
    static final Pattern OPENBOT_VIEWPORT_CHROME_PATTERN = Pattern.compile(
            "(?i)(?:\\bOpenBot\\b|@copilotkit/openbot\\b)");
    static final Pattern OPENBOT_TITLE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*openbot\\s*$|\\bopenbot\\b)");

    static final Pattern OSC_NEEDS_INPUT_PATTERN = Pattern.compile(
            "(?i)\\b(allow|approve|approval|permission|confirm|input|waiting|proceed|"
                    + "password|passphrase|choice|select|question|action\\s+required|needs\\s+your)\\b");

    static final Pattern OSC_TASK_FINISHED_PATTERN = Pattern.compile(
            "(?i)\\b(complete|completed|finished|done|ready|succeeded|failed|idle)\\b");

    static final Pattern NI1_APPROVAL_QUESTION = Pattern.compile(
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

    static final Pattern NI1_UNNUMBERED_OPT1 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:Yes|Allow\\s+once|Allow\\s+for\\s+this\\s+session|Always\\s+allow|Allow\\s+always|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    static final Pattern NI1_UNNUMBERED_OPT2 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:No|Deny|Reject|Cancel|Skip|Don't\\s+allow|Abort)\\b",
            Pattern.CASE_INSENSITIVE);

    static final Pattern UNNUMBERED_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*[❯>›\\*]\\s+\\S+");

    static final Pattern INTERACTIVE_NAV_HINT_LINE = Pattern.compile(
            "(?i)(?:\\buse\\s+arrow\\s+keys\\b|\\benter\\s+to\\s+(?:select|confirm|submit)\\b|"
                    + "(?:↑/↓|up/down)\\s+to\\s+(?:navigate|move|select)\\b|\\bspace\\s+to\\s+toggle\\b)");

    static final Pattern NI1_MENU_OPT1 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?1[\\.\\)]\\s*(Yes|Allow|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    static final Pattern NI1_MENU_OPT2 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?[23][\\.\\)]\\s*(No|Deny|Reject|Cancel|Skip|Don't\\s+allow)\\b",
            Pattern.CASE_INSENSITIVE);

    static final Pattern NI1_MENU_INTERMEDIATE_OPT = Pattern.compile(
            "^\\s*(?:(?:[❯>›▸\\*]|\\(\\s*[*xX•]?\\s*\\)|\\[\\s*[*xX•]?\\s*\\])\\s*)?[1-9][\\.\\)]\\s+\\S+",
            Pattern.CASE_INSENSITIVE);

    static final Pattern MENU_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*(?:[❯>›▸\\*]|\\(\\s*[*xX•]\\s*\\)|\\[\\s*[xX\\*•]\\s*\\])\\s*[1-9][\\.\\)]");

    static final Pattern STRICT_CURSOR_FOCUS_PREFIX = Pattern.compile(
            "^\\s*(?:[❯›▸]|\\(\\s*[*xX•]?\\s*\\)|\\[\\s*[xX\\*•]?\\s*\\])\\s*(?:[1-9][\\.\\)]|\\S+)");

    static final Pattern HIDDEN_SUBAGENTS_MORE_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[│┃|]\\s*)?(?:[↑↓▴▾▲▼+]|\\.\\.)\\s*(\\d{1,3})\\s+more(?:\\s+(?:sub-?agents?|agents?|tasks?|items?))?(?:\\.{2,3}|…)?\\b"
                    + "|^\\s*(?:[│┃|]\\s*)?(\\d{1,3})\\s+more(?:\\.{2,3}|…)\\s*(?:[│┃|]\\s*)?$)");

    static final Pattern SUBAGENT_HEADER_LINE_PATTERN = Pattern.compile(
            "^\\s*[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒●•◦◉▶▸⚡⏳]\\s*(?:Sub-?agent|Agent|Task)\\s*\\(([^)\\n]{1,160})\\)(.*)$",
            Pattern.CASE_INSENSITIVE);

    static final Pattern GROK_NOUN_FIRST_TRAY_PATTERN = Pattern.compile(
            "(?i)^\\s*[▾▸▼▶]?\\s*(Subagents|Tasks|Watchers)\\s+(\\d{1,3})\\b");

    static final Pattern GROK_ACTIVE_CHILD_ROW_PATTERN = Pattern.compile(
            "^\\s*[\\u2801-\\u28FF•◦●]\\s*(?:Subagent|Run|Task)\\b.*");

    static final Pattern GROK_TOKEN_ELAPSED_PATTERN = Pattern.compile(
            "\\b\\d+(?:m\\d+s|\\.\\ds|s)\\s+[↓⇣]\\d+(?:\\.\\d+)?[kKmM]\\b");

    static final Pattern SUBAGENT_LIFECYCLE_LINE_PATTERN = Pattern.compile(
            "^\\s*(?:[●•◦◉▶▸\\-*]\\s*)?([A-Za-z0-9][A-Za-z0-9 _\\-./:]{0,80}?)\\s+\\(([A-Za-z0-9_\\-]{6,64})\\)\\s+has\\s+been\\s+(launched|finished|completed)\\b",
            Pattern.CASE_INSENSITIVE);

    static final Pattern SELF_PREFIX_STRIP_PATTERN = Pattern.compile(
            "(?i)^self\\s*:\\s*");

    static final Pattern ROLE_SLUG_PREFIX_EXTRACT_PATTERN = Pattern.compile(
            "^([a-z0-9][a-z0-9_\\-./]{1,48})\\s*:\\s*(\\S.*)$");

    static final Pattern LEADING_DOT_SEP_PATTERN = Pattern.compile(
            "^\\s*[·•|]\\s*");

    static final Pattern TRAILING_ELAPSED_TIMER_EXTRACT = Pattern.compile(
            "^(.*?)(?:\\s*[·•|]\\s*|\\s+\\(|\\s+\\[)((?:\\d+\\s*h\\s*)?(?:\\d+\\s*m\\s*)?\\d+(?:\\.\\d+)?\\s*s)[\\)\\]]?\\s*$",
            Pattern.CASE_INSENSITIVE);

    static final Pattern KNOWN_MODEL_NAME_PREFIX = Pattern.compile(
            "(?i)^(?:Claude|GPT|o[134]|Sonnet|Opus|Haiku|Qwen|Llama|DeepSeek|Mistral|Grok|Codex)\\b");

    static final Pattern FOOTER_SUBAGENT_COUNT_EXTRACT = Pattern.compile(
            "(?i)(?:\\b([1-9]\\d{0,2})\\s+(?:sub-?agent|agent|task)\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b([1-9]\\d{0,2})\\s+(?:(?:running|active|delegated)\\s+)?(?:background\\s+|bg\\s+)?(?:sub-?agents?|agents?|tasks?|bashes|shells)(?:\\s+(?:running|active|working|in\\s+progress|pending)\\b|(?=\\s*(?:$|[·•|])))" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b(?:active\\s+sub-?agents?|running\\s+sub-?agents?|sub-?agents?|background\\s+tasks?|bg\\s+tasks?)\\s*:\\s*([1-9]\\d{0,2})\\b)");

    static final Pattern TUI_NUMBERED_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:([❯›▸\\*])|\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])?\\s*([1-9])[.)]\\s+(\\S.*)$");

    static final Pattern TUI_RADIO_OR_CHECKBOX_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:([❯›▸])\\s*)?(?:\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])\\s+(\\S.*)$");

    static final Pattern TUI_CURSOR_UNNUMBERED_FOCUSED_PARSE = Pattern.compile(
            "^\\s*([❯›▸])\\s+(\\S.*)$");

    static final Pattern INLINE_ALLOW_DENY_PAIR_PATTERN = Pattern.compile(
            "(?i)\\bAllow\\s+once\\s*/\\s*Deny\\b");

    static final Pattern DECISION_UNBLOCK_HEADER_PATTERN = Pattern.compile(
            "(?i)^\\s*(?:[#\\-*•]+\\s*)?(?:\\*\\*|__)?(?:"
                    + "(?:To\\s+Unblock|Unblock\\s+Options|Decision\\s+Needed|Action\\s+Required|Next\\s+Action\\s+Needed)(?::(?:\\*\\*|__)?|(?:\\*\\*|__)?\\s*(?::|$))"
                    + "|(?:Please\\s+choose|Which\\s+option)\\b)");

    static final Pattern WAITING_ON_SUBAGENTS_PROSE_PATTERN = Pattern.compile(
            "(?i)\\b(?:waiting\\s+(?:on|for)\\b[^\\n]{0,120}\\b(?:sub-?agents?|agents?|workers?|leads?|tasks?|background|running|final|completion|finish)"
                    + "|still\\s+running\\b"
                    + "|currently\\s+running\\b"
                    + "|in\\s+progress\\b"
                    + "|will\\s+(?:finalize|update|report|notify|continue|resume)\\b[^\\n]{0,80}\\b(?:once|when|after)\\b)");

    static final Pattern SHELL_COMMAND_PROSE_LINE_PATTERN = Pattern.compile(
            "^\\s*(?:\\$\\s+|(?:sudo|curl|wget|git|gh|mvn|gradle|npm|npx|pnpm|yarn|python3?|bash|sh|zsh|chmod|chown|export|cd|mkdir|rm|cp|mv|systemctl|journalctl|docker|kubectl|rclone|ssh|scp)\\s+)\\S+");

    static final Pattern CONVERSATIONAL_EXPLICIT_OPTION_PARSE = Pattern.compile(
            "^\\s*(?:[-*•]\\s*)?(?:\\*\\*)?(?:Option\\s+([A-Ia-i1-9])(?:\\*\\*)?(?:\\s*[:—–\\-.)]\\s*|\\s+)|([A-Ia-i])(?:\\*\\*)?[.)]\\s+|([1-9])(?:\\*\\*)?[.)]\\s+)(?:\\*\\*)?\\s*(\\S.*)$");

    static final Pattern CONVERSATIONAL_BULLET_OPTION_PARSE = Pattern.compile(
            "^\\s*[-*•]\\s+(?:\\*\\*)?([^:*\\n]{2,120}?)(?:\\*\\*)?(?:\\s*[:—–\\-]\\s*(.*))?$");

    static final Pattern BINARY_YES_NO_QUESTION_CUE = Pattern.compile(
            "(?i)(?:^\\s*(?:Should|Shall|Can|Could|May|Would|Do|Does|Did|Is|Are|Will)\\s+(?:I|we|you|it|this|that)\\b"
                    + "|\\b(?:yes\\s+or\\s+no|confirm|proceed|approve|continue|go\\s+ahead|okay\\s+to|want\\s+me\\s+to)\\b)");

    static final Pattern OPEN_WH_QUESTION_PREFIX = Pattern.compile(
            "(?i)^\\s*(?:Which|What|How|Where|When|Why|Who)\\b");

    static final Pattern URL_STRIP_PATTERN = Pattern.compile(
            "https?://\\S+");

    static final Pattern ECHOED_USER_PROMPT_LINE = Pattern.compile(
            "^\\s*[❯>›]\\s+\\S+");

    static final Pattern TOOL_CALL_TRANSCRIPT_HEADER_LINE = Pattern.compile(
            "^\\s*[●•◦◉▶▸✦]\\s*[A-Z][A-Za-z0-9_]*\\s*\\(");

    static final Pattern TOKEN_TELEMETRY_HEADER_LINE = Pattern.compile(
            "(?i)^\\s*\\d+(?:\\.\\d+)?[kKmM]?\\s+in\\s*\\|\\s*\\d+(?:\\.\\d+)?[kKmM]?\\s+out\\b");

    static final Pattern MARKDOWN_CODE_FENCE_LINE = Pattern.compile(
            "^\\s*(?:```|~~~)");

    static final Pattern NI1_KEY_CHORD = Pattern.compile(
            "(?i)(\\[y\\]\\s*(?:yes|allow|approve)\\b.*\\[n\\]\\s*(?:no|deny|reject)\\b|"
                    + "\\(\\s*y\\s*/\\s*n(?:\\s*/\\s*[a-z]+)?\\s*\\)|"
                    + "\\bpress\\s+y\\s+to\\s+(?:approve|allow|confirm)\\b)");

    static final Pattern NI2_HEADER = Pattern.compile(
            "(?i)^\\s*(?:Choose\\s+(?:one|an\\s+option)|Select\\s+(?:one|an\\s+option)|"
                    + "How\\s+would\\s+you\\s+like\\s+to\\s+proceed|"
                    + "Which\\s+option\\s+do\\s+you\\s+prefer|"
                    + "Please\\s+(?:choose|select|confirm)(?:\\s+[^:\\?]{1,40})?)[:\\?]?\\s*$");

    static final Pattern NI2_OPTION_LINE = Pattern.compile(
            "^\\s*(?:[❯>›\\*\\-]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])?\\s*(?:[1-9][\\.\\)]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])\\s+\\S+");

    static final Pattern NI3_YN_TAIL = Pattern.compile(
            "(?i)(\\[Y/n\\]|\\[y/N\\]|\\(y/n\\)|\\(Y/N\\)|\\[yes/no\\]|\\(yes/no\\))\\s*:?\\s*$");

    static final Pattern NI3_AUTH_TAIL = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|(?:^|\\s)Password\\s*:|"
                    + "Enter\\s+passphrase(?:\\s+for\\s+(?:key\\s+)?[^:]+)?\\s*:|"
                    + "Enter\\s+PIN\\s*:|Verification\\s+code\\s*:)\\s*$");

    static final Pattern NI3_SSH_TAIL = Pattern.compile(
            "(?i)Are you sure you want to continue connecting\\s*\\(yes/no(?:/\\[fingerprint\\])?\\)\\?\\s*$");

    static final Pattern NI3_PAUSE_OVERWRITE_TAIL = Pattern.compile(
            "(?i)(?:Press\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue|"
                    + "Overwrite\\s+.+\\?\\s*(?:\\[y/n[^\\]]*\\]|\\(y/n[^\\)]*\\))?)\\s*$");

    static final Pattern SECRET_PROMPT_REDACT_PATTERN = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|password\\s+for\\s+[^:\\n]{1,128}:|"
                    + "(?:^|[^a-z0-9])[a-z0-9_\\-]{0,32}password\\s*:|"
                    + "(?:enter\\s+)?passphrase(?:\\s+for\\s+(?:key\\s+)?[^:\\n]{1,128})?\\s*:|"
                    + "enter\\s+pin(?:\\s+for\\s+[^:\\n]{1,64})?\\s*:|"
                    + "(?:^|[^a-z0-9])(?:verification|2fa)\\s+code\\s*:|"
                    + "(?:^|[^a-z0-9])(?:otp|passcode|client[\\s_\\-]?secret)\\s*:|"
                    + "(?:^|[^a-z0-9])(?:access|auth|enter)[\\s_\\-]?token\\s*:|"
                    + "(?:^|[^a-z0-9])[a-z0-9_\\-]{0,32}api[\\s_\\-]?key\\s*:)");

    static final Pattern SAFE_RAW_KEY_SEQUENCE_PATTERN = Pattern.compile(
            "^(?:[yYnN1-9]\\r?|\\r|(?:\u001B\\[[AB]){1,16}\\r?)$");

    static final Pattern BARE_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*(?:[❯>›λ]|(?:\\([^\\n]{1,32}\\)\\s*)?(?:[\\w@.\\-]+[:~][^\\n]{0,120})?[$#%]"
                    + "|(?:[~./\\w\\-][^\\n]{0,120}\\s+)?[❯➜λ]"
                    + "|[❯>›λ]\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?"
                    + "|[❯>›λ]\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:\\n]{1,48}(?:\\.\\.\\.|…))\\s*$");

    static final Pattern BOXED_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*[│┃|]\\s*(?:[❯>›λ](?:\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?|"
                    + "\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:│┃|]{1,48}(?:\\.\\.\\.|…))?|"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?)?\\s*[│┃|]\\s*$");

    static final Pattern IDLE_AGENT_PLACEHOLDER_LINE = Pattern.compile(
            "(?i)^\\s*(?:[│┃|]\\s*)?(?:[❯>›λ]\\s*)?"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)"
                    + "(?:\\s*(?:\\.\\.\\.|…))?\\s*(?:[│┃|]\\s*)?$");

    static final Pattern IDLE_SHORTCUTS_FOOTER_PATTERN = Pattern.compile(
            "(?i)\\?\\s+for\\s+shortcuts\\b");

    static final Pattern TUI_DIVIDER_OR_BOX_BORDER_LINE = Pattern.compile(
            "^\\s*(?:[─━═\\-]{4,}|[╭┌┏╰└┗][─━═\\-]{2,}[╮┐┓╯┘┛])\\s*$");

    static final Pattern TUI_PASSIVE_FOOTER_LINE = Pattern.compile(
            "(?i)(?:\\?\\s+for\\s+shortcuts\\b|\\b[0-9]{1,3}%\\s+context\\s+left\\b|^\\s*/model\\b|"
                    + "\\bshift\\+tab\\b|\\bctrl[+\\-][a-z]\\s+to\\s+(?:exit|quit|clear|toggle|open|show)\\b|"
                    + "(?:·|•)\\s*(?:/tasks\\b|[0-9]+(?:\\.[0-9]+)?[kKmM]?\\s*tokens?\\b|\\$[0-9]+\\.[0-9]+|"
                    + "(?:high|medium|low|auto)\\b))");

    static final Pattern ONLY_CANCEL_HINTS_LINE = Pattern.compile(
            "(?i)^\\s*(?:\\(?\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b\\)?|[·•|,/\\-\\s])+\\s*$");

    static final Pattern TUI_SUB_ITEM_TREE_LINE = Pattern.compile(
            "^\\s*[⎿└├│]\\s+\\S+");

    static final Pattern CLI_HELP_OPTION_LINE = Pattern.compile(
            "^\\s*(?:-[a-zA-Z0-9](?:,\\s*--[a-zA-Z0-9][a-zA-Z0-9\\-]*)?|--[a-zA-Z0-9][a-zA-Z0-9\\-]*)\\s{2,}\\S+");

    // RETRO-CARBON-03: Preserve intra-word English contractions while stripping standalone single-quoted spans
    static final Pattern INLINE_CODE_OR_DOUBLE_QUOTED_SPAN = Pattern.compile(
            "`[^`]*`|\"[^\"]*\"|(?<!\\p{L})'[^'\\r\\n]+'(?!\\p{L})");

    static final Pattern PAUSE_ANY_KEY_PROMPT_PATTERN = Pattern.compile(
            "(?i)\\bPress\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue\\b");

    static final Pattern BOX_DRAWING_STRIP = Pattern.compile(
            "[╭╮╰╯┌┐└┘┏┓┗┛─━═│┃├┤┬┴┼⎿]+");

    static final Pattern INLINE_TUI_CHROME_STRIP = Pattern.compile(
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

    /**
     * Single-pass linear-time O(N) ANSI/C1 escape stripper (zero regex backtracking).
     * Strips 7-bit and 8-bit OSC (incl. unterminated), DCS/SOS/PM/APC (incl. unterminated),
     * CSI, and 2-byte ESC Fe sequences.
     */
    static String stripAnsiSequences(String rawText) {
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
}
