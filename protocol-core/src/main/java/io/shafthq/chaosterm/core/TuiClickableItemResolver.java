package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure zero-Android-dependency 3-stage TUI clickable-item shortcut synthesizer covering {@code agy}
 * (Tier-0) and sibling interactive ChaosEngine providers ({@code claude}, {@code codex},
 * {@code codex}, {@code grok}, {@code copilot}, {@code opencode}, {@code cursor}).
 */
public final class TuiClickableItemResolver {

    public static final long GAP_LEADER_MS = 60L;
    public static final long GAP_DOUBLE_CHORD_MS = 45L;
    public static final long GAP_PRE_DISMISS_MS = 40L;
    public static final long GAP_TRAY_STEP_MS = 35L;
    public static final long GAP_MENU_STEP_MS = 30L;
    public static final long GAP_MOUSE_CLICK_MS = 25L;

    public enum PromptSafetyState {
        IDLE_EMPTY_PROMPT,
        NON_EMPTY_PROMPT,
        BUSY_TURN,
        MODAL_OR_PICKER
    }

    public record WireStep(String wireBytes, long gapAfterPrevMs, boolean isInterrupt) {
        public WireStep {
            wireBytes = wireBytes == null ? "" : wireBytes;
            gapAfterPrevMs = Math.max(0L, gapAfterPrevMs);
        }
    }

    public record TuiShortcutPlan(String actionId, List<WireStep> steps, String label) {
        public static final TuiShortcutPlan EMPTY =
                new TuiShortcutPlan("", Collections.emptyList(), "");

        public TuiShortcutPlan {
            actionId = actionId == null ? "" : actionId;
            label = label == null ? "" : label;
            steps =
                    (steps == null || steps.isEmpty())
                            ? Collections.emptyList()
                            : Collections.unmodifiableList(new ArrayList<>(steps));
        }

        public boolean isEmpty() {
            return steps.isEmpty();
        }
    }

    private record HitZone(int startCol1, int endCol1, String text) {}

    private static final Pattern MULTI_SPACE_OR_SEP =
            Pattern.compile("(?:\\s{2,}|\\s*[·│|]\\s*)");
    private static final Pattern PAREN_OR_BRACKET_SPAN =
            Pattern.compile("\\(([^()\\r\\n]{1,64})\\)|\\[([^\\[\\]\\r\\n]{1,64})\\]");
    private static final Pattern TWO_STEP_CTRL_X_PATTERN =
            Pattern.compile("(?i)\\bctrl\\s*[+\\-]\\s*x\\s+(?:then\\s+)?(left|right|up|down|[a-z])\\b");
    private static final Pattern DOUBLE_CTRL_B_PATTERN =
            Pattern.compile("(?i)(?:\\bctrl\\s*[+\\-]\\s*b\\s+(?:ctrl\\s*[+\\-]\\s*b|twice|x2)\\b|\\b(?:2x|double)\\s+ctrl\\s*[+\\-]\\s*b\\b)");
    private static final Pattern CANCEL_CTRL_C_PATTERN =
            Pattern.compile("(?i)\\bctrl\\s*[+\\-]\\s*c\\s+to\\s+(?:stop|interrupt|abort|cancel)\\b");
    private static final Pattern CANCEL_ESC_PATTERN =
            Pattern.compile("(?i)\\besc(?:ape)?\\s+to\\s+(?:stop|interrupt|abort|cancel)\\b");
    private static final Pattern HELP_SHORTCUT_HINT_PATTERN =
            Pattern.compile("(?i)(?:\\?\\s+for\\s+(?:shortcuts|help)|press\\s+\\?\\s+for\\s+help)");
    private static final Pattern INLINE_EXIT_OR_QUIT_PATTERN =
            Pattern.compile("(?i)\\b(?:ctrl\\s*[+\\-]\\s*c|esc(?:ape)?)\\s+to\\s+(?:exit|quit)\\b");
    private static final Pattern INLINE_MOD_HINT_EXPLICIT_PATTERN =
            Pattern.compile(
                    "(?i)(?:\\b(shift)\\s*[+\\-]\\s*(tab|down|up)\\s+to\\s+(?:open|expand|collapse|toggle|select|confirm|cycle|view|submit|switch|navigate)\\b|"
                            + "\\b(ctrl|alt)\\s*[+\\-]\\s*([a-z\\\\])\\s+to\\s+(?:open|expand|collapse|toggle|select|confirm|cycle|view|submit|switch|show|hide|list|approve|focus)\\b|"
                            + "\\b(enter|tab|esc)\\s+to\\s+(?:open|expand|collapse|toggle|select|confirm|cycle|view|submit)\\b)");
    private static final Pattern INLINE_MOD_HINT_WRAPPER_PATTERN =
            Pattern.compile(
                    "(?i)^[\\(\\[]\\s*(?:(shift)\\s*[+\\-]\\s*(tab|down|up)|(ctrl|alt)\\s*[+\\-]\\s*([a-z\\\\]))(?:\\s+to\\s+(?!exit\\b|quit\\b)[a-z]+)?\\s*[\\)\\]]$");
    private static final Pattern INLINE_YN_CHOICE_PATTERN =
            Pattern.compile("(?i)(?:\\[(y/n(?:/!)?(?:/\\?)?)\\]|\\((y/n(?:/!)?(?:/\\?)?)\\)|\\b(y/n)\\b)");
    private static final Pattern INLINE_NUMBERED_OPTION_PATTERN =
            Pattern.compile("(?:\\[\\s*([1-9])\\s*\\]|\\b([1-9])[.)])\\s+\\S+");
    private static final Pattern HORIZONTAL_BUTTON_BRACKETED_PATTERN =
            Pattern.compile(
                    "(?i)\\[\\s*(Yes|No|Allow(?:\\s+once|\\s+always)?|Deny|Accept|Reject|Cancel|Proceed|Skip|Approve|OK)\\s*\\]");
    private static final Pattern HORIZONTAL_BUTTON_TOKEN_PATTERN =
            Pattern.compile(
                    "(?i)^(?:\\[\\s*(Yes|No|Allow(?:\\s+once|\\s+always)?|Deny|Accept|Reject|Cancel|Proceed|Skip|Approve|OK)\\s*\\]"
                            + "|(Allow\\s+once|Allow\\s+always|Yes|No|Allow|Deny|Accept|Reject|Cancel|Proceed|Skip|Approve|OK))$");
    private static final Pattern WAITING_CONFIRM_ROW_PATTERN =
            Pattern.compile(
                    "(?i)(?:\\bwaiting\\s+for\\s+(?:approval|confirmation|input|permission)\\b|"
                            + "\\b(?:needs|awaiting)\\s+(?:approval|confirmation)\\b|"
                            + "\\b(?:permission|approval|action)\\s+required\\b|"
                            + "[⏳⚠]\\s*.*\\b(?:approve|confirm|allow|permission)\\b)");
    private static final Pattern COLLAPSED_TOOL_BLOCK_PATTERN =
            Pattern.compile(
                    "(?i)(?:^\\s*[•●▸▶]\\s*(?:Bash|Read|Edit|Write|Grep|Glob|Search|List|Shell|Command|Run|Tool|Patch|Fetch|Web|Task)\\s*\\(|"
                            + "^\\s*[▸▶]\\s+(?!(?:Sub-?agent|Agent)\\s*\\()\\S+|"
                            + "^\\s*(?:[•●▸▶]\\s*)?(?:Thought|Thinking|Reasoned)\\s+for\\s+\\d+(?:\\.\\d+)?\\s*(?:ms|s|m)\\b)");
    private static final Pattern TODO_HEADER_PATTERN =
            Pattern.compile(
                    "(?i)(?:^\\s*(?:[•●▸▾▼☐☑✓\\u2801-\\u28FF]\\s*)?(?:Todos?|Todo\\s+list|Checklist|Tasks?)\\s*(?:\\(\\d+(?:\\s*/\\s*\\d+)?\\)|:)?\\s*$|"
                            + "^\\s*[☐☑]\\s+\\S+)");
    private static final Pattern MENU_ROW_NUMBERED_PATTERN =
            Pattern.compile("^\\s*(?:([❯›▸\\*])|\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])?\\s*([1-9])[.)]\\s+\\S+");
    private static final Pattern MENU_ROW_CURSOR_OR_RADIO_PATTERN =
            Pattern.compile("^\\s*(?:([❯›▸])\\s+\\S+|(?:\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])\\s+\\S+)");
    private static final Pattern MENU_ROW_RADIO_ONLY_PATTERN =
            Pattern.compile("^\\s*(?:\\(\\s*([*xX•])?\\s*\\)|\\[\\s*([*xX•])?\\s*\\])\\s+\\S+");
    private static final Pattern MENU_ROW_CURSOR_ONLY_PATTERN =
            Pattern.compile("^\\s*[❯›▸]\\s+\\S+");
    private static final Pattern MENU_FOCUSED_PREFIX_PATTERN =
            Pattern.compile("^\\s*(?:[❯›▸\\*]|\\(\\s*[*xX•]\\s*\\)|\\[\\s*[*xX•]\\s*\\])");
    private static final Pattern STATUS_MODE_BADGE_PATTERN =
            Pattern.compile(
                    "(?i)(?:\\bauto\\s*[·•|]\\s*Orchestrator\\b|\\bOrchestrator\\s*[·•|]\\s*Agent\\b|"
                            + "◉\\s*Plan\\b|\\bBuild\\s*[·•|]\\s*Plan\\b|\\bPlan\\s*[·•|]\\s*Build\\b|"
                            + "\\bbypass\\s+permissions\\b|\\baccept\\s+edits\\b|"
                            + "\\b(?:plan|act|auto|yolo)\\s+mode\\b|"
                            + "\\bdefault\\s*[·•|]\\s*(?:plan|edit|auto)\\b)");
    private static final Pattern BTW_OVERLAY_PATTERN =
            Pattern.compile(
                    "(?i)^\\s*(?:[│┃|]\\s*)?(?:\\[/btw\\]|side\\s+question\\b|/btw(?:\\s+side\\s+question\\b|\\s*[·│|]|\\s*$))");
    private static final Pattern NON_EMPTY_BOX_OR_GLYPH_PROMPT_PATTERN =
            Pattern.compile("^\\s*(?:[│┃|]\\s*)?[❯›]\\s+\\S+");
    private static final Pattern UNNUMBERED_MODAL_OPT_PATTERN =
            Pattern.compile(
                    "(?i)^\\s*(?:[❯>›\\*]\\s*)?(?:Yes|No|Allow(?:\\s+once|\\s+always|\\s+for\\s+this\\s+session)?|Deny|Reject|Cancel|Skip|Approve|Proceed|Accept|Don't\\s+allow)\\b");
    private static final Pattern GROK_FRAME_HINT_PATTERN =
            Pattern.compile("(?i)(?:\\bgrok(?:-cli|-build)?\\b|\\bctrl\\+\\\\\\b)");
    private static final Pattern BUSY_TURN_CUE_PATTERN =
            Pattern.compile(
                    "(?i)(?:\\besc(?:ape)?\\s+to\\s+(?:interrupt|cancel|stop|abort)\\b|"
                            + "\\bctrl\\s*[+\\-]\\s*c\\s+to\\s+(?:interrupt|stop|abort|cancel)\\b|"
                            + "[\\u2801-\\u28FF]\\s+\\S|"
                            + "\\b(?:Thinking|Working|Generating|Running|Delegating)\\s*(?:\\.\\.\\.|…))");
    private static final Pattern MODAL_NAV_CUE_PATTERN =
            Pattern.compile(
                    "(?i)(?:\\buse\\s+arrow\\s+keys\\b|\\benter\\s+to\\s+(?:select|confirm|submit)\\b|"
                            + "\\bspace\\s+to\\s+toggle\\b|\\ballow\\s+once\\s*/\\s*deny\\b|"
                            + "\\bdo\\s+you\\s+want\\s+to\\s+(?:proceed|run|edit|create|delete|allow)\\b|"
                            + "\\[(?:y/n(?:/!)?(?:/\\?)?)\\]|\\((?:y/n(?:/!)?(?:/\\?)?)\\))");
    private static final Pattern PROMPT_LINE_PATTERN =
            Pattern.compile("^\\s*(?:[╭┌┏│┃]\\s*)?[>❯›λ]\\s*(.*?)(?:\\s*[│┃|])?\\s*$");
    private static final Pattern PLAIN_SHELL_PROMPT_PATTERN =
            Pattern.compile("^\\s*(?:\\([^\\n]{1,32}\\)\\s*)?(?:[\\w@.\\-]+[:~][^\\n]{0,120})?[$#%λ]\\s*$");
    private static final Pattern PROMPT_PLACEHOLDER_PATTERN =
            Pattern.compile(
                    "(?i)^(?:ask\\s+anything|ask\\s+a\\s+follow[\\-\\s]?up|"
                            + "type\\s+(?:a|your)\\s+(?:message|prompt|command)|"
                            + "send\\s+a\\s+message|write\\s+a\\s+(?:message|prompt)|"
                            + "message\\s+(?:the\\s+)?(?:agent|claude|assistant)|"
                            + "try\\s+\"[^\"]*\"|enter\\s+(?:a\\s+)?prompt)?(?:\\.{2,3}|…)?\\s*$");

    private TuiClickableItemResolver() {}

    public static PromptSafetyState detectPromptSafetyState(
            List<String> viewportLines,
            int cursorRow1Based,
            int cursorCol1Based,
            boolean inAltScreen) {
        if (viewportLines == null || viewportLines.isEmpty()) {
            return PromptSafetyState.BUSY_TURN;
        }
        int total = viewportLines.size();
        int scanStart = Math.max(0, total - 12);
        boolean sawModalCue = false;
        boolean sawRadioRow = false;
        boolean sawBusy = false;
        int lastModalCueIdx = -1;
        int lastRadioIdx = -1;
        int lastBusyIdx = -1;
        int lastMenuPairIdx = -1;
        int numberedCount = 0;
        int cursorOnlyCount = 0;
        int bottomPromptIdx = -1;
        boolean bottomPromptIsPlainShell = false;
        boolean bottomPromptIsMenuOption = false;
        String bottomPromptTail = "";

        for (int i = scanStart; i < total; i++) {
            String raw = viewportLines.get(i);
            if (TerminalAgentStateDetector.isBlankString(raw)) {
                continue;
            }
            if (PLAIN_SHELL_PROMPT_PATTERN.matcher(raw).matches()) {
                bottomPromptIdx = i;
                bottomPromptIsPlainShell = true;
                bottomPromptIsMenuOption = false;
                bottomPromptTail = "";
                continue;
            }
            Matcher pm = PROMPT_LINE_PATTERN.matcher(raw);
            if (pm.matches()) {
                bottomPromptIdx = i;
                bottomPromptIsPlainShell = false;
                bottomPromptIsMenuOption =
                        MENU_ROW_NUMBERED_PATTERN.matcher(raw).find()
                                || MENU_ROW_RADIO_ONLY_PATTERN.matcher(raw).find()
                                || UNNUMBERED_MODAL_OPT_PATTERN.matcher(raw).find();
                bottomPromptTail = pm.group(1) == null ? "" : pm.group(1).trim();
            }
        }

        for (int i = scanStart; i < total; i++) {
            String raw = viewportLines.get(i);
            if (TerminalAgentStateDetector.isBlankString(raw)) {
                continue;
            }
            if (BUSY_TURN_CUE_PATTERN.matcher(raw).find() && i != bottomPromptIdx) {
                sawBusy = true;
                lastBusyIdx = i;
            }
            if (i == bottomPromptIdx && !bottomPromptIsMenuOption) {
                continue;
            }
            if (MODAL_NAV_CUE_PATTERN.matcher(raw).find()) {
                sawModalCue = true;
                lastModalCueIdx = i;
            }
            if (MENU_ROW_RADIO_ONLY_PATTERN.matcher(raw).find()) {
                sawRadioRow = true;
                lastRadioIdx = i;
            }
            if (MENU_ROW_NUMBERED_PATTERN.matcher(raw).find()) {
                numberedCount++;
                if (numberedCount >= 2 && cursorOnlyCount >= 1) {
                    lastMenuPairIdx = i;
                }
            }
            if (MENU_ROW_CURSOR_ONLY_PATTERN.matcher(raw).find()) {
                cursorOnlyCount++;
                if (numberedCount >= 2 && cursorOnlyCount >= 1) {
                    lastMenuPairIdx = i;
                }
            }
        }

        int latestModalIdx = Math.max(lastModalCueIdx, Math.max(lastRadioIdx, lastMenuPairIdx));
        boolean tailEmptyOrPlaceholder =
                bottomPromptIdx < 0
                        || bottomPromptTail.isEmpty()
                        || PROMPT_PLACEHOLDER_PATTERN.matcher(bottomPromptTail).matches();

        if (bottomPromptIdx >= 0 && !bottomPromptIsMenuOption) {
            if (bottomPromptIsPlainShell && latestModalIdx < bottomPromptIdx) {
                return PromptSafetyState.IDLE_EMPTY_PROMPT;
            }
            if (latestModalIdx < bottomPromptIdx) {
                if (!tailEmptyOrPlaceholder) {
                    return PromptSafetyState.NON_EMPTY_PROMPT;
                }
                if (sawBusy) {
                    return PromptSafetyState.BUSY_TURN;
                }
                return PromptSafetyState.IDLE_EMPTY_PROMPT;
            }
        }
        if (sawBusy && lastBusyIdx > latestModalIdx) {
            return PromptSafetyState.BUSY_TURN;
        }
        if (sawModalCue
                || sawRadioRow
                || (numberedCount >= 2 && cursorOnlyCount >= 1)) {
            return PromptSafetyState.MODAL_OR_PICKER;
        }
        if (bottomPromptIdx >= 0) {
            if (!tailEmptyOrPlaceholder) {
                return PromptSafetyState.NON_EMPTY_PROMPT;
            }
            if (sawBusy) {
                return PromptSafetyState.BUSY_TURN;
            }
            return PromptSafetyState.IDLE_EMPTY_PROMPT;
        }
        if (sawBusy || inAltScreen) {
            return PromptSafetyState.BUSY_TURN;
        }
        return PromptSafetyState.BUSY_TURN;
    }

    public static TuiShortcutPlan resolveSingleTapDirectTarget(
            List<String> screenLines,
            int screenRow1Based,
            int col1Based,
            AgentKind agentKind,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags,
            int mouseTrackingMode,
            boolean sgrMouseEncoding) {
        String line = lineAt(screenLines, screenRow1Based);
        if (mouseTrackingMode != 0 && screenRow1Based >= 1) {
            return buildMouseClickPlan(Math.max(1, col1Based), screenRow1Based, sgrMouseEncoding);
        }
        TuiShortcutPlan grok = resolveGrokChromeFallback(
                screenLines, screenRow1Based, col1Based, safetyState);
        if (!grok.isEmpty()) {
            return grok;
        }
        if (line == null || TerminalAgentStateDetector.extractHiddenMoreCount(line) <= 0) {
            return TuiShortcutPlan.EMPTY;
        }
        AgentKind provider = resolveEffectiveProvider(agentKind, screenLines);
        PromptSafetyState safeState = safetyState == null ? PromptSafetyState.BUSY_TURN : safetyState;
        return buildTrayOverflowPlan(
                provider,
                safeState,
                screenLines,
                screenRow1Based,
                Math.max(1, col1Based),
                decckm,
                kittyFlags,
                mouseTrackingMode,
                sgrMouseEncoding);
    }

    public static TuiShortcutPlan resolveDoubleTap(
            List<String> screenLines,
            int screenRow1Based,
            int col1Based,
            AgentKind agentKind,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags,
            int mouseTrackingMode,
            boolean sgrMouseEncoding) {
        String line = lineAt(screenLines, screenRow1Based);
        int safeCol = Math.max(1, col1Based);
        if (mouseTrackingMode != 0 && screenRow1Based >= 1) {
            return buildMouseClickPlan(safeCol, screenRow1Based, sgrMouseEncoding);
        }
        if (TerminalAgentStateDetector.isBlankString(line)) {
            return TuiShortcutPlan.EMPTY;
        }
        int rowIdx = screenRow1Based - 1;
        AgentKind provider = resolveEffectiveProvider(agentKind, screenLines);
        PromptSafetyState safeState = safetyState == null ? PromptSafetyState.BUSY_TURN : safetyState;
        boolean inBottomSix = rowIdx >= Math.max(0, screenLines.size() - 6);
        TuiShortcutPlan grok = resolveGrokChromeFallback(
                screenLines, screenRow1Based, safeCol, safeState);
        if (!grok.isEmpty()) {
            return grok;
        }

        // Stage 1 (primary): explicit inline shortcut hints strictly inside tapped zone(s)
        TuiShortcutPlan stage1Hit =
                resolveStage1InlineHint(
                        line, safeCol, provider, safeState, decckm, kittyFlags, inBottomSix, true);
        if (!stage1Hit.isEmpty()) {
            return stage1Hit;
        }

        // Stage 2: Provider-specific semantic TUI widget matrix (7 classes x 8 providers)
        TuiShortcutPlan stage2 =
                resolveStage2SemanticWidget(
                        screenLines,
                        rowIdx,
                        screenRow1Based,
                        safeCol,
                        provider,
                        safeState,
                        decckm,
                        kittyFlags,
                        mouseTrackingMode,
                        sgrMouseEncoding);
        if (!stage2.isEmpty()) {
            return stage2;
        }

        // Stage 1 (fallback): non-tapped inline zones only when Stage 2 did not match
        TuiShortcutPlan stage1Fallback =
                resolveStage1InlineHint(
                        line, safeCol, provider, safeState, decckm, kittyFlags, inBottomSix, false);
        if (!stage1Fallback.isEmpty()) {
            return stage1Fallback;
        }

        // Stage 3: DEC SGR (1006) / X10 mouse click fallback (double-tap only)
        if (mouseTrackingMode != 0) {
            return buildMouseClickPlan(safeCol, screenRow1Based, sgrMouseEncoding);
        }
        return TuiShortcutPlan.EMPTY;
    }

    private static TuiShortcutPlan resolveStage1InlineHint(
            String line,
            int col1Based,
            AgentKind provider,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags,
            boolean inBottomSix,
            boolean tappedZonesOnly) {
        List<HitZone> zones = partitionHitZones(line);
        boolean tappedAnyZone = false;
        List<HitZone> candidates = new ArrayList<>(zones.size());
        for (HitZone z : zones) {
            boolean hit = col1Based >= z.startCol1 && col1Based <= z.endCol1;
            if (hit) {
                tappedAnyZone = true;
            }
            if (tappedZonesOnly == hit) {
                candidates.add(z);
            }
        }
        if (!tappedZonesOnly && tappedAnyZone) {
            return TuiShortcutPlan.EMPTY;
        }
        for (HitZone zone : candidates) {
            TuiShortcutPlan plan =
                    matchInlineZone(
                            zone,
                            col1Based,
                            provider,
                            safetyState,
                            decckm,
                            kittyFlags,
                            inBottomSix);
            if (!plan.isEmpty()) {
                return plan;
            }
        }
        return TuiShortcutPlan.EMPTY;
    }

    private static List<HitZone> partitionHitZones(String line) {
        List<HitZone> out = new ArrayList<>();
        int start = 0;
        Matcher sepM = MULTI_SPACE_OR_SEP.matcher(line);
        while (sepM.find()) {
            addSegmentWithSpanSplit(out, line, start, sepM.start());
            start = sepM.end();
        }
        addSegmentWithSpanSplit(out, line, start, line.length());
        return out;
    }

    private static void addSegmentWithSpanSplit(
            List<HitZone> out, String line, int segStart, int segEnd) {
        if (segStart >= segEnd) {
            return;
        }
        String seg = line.substring(segStart, segEnd);
        Matcher spanM = PAREN_OR_BRACKET_SPAN.matcher(seg);
        int cursor = 0;
        int spanCount = 0;
        while (spanM.find()) {
            spanCount++;
            addNonBlankZone(out, line, segStart + cursor, segStart + spanM.start());
            int sCol = charIndexToDisplayCol1(line, segStart + spanM.start());
            int eCol = charEndToDisplayCol1Inclusive(line, segStart + spanM.end(), sCol);
            out.add(new HitZone(sCol, eCol, spanM.group()));
            cursor = spanM.end();
        }
        if (spanCount == 0) {
            addNonBlankZone(out, line, segStart, segEnd);
        } else {
            addNonBlankZone(out, line, segStart + cursor, segEnd);
        }
    }

    private static void addNonBlankZone(List<HitZone> out, String line, int start, int end) {
        int s = start;
        int e = end;
        while (s < e && Character.isWhitespace(line.charAt(s))) {
            s++;
        }
        while (e > s && Character.isWhitespace(line.charAt(e - 1))) {
            e--;
        }
        if (s < e) {
            int sCol = charIndexToDisplayCol1(line, s);
            int eCol = charEndToDisplayCol1Inclusive(line, e, sCol);
            out.add(new HitZone(sCol, eCol, line.substring(s, e)));
        }
    }

    private static int charIndexToDisplayCol1(String line, int charIdx) {
        int limit = Math.max(0, Math.min(charIdx, line.length()));
        int cols = 0;
        for (int i = 0; i < limit; ) {
            int cp = line.codePointAt(i);
            cols += Math.max(0, AnsiTerminalBuffer.wcwidth(cp));
            i += Character.charCount(cp);
        }
        return cols + 1;
    }

    private static int charEndToDisplayCol1Inclusive(String line, int charEndExclusive, int minCol1) {
        int limit = Math.max(0, Math.min(charEndExclusive, line.length()));
        int cols = 0;
        for (int i = 0; i < limit; ) {
            int cp = line.codePointAt(i);
            cols += Math.max(0, AnsiTerminalBuffer.wcwidth(cp));
            i += Character.charCount(cp);
        }
        return Math.max(minCol1, cols);
    }

    private static TuiShortcutPlan matchInlineZone(
            HitZone zone,
            int col1Based,
            AgentKind provider,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags,
            boolean inBottomSix) {
        String text = zone.text;

        Matcher ctrlXM = TWO_STEP_CTRL_X_PATTERN.matcher(text);
        if (ctrlXM.find()) {
            String second = ctrlXM.group(1).toLowerCase(Locale.ROOT);
            boolean isArrow =
                    "left".equals(second)
                            || "right".equals(second)
                            || "up".equals(second)
                            || "down".equals(second);
            if (!isArrow
                    && provider != AgentKind.OPENCODE
                    && safetyState != PromptSafetyState.IDLE_EMPTY_PROMPT) {
                return TuiShortcutPlan.EMPTY;
            }
            String step2 =
                    switch (second) {
                        case "left" -> encodeSpecial(SpecialKey.LEFT, false, decckm, provider, kittyFlags);
                        case "right" -> encodeSpecial(SpecialKey.RIGHT, false, decckm, provider, kittyFlags);
                        case "up" -> encodeSpecial(SpecialKey.UP, false, decckm, provider, kittyFlags);
                        case "down" -> encodeSpecial(SpecialKey.DOWN, false, decckm, provider, kittyFlags);
                        default -> second;
                    };
            return multiStep(
                    "inline_ctrl_x_" + second,
                    "Ctrl+X " + second,
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep(step2, GAP_LEADER_MS, false));
        }

        if (DOUBLE_CTRL_B_PATTERN.matcher(text).find()) {
            String ctrlB = encodeCtrl('b', provider, kittyFlags);
            return multiStep(
                    "inline_double_ctrl_b",
                    "Ctrl+B ×2",
                    new WireStep(ctrlB, 0L, false),
                    new WireStep(ctrlB, GAP_DOUBLE_CHORD_MS, false));
        }

        if (CANCEL_CTRL_C_PATTERN.matcher(text).find()) {
            return singleStep(
                    "inline_ctrl_c_cancel",
                    encodeCtrl('c', provider, kittyFlags),
                    true,
                    "Ctrl+C");
        }

        if (CANCEL_ESC_PATTERN.matcher(text).find()) {
            if (provider == AgentKind.GROK && safetyState == PromptSafetyState.BUSY_TURN) {
                return singleStep(
                        "inline_grok_interrupt",
                        encodeCtrl('c', provider, kittyFlags),
                        true,
                        "Ctrl+C");
            }
            return singleStep(
                    "inline_esc_cancel",
                    encodeSpecial(SpecialKey.ESCAPE, false, decckm, provider, kittyFlags),
                    safetyState == PromptSafetyState.BUSY_TURN,
                    "Esc");
        }

        if (HELP_SHORTCUT_HINT_PATTERN.matcher(text).find()) {
            if (provider == AgentKind.GROK) {
                return singleStep(
                        "inline_help_grok",
                        encodeCtrl('x', provider, kittyFlags),
                        false,
                        "Ctrl+X");
            }
            if (provider == AgentKind.OPENCODE) {
                return singleStep(
                        "inline_help_opencode",
                        encodeCtrl('p', provider, kittyFlags),
                        false,
                        "Ctrl+P");
            }
            if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                return singleStep("inline_help_question", "?", false, "? shortcuts");
            }
            return TuiShortcutPlan.EMPTY;
        }

        if (INLINE_EXIT_OR_QUIT_PATTERN.matcher(text).find()) {
            return TuiShortcutPlan.EMPTY;
        }

        Matcher modM = INLINE_MOD_HINT_EXPLICIT_PATTERN.matcher(text);
        if (!modM.find()) {
            modM = INLINE_MOD_HINT_WRAPPER_PATTERN.matcher(text.trim());
            if (!modM.find()) {
                modM = null;
            }
        }
        if (modM != null) {
            if (modM.group(1) != null) {
                String keyTok = modM.group(2).toLowerCase(Locale.ROOT);
                SpecialKey sk =
                        switch (keyTok) {
                            case "tab" -> SpecialKey.TAB;
                            case "down" -> SpecialKey.DOWN;
                            default -> SpecialKey.UP;
                        };
                return singleStep(
                        "inline_shift_" + keyTok,
                        encodeSpecial(sk, true, decckm, provider, kittyFlags),
                        false,
                        "Shift+" + capitalize(keyTok));
            }
            if (modM.group(3) != null) {
                String mod = modM.group(3).toLowerCase(Locale.ROOT);
                char keyCh = Character.toLowerCase(modM.group(4).charAt(0));
                if ("ctrl".equals(mod)) {
                    boolean interrupt = keyCh == 'c' && safetyState == PromptSafetyState.BUSY_TURN;
                    return singleStep(
                            "inline_ctrl_" + keyCh,
                            encodeCtrl(keyCh, provider, kittyFlags),
                            interrupt,
                            "Ctrl+" + Character.toUpperCase(keyCh));
                }
                return singleStep(
                        "inline_alt_" + keyCh,
                        encodeAlt(keyCh, provider, kittyFlags),
                        false,
                        "Alt+" + Character.toUpperCase(keyCh));
            }
            if (modM.groupCount() >= 5 && modM.group(5) != null) {
                String plainKey = modM.group(5).toLowerCase(Locale.ROOT);
                if ("enter".equals(plainKey)
                        && safetyState != PromptSafetyState.IDLE_EMPTY_PROMPT
                        && safetyState != PromptSafetyState.MODAL_OR_PICKER) {
                    return TuiShortcutPlan.EMPTY;
                }
                SpecialKey sk =
                        switch (plainKey) {
                            case "enter" -> SpecialKey.ENTER;
                            case "tab" -> SpecialKey.TAB;
                            default -> SpecialKey.ESCAPE;
                        };
                return singleStep(
                        "inline_" + plainKey,
                        encodeSpecial(sk, false, decckm, provider, kittyFlags),
                        false,
                        capitalize(plainKey));
            }
        }

        boolean allowInlineChoice =
                safetyState == PromptSafetyState.MODAL_OR_PICKER
                        || (inBottomSix && safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT);
        if (allowInlineChoice) {
            Matcher ynM = INLINE_YN_CHOICE_PATTERN.matcher(text);
            if (ynM.find()) {
                int g = ynM.group(1) != null ? 1 : (ynM.group(2) != null ? 2 : 3);
                String choiceToken = ynM.group(g);
                int tokenStartCol1 =
                        zone.startCol1 + charIndexToDisplayCol1(text, ynM.start(g)) - 1;
                String picked = pickInlineYnChar(choiceToken, col1Based - tokenStartCol1);
                return singleStep("inline_yn_" + picked, picked, false, picked);
            }
            Matcher numM = INLINE_NUMBERED_OPTION_PATTERN.matcher(text);
            int firstDigit = -1;
            int matches = 0;
            while (numM.find()) {
                matches++;
                String d = numM.group(1) != null ? numM.group(1) : numM.group(2);
                int digit = d.charAt(0) - '0';
                if (firstDigit < 0) {
                    firstDigit = digit;
                }
                int optStartCol = zone.startCol1 + charIndexToDisplayCol1(text, numM.start()) - 1;
                int optEndCol =
                        zone.startCol1
                                + charEndToDisplayCol1Inclusive(text, numM.end(), 1)
                                - 1;
                if (col1Based >= optStartCol && col1Based <= optEndCol) {
                    return singleStep("inline_opt_" + digit, String.valueOf(digit), false, "Option " + digit);
                }
            }
            if (matches == 1 && firstDigit > 0) {
                return singleStep(
                        "inline_opt_" + firstDigit,
                        String.valueOf(firstDigit),
                        false,
                        "Option " + firstDigit);
            }
        }
        return TuiShortcutPlan.EMPTY;
    }

    private static TuiShortcutPlan resolveStage2SemanticWidget(
            List<String> screenLines,
            int rowIdx,
            int screenRow1Based,
            int col1Based,
            AgentKind provider,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags,
            int mouseTrackingMode,
            boolean sgrMouseEncoding) {
        String line = screenLines.get(rowIdx);
        String nextLine = (rowIdx + 1 < screenLines.size()) ? screenLines.get(rowIdx + 1) : "";
        String prevLine = (rowIdx > 0) ? screenLines.get(rowIdx - 1) : "";

        // 1. Tray overflow (↑ 10 more, ↓ N more, +N more, N more...)
        if (TerminalAgentStateDetector.extractHiddenMoreCount(line) > 0) {
            return buildTrayOverflowPlan(
                    provider,
                    safetyState,
                    screenLines,
                    screenRow1Based,
                    col1Based,
                    decckm,
                    kittyFlags,
                    mouseTrackingMode,
                    sgrMouseEncoding);
        }

        // 2. Waiting-confirmation alert row
        if (WAITING_CONFIRM_ROW_PATTERN.matcher(line).find()) {
            return buildWaitingConfirmationPlan(provider, safetyState, decckm, kittyFlags);
        }

        // 3. Collapsed tool / reasoning block (checked before active subagent rows so completed
        // transcript "• Agent(...) (ctrl+o to expand)" headers expand with Ctrl+O instead of tray nav)
        boolean nextLineHasExpandHint =
                nextLine != null && TerminalAgentStateDetector.isCompletedToolHintLine(nextLine);
        boolean lineIsCompletedTool =
                COLLAPSED_TOOL_BLOCK_PATTERN.matcher(line).find()
                        || (TerminalAgentStateDetector.isSubagentHeaderLine(line)
                                && (TerminalAgentStateDetector.isCompletedToolHintLine(line)
                                        || nextLineHasExpandHint));
        if (lineIsCompletedTool) {
            if (nextLineHasExpandHint) {
                TuiShortcutPlan nextHint =
                        resolveStage1InlineHint(
                                nextLine, firstNonSpaceDisplayCol1(nextLine), provider, safetyState, decckm, kittyFlags, false, true);
                if (!nextHint.isEmpty()) {
                    return nextHint;
                }
            }
            return buildCollapsedToolPlan(
                    provider, screenLines, screenRow1Based, col1Based, kittyFlags, mouseTrackingMode, sgrMouseEncoding);
        }

        // 4. Visible subagent / task tray row #k (including wrapped continuation line directly below)
        boolean isSubagentRow = TerminalAgentStateDetector.isSubagentHeaderLine(line);
        boolean isWrappedCont =
                !isSubagentRow
                        && TerminalAgentStateDetector.isSubagentHeaderLine(prevLine)
                        && !TerminalAgentStateDetector.isCompletedToolHintLine(prevLine)
                        && TerminalAgentStateDetector.isWrappedSubagentContinuationPublic(line);
        if (isSubagentRow || isWrappedCont) {
            int targetRowIdx = isWrappedCont ? (rowIdx - 1) : rowIdx;
            return buildSubagentTrayRowPlan(
                    provider, safetyState, screenLines, targetRowIdx, decckm, kittyFlags);
        }

        // 5. Todo / checklist header
        if (TODO_HEADER_PATTERN.matcher(line).find()) {
            if (nextLine != null && !TerminalAgentStateDetector.isBlankString(nextLine)) {
                TuiShortcutPlan nextHint =
                        resolveStage1InlineHint(
                                nextLine, firstNonSpaceDisplayCol1(nextLine), provider, safetyState, decckm, kittyFlags, false, true);
                if (!nextHint.isEmpty()) {
                    return nextHint;
                }
            }
            return buildTodoHeaderPlan(provider, safetyState, kittyFlags);
        }

        // 6. Interactive picker / menu / approval row (vertical or horizontal buttons)
        TuiShortcutPlan menuPlan =
                resolveInteractiveMenuOrButtonPlan(
                        screenLines, rowIdx, col1Based, provider, safetyState, decckm, kittyFlags);
        if (!menuPlan.isEmpty()) {
            return menuPlan;
        }

        // 7. Status-bar mode / agent badge
        if (STATUS_MODE_BADGE_PATTERN.matcher(line).find()) {
            return buildStatusBadgePlan(provider, decckm, kittyFlags);
        }

        return TuiShortcutPlan.EMPTY;
    }

    private static TuiShortcutPlan buildTrayOverflowPlan(
            AgentKind provider,
            PromptSafetyState safetyState,
            List<String> screenLines,
            int screenRow1Based,
            int col1Based,
            boolean decckm,
            int kittyFlags,
            int mouseTrackingMode,
            boolean sgrMouseEncoding) {
        String down = encodeSpecial(SpecialKey.DOWN, false, decckm, provider, kittyFlags);
        return switch (provider) {
            case AGY -> {
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    yield singleStep("tray_overflow_agy_agents", "/agents\r", false, "/agents");
                }
                yield singleStep("tray_overflow_agy_down", down, false, "Focus tray (↓)");
            }
            case CLAUDE -> {
                if (mouseTrackingMode != 0) {
                    TuiShortcutPlan click = buildMouseClickPlan(col1Based, screenRow1Based, sgrMouseEncoding);
                    if (!click.isEmpty()) {
                        yield click;
                    }
                }
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    yield singleStep("tray_overflow_claude_tasks", "/tasks\r", false, "/tasks");
                }
                yield singleStep("tray_overflow_claude_down", down, false, "Focus tray (↓)");
            }
            case CLI_AGENT -> singleStep(
                    "tray_overflow_cli_agent",
                    encodeCtrl('l', provider, kittyFlags),
                    false,
                    "Ctrl+L");
            case CODEX -> singleStep(
                    "tray_overflow_codex",
                    encodeCtrl('t', provider, kittyFlags),
                    false,
                    "Ctrl+T");
            case GROK -> singleStep(
                    "tray_overflow_grok",
                    encodeCtrl('g', provider, kittyFlags),
                    false,
                    "Ctrl+G");
            case COPILOT -> {
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    yield singleStep("tray_overflow_copilot_tasks", "/tasks\r", false, "/tasks");
                }
                yield singleStep("tray_overflow_copilot_down", down, false, "Focus tray (↓)");
            }
            case OPENCODE -> multiStep(
                    "tray_overflow_opencode",
                    "Ctrl+X l",
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep("l", GAP_LEADER_MS, false));
            case CURSOR -> {
                if (looksLikeGrokFrame(screenLines)) {
                    yield singleStep(
                            "tray_overflow_cursor_grok",
                            encodeCtrl('g', provider, kittyFlags),
                            false,
                            "Ctrl+G");
                }
                yield singleStep("tray_overflow_cursor_down", down, false, "Focus tray (↓)");
            }
            default -> singleStep("tray_overflow_down", down, false, "Focus tray (↓)");
        };
    }

    private static TuiShortcutPlan buildSubagentTrayRowPlan(
            AgentKind provider,
            PromptSafetyState safetyState,
            List<String> screenLines,
            int targetRowIdx,
            boolean decckm,
            int kittyFlags) {
        String down = encodeSpecial(SpecialKey.DOWN, false, decckm, provider, kittyFlags);
        String up = encodeSpecial(SpecialKey.UP, false, decckm, provider, kittyFlags);
        String enter = encodeSpecial(SpecialKey.ENTER, false, decckm, provider, kittyFlags);
        int k = computeSubagentTrayOrdinal(screenLines, targetRowIdx);

        return switch (provider) {
            case AGY -> {
                List<WireStep> steps = new ArrayList<>();
                boolean hasBtw = hasBtwOverlay(screenLines);
                if (hasBtw) {
                    steps.add(
                            new WireStep(
                                    encodeSpecial(SpecialKey.ESCAPE, false, decckm, provider, kittyFlags),
                                    0L,
                                    false));
                }
                for (int i = 0; i < k; i++) {
                    long gap = (i == 0 && !hasBtw) ? 0L : (i == 0 ? GAP_PRE_DISMISS_MS : GAP_TRAY_STEP_MS);
                    steps.add(new WireStep(down, gap, false));
                }
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    steps.add(new WireStep(enter, GAP_TRAY_STEP_MS, false));
                }
                yield new TuiShortcutPlan(
                        "tray_row_agy", steps, "Open subagent #" + k);
            }
            case CLAUDE -> {
                List<WireStep> steps = new ArrayList<>();
                for (int i = 0; i < k; i++) {
                    steps.add(new WireStep(down, i == 0 ? 0L : GAP_TRAY_STEP_MS, false));
                }
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    steps.add(new WireStep(enter, GAP_TRAY_STEP_MS, false));
                }
                yield new TuiShortcutPlan("tray_row_claude", steps, "Select subagent #" + k);
            }
            case CLI_AGENT -> singleStep(
                    "tray_row_cli_agent", encodeCtrl('b', provider, kittyFlags), false, "Ctrl+B");
            case CODEX -> singleStep(
                    "tray_row_codex", encodeCtrl('t', provider, kittyFlags), false, "Ctrl+T");
            case GROK -> singleStep(
                    "tray_row_grok", encodeCtrl('\\', provider, kittyFlags), false, "Ctrl+\\");
            case COPILOT -> {
                boolean allowEnter =
                        safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT
                                || safetyState == PromptSafetyState.MODAL_OR_PICKER;
                int focusedIdx = findFocusedTrayRow(screenLines, targetRowIdx);
                if (focusedIdx >= 0) {
                    int delta = countSubagentRowsBetween(screenLines, focusedIdx, targetRowIdx);
                    String moveWire = delta >= 0 ? down : up;
                    List<WireStep> steps = new ArrayList<>();
                    int abs = Math.abs(delta);
                    for (int i = 0; i < abs; i++) {
                        steps.add(new WireStep(moveWire, i == 0 ? 0L : GAP_MENU_STEP_MS, false));
                    }
                    if (allowEnter) {
                        steps.add(new WireStep(enter, abs == 0 ? 0L : GAP_MENU_STEP_MS, false));
                    }
                    yield steps.isEmpty()
                            ? TuiShortcutPlan.EMPTY
                            : new TuiShortcutPlan("tray_row_copilot", steps, "Open task");
                }
                List<WireStep> steps = new ArrayList<>();
                for (int i = 0; i < k; i++) {
                    steps.add(new WireStep(down, i == 0 ? 0L : GAP_TRAY_STEP_MS, false));
                }
                if (allowEnter) {
                    steps.add(new WireStep(enter, GAP_TRAY_STEP_MS, false));
                }
                yield new TuiShortcutPlan("tray_row_copilot", steps, "Open task #" + k);
            }
            case OPENCODE -> multiStep(
                    "tray_row_opencode",
                    "Ctrl+X →",
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep(
                            encodeSpecial(SpecialKey.RIGHT, false, decckm, provider, kittyFlags),
                            GAP_LEADER_MS,
                            false));
            case CURSOR -> {
                if (looksLikeGrokFrame(screenLines)) {
                    yield singleStep(
                            "tray_row_cursor_grok",
                            encodeCtrl('\\', provider, kittyFlags),
                            false,
                            "Ctrl+\\");
                }
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT
                        || safetyState == PromptSafetyState.MODAL_OR_PICKER) {
                    yield singleStep("tray_row_cursor_enter", enter, false, "Enter");
                }
                yield singleStep("tray_row_cursor_down", down, false, "Down");
            }
            default -> singleStep("tray_row_down", down, false, "Down");
        };
    }

    private static TuiShortcutPlan buildWaitingConfirmationPlan(
            AgentKind provider,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags) {
        String down = encodeSpecial(SpecialKey.DOWN, false, decckm, provider, kittyFlags);
        String enter = encodeSpecial(SpecialKey.ENTER, false, decckm, provider, kittyFlags);
        return switch (provider) {
            case AGY -> singleStep(
                    "confirm_row_agy", encodeAlt('j', provider, kittyFlags), false, "Alt+J");
            case CLAUDE -> {
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT
                        || safetyState == PromptSafetyState.MODAL_OR_PICKER) {
                    yield multiStep(
                            "confirm_row_claude",
                            "↓ Enter",
                            new WireStep(down, 0L, false),
                            new WireStep(enter, GAP_TRAY_STEP_MS, false));
                }
                yield singleStep("confirm_row_claude_down", down, false, "Down");
            }
            case CLI_AGENT -> singleStep(
                    "confirm_row_cli_agent",
                    encodeSpecial(SpecialKey.TAB, false, decckm, provider, kittyFlags),
                    false,
                    "Tab");
            case CODEX, CURSOR -> {
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT
                        || safetyState == PromptSafetyState.MODAL_OR_PICKER) {
                    yield singleStep("confirm_row_enter", enter, false, "Enter");
                }
                yield singleStep("confirm_row_down", down, false, "Down");
            }
            case GROK -> singleStep(
                    "confirm_row_grok", encodeCtrl('\\', provider, kittyFlags), false, "Ctrl+\\");
            case COPILOT -> {
                if (safetyState == PromptSafetyState.MODAL_OR_PICKER) {
                    yield singleStep("confirm_row_copilot_y", "y", false, "y");
                }
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    yield singleStep("confirm_row_copilot_help", "?", false, "?");
                }
                yield singleStep(
                        "confirm_row_copilot_tab",
                        encodeSpecial(SpecialKey.TAB, false, decckm, provider, kittyFlags),
                        false,
                        "Tab");
            }
            case OPENCODE -> multiStep(
                    "confirm_row_opencode",
                    "Ctrl+X →",
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep(
                            encodeSpecial(SpecialKey.RIGHT, false, decckm, provider, kittyFlags),
                            GAP_LEADER_MS,
                            false));
            default -> singleStep("confirm_row_tab", "\t", false, "Tab");
        };
    }

    private static TuiShortcutPlan buildCollapsedToolPlan(
            AgentKind provider,
            List<String> screenLines,
            int screenRow1Based,
            int col1Based,
            int kittyFlags,
            int mouseTrackingMode,
            boolean sgrMouseEncoding) {
        return switch (provider) {
            case AGY, CLAUDE, CLI_AGENT, COPILOT -> singleStep(
                    "tool_expand_ctrl_o",
                    encodeCtrl('o', provider, kittyFlags),
                    false,
                    "Ctrl+O");
            case CODEX -> singleStep(
                    "tool_expand_codex",
                    encodeCtrl('t', provider, kittyFlags),
                    false,
                    "Ctrl+T");
            case GROK -> singleStep(
                    "tool_expand_grok",
                    encodeCtrl('e', provider, kittyFlags),
                    false,
                    "Ctrl+E");
            case OPENCODE -> {
                if (mouseTrackingMode != 0) {
                    TuiShortcutPlan click = buildMouseClickPlan(col1Based, screenRow1Based, sgrMouseEncoding);
                    if (!click.isEmpty()) {
                        yield click;
                    }
                }
                yield multiStep(
                        "tool_expand_opencode",
                        "Ctrl+X b",
                        new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                        new WireStep("b", GAP_LEADER_MS, false));
            }
            case CURSOR -> {
                if (looksLikeGrokFrame(screenLines)) {
                    yield singleStep(
                            "tool_expand_cursor_grok",
                            encodeCtrl('e', provider, kittyFlags),
                            false,
                            "Ctrl+E");
                }
                yield TuiShortcutPlan.EMPTY;
            }
            default -> singleStep(
                    "tool_expand_default",
                    encodeCtrl('o', provider, kittyFlags),
                    false,
                    "Ctrl+O");
        };
    }

    private static TuiShortcutPlan buildTodoHeaderPlan(
            AgentKind provider, PromptSafetyState safetyState, int kittyFlags) {
        return switch (provider) {
            case AGY -> {
                if (safetyState == PromptSafetyState.IDLE_EMPTY_PROMPT) {
                    yield singleStep("todo_agy_tasks", "/tasks\r", false, "/tasks");
                }
                yield TuiShortcutPlan.EMPTY;
            }
            case CLAUDE, CLI_AGENT, GROK, CODEX -> singleStep(
                    "todo_ctrl_t", encodeCtrl('t', provider, kittyFlags), false, "Ctrl+T");
            case COPILOT -> multiStep(
                    "todo_copilot",
                    "Ctrl+X g",
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep("g", GAP_LEADER_MS, false));
            case OPENCODE -> multiStep(
                    "todo_opencode",
                    "Ctrl+X l",
                    new WireStep(encodeCtrl('x', provider, kittyFlags), 0L, false),
                    new WireStep("l", GAP_LEADER_MS, false));
            case CURSOR -> TuiShortcutPlan.EMPTY;
            default -> TuiShortcutPlan.EMPTY;
        };
    }

    private static TuiShortcutPlan resolveInteractiveMenuOrButtonPlan(
            List<String> screenLines,
            int rowIdx,
            int col1Based,
            AgentKind provider,
            PromptSafetyState safetyState,
            boolean decckm,
            int kittyFlags) {
        // Gate all interactive menu/button digits, arrows, and Enter strictly on MODAL_OR_PICKER
        if (safetyState != PromptSafetyState.MODAL_OR_PICKER) {
            return TuiShortcutPlan.EMPTY;
        }
        String line = screenLines.get(rowIdx);
        String enter = encodeSpecial(SpecialKey.ENTER, false, decckm, provider, kittyFlags);

        if (provider == AgentKind.OPENCODE) {
            List<HitZone> buttons = findHorizontalButtons(line);
            if (buttons.size() >= 2) {
                int targetIdx = -1;
                for (int i = 0; i < buttons.size(); i++) {
                    HitZone b = buttons.get(i);
                    if (col1Based >= b.startCol1 && col1Based <= b.endCol1) {
                        targetIdx = i;
                        break;
                    }
                }
                if (targetIdx < 0) {
                    return TuiShortcutPlan.EMPTY;
                }
                int focusedIdx = -1;
                int focusedCount = 0;
                for (int i = 0; i < buttons.size(); i++) {
                    if (HORIZONTAL_BUTTON_BRACKETED_PATTERN.matcher(buttons.get(i).text).matches()) {
                        focusedIdx = i;
                        focusedCount++;
                    }
                }
                if (focusedCount != 1) {
                    return TuiShortcutPlan.EMPTY;
                }
                int delta = targetIdx - focusedIdx;
                String arrow =
                        delta >= 0
                                ? encodeSpecial(SpecialKey.RIGHT, false, decckm, provider, kittyFlags)
                                : encodeSpecial(SpecialKey.LEFT, false, decckm, provider, kittyFlags);
                List<WireStep> steps = new ArrayList<>();
                int abs = Math.abs(delta);
                for (int i = 0; i < abs; i++) {
                    steps.add(new WireStep(arrow, i == 0 ? 0L : GAP_MENU_STEP_MS, false));
                }
                steps.add(new WireStep(enter, abs == 0 ? 0L : GAP_MENU_STEP_MS, false));
                return new TuiShortcutPlan(
                        "menu_opencode_button", steps, buttons.get(targetIdx).text);
            }
        }

        Matcher numM = MENU_ROW_NUMBERED_PATTERN.matcher(line);
        if (numM.find()) {
            String digit = numM.group(4);
            if (provider == AgentKind.CLI_AGENT) {
                return singleStep("menu_cli_agent_digit_" + digit, digit, false, "Option " + digit);
            }
            return buildVerticalMenuPlan(screenLines, rowIdx, decckm, provider, kittyFlags);
        }

        if (MENU_ROW_CURSOR_OR_RADIO_PATTERN.matcher(line).find()) {
            return buildVerticalMenuPlan(screenLines, rowIdx, decckm, provider, kittyFlags);
        }
        return TuiShortcutPlan.EMPTY;
    }

    private static TuiShortcutPlan buildVerticalMenuPlan(
            List<String> screenLines,
            int targetRowIdx,
            boolean decckm,
            AgentKind provider,
            int kittyFlags) {
        int start = targetRowIdx;
        while (start > 0 && isMenuRow(screenLines.get(start - 1))) {
            start--;
        }
        int end = targetRowIdx;
        while (end + 1 < screenLines.size() && isMenuRow(screenLines.get(end + 1))) {
            end++;
        }
        int focusedIdx = -1;
        for (int i = start; i <= end; i++) {
            String r = screenLines.get(i);
            if (r != null && MENU_FOCUSED_PREFIX_PATTERN.matcher(r).find()) {
                focusedIdx = i;
                break;
            }
        }
        if (focusedIdx < 0) {
            return TuiShortcutPlan.EMPTY;
        }
        int delta = targetRowIdx - focusedIdx;
        String arrow =
                delta >= 0
                        ? encodeSpecial(SpecialKey.DOWN, false, decckm, provider, kittyFlags)
                        : encodeSpecial(SpecialKey.UP, false, decckm, provider, kittyFlags);
        String enter = encodeSpecial(SpecialKey.ENTER, false, decckm, provider, kittyFlags);
        List<WireStep> steps = new ArrayList<>();
        int abs = Math.abs(delta);
        for (int i = 0; i < abs; i++) {
            steps.add(new WireStep(arrow, i == 0 ? 0L : GAP_MENU_STEP_MS, false));
        }
        steps.add(new WireStep(enter, abs == 0 ? 0L : GAP_MENU_STEP_MS, false));
        return new TuiShortcutPlan("menu_select", steps, "Select option");
    }

    private static TuiShortcutPlan buildStatusBadgePlan(
            AgentKind provider, boolean decckm, int kittyFlags) {
        return switch (provider) {
            case CODEX -> singleStep(
                    "mode_cycle_codex",
                    encodeSpecial(SpecialKey.DOWN, true, decckm, provider, kittyFlags),
                    false,
                    "Shift+Down");
            case OPENCODE -> singleStep(
                    "mode_cycle_opencode",
                    encodeSpecial(SpecialKey.TAB, false, decckm, provider, kittyFlags),
                    false,
                    "Tab");
            default -> singleStep(
                    "mode_cycle_shift_tab",
                    encodeSpecial(SpecialKey.TAB, true, decckm, provider, kittyFlags),
                    false,
                    "Shift+Tab");
        };
    }

    static TuiShortcutPlan resolveGrokChromeFallback(
            List<String> screenLines,
            int screenRow1Based,
            int col1Based,
            PromptSafetyState safetyState) {
        String line = lineAt(screenLines, screenRow1Based);
        if (line == null || line.isEmpty()) {
            return TuiShortcutPlan.EMPTY;
        }
        PromptSafetyState safeState = safetyState == null ? PromptSafetyState.BUSY_TURN : safetyState;
        if (tapHitsToken(line, col1Based, "[dashboard]")
                || tapHitsToken(line, col1Based, "ctrl+\\:dashboard")
                || tapHitsToken(line, col1Based, "ctrl+\\ :dashboard")) {
            return singleStep("grok_dashboard", "\u001c", false, "Dashboard");
        }
        if (tapHitsToken(line, col1Based, "[stop]") || tapHitsToken(line, col1Based, "ctrl+x:stop")) {
            String wire = safeState == PromptSafetyState.BUSY_TURN ? "\u0003" : "\u0018";
            return singleStep("grok_stop", wire, true, "Stop");
        }
        if (tapHitsToken(line, col1Based, "ctrl+x:shortcuts")
                || tapHitsToken(line, col1Based, "ctrl+.:shortcuts")) {
            return singleStep("grok_shortcuts", "\u0018", false, "Shortcuts");
        }
        if (tapHitsToken(line, col1Based, "[unified]")) {
            if (safeState != PromptSafetyState.IDLE_EMPTY_PROMPT) {
                return TuiShortcutPlan.EMPTY;
            }
            return singleStep("grok_unified", "/plugins\r", false, "Unified");
        }
        if (tapHitsToken(line, col1Based, "[↓]") || tapHitsToken(line, col1Based, "[down]")) {
            return multiStep(
                    "grok_scroll_bottom",
                    "Scroll bottom",
                    new WireStep("\t", 0L, false),
                    new WireStep("G", GAP_DOUBLE_CHORD_MS, false));
        }
        String lower = line.toLowerCase(Locale.ROOT);
        if (lower.contains("subagents") || lower.contains("watchers") || (lower.contains("show ") && lower.contains(" more"))) {
            return singleStep("grok_tray", "\u0007", false, "Tray");
        }
        return TuiShortcutPlan.EMPTY;
    }

    private static boolean tapHitsToken(String line, int col1Based, String token) {
        if (line == null || token == null || token.isEmpty() || col1Based < 1) {
            return false;
        }
        String lower = line.toLowerCase(Locale.ROOT);
        String needle = token.toLowerCase(Locale.ROOT);
        int from = 0;
        while (from < lower.length()) {
            int idx = lower.indexOf(needle, from);
            if (idx < 0) {
                return false;
            }
            int start1 = idx + 1;
            int end1 = idx + needle.length();
            if (col1Based >= start1 && col1Based <= end1) {
                return true;
            }
            from = idx + 1;
        }
        return false;
    }

    private static TuiShortcutPlan buildMouseClickPlan(
            int col1Based, int row1Based, boolean sgrEncoding) {
        String[] pair = TerminalKeyEncoder.encodeMouseLeftClick(col1Based, row1Based, sgrEncoding);
        if (pair.length != 2) {
            return TuiShortcutPlan.EMPTY;
        }
        return multiStep(
                sgrEncoding ? "mouse_sgr_click" : "mouse_x10_click",
                "Click (" + col1Based + "," + row1Based + ")",
                new WireStep(pair[0], 0L, false),
                new WireStep(pair[1], GAP_MOUSE_CLICK_MS, false));
    }

    private static boolean isMenuRow(String line) {
        return line != null
                && (MENU_ROW_NUMBERED_PATTERN.matcher(line).find()
                        || MENU_ROW_CURSOR_OR_RADIO_PATTERN.matcher(line).find());
    }

    private static List<HitZone> findHorizontalButtons(String line) {
        List<HitZone> out = new ArrayList<>();
        int start = 0;
        Matcher sepM = MULTI_SPACE_OR_SEP.matcher(line);
        while (sepM.find()) {
            addHorizontalButtonZone(out, line, start, sepM.start());
            start = sepM.end();
        }
        addHorizontalButtonZone(out, line, start, line.length());
        return out;
    }

    private static void addHorizontalButtonZone(List<HitZone> out, String line, int start, int end) {
        int s = start;
        int e = end;
        while (s < e && Character.isWhitespace(line.charAt(s))) {
            s++;
        }
        while (e > s && Character.isWhitespace(line.charAt(e - 1))) {
            e--;
        }
        if (s >= e) {
            return;
        }
        String text = line.substring(s, e);
        if (HORIZONTAL_BUTTON_TOKEN_PATTERN.matcher(text).matches()) {
            int sCol = charIndexToDisplayCol1(line, s);
            int eCol = charEndToDisplayCol1Inclusive(line, e, sCol);
            out.add(new HitZone(sCol, eCol, text));
        }
    }

    private static int firstNonSpaceDisplayCol1(String line) {
        if (line == null || line.isEmpty()) {
            return 1;
        }
        int idx = 0;
        while (idx < line.length() && Character.isWhitespace(line.charAt(idx))) {
            idx++;
        }
        return charIndexToDisplayCol1(line, idx);
    }

    private static int computeSubagentTrayOrdinal(List<String> screenLines, int targetRowIdx) {
        int promptIdx = -1;
        for (int i = targetRowIdx - 1; i >= 0; i--) {
            String s = screenLines.get(i);
            if (TerminalAgentStateDetector.isIdlePromptLineForTray(s)
                    || (s != null && NON_EMPTY_BOX_OR_GLYPH_PROMPT_PATTERN.matcher(s).find())) {
                promptIdx = i;
                break;
            }
        }
        int start = promptIdx >= 0 ? promptIdx + 1 : 0;
        int ordinal = 0;
        for (int i = start; i <= targetRowIdx; i++) {
            String s = screenLines.get(i);
            String next = (i + 1 < screenLines.size()) ? screenLines.get(i + 1) : "";
            if (TerminalAgentStateDetector.isSubagentHeaderLine(s)
                    && !TerminalAgentStateDetector.isCompletedToolHintLine(s)
                    && !TerminalAgentStateDetector.isCompletedToolHintLine(next)) {
                ordinal++;
            }
        }
        return Math.max(1, ordinal);
    }

    private static int findFocusedTrayRow(List<String> screenLines, int targetRowIdx) {
        int start = Math.max(0, targetRowIdx - 10);
        int end = Math.min(screenLines.size() - 1, targetRowIdx + 10);
        for (int i = start; i <= end; i++) {
            String s = screenLines.get(i);
            if (s != null
                    && TerminalAgentStateDetector.isSubagentHeaderLine(s)
                    && MENU_FOCUSED_PREFIX_PATTERN.matcher(s).find()) {
                return i;
            }
        }
        return -1;
    }

    private static int countSubagentRowsBetween(List<String> screenLines, int fromIdx, int toIdx) {
        if (fromIdx == toIdx) {
            return 0;
        }
        int step = toIdx > fromIdx ? 1 : -1;
        int count = 0;
        for (int i = fromIdx + step; step > 0 ? i <= toIdx : i >= toIdx; i += step) {
            if (TerminalAgentStateDetector.isSubagentHeaderLine(screenLines.get(i))) {
                count += step;
            }
        }
        return count;
    }

    private static boolean hasBtwOverlay(List<String> screenLines) {
        int start = Math.max(0, screenLines.size() - 8);
        for (int i = start; i < screenLines.size(); i++) {
            String s = screenLines.get(i);
            if (s != null && BTW_OVERLAY_PATTERN.matcher(s).find()) {
                return true;
            }
        }
        return false;
    }

    private static boolean looksLikeGrokFrame(List<String> screenLines) {
        int start = Math.max(0, screenLines.size() - 16);
        for (int i = start; i < screenLines.size(); i++) {
            String s = screenLines.get(i);
            if (s != null && GROK_FRAME_HINT_PATTERN.matcher(s).find()) {
                return true;
            }
        }
        return false;
    }

    private static AgentKind resolveEffectiveProvider(
            AgentKind requested, List<String> screenLines) {
        if (requested != null && requested != AgentKind.NONE && requested != AgentKind.OTHER_AGENT) {
            return requested;
        }
        AgentKind inferred = TerminalAgentStateDetector.inferAgentKindFromViewport(screenLines, "");
        if (inferred != AgentKind.NONE && inferred != AgentKind.OTHER_AGENT) {
            return inferred;
        }
        return requested == null ? AgentKind.NONE : requested;
    }

    private static String pickInlineYnChar(String token, int offsetInToken) {
        String lower = token.toLowerCase(Locale.ROOT);
        if (offsetInToken >= 0 && offsetInToken < lower.length()) {
            char c = lower.charAt(offsetInToken);
            if (c == 'y' || c == 'n' || c == '!' || c == '?') {
                return String.valueOf(c);
            }
        }
        if (token.indexOf('N') >= 0 && token.indexOf('Y') < 0) {
            return "n";
        }
        return "y";
    }

    private static String encodeCtrl(char letterOrSym, AgentKind provider, int kittyFlags) {
        // AGY Kitty CSI-u guard: always emit raw C0 byte for single Ctrl+<A-Z/\> on AGY.
        int effectiveKitty = (provider == AgentKind.AGY) ? 0 : kittyFlags;
        ModifierStateMachine.Chord ctrl = new ModifierStateMachine.Chord(true, false, false);
        return TerminalKeyEncoder.encodeCodePoint(letterOrSym, ctrl, effectiveKitty);
    }

    private static String encodeAlt(char ch, AgentKind provider, int kittyFlags) {
        int effectiveKitty = (provider == AgentKind.AGY) ? 0 : kittyFlags;
        ModifierStateMachine.Chord alt = new ModifierStateMachine.Chord(false, true, false);
        return TerminalKeyEncoder.encodeCodePoint(ch, alt, effectiveKitty);
    }

    private static String encodeSpecial(
            SpecialKey key, boolean shift, boolean decckm, AgentKind provider, int kittyFlags) {
        int effectiveKitty = (provider == AgentKind.AGY) ? 0 : kittyFlags;
        ModifierStateMachine.Chord chord =
                shift
                        ? new ModifierStateMachine.Chord(false, false, true)
                        : ModifierStateMachine.Chord.NONE;
        return TerminalKeyEncoder.encodeSpecialKey(key, chord, decckm, effectiveKitty);
    }

    private static String lineAt(List<String> lines, int screenRow1Based) {
        if (lines == null || screenRow1Based < 1 || screenRow1Based > lines.size()) {
            return null;
        }
        return lines.get(screenRow1Based - 1);
    }

    private static TuiShortcutPlan singleStep(
            String actionId, String wire, boolean isInterrupt, String label) {
        if (wire == null || wire.isEmpty()) {
            return TuiShortcutPlan.EMPTY;
        }
        return new TuiShortcutPlan(
                actionId, Collections.singletonList(new WireStep(wire, 0L, isInterrupt)), label);
    }

    private static TuiShortcutPlan multiStep(String actionId, String label, WireStep... steps) {
        List<WireStep> list = new ArrayList<>(steps.length);
        for (WireStep s : steps) {
            if (s != null && !s.wireBytes().isEmpty()) {
                list.add(s);
            }
        }
        if (list.isEmpty()) {
            return TuiShortcutPlan.EMPTY;
        }
        return new TuiShortcutPlan(actionId, list, label);
    }

    private static String capitalize(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
