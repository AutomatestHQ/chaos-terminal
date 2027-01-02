package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Clean-room pure-JDK 17 dictation frame guard for TinyASR streaming updates.
 * Enforces linear-time ANSI/control/format/surrogate sanitization, zero-SIGWINCH preview isolation,
 * numeric legacy-blue RGB rejection, and fail-closed manual-enter safety on high-impact commands.
 */
public final class TerminalTinyAsrVoiceDictationAndEouFrame {

    public static final String HUD_STATE_PREVIEW_DIMMED = "PREVIEW_DIMMED";
    public static final String HUD_STATE_COMMITTED_BRIGHT = "COMMITTED_BRIGHT";

    public static final String VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX = "FORBIDDEN_LEGACY_BLUE_HEX";
    public static final String VIOLATION_VOICE_HUD_SIGWINCH_STORM = "VOICE_HUD_SIGWINCH_STORM";

    private static final int FORBIDDEN_R = 0x00;
    private static final int FORBIDDEN_G = 0x55;
    private static final int FORBIDDEN_B = 0x96;

    private static final Set<String> SHELL_WRAPPERS = Set.of(
            "env", "command", "builtin", "exec", "nohup", "time", "nice", "ionice",
            "timeout", "eval", "xargs", "stdbuf", "setsid", "chrt", "taskset"
    );

    private static final Set<String> SUBSHELL_INTERPRETERS = Set.of(
            "sh", "bash", "zsh", "dash", "ksh", "ash", "fish"
    );

    private static final Set<String> GIT_OPTS_WITH_VALUE = Set.of(
            "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env",
            "--attr-source", "--super-prefix"
    );

    private static final Set<String> KUBECTL_OPTS_WITH_VALUE = Set.of(
            "-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user",
            "-s", "--server", "--as", "--as-group", "--as-uid", "--token", "--request-timeout",
            "-v", "--v"
    );

    private static final Set<String> SUBSHELL_LONG_OPTS_WITH_VALUE = Set.of(
            "--rcfile", "--init-file"
    );

    public record VoiceStreamEvent(
            String eventType,
            String rawText,
            double eouProbability,
            int sigwinchCountDuringPreview
    ) {
        public VoiceStreamEvent {
            Objects.requireNonNull(eventType, "eventType must not be null");
            Objects.requireNonNull(rawText, "rawText must not be null");
        }
    }

    public record DictationDecision(
            String hudState,
            String hudPreviewText,
            String ptyCommittedBytes,
            boolean manualEnterRequired,
            boolean zeroSigwinchVerified,
            List<String> violations
    ) {
        public DictationDecision {
            Objects.requireNonNull(hudState, "hudState must not be null");
            Objects.requireNonNull(hudPreviewText, "hudPreviewText must not be null");
            Objects.requireNonNull(ptyCommittedBytes, "ptyCommittedBytes must not be null");
            violations = List.copyOf(Objects.requireNonNull(violations, "violations must not be null"));
        }
    }

    private TerminalTinyAsrVoiceDictationAndEouFrame() {
    }

    /**
     * Strips 7-bit/C1 ANSI OSC/CSI/DCS/APC/PM/SOS escape sequences, VT500 CAN/SUB and ESC/C1
     * re-entry, C0/C1/DEL control chars, Unicode format (Cf) and Tag chars, lone UTF-16 surrogates,
     * em-dash (U+2014), and trailing synthetic TinyASR "..." ellipsis in strictly O(n) time.
     */
    public static String sanitizeTranscript(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String cleaned = TerminalHudTextSanitizer.sanitize(
                raw,
                TerminalHudTextSanitizer.FLAG_STRIP_ZWJ
                        | TerminalHudTextSanitizer.FLAG_STRIP_EM_DASH);
        int start = 0;
        int end = cleaned.length();
        while (start < end && isTrimWhitespace(cleaned.charAt(start))) {
            start++;
        }
        while (end > start) {
            while (end > start && isTrimWhitespace(cleaned.charAt(end - 1))) {
                end--;
            }
            if (end - start >= 3
                    && cleaned.charAt(end - 1) == '.'
                    && cleaned.charAt(end - 2) == '.'
                    && cleaned.charAt(end - 3) == '.') {
                end -= 3;
                continue;
            }
            break;
        }
        return cleaned.substring(start, end);
    }

    private static boolean isTrimWhitespace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    public static boolean requiresManualEnterGuard(String sanitizedCommand) {
        if (sanitizedCommand == null || sanitizedCommand.isBlank()) {
            return false;
        }
        String clean = sanitizeTranscript(sanitizedCommand);
        if (clean.isEmpty()) {
            return false;
        }
        if (TerminalSessionHybridRagRecall.guardDestructiveCommand(clean, 1.0)
                == TerminalSessionHybridRagRecall.CragStripStatus.INCORRECT) {
            return true;
        }
        return inspectShellPayload(clean, 0);
    }

    private static boolean inspectShellPayload(String payload, int depth) {
        if (depth > 4) {
            return true;
        }
        if (payload.isBlank()) {
            return false;
        }
        List<List<String>> segments = splitShellSegments(payload);
        for (List<String> seg : segments) {
            if (inspectCommandSegment(seg, depth)) {
                return true;
            }
        }
        return false;
    }

    private static List<List<String>> splitShellSegments(String input) {
        List<List<String>> segments = new ArrayList<>();
        List<String> current = new ArrayList<>();
        StringBuilder tok = new StringBuilder();
        int n = input.length();
        char quote = 0;
        for (int i = 0; i < n; i++) {
            char c = input.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else if (quote == '"' && c == '\\' && i + 1 < n) {
                    tok.append(input.charAt(++i));
                } else {
                    tok.append(c);
                }
                continue;
            }
            if (c == '\\' && i + 1 < n) {
                tok.append(input.charAt(++i));
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                continue;
            }
            if (c == '$' && i + 1 < n && input.charAt(i + 1) == '\'') {
                quote = '\'';
                i++;
                continue;
            }
            if (c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '`' || c == '<' || c == '>') {
                if (tok.length() > 0) {
                    current.add(tok.toString());
                    tok.setLength(0);
                }
                if (!current.isEmpty()) {
                    segments.add(current);
                    current = new ArrayList<>();
                }
                continue;
            }
            if (c == '$' && i + 1 < n && input.charAt(i + 1) == '(') {
                if (tok.length() > 0) {
                    current.add(tok.toString());
                    tok.setLength(0);
                }
                if (!current.isEmpty()) {
                    segments.add(current);
                    current = new ArrayList<>();
                }
                i++;
                continue;
            }
            if (isTrimWhitespace(c)) {
                if (tok.length() > 0) {
                    current.add(tok.toString());
                    tok.setLength(0);
                }
                continue;
            }
            tok.append(c);
        }
        if (tok.length() > 0) {
            current.add(tok.toString());
        }
        if (!current.isEmpty()) {
            segments.add(current);
        }
        return segments;
    }

    private static boolean inspectEnvSplitPayload(
            String splitPayload, List<String> trailingTokens, int depth) {
        if (depth > 4) {
            return true;
        }
        List<List<String>> splitSegs = splitShellSegments(splitPayload);
        if (splitSegs.isEmpty()) {
            List<String> combined = new ArrayList<>(1 + trailingTokens.size());
            combined.add("env");
            combined.addAll(trailingTokens);
            return inspectCommandSegment(combined, depth);
        }
        for (int s = 0; s < splitSegs.size(); s++) {
            List<String> seg = splitSegs.get(s);
            if (s == 0) {
                List<String> combined = new ArrayList<>(1 + seg.size() + trailingTokens.size());
                combined.add("env");
                combined.addAll(seg);
                if (splitSegs.size() == 1) {
                    combined.addAll(trailingTokens);
                }
                if (inspectCommandSegment(combined, depth)) {
                    return true;
                }
            } else if (s == splitSegs.size() - 1 && !trailingTokens.isEmpty()) {
                List<String> combined = new ArrayList<>(seg.size() + trailingTokens.size());
                combined.addAll(seg);
                combined.addAll(trailingTokens);
                if (inspectCommandSegment(combined, depth)) {
                    return true;
                }
            } else {
                if (inspectCommandSegment(seg, depth)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean inspectCommandSegment(List<String> tokens, int depth) {
        if (depth > 4) {
            return true;
        }
        for (String tok : tokens) {
            if (tok.contains("$(") || tok.contains("`")) {
                if (inspectShellPayload(tok, depth + 1)) {
                    return true;
                }
            }
        }
        int idx = 0;
        int n = tokens.size();
        while (idx < n) {
            String rawTok = tokens.get(idx);
            if (isEnvAssignment(rawTok)) {
                idx++;
                continue;
            }
            String cmd = basenameLower(rawTok);
            if ("sudo".equals(cmd) || "rm".equals(cmd) || "dd".equals(cmd)
                    || "chmod".equals(cmd) || "mkfs".equals(cmd) || cmd.startsWith("mkfs.")) {
                return true;
            }
            if ("git".equals(cmd)) {
                return hasSubcommandAfterOptions(tokens, idx + 1, "push", GIT_OPTS_WITH_VALUE);
            }
            if ("kubectl".equals(cmd)) {
                return hasSubcommandAfterOptions(tokens, idx + 1, "delete", KUBECTL_OPTS_WITH_VALUE);
            }
            if (SHELL_WRAPPERS.contains(cmd)) {
                idx++;
                if ("eval".equals(cmd)) {
                    if (idx < n && "--".equals(tokens.get(idx))) {
                        idx++;
                    }
                    String joined = String.join(" ", tokens.subList(idx, n));
                    return inspectShellPayload(joined, depth + 1);
                }
                Set<String> argFlags = TerminalSessionHybridRagRecall.wrapperArgFlags(cmd);
                boolean tasksetHasCpuList = false;
                boolean tasksetAttachedCpuList = false;
                while (idx < n && tokens.get(idx).startsWith("-")) {
                    String opt = tokens.get(idx);
                    if ("--".equals(opt)) {
                        idx++;
                        break;
                    }
                    if ("env".equals(cmd)) {
                        if (("-S".equals(opt) || "--split-string".equals(opt)) && idx + 1 < n) {
                            return inspectEnvSplitPayload(
                                    tokens.get(idx + 1), tokens.subList(idx + 2, n), depth + 1);
                        }
                        if (opt.startsWith("--split-string=")) {
                            return inspectEnvSplitPayload(
                                    opt.substring("--split-string=".length()),
                                    tokens.subList(idx + 1, n),
                                    depth + 1);
                        }
                        if (!opt.startsWith("--")) {
                            String unwrapped = TerminalSessionHybridRagRecall.unwrapEnvSplitFlag(opt);
                            if (unwrapped != null) {
                                return inspectEnvSplitPayload(
                                        unwrapped, tokens.subList(idx + 1, n), depth + 1);
                            }
                            if (TerminalSessionHybridRagRecall.endsWithEnvSplitFlag(opt) && idx + 1 < n) {
                                return inspectEnvSplitPayload(
                                        tokens.get(idx + 1), tokens.subList(idx + 2, n), depth + 1);
                            }
                        }
                        if (TerminalSessionHybridRagRecall.isEnvOptionalSignalFlag(opt)) {
                            idx++;
                            if (idx < n && TerminalSessionHybridRagRecall.isSignalSpec(tokens.get(idx))) {
                                idx++;
                            }
                            continue;
                        }
                        idx++;
                        if (TerminalSessionHybridRagRecall.optionTakesSeparateArg(opt, argFlags)
                                && idx < n) {
                            idx++;
                        }
                        continue;
                    }
                    if ("taskset".equals(cmd) && TerminalSessionHybridRagRecall.isTasksetCpuListFlag(opt)) {
                        tasksetHasCpuList = true;
                        if (TerminalSessionHybridRagRecall.isAttachedTasksetCpuListFlag(opt)) {
                            tasksetAttachedCpuList = true;
                        }
                    }
                    idx++;
                    if (TerminalSessionHybridRagRecall.optionTakesSeparateArg(opt, argFlags)
                            && idx < n) {
                        idx++;
                    }
                }
                if ("timeout".equals(cmd) && idx < n) {
                    idx++; // Consume duration operand before wrapped command.
                } else if ("chrt".equals(cmd) && idx < n
                        && TerminalSessionHybridRagRecall.isAsciiDigits(tokens.get(idx))) {
                    idx++; // Consume priority operand before wrapped command.
                } else if ("taskset".equals(cmd) && !tasksetAttachedCpuList && idx < n) {
                    String operand = tokens.get(idx);
                    if (tasksetHasCpuList
                            ? TerminalSessionHybridRagRecall.isCpuListSpec(operand)
                            : TerminalSessionHybridRagRecall.isHexMask(operand)) {
                        idx++; // Consume positional cpu-list or hex mask before wrapped command.
                    }
                }
                continue;
            }
            if (SUBSHELL_INTERPRETERS.contains(cmd)) {
                int j = idx + 1;
                boolean foundC = false;
                while (j < n
                        && (tokens.get(j).startsWith("-")
                                || (tokens.get(j).startsWith("+") && tokens.get(j).length() > 1))) {
                    String arg = tokens.get(j++);
                    if ("--".equals(arg) || "-".equals(arg)) {
                        break;
                    }
                    if (arg.startsWith("--")) {
                        if (SUBSHELL_LONG_OPTS_WITH_VALUE.contains(arg) && j < n) {
                            j++;
                        }
                        continue;
                    }
                    int extraArgs = 0;
                    for (int k = 1; k < arg.length(); k++) {
                        char ch = arg.charAt(k);
                        if (ch == 'c' && arg.charAt(0) == '-') {
                            foundC = true;
                        } else if (ch == 'o' || ch == 'O') {
                            extraArgs++;
                        }
                    }
                    while (extraArgs > 0 && j < n) {
                        j++;
                        extraArgs--;
                    }
                }
                if (foundC && j < n) {
                    return inspectShellPayload(tokens.get(j), depth + 1);
                }
                return false;
            }
            return false;
        }
        return false;
    }

    private static boolean hasSubcommandAfterOptions(
            List<String> tokens, int start, String targetSubcmd, Set<String> optsWithValue) {
        int i = start;
        int n = tokens.size();
        while (i < n) {
            String t = tokens.get(i).toLowerCase(Locale.ROOT);
            if ("--".equals(t)) {
                i++;
                break;
            }
            if (t.startsWith("-")) {
                if (optsWithValue.contains(t) && !t.contains("=")) {
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            return targetSubcmd.equals(t);
        }
        return i < n && targetSubcmd.equals(tokens.get(i).toLowerCase(Locale.ROOT));
    }

    private static boolean isEnvAssignment(String token) {
        int eq = token.indexOf('=');
        if (eq <= 0) {
            return false;
        }
        char first = token.charAt(0);
        if (!(Character.isLetter(first) || first == '_')) {
            return false;
        }
        for (int i = 1; i < eq; i++) {
            char c = token.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_')) {
                return false;
            }
        }
        return true;
    }

    private static String basenameLower(String rawToken) {
        String s = rawToken.strip();
        int slash = s.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < s.length()) {
            s = s.substring(slash + 1);
        }
        return s.toLowerCase(Locale.ROOT);
    }

    public static DictationDecision evaluateEvent(VoiceStreamEvent ev, String statusHexColor) {
        Objects.requireNonNull(ev, "ev must not be null");
        List<String> violations = new ArrayList<>();

        if (isForbiddenLegacyBlue(statusHexColor)) {
            violations.add(VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX);
        }

        boolean zeroSigwinchVerified = ev.sigwinchCountDuringPreview() == 0;
        if (!zeroSigwinchVerified) {
            violations.add(VIOLATION_VOICE_HUD_SIGWINCH_STORM + ":count=" + ev.sigwinchCountDuringPreview());
        }

        String sanitized = sanitizeTranscript(ev.rawText());
        boolean manualEnterRequired = requiresManualEnterGuard(sanitized);

        String type = ev.eventType().strip().toLowerCase(Locale.ROOT);
        boolean isCommitType = "commit".equals(type) || "replace".equals(type);
        boolean eouReady = Double.isFinite(ev.eouProbability())
                && ev.eouProbability() > 0.5
                && ev.eouProbability() <= 1.0;
        boolean isPartialOrLowEou = "partial".equals(type) || !eouReady || !isCommitType;

        String hudState;
        String ptyCommittedBytes;
        if (isPartialOrLowEou || !violations.isEmpty()) {
            hudState = HUD_STATE_PREVIEW_DIMMED;
            ptyCommittedBytes = "";
        } else {
            hudState = HUD_STATE_COMMITTED_BRIGHT;
            // Safe-by-default: never inject trailing newline automatically on voice commit.
            ptyCommittedBytes = sanitized;
        }

        return new DictationDecision(
                hudState,
                sanitized,
                ptyCommittedBytes,
                manualEnterRequired,
                zeroSigwinchVerified,
                violations
        );
    }

    private static boolean isForbiddenLegacyBlue(String color) {
        if (color == null || color.isBlank()) {
            return false;
        }
        String trimmed = color.strip();
        if (trimmed.startsWith("#")) {
            trimmed = trimmed.substring(1);
        } else if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
            trimmed = trimmed.substring(2);
        }
        if (trimmed.length() == 6) {
            try {
                int rgb = Integer.parseInt(trimmed, 16);
                return matchesForbiddenRgb(rgb);
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        if (trimmed.length() == 8) {
            try {
                long val = Long.parseLong(trimmed, 16);
                int argbAlpha = (int) ((val >> 24) & 0xFF);
                int rgbaAlpha = (int) (val & 0xFF);
                boolean matchArgb = argbAlpha != 0 && matchesForbiddenRgb((int) (val & 0xFFFFFFL));
                boolean matchRgba = rgbaAlpha != 0 && matchesForbiddenRgb((int) ((val >> 8) & 0xFFFFFFL));
                return matchArgb || matchRgba;
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        return false;
    }

    private static boolean matchesForbiddenRgb(int rgb) {
        int r = (rgb >> 16) & 0xFF;
        int g = (rgb >> 8) & 0xFF;
        int b = rgb & 0xFF;
        return r == FORBIDDEN_R && g == FORBIDDEN_G && b == FORBIDDEN_B;
    }
}
