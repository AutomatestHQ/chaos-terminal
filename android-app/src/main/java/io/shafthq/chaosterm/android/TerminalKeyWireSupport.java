package io.shafthq.chaosterm.android;

import android.view.KeyEvent;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import io.shafthq.chaosterm.core.TerminalKeyEncoder;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure, stateless key-mapping, composer wire-framing, UTF-8 chunking, bracketed-paste heuristic,
 * and echo-summary formatting helpers for {@link TerminalKeyDockController}.
 */
final class TerminalKeyWireSupport {

    private TerminalKeyWireSupport() {}

    static boolean isEmptyOrNewlineOnlyDraft(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return true;
        }
        for (int i = 0, n = rawText.length(); i < n; i++) {
            char c = rawText.charAt(i);
            if (c != '\n' && c != '\r') {
                return false;
            }
        }
        return true;
    }

    static List<String> buildLineComposerSendWireFrames(
            String rawComposerDraft, boolean bracketedPasteForMultiLine) {
        if (isEmptyOrNewlineOnlyDraft(rawComposerDraft)) {
            return Collections.singletonList("\r");
        }
        // ADV2-KEY-03: Strip unsafe C0/C1 control bytes before framing real-newline or bracketed-paste payload + +45ms CR
        String cleanDraft = TerminalKeyEncoder.normalizeComposerDraft(rawComposerDraft);
        if (cleanDraft.isEmpty()) {
            return Collections.emptyList();
        }
        boolean multiLine = cleanDraft.indexOf('\n') >= 0;
        String wirePayload =
                (multiLine && bracketedPasteForMultiLine)
                        ? TerminalKeyEncoder.encodePaste(cleanDraft, true)
                        : cleanDraft;
        return Collections.unmodifiableList(Arrays.asList(wirePayload, "\r"));
    }

    static String formatSpokenArmedChordDescription(
            ModifierStateMachine.State ctrl,
            ModifierStateMachine.State alt,
            ModifierStateMachine.State shift) {
        List<String> parts = new ArrayList<>(3);
        if (ctrl != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Control "
                            + (ctrl == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        if (alt != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Alt "
                            + (alt == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        if (shift != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Shift "
                            + (shift == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        return "Armed chord: " + String.join(", ", parts) + ". Tap Clear to disarm.";
    }

    static boolean isUiNavigationOrActivateKeyCode(int kc) {
        return kc == KeyEvent.KEYCODE_ENTER
                || kc == KeyEvent.KEYCODE_NUMPAD_ENTER
                || kc == KeyEvent.KEYCODE_DPAD_CENTER
                || kc == KeyEvent.KEYCODE_TAB
                || kc == KeyEvent.KEYCODE_DPAD_UP
                || kc == KeyEvent.KEYCODE_DPAD_DOWN
                || kc == KeyEvent.KEYCODE_DPAD_LEFT
                || kc == KeyEvent.KEYCODE_DPAD_RIGHT;
    }

    static boolean isPureModifierKeyCode(int keyCode) {
        return keyCode == KeyEvent.KEYCODE_CTRL_LEFT
                || keyCode == KeyEvent.KEYCODE_CTRL_RIGHT
                || keyCode == KeyEvent.KEYCODE_ALT_LEFT
                || keyCode == KeyEvent.KEYCODE_ALT_RIGHT
                || keyCode == KeyEvent.KEYCODE_SHIFT_LEFT
                || keyCode == KeyEvent.KEYCODE_SHIFT_RIGHT
                || keyCode == KeyEvent.KEYCODE_META_LEFT
                || keyCode == KeyEvent.KEYCODE_META_RIGHT
                || keyCode == KeyEvent.KEYCODE_CAPS_LOCK
                || keyCode == KeyEvent.KEYCODE_FUNCTION;
    }

    static SpecialKey mapKeyCodeToSpecialKey(int keyCode) {
        return switch (keyCode) {
            case KeyEvent.KEYCODE_ESCAPE -> SpecialKey.ESCAPE;
            case KeyEvent.KEYCODE_TAB -> SpecialKey.TAB;
            case KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> SpecialKey.ENTER;
            case KeyEvent.KEYCODE_DEL -> SpecialKey.BACKSPACE;
            case KeyEvent.KEYCODE_FORWARD_DEL -> SpecialKey.DELETE;
            case KeyEvent.KEYCODE_INSERT -> SpecialKey.INSERT;
            case KeyEvent.KEYCODE_DPAD_UP -> SpecialKey.UP;
            case KeyEvent.KEYCODE_DPAD_DOWN -> SpecialKey.DOWN;
            case KeyEvent.KEYCODE_DPAD_LEFT -> SpecialKey.LEFT;
            case KeyEvent.KEYCODE_DPAD_RIGHT -> SpecialKey.RIGHT;
            case KeyEvent.KEYCODE_MOVE_HOME -> SpecialKey.HOME;
            case KeyEvent.KEYCODE_MOVE_END -> SpecialKey.END;
            case KeyEvent.KEYCODE_PAGE_UP -> SpecialKey.PAGE_UP;
            case KeyEvent.KEYCODE_PAGE_DOWN -> SpecialKey.PAGE_DOWN;
            case KeyEvent.KEYCODE_F1 -> SpecialKey.F1;
            case KeyEvent.KEYCODE_F2 -> SpecialKey.F2;
            case KeyEvent.KEYCODE_F3 -> SpecialKey.F3;
            case KeyEvent.KEYCODE_F4 -> SpecialKey.F4;
            case KeyEvent.KEYCODE_F5 -> SpecialKey.F5;
            case KeyEvent.KEYCODE_F6 -> SpecialKey.F6;
            case KeyEvent.KEYCODE_F7 -> SpecialKey.F7;
            case KeyEvent.KEYCODE_F8 -> SpecialKey.F8;
            case KeyEvent.KEYCODE_F9 -> SpecialKey.F9;
            case KeyEvent.KEYCODE_F10 -> SpecialKey.F10;
            case KeyEvent.KEYCODE_F11 -> SpecialKey.F11;
            case KeyEvent.KEYCODE_F12 -> SpecialKey.F12;
            default -> null;
        };
    }

    static int resolveUnshiftedCodePoint(KeyEvent event) {
        int unshifted = event.getUnicodeChar(0);
        if (unshifted > 0) {
            return unshifted;
        }
        int kc = event.getKeyCode();
        if (kc >= KeyEvent.KEYCODE_A && kc <= KeyEvent.KEYCODE_Z) {
            return 'a' + (kc - KeyEvent.KEYCODE_A);
        }
        if (kc >= KeyEvent.KEYCODE_0 && kc <= KeyEvent.KEYCODE_9) {
            return '0' + (kc - KeyEvent.KEYCODE_0);
        }
        return switch (kc) {
            case KeyEvent.KEYCODE_SPACE -> ' ';
            case KeyEvent.KEYCODE_SLASH -> '/';
            case KeyEvent.KEYCODE_MINUS -> '-';
            case KeyEvent.KEYCODE_EQUALS -> '=';
            case KeyEvent.KEYCODE_LEFT_BRACKET -> '[';
            case KeyEvent.KEYCODE_RIGHT_BRACKET -> ']';
            case KeyEvent.KEYCODE_BACKSLASH -> '\\';
            case KeyEvent.KEYCODE_SEMICOLON -> ';';
            case KeyEvent.KEYCODE_APOSTROPHE -> '\'';
            case KeyEvent.KEYCODE_COMMA -> ',';
            case KeyEvent.KEYCODE_PERIOD -> '.';
            case KeyEvent.KEYCODE_GRAVE -> '`';
            case KeyEvent.KEYCODE_AT -> '@';
            case KeyEvent.KEYCODE_POUND -> '#';
            case KeyEvent.KEYCODE_STAR -> '*';
            case KeyEvent.KEYCODE_PLUS -> '+';
            default -> -1;
        };
    }

    private static String stripExecutableSuffix(String lowerBase) {
        if (lowerBase.length() > 4 && lowerBase.endsWith(".exe")) {
            return lowerBase.substring(0, lowerBase.length() - 4);
        }
        return lowerBase;
    }

    private static String basenameLower(String pathToken) {
        int slash = Math.max(pathToken.lastIndexOf('/'), pathToken.lastIndexOf('\\'));
        String base = (slash >= 0) ? pathToken.substring(slash + 1) : pathToken;
        while (base.startsWith("-")) {
            base = base.substring(1);
        }
        return stripExecutableSuffix(base.toLowerCase(Locale.ROOT));
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean isWindowsDrivePrefix(String text, int offset) {
        return offset + 2 < text.length()
                && isAsciiLetter(text.charAt(offset))
                && text.charAt(offset + 1) == ':'
                && (text.charAt(offset + 2) == '\\' || text.charAt(offset + 2) == '/');
    }

    private static boolean isWindowsOrWslRootedPath(String text) {
        if (text.startsWith("\\\\") || isWindowsDrivePrefix(text, 0)) {
            return true;
        }
        return text.length() >= 7
                && text.startsWith("/mnt/")
                && isAsciiLetter(text.charAt(5))
                && text.charAt(6) == '/';
    }

    private static boolean hasSingleRootedExePathPrefix(String trimmed, int exeIdx) {
        if (!isWindowsOrWslRootedPath(trimmed)) {
            return false;
        }
        String prefixBeforeExe = trimmed.substring(0, exeIdx);
        int firstSpace = -1;
        for (int i = 0; i < exeIdx; i++) {
            if (!Character.isWhitespace(trimmed.charAt(i))) {
                continue;
            }
            if (firstSpace < 0) {
                firstSpace = i;
                String firstTokenLower = trimmed.substring(0, i).toLowerCase(Locale.ROOT);
                if (firstTokenLower.endsWith(".bat")
                        || firstTokenLower.endsWith(".cmd")
                        || firstTokenLower.endsWith(".com")
                        || firstTokenLower.endsWith(".ps1")
                        || firstTokenLower.endsWith(".sh")) {
                    return false;
                }
            }
            int next = i + 1;
            while (next < exeIdx && Character.isWhitespace(trimmed.charAt(next))) {
                next++;
            }
            if (next < exeIdx) {
                char nc = trimmed.charAt(next);
                if (nc == '-'
                        || nc == '/'
                        || nc == '.'
                        || trimmed.startsWith("\\\\", next)
                        || isWindowsDrivePrefix(trimmed, next)) {
                    return false;
                }
            }
        }
        if (firstSpace < 0) {
            return true;
        }
        int lastSepBeforeExe =
                Math.max(prefixBeforeExe.lastIndexOf('/'), prefixBeforeExe.lastIndexOf('\\'));
        return lastSepBeforeExe > firstSpace;
    }

    private static String extractExecutableBasename(String rawCommand) {
        if (rawCommand == null) {
            return "";
        }
        String trimmed = rawCommand.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        char first = trimmed.charAt(0);
        if (first == '"' || first == '\'') {
            int close = trimmed.indexOf(first, 1);
            if (close == 1) {
                return "";
            }
            String quoted = (close > 1) ? trimmed.substring(1, close) : trimmed.substring(1);
            return basenameLower(quoted);
        }
        for (int i = 1, limit = trimmed.length() - 4; i <= limit; i++) {
            if (trimmed.regionMatches(true, i, ".exe", 0, 4)) {
                int afterExe = i + 4;
                if ((afterExe == trimmed.length() || Character.isWhitespace(trimmed.charAt(afterExe)))
                        && hasSingleRootedExePathPrefix(trimmed, i)) {
                    return basenameLower(trimmed.substring(0, afterExe));
                }
            }
        }
        String[] tokens = trimmed.split("\\s+");
        String candidate = "";
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                continue;
            }
            String lower = basenameLower(tok);
            if (i == 0 && "env".equals(lower)) {
                continue;
            }
            if (lower.indexOf('=') > 0 && candidate.isEmpty()) {
                continue;
            }
            candidate = lower;
            break;
        }
        return candidate;
    }

    private static boolean isExplicitNonBracketedUtility(String exe) {
        return switch (exe) {
            case "sh",
                    "dash",
                    "ash",
                    "ksh",
                    "csh",
                    "tcsh",
                    "cat",
                    "tee",
                    "nc",
                    "netcat",
                    "ncat",
                    "socat",
                    "telnet",
                    "dd",
                    "base64" -> true;
            default -> false;
        };
    }

    private static boolean isBracketedCapableExecutable(String exe) {
        if (exe == null || exe.isEmpty() || isExplicitNonBracketedUtility(exe)) {
            return false;
        }
        if (exe.startsWith("claude-")
                || exe.startsWith("codex-")
                || exe.startsWith("python3.")
                || io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol
                        .isBracketedPasteCandidateCommand(exe)) {
            return true;
        }
        return switch (exe) {
            case "agy",
                    "antigravity",
                    "claude",
                    "codex",
                    "cli-agent",
                    "grok",
                    "opencode",
                    "aider",
                    "bash",
                    "zsh",
                    "fish",
                    "nu",
                    "nushell",
                    "pwsh",
                    "powershell",
                    "python",
                    "python3",
                    "ipython",
                    "node",
                    "deno",
                    "bun",
                    "vim",
                    "nvim",
                    "hx",
                    "helix",
                    "emacs",
                    "tmux" -> true;
            default -> false;
        };
    }

    static boolean matchesBracketedCapableShellOrAgent(String activeCommand, String shell) {
        String cmdExe = extractExecutableBasename(activeCommand);
        if (!cmdExe.isEmpty()) {
            return isBracketedCapableExecutable(cmdExe);
        }
        String shellExe = extractExecutableBasename(shell);
        return isBracketedCapableExecutable(shellExe);
    }

    static boolean shouldUseBracketedPasteForSession(
            TerminalSessionModel s, boolean multiLineOrLarge) {
        if (s == null) {
            return false;
        }
        if (LocalDeviceShellSession.isLocalSessionId(s.sessionId())) {
            return s.buffer().bracketedPasteMode();
        }
        if (s.buffer().bracketedPasteMode()) {
            return true;
        }
        if (!multiLineOrLarge) {
            return false;
        }
        return s.isDesktopSharedSession()
                || matchesBracketedCapableShellOrAgent(s.activeCommand(), s.shell());
    }

    static long computePostPayloadCrDelayMs(int utf8Bytes, int chunkSize, long baseCrDelayMs) {
        int safeBytes = Math.max(0, utf8Bytes);
        int safeChunk = Math.max(1, chunkSize);
        int chunkCount = Math.max(1, (safeBytes + safeChunk - 1) / safeChunk);
        return (chunkCount <= 1)
                ? baseCrDelayMs
                : Math.min(650L, baseCrDelayMs + (chunkCount * 12L));
    }

    static boolean isInterruptWireSequence(String wire) {
        return "\u0003".equals(wire)
                || "\u001B[99;5u".equals(wire)
                || "\u001B[67;5u".equals(wire);
    }

    static List<String> splitWirePayloadIntoSafeChunks(String wirePayload, int maxChunkUtf8Bytes) {
        if (wirePayload == null || wirePayload.isEmpty()) {
            return Collections.emptyList();
        }
        int cap = Math.max(16, maxChunkUtf8Bytes);
        int totalUtf8 = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        if (totalUtf8 <= cap) {
            return Collections.singletonList(wirePayload);
        }
        List<String> chunks = new ArrayList<>((totalUtf8 / cap) + 2);
        int len = wirePayload.length();
        int chunkStartIdx = 0;
        int accUtf8 = 0;
        int idx = 0;
        while (idx < len) {
            int cp = wirePayload.codePointAt(idx);
            int charCount = Character.charCount(cp);
            int cpUtf8Bytes =
                    (cp <= 0x7F) ? 1 : ((cp <= 0x7FF) ? 2 : ((cp <= 0xFFFF) ? 3 : 4));
            if (accUtf8 > 0 && accUtf8 + cpUtf8Bytes > cap) {
                chunks.add(wirePayload.substring(chunkStartIdx, idx));
                chunkStartIdx = idx;
                accUtf8 = 0;
            }
            accUtf8 += cpUtf8Bytes;
            idx += charCount;
        }
        if (chunkStartIdx < len) {
            chunks.add(wirePayload.substring(chunkStartIdx, len));
        }
        return Collections.unmodifiableList(chunks);
    }

    static String combineDraftAndClipboardForPasteAndSend(
            String existingDraft, String clipboardPayload) {
        String cleanClip = TerminalKeyEncoder.normalizeComposerDraft(clipboardPayload);
        if (existingDraft == null || existingDraft.isEmpty()) {
            return cleanClip;
        }
        if (cleanClip.isEmpty()) {
            return TerminalKeyEncoder.normalizeComposerDraft(existingDraft);
        }
        String safeDraft = RawTerminalEditText.sanitizeLineComposerPasteText(existingDraft);
        if (safeDraft.isEmpty()) {
            return cleanClip;
        }
        char lastDraftChar = safeDraft.charAt(safeDraft.length() - 1);
        char firstClipChar = cleanClip.charAt(0);
        if (lastDraftChar == ' '
                || lastDraftChar == '\n'
                || lastDraftChar == '\t'
                || firstClipChar == ' '
                || firstClipChar == '\n'
                || firstClipChar == '\t') {
            return safeDraft + cleanClip;
        }
        if (cleanClip.indexOf('\n') >= 0) {
            return safeDraft + "\n" + cleanClip;
        }
        if (lastDraftChar == '/'
                || lastDraftChar == '='
                || lastDraftChar == ':'
                || lastDraftChar == '-'
                || lastDraftChar == '@'
                || lastDraftChar == '"'
                || lastDraftChar == '\''
                || lastDraftChar == '('
                || lastDraftChar == '[') {
            return safeDraft + cleanClip;
        }
        return safeDraft + " " + cleanClip;
    }

    static String formatCommandEchoSummary(String commandText, int maxSummaryChars) {
        if (commandText == null || commandText.isEmpty()) {
            return "";
        }
        final int totalLen = commandText.length();
        final boolean truncated = totalLen > maxSummaryChars;
        int sliceEnd = truncated ? maxSummaryChars : totalLen;
        if (truncated
                && sliceEnd > 0
                && Character.isHighSurrogate(commandText.charAt(sliceEnd - 1))
                && Character.isLowSurrogate(commandText.charAt(sliceEnd))) {
            sliceEnd--;
        }
        String prefix = commandText.substring(0, sliceEnd);
        StringBuilder sb = new StringBuilder(sliceEnd + 32);
        boolean prevSpace = false;
        for (int i = 0, n = prefix.length(); i < n; i++) {
            char c = prefix.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
            } else {
                sb.append(c);
                prevSpace = (c == ' ');
            }
        }
        String collapsed = sb.toString().trim();
        return truncated ? (collapsed + " … (" + totalLen + " chars)") : collapsed;
    }
}
