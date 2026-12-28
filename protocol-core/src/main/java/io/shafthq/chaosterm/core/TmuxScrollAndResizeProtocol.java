package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure-JVM protocol classifiers and DEC mode bootstrap helpers for {@code tmux}-backed TUI sessions
 * (Codex CLI, Claude Code, Grok CLI, vim, lazygit).
 */
public final class TmuxScrollAndResizeProtocol {

    public static final String TMUX_MODE_FORMAT_QUERY =
            "#{alternate_on}\t#{mouse_any_flag}\t#{mouse_sgr_flag}\t#{keypad_cursor_flag}\t#{cursor_flag}\t#{pane_current_command}";

    private static final Pattern SEMVER_BINARY_PATTERN =
            Pattern.compile("^v?\\d+\\.\\d+\\.\\d+(?:[-+][a-z0-9._-]+)?$");

    private static final String[] DEFAULT_BP_COMMANDS = {
        "agy",
        "agy-cli",
        "antigravity",
        "antigravity-cli",
        "claude",
        "claude-code",
        "codex",
        "codex-cli",
        "grok",
        "grok-cli",
        "grok-build",
        "copilot",
        "gh-copilot",
        "github-copilot",
        "opencode",
        "opencode-ai",
        "cursor",
        "cursor-agent",
        "node",
        "nodejs",
        "bash",
        "zsh",
        "fish"
    };

    private static final String[] DEFAULT_BP_PREFIXES = {
        "agy",
        "antigravity",
        "claude",
        "codex",
        "grok",
        "copilot",
        "gh-copilot",
        "opencode",
        "cursor",
        "node"
    };

    private TmuxScrollAndResizeProtocol() {}

    /**
     * Returns {@code true} when {@code rawCommandName} matches an interactive CLI agent, shell,
     * Node runtime, or native semver binary (e.g. Claude Code {@code 2.1.76}) that expects
     * bracketed paste ({@code ?2004h}).
     */
    public static boolean isBracketedPasteCandidateCommand(String rawCommandName) {
        if (rawCommandName == null) {
            return false;
        }
        String trimmed = rawCommandName.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        int slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
        String base = (slash >= 0 ? trimmed.substring(slash + 1) : trimmed).toLowerCase(Locale.ROOT);
        while (base.startsWith("-")) {
            base = base.substring(1);
        }
        if (base.isEmpty() || base.contains("language-server") || base.startsWith("copilot-languag")) {
            return false;
        }
        for (String exact : DEFAULT_BP_COMMANDS) {
            if (exact.equals(base)) {
                return true;
            }
        }
        if (SEMVER_BINARY_PATTERN.matcher(base).matches()) {
            return true;
        }
        for (String tok : DEFAULT_BP_PREFIXES) {
            if (base.startsWith(tok + "-")
                    || base.startsWith(tok + "_")
                    || base.startsWith(tok + " ")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code data[offset..offset+length)} consists exclusively of one or
     * more non-typing scroll/navigation sequences (SGR mouse wheel, X10 mouse wheel, Up/Down cursor
     * keys, PgUp/PgDn, or Ctrl+U/D/B/F half/full-page scroll) that must NOT trigger {@code tmux
     * copy-mode -q}.
     */
    public static boolean isNonExitingCopyModeScrollInput(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length <= 0 || offset + length > data.length) {
            return false;
        }
        int i = offset;
        int end = offset + length;
        int matchedTokens = 0;
        while (i < end) {
            int b = data[i] & 0xFF;
            // Single-byte half/full-page copy-mode scroll chords: Ctrl+B (0x02), Ctrl+D (0x04),
            // Ctrl+F (0x06), Ctrl+U (0x15).
            if (b == 0x02 || b == 0x04 || b == 0x06 || b == 0x15) {
                i++;
                matchedTokens++;
                continue;
            }
            if (b != 0x1B || i + 2 >= end) {
                return false;
            }
            int b1 = data[i + 1] & 0xFF;
            if (b1 == 'O') {
                int b2 = data[i + 2] & 0xFF;
                if (b2 == 'A' || b2 == 'B') {
                    i += 3;
                    matchedTokens++;
                    continue;
                }
                return false;
            }
            if (b1 != '[') {
                return false;
            }
            int b2 = data[i + 2] & 0xFF;
            // Normal CSI Up / Down: ESC [ A / ESC [ B
            if (b2 == 'A' || b2 == 'B') {
                i += 3;
                matchedTokens++;
                continue;
            }
            // PgUp / PgDn: ESC [ 5 ~ / ESC [ 6 ~
            if ((b2 == '5' || b2 == '6') && i + 3 < end && (data[i + 3] & 0xFF) == '~') {
                i += 4;
                matchedTokens++;
                continue;
            }
            // Legacy X10 mouse wheel up (button 64 -> 0x60 '`') / down (button 65 -> 0x61 'a'):
            // ESC [ M <cb> <cx> <cy> (6 bytes total)
            if (b2 == 'M') {
                if (i + 5 >= end) {
                    return false;
                }
                int cb = data[i + 3] & 0xFF;
                int wheelBase = cb & ~0x1C; // strip Shift(4)/Meta(8)/Ctrl(16) modifier bits
                if (wheelBase == 0x60 || wheelBase == 0x61) {
                    i += 6;
                    matchedTokens++;
                    continue;
                }
                return false;
            }
            // SGR mouse wheel: ESC [ < <btn> ; <col> ; <row> M/m where (btn & ~0x1C) in {64, 65}
            if (b2 == '<') {
                int p = i + 3;
                int btn = 0;
                int btnDigits = 0;
                while (p < end && data[p] >= '0' && data[p] <= '9' && btnDigits < 4) {
                    btn = (btn * 10) + (data[p] - '0');
                    p++;
                    btnDigits++;
                }
                if (btnDigits == 0 || p >= end || data[p] != ';') {
                    return false;
                }
                int wheelBtn = btn & ~0x1C;
                if (wheelBtn != 64 && wheelBtn != 65) {
                    return false;
                }
                p++; // skip first ';'
                int coordDigits = 0;
                while (p < end && data[p] >= '0' && data[p] <= '9' && coordDigits < 5) {
                    p++;
                    coordDigits++;
                }
                if (coordDigits == 0 || p >= end || data[p] != ';') {
                    return false;
                }
                p++; // skip second ';'
                int rowDigits = 0;
                while (p < end && data[p] >= '0' && data[p] <= '9' && rowDigits < 5) {
                    p++;
                    rowDigits++;
                }
                if (rowDigits == 0 || p >= end || (data[p] != 'M' && data[p] != 'm')) {
                    return false;
                }
                i = p + 1;
                matchedTokens++;
                continue;
            }
            return false;
        }
        return matchedTokens > 0;
    }

    /**
     * Evaluates whether a client {@code SESSION_RESIZE} should mutate the live server PTY geometry.
     * Explicit user-initiated resizes ({@code forceRedraw == true}: {@code Sync PTY}, pinch-zoom
     * commit, or active user prompt input) ALWAYS win; only passive ({@code forceRedraw == false})
     * shrinks are blocked when a desktop mirror viewer is co-attached.
     */
    public static boolean shouldAllowClientPtyResize(
            boolean desktopViewerPresent,
            boolean forceRedraw,
            int currentCols,
            int currentRows,
            int requestedCols,
            int requestedRows) {
        if (requestedCols <= 0 || requestedRows <= 0) {
            return false;
        }
        if (forceRedraw || !desktopViewerPresent) {
            return true;
        }
        boolean shrinksCols = currentCols > 0 && requestedCols < currentCols;
        boolean shrinksRows = currentRows > 0 && requestedRows < currentRows;
        return !shrinksCols && !shrinksRows;
    }

    /**
     * Parses {@link #TMUX_MODE_FORMAT_QUERY} output ({@code alternate_on \t mouse_any \t mouse_sgr
     * \t keypad_cursor [\t cursor_flag \t pane_current_command [\t bp_on]]}) and synthesizes
     * idempotent DEC private mode sequences ({@code ?1049h}, {@code ?1002h}, {@code ?1006h},
     * {@code ?1h}, {@code ?2004h}, {@code ?25l}) missing from a newly-attached
     * {@link AnsiTerminalBuffer}.
     */
    public static byte[] synthesizeTmuxModeBootstrapAnsi(
            String tmuxDisplayOutput, AnsiTerminalBuffer targetBuffer) {
        if (tmuxDisplayOutput == null || tmuxDisplayOutput.trim().isEmpty()) {
            return new byte[0];
        }
        String[] parts = tmuxDisplayOutput.trim().split("\t", -1);
        if (parts.length < 3) {
            return new byte[0];
        }
        boolean altOn = "1".equals(parts[0].trim());
        boolean mouseAny = "1".equals(parts[1].trim());
        boolean mouseSgr = "1".equals(parts[2].trim());
        boolean appCursor = parts.length >= 4 && "1".equals(parts[3].trim());
        boolean cursorHidden = parts.length >= 5 && "0".equals(parts[4].trim());
        boolean bpCandidate =
                (parts.length >= 6 && isBracketedPasteCandidateCommand(parts[5]))
                        || (parts.length >= 7 && "1".equals(parts[6].trim()));

        StringBuilder sb = new StringBuilder(48);
        if (altOn && (targetBuffer == null || !targetBuffer.isInAltScreen())) {
            sb.append("\u001B[?1049h");
        }
        if (mouseAny && (targetBuffer == null || targetBuffer.mouseTrackingMode() == 0)) {
            sb.append("\u001B[?1002h");
        }
        if (mouseSgr && (targetBuffer == null || !targetBuffer.sgrMouseEncoding())) {
            sb.append("\u001B[?1006h");
        }
        if (appCursor && (targetBuffer == null || !targetBuffer.applicationCursorKeys())) {
            sb.append("\u001B[?1h");
        }
        if (bpCandidate && (targetBuffer == null || !targetBuffer.bracketedPasteMode())) {
            sb.append("\u001B[?2004h");
        }
        if (cursorHidden && (targetBuffer == null || targetBuffer.cursorVisible())) {
            sb.append("\u001B[?25l");
        }
        return sb.length() == 0 ? new byte[0] : sb.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
