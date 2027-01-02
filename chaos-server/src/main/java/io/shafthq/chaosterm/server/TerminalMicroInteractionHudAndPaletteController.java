// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure-JDK 17 SIGWINCH-free (?1049h-safe) terminal micro-interaction controller:
 * Cmd/Ctrl+K fuzzy command palette, <=3 toast stack, 3s cancelable session-kill undo,
 * swipe-drawer hysteresis (>=0.45) with single-tap parity, long-press dwell/slop guard,
 * and Caliber v2.1 4-color HUD.
 */
public final class TerminalMicroInteractionHudAndPaletteController {
    public static final String CALIBER_BG_DARK = "#0F172A";
    public static final String CALIBER_VOXEL_DARK = "#3C8527";
    public static final String CALIBER_VOXEL_LIGHT = "#4ADE32";
    public static final String CALIBER_GARNET_ALERT = "#C4162A";
    public static final String CALIBER_SIGNAL_CYAN = "#61D4FF";
    public static final int MAX_VISIBLE_TOASTS = 3;
    public static final double SWIPE_CLOSE_THRESHOLD = 0.45;
    public static final int DEFAULT_LONG_PRESS_DWELL_MS = 480;
    public static final double LONG_PRESS_SLOP_PX = 8.0;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 240;

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private final Deque<String> toastStack = new ArrayDeque<>();
    private String pendingKillSessionId;
    private int pendingKillRemainingMs;

    public List<String> filterCommandPalette(String query, List<String> commands) {
        if (commands == null || commands.isEmpty()) {
            return List.of();
        }
        String q = (query == null) ? "" : query.trim().toLowerCase(Locale.ROOT);
        if (q.isEmpty()) {
            List<String> nonNull = new ArrayList<>(commands.size());
            for (String cmd : commands) {
                if (cmd != null) {
                    nonNull.add(cmd);
                }
            }
            return List.copyOf(nonNull);
        }
        record Scored(String cmd, int score) {}
        List<Scored> matches = new ArrayList<>();
        for (String cmd : commands) {
            if (cmd == null) {
                continue;
            }
            String low = cmd.toLowerCase(Locale.ROOT);
            int qi = 0;
            int score = 0;
            for (int i = 0; i < low.length() && qi < q.length(); i++) {
                if (low.charAt(i) == q.charAt(qi)) {
                    score += (i == 0 || low.charAt(i - 1) == '-' || low.charAt(i - 1) == ':') ? 20 : 10;
                    qi++;
                }
            }
            if (qi == q.length()) {
                matches.add(new Scored(cmd, score));
            }
        }
        matches.sort(Comparator.comparingInt(Scored::score).reversed().thenComparing(Scored::cmd));
        List<String> out = new ArrayList<>(matches.size());
        for (Scored s : matches) {
            out.add(s.cmd());
        }
        return out;
    }

    public void pushToast(String message) {
        if (message == null || message.isBlank()) {
            return;
        }
        String cleaned = sanitizeToast(message);
        if (cleaned.isEmpty()) {
            return;
        }
        toastStack.addFirst(cleaned);
        while (toastStack.size() > MAX_VISIBLE_TOASTS) {
            toastStack.removeLast();
        }
    }

    public List<String> visibleToasts() {
        return List.copyOf(toastStack);
    }

    public void armUndoableSessionKill(String sessionId, int graceMs) {
        if (sessionId == null || sessionId.isBlank()) {
            throw new IllegalArgumentException("sessionId must not be blank");
        }
        if (graceMs < 0) {
            throw new IllegalArgumentException("graceMs must be non-negative: " + graceMs);
        }
        String cleaned = sanitizeToast(sessionId);
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("sessionId must contain printable characters");
        }
        this.pendingKillSessionId = cleaned;
        this.pendingKillRemainingMs = Math.max(3000, graceMs);
    }

    public boolean undoPendingSessionKill() {
        if (pendingKillSessionId == null) {
            return false;
        }
        pendingKillSessionId = null;
        pendingKillRemainingMs = 0;
        return true;
    }

    public boolean advanceKillTimer(int elapsedMs) {
        if (pendingKillSessionId == null || elapsedMs <= 0) {
            return false;
        }
        pendingKillRemainingMs = Math.max(0, pendingKillRemainingMs - elapsedMs);
        if (pendingKillRemainingMs == 0) {
            pendingKillSessionId = null;
            return true;
        }
        return false;
    }

    public static boolean shouldArchiveDrawerRow(double swipeRatio, boolean explicitTapClose) {
        if (!Double.isFinite(swipeRatio)) {
            throw new IllegalArgumentException("swipeRatio must be finite: " + swipeRatio);
        }
        return explicitTapClose || Math.abs(swipeRatio) >= SWIPE_CLOSE_THRESHOLD;
    }

    public static boolean shouldTriggerLongPress(int dwellMs, double movePx, boolean explicitMoreTap) {
        if (dwellMs < 0) {
            throw new IllegalArgumentException("dwellMs must be non-negative: " + dwellMs);
        }
        if (!Double.isFinite(movePx) || movePx < 0.0) {
            throw new IllegalArgumentException("movePx must be finite and non-negative: " + movePx);
        }
        return explicitMoreTap || (dwellMs >= DEFAULT_LONG_PRESS_DWELL_MS && movePx <= LONG_PRESS_SLOP_PX);
    }

    public String renderPocketHud(int columns, int batteryPct, boolean charging) {
        int safeCols = Math.max(MIN_COLUMNS, Math.min(MAX_COLUMNS, columns));
        int clampedPct = Math.max(0, Math.min(100, batteryPct));
        String chargeGlyph = charging ? "+" : "";
        String toastTop = toastStack.isEmpty() ? "idle" : sanitizeToast(toastStack.peekFirst());
        if (toastTop.isEmpty()) {
            toastTop = "idle";
        }
        String undoTag = (pendingKillSessionId != null)
                ? "|undo=" + ((pendingKillRemainingMs + 999L) / 1000L) + "s"
                : "";
        String raw = "ATH[" + chargeGlyph + clampedPct + "%|cmdK" + undoTag + "|" + toastTop + "]";
        String clamped = clampWithEllipsis(raw, safeCols);
        String bounded = clampUtf8Bytes(clamped, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES));
        byte[] utf8 = bounded.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("Pocket HUD exceeded byte budget: " + utf8.length);
        }
        return bounded;
    }

    private static String sanitizeToast(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char ch = stripped.charAt(i);
            if (ch == '\r' || ch == '\n') {
                sb.append(' ');
                continue;
            }
            if (isUnsafeControlOrBidi(ch)
                    || ch == '\u2728'
                    || ch == '\u2726'
                    || ch == '\u2727'
                    || ch == '\u2B50'
                    || ch == '\u2705'
                    || ch == '\u274C'
                    || ch == '\u26A0') {
                continue;
            }
            sb.append(ch);
        }
        return trimTrailingZwj(sb.toString().trim());
    }

    private static String clampWithEllipsis(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        if (maxChars <= 3) {
            int cut = Math.max(0, maxChars);
            while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
                cut--;
            }
            return text.substring(0, cut);
        }
        int cut = maxChars - 3;
        while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
            cut--;
        }
        return text.substring(0, cut) + "...";
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingZwjOrHighSurrogate(text.substring(0, endIdx));
    }

    private static String trimTrailingZwj(String text) {
        return trimTrailingZwjOrHighSurrogate(text);
    }

    private static String trimTrailingZwjOrHighSurrogate(String text) {
        int end = text.length();
        while (end > 0 && (text.charAt(end - 1) == '\u200D' || Character.isHighSurrogate(text.charAt(end - 1)))) {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF'
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
