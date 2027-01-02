// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * SIGWINCH-free (?1049h-safe) Caliber v2.1 mobile HUD strip formatter for 4-axis UX restyle diffs,
 * path:line-verified defect severity tallies, stale-waiver blockers, and 2-tier 5s undo-toast vs
 * destructive confirmation policy.
 */
public final class UxAuditAndUndoTierPocketHudFormatter {

    public static final int UNDO_TOAST_WINDOW_MS = 5_000;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 240;

    private UxAuditAndUndoTierPocketHudFormatter() {
    }

    public enum ActionRiskTier {
        REVERSIBLE_ITEM_ARCHIVE,
        REVERSIBLE_FILTER_RESET,
        DESTRUCTIVE_SESSION_KILL,
        DESTRUCTIVE_KEY_OR_BACKUP_OVERWRITE
    }

    public record UndoOrConfirmPolicy(
            boolean useUndoToast,
            boolean requireModalConfirmation,
            int undoWindowMs) {
    }

    public static UndoOrConfirmPolicy classifyActionTier(ActionRiskTier tier) {
        Objects.requireNonNull(tier, "tier");
        return switch (tier) {
            case REVERSIBLE_ITEM_ARCHIVE, REVERSIBLE_FILTER_RESET ->
                    new UndoOrConfirmPolicy(true, false, UNDO_TOAST_WINDOW_MS);
            case DESTRUCTIVE_SESSION_KILL, DESTRUCTIVE_KEY_OR_BACKUP_OVERWRITE ->
                    new UndoOrConfirmPolicy(false, true, 0);
        };
    }

    public static String formatHudLine(
            int columns,
            int p0Count,
            int p1Count,
            int staleWaivers,
            int exitCode,
            String axesSummary,
            boolean altScreenActive) {
        if (p0Count < 0 || p1Count < 0 || staleWaivers < 0) {
            throw new IllegalArgumentException("Defect and waiver counts must be non-negative");
        }
        int clampedCols = columns < MIN_COLUMNS ? MIN_COLUMNS : Math.min(MAX_COLUMNS, columns);
        String statusKey = switch (exitCode) {
            case 0 -> "OK";
            case 2 -> "FIND";
            default -> "ERR";
        };
        String screenTag = altScreenActive ? "ALT" : "MAIN";
        String cleanedAxes = sanitize(axesSummary).trim();
        String axes = cleanedAxes.isEmpty() ? "TCSF" : cleanedAxes;
        String raw = "UXE[" + statusKey + "|" + screenTag + "] P0:" + p0Count
                + " P1:" + p1Count
                + " W:" + staleWaivers
                + " " + axes;
        String clamped = raw.length() <= clampedCols
                ? stripTrailingZwjOrHighSurrogate(raw)
                : safePrefix(raw, clampedCols);
        return clampUtf8Bytes(clamped, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES));
    }

    private static String sanitize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        int n = raw.length();
        StringBuilder out = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (c == '\u001B') {
                if (i + 1 < n) {
                    char next = raw.charAt(i + 1);
                    if (next == '[') {
                        i = skipCsi(raw, i + 2);
                        continue;
                    }
                    if (next == ']' || next == 'P' || next == '_' || next == '^' || next == 'X') {
                        i = skipStringSequence(raw, i + 2);
                        continue;
                    }
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(raw, i + 1);
                continue;
            }
            if (c == '\u009D' || c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequence(raw, i + 1);
                continue;
            }
            if (isForbiddenChar(c)) {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static boolean isForbiddenChar(char c) {
        return c <= 0x1F
                || (c >= 0x7F && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u061C'
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u2728'
                || c == '\u2726'
                || c == '\u2727'
                || c == '\u2B50';
    }

    private static int skipCsi(String s, int start) {
        int n = s.length();
        for (int i = start; i < n; i++) {
            char cc = s.charAt(i);
            if (cc >= 0x40 && cc <= 0x7E) {
                return i;
            }
        }
        return n - 1;
    }

    private static int skipStringSequence(String s, int start) {
        int n = s.length();
        for (int i = start; i < n; i++) {
            char sc = s.charAt(i);
            if (sc == '\u0007' || sc == '\u009C') {
                return i;
            }
            if (sc == '\u001B' && i + 1 < n && s.charAt(i + 1) == '\\') {
                return i + 1;
            }
        }
        return n - 1;
    }

    private static String safePrefix(String s, int maxChars) {
        if (maxChars <= 0 || s.isEmpty()) {
            return "";
        }
        int end = Math.min(s.length(), maxChars);
        if (end < s.length()
                && Character.isHighSurrogate(s.charAt(end - 1))
                && Character.isLowSurrogate(s.charAt(end))) {
            end--;
        }
        return stripTrailingZwjOrHighSurrogate(s.substring(0, end));
    }

    private static String stripTrailingZwjOrHighSurrogate(String s) {
        int end = s.length();
        while (end > 0) {
            char last = s.charAt(end - 1);
            if (last == '\u200D' || Character.isHighSurrogate(last)) {
                end--;
            } else {
                break;
            }
        }
        return end == s.length() ? s : s.substring(0, end);
    }

    private static String clampUtf8Bytes(String s, int maxBytes) {
        if (s.isEmpty() || maxBytes <= 0) {
            return "";
        }
        if (s.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return s;
        }
        int usedBytes = 0;
        int end = 0;
        int n = s.length();
        while (end < n) {
            int cp = s.codePointAt(end);
            int cpBytes = cp <= 0x7F ? 1 : (cp <= 0x7FF ? 2 : (cp <= 0xFFFF ? 3 : 4));
            if (usedBytes + cpBytes > maxBytes) {
                break;
            }
            usedBytes += cpBytes;
            end += Character.charCount(cp);
        }
        return stripTrailingZwjOrHighSurrogate(s.substring(0, end));
    }
}
