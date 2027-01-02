// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Pure-JDK 17 ?1049h-safe, zero-SIGWINCH, DEC-2026 synchronized-output HUD renderer
 * adapting TX02 (AI Stream), TX17 (Copied fixed-width pill), TX21 (Typing Dots),
 * TX25 (Find span highlight), and TX32 (Skeleton bar) for ChaosTerminal.
 */
public final class KineticStreamAndStatusHudRenderer {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 24;
    public static final int MAX_COLUMNS = 240;
    public static final String DEC_2026_BEGIN = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";
    public static final String ANSI_GARNET = "\u001B[38;2;196;22;42m";
    public static final String ANSI_TITANIUM = "\u001B[38;2;82;99;120m";
    public static final String ANSI_NAVY = "\u001B[38;2;0;51;92m";
    public static final String ANSI_OBSIDIAN_BG = "\u001B[48;2;15;23;42m";
    public static final String ANSI_RESET = "\u001B[0m";

    private KineticStreamAndStatusHudRenderer() {
    }

    public static String sanitizeSingleLine(String raw) {
        Objects.requireNonNull(raw, "raw");
        int n = raw.length();
        StringBuilder out = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n') {
                out.append(' ');
                continue;
            }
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

    public static String clampVisibleColumns(String plain, int columns) {
        return clampVisibleColumnsExact(plain, clampColumns(columns));
    }

    private static String clampVisibleColumnsExact(String plain, int cap) {
        Objects.requireNonNull(plain, "plain");
        String clean = sanitizeSingleLine(plain);
        String result = clean.length() <= cap
                ? stripTrailingZwjOrHighSurrogate(clean)
                : safePrefix(clean, Math.max(0, cap - 3)) + "...";
        return clampUtf8Bytes(result, MAX_HUD_BYTES);
    }

    public static String renderCopyReceiptPill(boolean copied) {
        return copied ? "[ COPIED ]" : "[ COPY   ]";
    }

    public static String renderStreamLine(String chunk, boolean streaming, boolean reducedMotion, int columns) {
        int totalCols = clampColumns(columns);
        int markerCols = streaming ? 2 : 0;
        int innerCols = Math.max(4, totalCols - markerCols);
        String clamped = clampVisibleColumnsExact(chunk, innerCols);
        String marker = streaming ? (reducedMotion ? "*" : "\u2022") : "";
        String frame = DEC_2026_BEGIN + clamped
                + (marker.isEmpty() ? "" : " " + ANSI_GARNET + marker + ANSI_RESET)
                + DEC_2026_END;
        assertByteBudget(frame);
        return frame;
    }

    public static String renderEpochTurnCapsule(String epochNonce, String phase, boolean reducedMotion, int columns) {
        Objects.requireNonNull(epochNonce, "epochNonce");
        Objects.requireNonNull(phase, "phase");
        String safeNonce = sanitizeSingleLine(epochNonce).trim();
        String safePhase = sanitizeSingleLine(phase).trim();
        if (safeNonce.isEmpty()) {
            throw new IllegalArgumentException("epochNonce must not be blank");
        }
        if (safePhase.isEmpty()) {
            throw new IllegalArgumentException("phase must not be blank");
        }
        String dots = ("thinking".equals(safePhase) || "tool".equals(safePhase))
                ? (reducedMotion ? "[busy]" : "[... ]")
                : "[idle]";
        String plain = clampVisibleColumns(safeNonce + " " + safePhase + " " + dots, columns);
        String out = DEC_2026_BEGIN + ANSI_OBSIDIAN_BG + ANSI_TITANIUM + plain + ANSI_RESET + DEC_2026_END;
        assertByteBudget(out);
        return out;
    }

    public static String renderFindHighlight(String line, String query, int columns) {
        String base = clampVisibleColumns(line, columns);
        String q = sanitizeSingleLine(Objects.requireNonNull(query, "query"));
        if (q.isEmpty()) {
            return base;
        }
        int idx = base.indexOf(q);
        if (idx < 0) {
            return base;
        }
        String out = base.substring(0, idx)
                + ANSI_OBSIDIAN_BG + ANSI_GARNET + q + ANSI_RESET
                + base.substring(idx + q.length());
        assertByteBudget(out);
        return out;
    }

    public static String renderSkeletonBar(int columns) {
        int safeCols = clampColumns(columns);
        int width = Math.max(12, Math.min(48, safeCols - 6));
        String bar = "[" + "=".repeat(width - 2) + "]";
        String out = DEC_2026_BEGIN + ANSI_TITANIUM + bar + ANSI_RESET + DEC_2026_END;
        assertByteBudget(out);
        return out;
    }

    private static int clampColumns(int columns) {
        return columns < MIN_COLUMNS ? MIN_COLUMNS : Math.min(MAX_COLUMNS, columns);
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

    private static void assertByteBudget(String payload) {
        int len = payload.getBytes(StandardCharsets.UTF_8).length;
        if (len > MAX_HUD_BYTES || len > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalArgumentException("HUD_FRAME_BUDGET_EXCEEDED:" + len);
        }
    }
}
