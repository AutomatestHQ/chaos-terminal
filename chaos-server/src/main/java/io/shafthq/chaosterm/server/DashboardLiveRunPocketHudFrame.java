package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure-JDK SIGWINCH-free pocket HUD state aggregator for ChaosTerminal (#369 / SDB-CT-E1).
 * Consumes SHAFT Dashboard SSE frames with monotonic seq tracking, gap resync flagging,
 * control-sequence sanitization, column-clamped rendering, and Caliber v2.1 4-color status tokens.
 */
public final class DashboardLiveRunPocketHudFrame {
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MIN_RENDER_COLS = 12;
    public static final int MAX_ERROR_FP_CHARS = 32;

    public static final String COLOR_BG_DARK = "#0F172A";
    public static final String COLOR_PASS = "#3C8527";
    public static final String COLOR_PASS_BRIGHT = "#4ADE32";
    public static final String COLOR_FAIL = "#C4162A";

    /** Immutable point-in-time snapshot of aggregated pocket HUD counters and status. */
    public record HudSnapshot(
            long lastSeq,
            boolean gapResyncNeeded,
            int passed,
            int failed,
            int flaky,
            int healed,
            int quarantined,
            String topErrorFp,
            String statusColor) {}

    private long lastSeq = 0L;
    private boolean gapResyncNeeded = false;
    private int passed = 0;
    private int failed = 0;
    private int flaky = 0;
    private int healed = 0;
    private int quarantined = 0;
    private String topErrorFp = "";

    public synchronized boolean applyEvent(
            long seq,
            String eventType,
            String status,
            String errorFp) {
        if ("gap".equalsIgnoreCase(eventType)) {
            gapResyncNeeded = true;
            return true;
        }
        if (seq <= lastSeq) {
            return false;
        }
        if (lastSeq > 0L && lastSeq < Long.MAX_VALUE && seq > lastSeq + 1L) {
            gapResyncNeeded = true;
        }
        lastSeq = seq;
        String upStatus = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
        switch (upStatus) {
            case "PASSED" -> passed++;
            case "FAILED" -> failed++;
            case "FLAKY" -> flaky++;
            case "HEALED" -> healed++;
            case "QUARANTINED" -> quarantined++;
            default -> {
                // ignore non-counter status
            }
        }
        if (errorFp != null && "FAILED".equals(upStatus)) {
            String sanitized = sanitizeFingerprint(errorFp);
            if (!sanitized.isEmpty()) {
                topErrorFp = sanitized;
            }
        }
        return true;
    }

    /** Alias matching SDB-CT-E1 SSE ingestion contract. */
    public boolean applySseEvent(long seq, String eventType, String status, String errorFp) {
        return applyEvent(seq, eventType, status, errorFp);
    }

    public synchronized void clearGapFlag() {
        gapResyncNeeded = false;
    }

    public synchronized long lastSeq() {
        return lastSeq;
    }

    public synchronized boolean gapResyncNeeded() {
        return gapResyncNeeded;
    }

    public synchronized String statusColor() {
        if (failed > 0) {
            return COLOR_FAIL;
        }
        if (passed > 0 && flaky == 0) {
            return COLOR_PASS_BRIGHT;
        }
        return COLOR_PASS;
    }

    public synchronized HudSnapshot snapshot() {
        return new HudSnapshot(
                lastSeq,
                gapResyncNeeded,
                passed,
                failed,
                flaky,
                healed,
                quarantined,
                topErrorFp,
                statusColor());
    }

    /**
     * Renders a single-line SIGWINCH-free HUD frame strictly clamped to maxCols
     * without soft-wrap overflow, ANSI control sequences, or PTY reflow.
     */
    public synchronized String renderLine(int maxCols) {
        int budget = Math.max(MIN_RENDER_COLS, maxCols);
        String gapTag = gapResyncNeeded ? " [GAP]" : "";
        String fpTag = topErrorFp.isEmpty() ? "" : (" fp=" + topErrorFp);
        String line = "P:" + passed + " F:" + failed + " FL:" + flaky
                + " H:" + healed + " Q:" + quarantined + gapTag + fpTag;
        String clamped = line.length() <= budget ? line : (line.substring(0, budget - 3) + "...");
        byte[] utf8 = clamped.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES) {
            throw new IllegalStateException("Pocket HUD frame exceeded byte budget: " + utf8.length);
        }
        return clamped;
    }

    /** Alias matching SDB-CT-E1 pocket strip formatter contract. */
    public String formatPocketStrip(int maxCols) {
        return renderLine(maxCols);
    }

    private static String sanitizeFingerprint(String raw) {
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), MAX_ERROR_FP_CHARS));
        int len = raw.length();
        int i = 0;
        while (i < len && sb.length() < MAX_ERROR_FP_CHARS) {
            char c = raw.charAt(i);
            if (c == '\u001B') {
                i = skipEscSequence(raw, i, len);
                continue;
            }
            if (c == '\u009B') {
                i = skipCsiBody(raw, i + 1, len);
                continue;
            }
            if (c == '\u009D' || c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipControlStringBody(raw, i + 1, len, c == '\u009D');
                continue;
            }
            if ((c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || c == '_'
                    || c == '-'
                    || c == '.') {
                sb.append(c);
            }
            i++;
        }
        return sb.toString();
    }

    private static boolean isSequenceIntroducer(char ch) {
        return ch == '\u001B'
                || ch == '\u009B'
                || ch == '\u009D'
                || ch == '\u0090'
                || ch == '\u0098'
                || ch == '\u009E'
                || ch == '\u009F';
    }

    private static int skipEscSequence(String s, int escIndex, int len) {
        int i = escIndex + 1;
        if (i >= len) {
            return len;
        }
        char next = s.charAt(i);
        if (next == '[') {
            return skipCsiBody(s, i + 1, len);
        }
        if (next == ']' || next == 'P' || next == 'X' || next == '^' || next == '_') {
            return skipControlStringBody(s, i + 1, len, next == ']');
        }
        // ECMA-48 nF sequence: zero or more intermediate bytes 0x20..0x2F followed by one final byte 0x30..0x7E
        while (i < len && s.charAt(i) >= 0x20 && s.charAt(i) <= 0x2F) {
            i++;
        }
        if (i < len && isSequenceIntroducer(s.charAt(i))) {
            return i;
        }
        return i < len ? i + 1 : len;
    }

    private static int skipCsiBody(String s, int start, int len) {
        int i = start;
        while (i < len) {
            char ch = s.charAt(i);
            if (isSequenceIntroducer(ch)) {
                return i;
            }
            if (ch == '\u0018' || ch == '\u001A') {
                return i + 1;
            }
            if (ch >= 0x40 && ch <= 0x7E) {
                return i + 1;
            }
            i++;
        }
        return len;
    }

    private static int skipControlStringBody(String s, int start, int len, boolean allowBel) {
        int i = start;
        while (i < len) {
            char ch = s.charAt(i);
            if (allowBel && ch == '\u0007') {
                return i + 1;
            }
            if (ch == '\u009C') {
                return i + 1;
            }
            if (ch == '\u001B' && i + 1 < len && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return len;
    }
}
