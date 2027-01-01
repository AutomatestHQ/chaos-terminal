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
        if (lastSeq > 0L && seq > lastSeq + 1L) {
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
                // Skip ESC CSI / OSC / 2-byte sequences cleanly
                i++;
                if (i < len && raw.charAt(i) == '[') {
                    i++;
                    while (i < len && (raw.charAt(i) < 0x40 || raw.charAt(i) > 0x7E)) {
                        i++;
                    }
                    if (i < len) {
                        i++;
                    }
                } else if (i < len && raw.charAt(i) == ']') {
                    i++;
                    while (i < len && raw.charAt(i) != '\u0007') {
                        if (raw.charAt(i) == '\u001B' && i + 1 < len && raw.charAt(i + 1) == '\\') {
                            i += 2;
                            break;
                        }
                        i++;
                    }
                    if (i < len && raw.charAt(i) == '\u0007') {
                        i++;
                    }
                } else if (i < len) {
                    i++;
                }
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
}
