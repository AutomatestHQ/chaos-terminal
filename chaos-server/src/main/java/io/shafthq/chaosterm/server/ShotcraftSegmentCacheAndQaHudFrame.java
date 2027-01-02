// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * ADR-VSC-CT-005: SIGWINCH-free, DEC-2026 synchronized-output mobile terminal
 * HUD formatter for Shotcraft segment cache, beat-drift, and Stage-7 blind QA.
 * Uses Caliber v2.1 4-state tokens with zero legacy Sapphire accent.
 */
public final class ShotcraftSegmentCacheAndQaHudFrame {

    public static final String DEC_SYNC_BEGIN = "\u001B[?2026h";
    public static final String DEC_SYNC_END = "\u001B[?2026l";
    public static final int MAX_FRAME_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String LEGACY_SAPPHIRE = "#" + "005" + "596";

    public enum StateToken {
        OK("#22C55E"),
        RUN("#38BDF8"),
        WARN("#FACC15"),
        FAIL("#C4162A");

        public final String hex;

        StateToken(String hex) {
            this.hex = hex;
        }
    }

    private ShotcraftSegmentCacheAndQaHudFrame() {
    }

    public static String formatHudLine(
            int cols,
            int cachedCount,
            int totalCount,
            int dirtyNeighbors,
            boolean concurrencyOneLocked,
            int beatErrorFrames,
            int qaRound,
            int p0p1Fixes) {
        int safeWidth = (cols <= 1) ? 1 : (cols - 1);
        int safeTotal = Math.max(1, totalCount);
        int pct = (int) Math.min(Integer.MAX_VALUE, Math.round((Math.max(0L, (long) cachedCount) * 100.0) / safeTotal));

        StateToken state = StateToken.OK;
        if (cachedCount < 0
                || totalCount < 0
                || cachedCount > totalCount
                || dirtyNeighbors < 0
                || beatErrorFrames < 0
                || beatErrorFrames > 3
                || qaRound < 0
                || qaRound > 1
                || p0p1Fixes < 0
                || p0p1Fixes > 3) {
            state = StateToken.FAIL;
        } else if (!concurrencyOneLocked) {
            state = StateToken.WARN;
        } else if (dirtyNeighbors > 0) {
            state = StateToken.RUN;
        }

        String raw = String.format(
                Locale.ROOT,
                "[%s %s] CACHE %d/%d (%d%%) DIRTY\u00B11:%d C1:%s BEAT:%df QA:%d/1 P0P1:%d/3",
                state.name(),
                state.hex,
                cachedCount,
                totalCount,
                pct,
                dirtyNeighbors,
                concurrencyOneLocked ? "LOCK" : "OPEN",
                beatErrorFrames,
                qaRound,
                p0p1Fixes);

        String clipped = clampColumns(raw, safeWidth);
        int overhead = DEC_SYNC_BEGIN.getBytes(StandardCharsets.UTF_8).length
                + DEC_SYNC_END.getBytes(StandardCharsets.UTF_8).length;
        int maxBodyBytes = Math.max(0, Math.min(MAX_FRAME_BYTES, MAX_MTLS_FRAME_BYTES) - overhead);
        clipped = clampUtf8Bytes(clipped, maxBodyBytes);
        if (clipped.toUpperCase(Locale.ROOT).contains(LEGACY_SAPPHIRE)) {
            throw new IllegalStateException("legacy sapphire token forbidden");
        }
        String frame = DEC_SYNC_BEGIN + clipped + DEC_SYNC_END;
        byte[] bytes = frame.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_FRAME_BYTES || bytes.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeds 16,384 bytes: " + bytes.length);
        }
        return frame;
    }

    private static String clampColumns(String text, int maxCols) {
        if (text.length() <= maxCols) {
            return trimTrailingZwj(text);
        }
        int cut = maxCols;
        if (cut > 0 && Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        return trimTrailingZwj(text.substring(0, cut));
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwj(text);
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
        return trimTrailingZwj(text.substring(0, endIdx));
    }

    private static String trimTrailingZwj(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '\u200D') {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }
}
