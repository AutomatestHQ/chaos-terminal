// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure JDK 17 DEC-2026 synchronized HUD frame renderer for 60 Hz articulatory telemetry.
 * Rejects null snapshots, non-finite measurements, and negative lead/VRAM metrics.
 */
public final class ArticulatoryTelemetryAndFormantHudFrame {

    public static final int FROZEN_VERSION_CODE = 31;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String DEC2026_BEGIN = "\u001B[?2026h";
    public static final String DEC2026_END = "\u001B[?2026l";

    public record TelemetrySnapshot(
            double la,
            double lp,
            double ja,
            int preOnsetLeadMs,
            double jndCost,
            double nasalLeak,
            int workstationVramMib) {
    }

    private ArticulatoryTelemetryAndFormantHudFrame() {
    }

    public static String renderHudFrame(TelemetrySnapshot s, int cols) {
        if (s == null) {
            throw new IllegalArgumentException("snapshot must not be null");
        }
        if (!Double.isFinite(s.la())
                || !Double.isFinite(s.lp())
                || !Double.isFinite(s.ja())
                || !Double.isFinite(s.jndCost())
                || !Double.isFinite(s.nasalLeak())) {
            throw new IllegalArgumentException("articulatory telemetry values must be finite");
        }
        if (s.preOnsetLeadMs() < 0 || s.workstationVramMib() < 0) {
            throw new IllegalArgumentException("lead time and VRAM must be non-negative");
        }

        int clampedCols = Math.max(40, Math.min(240, cols));
        String body = String.format(
                Locale.ROOT,
                "CVS60 LA=%.2f LP=%.2f JA=%.2f LEAD=%dms JND=%.2f NAS=%.2f VRAM=%dMiB [#0F172A|#3C8527|#4ADE32|#C4162A]",
                s.la(),
                s.lp(),
                s.ja(),
                s.preOnsetLeadMs(),
                s.jndCost(),
                s.nasalLeak(),
                s.workstationVramMib());
        body = clampColumns(body, clampedCols);

        int overhead = DEC2026_BEGIN.getBytes(StandardCharsets.UTF_8).length
                + DEC2026_END.getBytes(StandardCharsets.UTF_8).length;
        int maxBodyBytes = Math.max(0, Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES) - overhead);
        body = clampUtf8Bytes(body, maxBodyBytes);

        String frame = DEC2026_BEGIN + body + DEC2026_END;
        byte[] bytes = frame.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_HUD_BYTES || bytes.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeds byte budget: " + bytes.length);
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
