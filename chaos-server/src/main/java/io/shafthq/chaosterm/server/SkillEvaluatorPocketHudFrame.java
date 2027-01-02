// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Pure JDK 17 alt-screen-safe (?1049h/?1049l) pocket HUD frame formatter for
 * skill evaluator tier-1 telemetry, host load status, overlap Jaccard, and lift CI.
 */
public final class SkillEvaluatorPocketHudFrame {

    public static final String BG_HEX = "#0F172A";
    public static final String EMERALD_HEX = "#3C8527";
    public static final String NEON_HEX = "#4ADE32";
    public static final String ALERT_HEX = "#C4162A";
    public static final String ALT_SCREEN_ON = "\u001B[?1049h";
    public static final String ALT_SCREEN_OFF = "\u001B[?1049l";
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_COLUMNS = 16;
    public static final int MAX_COLUMNS = 240;
    public static final int TOTAL_HOSTS = 15;

    private SkillEvaluatorPocketHudFrame() {
    }

    public static String resolveStatusColorHex(int degradedHosts, int droppedHosts) {
        if (degradedHosts < 0 || droppedHosts < 0) {
            throw new IllegalArgumentException("degradedHosts and droppedHosts must be >= 0");
        }
        return droppedHosts > 0 ? ALERT_HEX : degradedHosts > 0 ? EMERALD_HEX : NEON_HEX;
    }

    public static String renderStrip(
            double tier1Score,
            String grade,
            int loadedHosts,
            int degradedHosts,
            int droppedHosts,
            double overlapJaccard,
            double liftCiLow,
            double liftCiHigh,
            int maxCols) {
        if (!Double.isFinite(tier1Score) || tier1Score < 0.0 || tier1Score > 100.0) {
            throw new IllegalArgumentException("tier1Score must be finite and in [0.0, 100.0]");
        }
        if (grade == null) {
            throw new IllegalArgumentException("grade must not be null");
        }
        String cleanGrade = sanitize(grade).trim();
        if (cleanGrade.isEmpty()) {
            throw new IllegalArgumentException("grade must not be blank");
        }
        if (loadedHosts < 0 || degradedHosts < 0 || droppedHosts < 0
                || loadedHosts > TOTAL_HOSTS || degradedHosts > TOTAL_HOSTS || droppedHosts > TOTAL_HOSTS
                || ((long) loadedHosts + degradedHosts + droppedHosts) > TOTAL_HOSTS) {
            throw new IllegalArgumentException("host counts must be in [0, " + TOTAL_HOSTS + "] and sum <= " + TOTAL_HOSTS);
        }
        if (!Double.isFinite(overlapJaccard) || overlapJaccard < 0.0 || overlapJaccard > 1.0) {
            throw new IllegalArgumentException("overlapJaccard must be finite and in [0.0, 1.0]");
        }
        if (!Double.isFinite(liftCiLow) || !Double.isFinite(liftCiHigh) || liftCiLow > liftCiHigh) {
            throw new IllegalArgumentException("liftCi bounds must be finite with liftCiLow <= liftCiHigh");
        }

        double normScore = tier1Score == 0.0 ? 0.0 : tier1Score;
        double normLow = liftCiLow == 0.0 ? 0.0 : liftCiLow;
        double normHigh = liftCiHigh == 0.0 ? 0.0 : liftCiHigh;

        String hostTag = droppedHosts > 0
                ? "!DROPPED:" + droppedHosts
                : degradedHosts > 0
                        ? "!DEGRADED:" + degradedHosts
                        : loadedHosts + "/15 LOAD";
        String colorHex = (loadedHosts == 0 && degradedHosts == 0 && droppedHosts == 0)
                ? ALERT_HEX
                : resolveStatusColorHex(degradedHosts, droppedHosts);
        String ovTag = overlapJaccard >= 0.25 ? "!OVLP" : "OVLP:OK";
        String raw = String.format(
                Locale.ROOT,
                "SKE %.1f(%s) | %s | %s | CI[%.2f,%.2f] | %s",
                normScore,
                cleanGrade,
                hostTag,
                ovTag,
                normLow,
                normHigh,
                colorHex);

        int safeCols = Math.max(MIN_COLUMNS, Math.min(MAX_COLUMNS, maxCols));
        String clampedCols = raw.length() > safeCols
                ? trimTrailingBoundary(raw.substring(0, safeCols))
                : trimTrailingBoundary(raw);
        int byteCap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        String bounded = clampUtf8Bytes(clampedCols, byteCap);
        if (bounded.getBytes(StandardCharsets.UTF_8).length > byteCap) {
            throw new IllegalStateException("HUD byte budget exceeded");
        }
        return bounded;
    }

    public static String wrapAltScreen(String body) {
        Objects.requireNonNull(body, "body");
        String clean = sanitize(body);
        String wrapped = ALT_SCREEN_ON + clean + ALT_SCREEN_OFF;
        int byteLen = wrapped.getBytes(StandardCharsets.UTF_8).length;
        int byteCap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        if (byteLen > byteCap) {
            throw new IllegalStateException("Wrapped HUD frame exceeded byte cap: " + byteLen);
        }
        return wrapped;
    }

    private static String sanitize(String input) {
        return TerminalHudTextSanitizer.sanitize(input);
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingBoundary(text);
        }
        int used = 0;
        int endIdx = 0;
        int len = text.length();
        while (endIdx < len) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingBoundary(text.substring(0, endIdx));
    }

    private static String trimTrailingBoundary(String text) {
        int end = text.length();
        while (end > 0) {
            char tail = text.charAt(end - 1);
            if (Character.isHighSurrogate(tail) || tail == '\u200D') {
                end--;
            } else {
                break;
            }
        }
        return end == text.length() ? text : text.substring(0, end);
    }

}
