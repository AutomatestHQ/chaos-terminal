package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;

/**
 * Caliber v2.1 release-shield and analyzer-budget HUD strip formatter with ANSI/OSC/BiDi
 * sanitization and bounded mTLS frame verification.
 */
public final class ReleaseShieldAndAnalyzerBudgetHudFrame {

    public static final String BG = "#0F172A";
    public static final String OK = "#3C8527";
    public static final String ACT = "#4ADE32";
    public static final String FAIL = "#C4162A";
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;

    private ReleaseShieldAndAnalyzerBudgetHudFrame() {
    }

    /**
     * Strips ANSI CSI/OSC escape sequences (7-bit and 8-bit), C0/C1/DEL control characters,
     * and BiDi override controls from {@code raw}. Returns {@code ""} when {@code raw} is
     * {@code null}.
     *
     * @param raw untrusted input string
     * @return sanitized string
     */
    public static String strip(String raw) {
        return TerminalHudTextSanitizer.sanitize(raw);
    }

    /**
     * Renders the release-shield HUD strip clamped to {@code maxWidth} when positive.
     * Unknown or {@code null} {@code pinState} values fail closed to {@code "FAIL"}.
     *
     * @param expiredCount expired pin/item count (clamped to {@code >= 0})
     * @param budgetPct analyzer budget percentage (clamped to {@code [0, 100]})
     * @param pinState pin status ({@code "OK"}, {@code "SELF"}, or {@code "FAIL"})
     * @param quarantined {@code true} if directory is quarantined
     * @param maxWidth positive column clamp limit, or {@code <= 0} for unclamped
     * @return formatted HUD strip bounded by {@value #MAX_HUD_BYTES} UTF-8 bytes
     */
    public static String render(
            int expiredCount,
            int budgetPct,
            String pinState,
            boolean quarantined,
            int maxWidth) {
        String safePin = ("OK".equals(pinState) || "SELF".equals(pinState) || "FAIL".equals(pinState))
                ? pinState
                : "FAIL";
        String frame = "[SHIELD exp=" + Math.max(0, expiredCount)
                + " bud=" + Math.max(0, Math.min(100, budgetPct))
                + "% pin=" + safePin
                + " dir=" + (quarantined ? "QUAR" : "CLEAN")
                + "]";
        if (maxWidth > 0 && frame.length() > maxWidth) {
            frame = frame.substring(0, maxWidth);
        }
        if (frame.getBytes(StandardCharsets.UTF_8).length > MAX_HUD_BYTES) {
            throw new IllegalStateException("HUD frame exceeded 16,384 B cap");
        }
        return frame;
    }

    /**
     * Checks whether a raw mTLS frame payload is non-null and within
     * {@value #MAX_MTLS_FRAME_BYTES} bytes.
     *
     * @param frame raw mTLS payload bytes
     * @return {@code true} when non-null and {@code frame.length <= MAX_MTLS_FRAME_BYTES}
     */
    public static boolean mtlsOk(byte[] frame) {
        return frame != null && frame.length <= MAX_MTLS_FRAME_BYTES;
    }

}
