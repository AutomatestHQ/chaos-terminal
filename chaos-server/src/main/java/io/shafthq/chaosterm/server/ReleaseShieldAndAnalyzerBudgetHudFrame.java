package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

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

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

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
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String withoutAnsi = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(withoutAnsi.length());
        for (int i = 0; i < withoutAnsi.length(); i++) {
            char c = withoutAnsi.charAt(i);
            if (isUnsafeControlOrBidi(c)) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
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

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
