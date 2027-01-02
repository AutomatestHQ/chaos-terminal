package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Bounded DEC-2026 synchronized HUD frame for Egyptian voice refinement jobs.
 */
public final class EgyptianVoiceRefinementAndResumeHudFrame {

    public static final int FROZEN_VERSION_CODE = 31;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final String DEC_SYNC_START = "\u001B[?2026h";
    public static final String DEC_SYNC_END = "\u001B[?2026l";

    private static final String DEFAULT_DIALECT = "arz";
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private EgyptianVoiceRefinementAndResumeHudFrame() {
    }

    /**
     * Renders a DEC-2026 synchronized voice-refinement HUD frame.
     *
     * @param dialectCode dialect tag (sanitized; blank or {@code null} falls back to {@code "arz"})
     * @param donePieces completed pieces ({@code 0 <= donePieces <= totalPieces})
     * @param totalPieces total pieces ({@code >= 0})
     * @param peakVramMib peak VRAM usage in MiB ({@code >= 0})
     * @return synchronized HUD frame within {@value #MAX_HUD_BYTES} UTF-8 bytes
     */
    public static String render(String dialectCode, int donePieces, int totalPieces, int peakVramMib) {
        if (totalPieces < 0 || donePieces < 0 || donePieces > totalPieces) {
            throw new IllegalArgumentException("Invalid piece progress");
        }
        if (peakVramMib < 0) {
            throw new IllegalArgumentException("peakVramMib must be non-negative");
        }
        String sanitized = sanitize(dialectCode);
        String safeDialect = sanitized.isEmpty() ? DEFAULT_DIALECT : sanitized;
        String body = "VSR[" + safeDialect + "] " + donePieces + "/" + totalPieces
                + " vram=" + peakVramMib + "MiB vc=" + FROZEN_VERSION_CODE;
        String frame = DEC_SYNC_START + body + DEC_SYNC_END;
        int len = frame.getBytes(StandardCharsets.UTF_8).length;
        if (len > MAX_HUD_BYTES || len > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeded byte limit: " + len);
        }
        return frame;
    }

    /**
     * Validates that {@code frame} is DEC-2026 delimited, within byte budgets, and contains no
     * raw ESC, C0/C1/DEL control characters, or BiDi override characters inside its body.
     *
     * @param frame candidate HUD frame string
     * @return {@code true} if valid and safe to emit
     */
    public static boolean isValidFrame(String frame) {
        if (frame == null) {
            return false;
        }
        if (frame.length() < DEC_SYNC_START.length() + DEC_SYNC_END.length()) {
            return false;
        }
        if (!frame.startsWith(DEC_SYNC_START) || !frame.endsWith(DEC_SYNC_END)) {
            return false;
        }
        int len = frame.getBytes(StandardCharsets.UTF_8).length;
        if (len > MAX_HUD_BYTES || len > MAX_MTLS_FRAME_BYTES) {
            return false;
        }
        String body = frame.substring(DEC_SYNC_START.length(), frame.length() - DEC_SYNC_END.length());
        for (int i = 0; i < body.length(); i++) {
            if (isUnsafeControlOrBidi(body.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static String sanitize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (isUnsafeControlOrBidi(c) || c == '[' || c == ']') {
                continue;
            }
            sb.append(c);
        }
        return sb.toString().trim();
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
