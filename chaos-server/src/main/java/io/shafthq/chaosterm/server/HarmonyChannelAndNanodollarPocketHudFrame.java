package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * SIGWINCH-free DEC-2026 synchronized mobile terminal HUD formatter displaying
 * active Harmony channel, nanodollar cache-hit cost per pass, flip count, tool
 * frame completeness, and local SLM cache/retirement alerts.
 *
 * <p>ADR-CFC-CT-005 (AutomatestHQ/chaos-terminal): pure JDK 17, zero external jars.
 */
public final class HarmonyChannelAndNanodollarPocketHudFrame {

    public static final String DEC_2026_BEGIN = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";
    public static final int MAX_FRAME_BYTES = 16_384;

    public static final String COLOR_OK = "#22C55E";
    public static final String COLOR_RUN = "#38BDF8";
    public static final String COLOR_WARN = "#FACC15";
    public static final String COLOR_FAIL = "#C4162A";

    private static final String FORBIDDEN_LEGACY_SAPPHIRE = "#" + "005" + "596";
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private HarmonyChannelAndNanodollarPocketHudFrame() {
    }

    /** Harmony output channel identifier. */
    public enum HarmonyChannel {
        ANALYSIS,
        COMMENTARY,
        FINAL
    }

    /** Snapshot state rendered into the 2-line pocket HUD frame. */
    public record HudState(
            HarmonyChannel channel,
            long costPerPassNanodollars,
            double cacheHitRatio,
            int flipCount,
            boolean callFrameComplete,
            boolean slmCached,
            String slmRetirementAlert,
            String statusColorHex
    ) {
    }

    /**
     * Formats a DEC-2026 synchronized 2-line pocket HUD frame bounded by {@code cols - 1}
     * per line and {@value #MAX_FRAME_BYTES} UTF-8 bytes overall.
     *
     * @param state HUD state snapshot (state and channel must not be {@code null})
     * @param cols available terminal columns
     * @return synchronized DEC-2026 frame string
     */
    public static String formatFrame(HudState state, int cols) {
        if (state == null) {
            throw new IllegalArgumentException("HudState must not be null");
        }
        if (state.channel() == null) {
            throw new IllegalArgumentException("HarmonyChannel must not be null");
        }
        String color = state.statusColorHex() == null
                ? COLOR_RUN
                : state.statusColorHex().trim().toUpperCase(Locale.ROOT);
        if (FORBIDDEN_LEGACY_SAPPHIRE.equalsIgnoreCase(color)) {
            throw new IllegalArgumentException("Forbidden legacy Sapphire token rejected");
        }
        if (!COLOR_OK.equals(color) && !COLOR_RUN.equals(color)
                && !COLOR_WARN.equals(color) && !COLOR_FAIL.equals(color)) {
            throw new IllegalArgumentException("Unsupported Caliber v2.1 status color: " + color);
        }

        int width = (cols <= 1) ? 1 : (cols - 1);
        double centsPerPass = Math.max(0L, state.costPerPassNanodollars()) / 10_000_000.0;
        double cachePct = Double.isFinite(state.cacheHitRatio())
                ? Math.max(0.0, Math.min(100.0, state.cacheHitRatio() * 100.0))
                : 0.0;
        String frameFlag = state.callFrameComplete() ? "CALL:OK" : "CALL:INC";
        String slmFlag = state.slmCached() ? "SLM:CACHED" : "SLM:MISS";
        String sanitizedAlert = sanitizeAlert(state.slmRetirementAlert());
        String alert = sanitizedAlert.isEmpty() ? "RET:OK" : "RET:" + sanitizedAlert;

        String line1 = clamp(String.format(
                Locale.ROOT,
                "[%s] CH:%s c/pass:%.4f hit:%.0f%%",
                color,
                state.channel().name(),
                centsPerPass,
                cachePct
        ), width);
        String line2 = clamp(String.format(
                Locale.ROOT,
                "flips:%d %s %s %s",
                Math.max(0, state.flipCount()),
                frameFlag,
                slmFlag,
                alert
        ), width);

        int overheadBytes = DEC_2026_BEGIN.getBytes(StandardCharsets.UTF_8).length
                + DEC_2026_END.getBytes(StandardCharsets.UTF_8).length
                + 2; // two '\n' separators
        int maxLine1Bytes = Math.max(0, MAX_FRAME_BYTES - overheadBytes);
        line1 = clampUtf8Bytes(line1, maxLine1Bytes);
        int maxLine2Bytes = Math.max(0, maxLine1Bytes - line1.getBytes(StandardCharsets.UTF_8).length);
        line2 = clampUtf8Bytes(line2, maxLine2Bytes);

        String body = line1 + "\n" + line2 + "\n";
        String framed = DEC_2026_BEGIN + body + DEC_2026_END;
        byte[] bytes = framed.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeded 16,384 B cap: " + bytes.length);
        }
        return framed;
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return text;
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
        return text.substring(0, endIdx);
    }

    /**
     * Clamps {@code text} to at most {@code max(1, maxCols)} UTF-16 code units without
     * splitting a surrogate pair. Returns {@code ""} for {@code null}.
     *
     * @param text input text
     * @param maxCols maximum column width
     * @return safely clamped text
     */
    public static String clamp(String text, int maxCols) {
        if (text == null) {
            return "";
        }
        int limit = Math.max(1, maxCols);
        if (text.length() <= limit) {
            return text;
        }
        int cut = limit;
        if (Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        return text.substring(0, cut);
    }

    private static String sanitizeAlert(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c < 0x20
                    || (c >= 0x7F && c <= 0x9F)
                    || (c >= '\u202A' && c <= '\u202E')
                    || (c >= '\u2066' && c <= '\u2069')
                    || c == '\u2028'
                    || c == '\u2029'
                    || c == '\u061C') {
                continue;
            }
            sb.append(c);
        }
        return sb.toString().trim();
    }
}
