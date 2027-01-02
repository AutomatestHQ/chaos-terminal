// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Formats a DEC 2026 synchronized dashboard-deploy and source-parity HUD frame
 * with code-point-safe column clamping, honesty mode for zero connected sources,
 * and linear-time control/BiDi/escape sanitization preserving U+200D ZWJ.
 */
public final class DashboardDeployAndSourceParityHudFormatter {

    public static final int MAX_FRAME_BYTES = 16_384;
    public static final int MAX_MTLS_TRANSPORT_BYTES = 49_152;
    public static final double MAX_PARITY_DELTA_E_OK = 0.02;
    public static final int MIN_COLUMNS = 2;
    public static final int MAX_COLUMNS = 240;

    public static final String DEC_2026_BEGIN = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";
    public static final String ALT_SCREEN_ENTER = "\u001B[?1049h";
    public static final String ALT_SCREEN_EXIT = "\u001B[?1049l";

    public static final String COLOR_BG_DARK = "#06080D";
    public static final String COLOR_CARD_DARK = "#10141C";
    public static final String COLOR_TEXT_DARK = "#F2F7FF";
    public static final String COLOR_ACCENT_CRIMSON = "#FF3B4D";
    public static final String COLOR_DATA_CYAN = "#61D4FF";

    private static final char[] BLOCKS = {
        '_', '.', '-', '=', '\u2581', '\u2583', '\u2585', '\u2588'
    };
    private static final int MAX_BARS = 16;

    public record SourceStatus(String name, boolean connected, int rowCount) {
        public SourceStatus {
            Objects.requireNonNull(name, "name");
            if (rowCount < 0) {
                throw new IllegalArgumentException("rowCount must be >= 0: " + rowCount);
            }
        }
    }

    public record HudState(
            String regionLabel,
            List<Double> barHeights,
            List<SourceStatus> sources,
            double brandDeltaEOk,
            boolean imageGateOk,
            boolean cacheGateOk,
            boolean rlsGateOk,
            boolean publishApproved,
            boolean altScreen) {
        public HudState {
            Objects.requireNonNull(regionLabel, "regionLabel");
            barHeights = List.copyOf(Objects.requireNonNull(barHeights, "barHeights"));
            sources = List.copyOf(Objects.requireNonNull(sources, "sources"));
        }
    }

    public record FormattedFrame(
            String payload,
            int byteLength,
            int maxColsAllowed,
            boolean clamped,
            boolean noDataHonestyMode,
            boolean parityOk) {
        public FormattedFrame {
            Objects.requireNonNull(payload, "payload");
            if (byteLength < 0) {
                throw new IllegalArgumentException("byteLength must be >= 0: " + byteLength);
            }
            if (maxColsAllowed < 1) {
                throw new IllegalArgumentException("maxColsAllowed must be >= 1: " + maxColsAllowed);
            }
        }
    }

    private DashboardDeployAndSourceParityHudFormatter() {
    }

    public static FormattedFrame format(HudState state, int cols) {
        Objects.requireNonNull(state, "state");
        if (cols < MIN_COLUMNS) {
            throw new IllegalArgumentException("cols must be >= " + MIN_COLUMNS + ": " + cols);
        }

        int effectiveCols = Math.min(MAX_COLUMNS, cols);
        int maxVisible = Math.max(1, effectiveCols - 1);
        boolean noData = state.sources().stream().noneMatch(SourceStatus::connected);
        double deltaE = state.brandDeltaEOk();
        double normalizedDeltaE = deltaE == 0.0 ? 0.0 : deltaE;
        boolean parityOk = Double.isFinite(normalizedDeltaE)
                && normalizedDeltaE >= 0.0
                && normalizedDeltaE <= MAX_PARITY_DELTA_E_OK;

        String[] rawLines = {
            "CALIBER v2.1 UDB HUD | " + sanitize(state.regionLabel()),
            "GEO " + renderHalfBlockStrip(state.barHeights(), noData),
            renderSourceLine(state.sources(), noData),
            parityOk
                    ? String.format(Locale.ROOT, "PARITY OK dE=%.3f", normalizedDeltaE)
                    : String.format(
                            Locale.ROOT,
                            "PARITY DRIFT dE=%.3f",
                            Double.isFinite(normalizedDeltaE) ? normalizedDeltaE : 9.999),
            String.format(
                    Locale.ROOT,
                    "[IMG:%s] [CACHE:%s] [RLS:%s] [PUB:%s]",
                    state.imageGateOk() ? "OK" : "FAIL",
                    state.cacheGateOk() ? "OK" : "FAIL",
                    state.rlsGateOk() ? "OK" : "FAIL",
                    state.publishApproved() ? "LIVE" : "HOLD")
        };

        boolean clamped = false;
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < rawLines.length; i++) {
            if (i > 0) {
                body.append('\n');
            }
            String clean = sanitize(rawLines[i]);
            String fitted = clampToCols(clean, maxVisible);
            if (fitted.length() < clean.length()) {
                clamped = true;
            }
            body.append(fitted);
        }

        String prefix = state.altScreen() ? ALT_SCREEN_ENTER + DEC_2026_BEGIN : DEC_2026_BEGIN;
        String suffix = state.altScreen() ? DEC_2026_END + ALT_SCREEN_EXIT : DEC_2026_END;
        int byteCap = Math.min(MAX_FRAME_BYTES, MAX_MTLS_TRANSPORT_BYTES);
        int envelopeBytes = prefix.getBytes(StandardCharsets.UTF_8).length
                + suffix.getBytes(StandardCharsets.UTF_8).length;
        String bodyStr = body.toString();
        if (envelopeBytes + bodyStr.getBytes(StandardCharsets.UTF_8).length > byteCap) {
            bodyStr = truncateToUtf8Bytes(bodyStr, Math.max(0, byteCap - envelopeBytes));
            clamped = true;
        }

        String payload = prefix + bodyStr + suffix;
        int byteLength = payload.getBytes(StandardCharsets.UTF_8).length;
        return new FormattedFrame(payload, byteLength, maxVisible, clamped, noData, parityOk);
    }

    public static String sanitize(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        return stripEscapesAndControls(input, false);
    }

    public static String clampToCols(String line, int maxCols) {
        if (line == null || line.isEmpty() || maxCols <= 0) {
            return "";
        }
        int cpCount = line.codePointCount(0, line.length());
        int endIndex = cpCount <= maxCols ? line.length() : line.offsetByCodePoints(0, maxCols);
        while (endIndex > 0) {
            char prev = line.charAt(endIndex - 1);
            if (prev == '\u200D' || Character.isHighSurrogate(prev)) {
                endIndex--;
            } else {
                break;
            }
        }
        return endIndex == line.length() ? line : line.substring(0, endIndex);
    }

    public static int maxVisibleLineWidth(String framedPayload) {
        if (framedPayload == null || framedPayload.isEmpty()) {
            return 0;
        }
        String stripped = stripEscapesAndControls(framedPayload, true);
        int max = 0;
        for (String line : stripped.split("\n", -1)) {
            int width = line.codePointCount(0, line.length());
            if (width > max) {
                max = width;
            }
        }
        return max;
    }

    private static String renderHalfBlockStrip(List<Double> barHeights, boolean noData) {
        if (noData || barHeights.isEmpty()) {
            return "________ 0.0% NO DATA";
        }
        int count = Math.min(MAX_BARS, barHeights.size());
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            double v = barHeights.get(i);
            if (!Double.isFinite(v) || v <= 0.0) {
                sb.append(BLOCKS[0]);
            } else {
                double clamped = Math.min(1.0, v);
                int idx = (int) Math.round(clamped * (BLOCKS.length - 1));
                sb.append(BLOCKS[Math.min(BLOCKS.length - 1, idx)]);
            }
        }
        return sb.toString();
    }

    private static String renderSourceLine(List<SourceStatus> sources, boolean noData) {
        if (noData) {
            return "SRC bookings:0 calendar:0 rates:0 metrics:0 | 0.0% NO DATA";
        }
        StringBuilder sb = new StringBuilder("SRC");
        for (SourceStatus src : sources) {
            sb.append(' ')
                    .append(sanitize(src.name()).toLowerCase(Locale.ROOT))
                    .append(':')
                    .append(src.connected() ? src.rowCount() : 0);
        }
        return sb.toString();
    }

    private static String truncateToUtf8Bytes(String input, int maxBytes) {
        if (maxBytes <= 0 || input.isEmpty()) {
            return "";
        }
        int used = 0;
        int endIndex = 0;
        while (endIndex < input.length()) {
            int cp = input.codePointAt(endIndex);
            int charCount = Character.charCount(cp);
            int cpBytes = utf8Length(cp);
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIndex += charCount;
        }
        while (endIndex > 0) {
            char prev = input.charAt(endIndex - 1);
            if (prev == '\u200D' || Character.isHighSurrogate(prev)) {
                endIndex--;
            } else {
                break;
            }
        }
        return input.substring(0, endIndex);
    }

    private static int utf8Length(int codePoint) {
        if (codePoint <= 0x7F) {
            return 1;
        }
        if (codePoint <= 0x7FF) {
            return 2;
        }
        if (codePoint <= 0xFFFF) {
            return 3;
        }
        return 4;
    }

    private static String stripEscapesAndControls(String input, boolean preserveNewlines) {
        int len = input.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= len) {
                    break;
                }
                char next = input.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(input, i + 2);
                } else if (next == ']') {
                    i = skipStringSequence(input, i + 2, true);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringSequence(input, i + 2, false);
                } else {
                    i = skipEscFinal(input, i + 1);
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(input, i + 1);
                continue;
            }
            if (c == '\u009D') {
                i = skipStringSequence(input, i + 1, true);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequence(input, i + 1, false);
                continue;
            }
            if (preserveNewlines && c == '\n') {
                out.append('\n');
                i++;
                continue;
            }
            if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) {
                i++;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(input.charAt(i + 1))) {
                    int cp = Character.toCodePoint(c, input.charAt(i + 1));
                    if (cp < 0xE0000 || cp > 0xE007F) {
                        out.append(c).append(input.charAt(i + 1));
                    }
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                i++;
                continue;
            }
            if (isForbiddenFormatOrSeparator(c)) {
                i++;
                continue;
            }
            // U+200D (ZWJ) is intentionally preserved here.
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static int skipCsi(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c >= 0x40 && c <= 0x7E) {
                return i + 1;
            }
            if (c < 0x20 || c > 0x3F) {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int skipStringSequence(String s, int i, boolean allowBel) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (allowBel && c == '\u0007') {
                return i + 1;
            }
            if (c == '\u009C') {
                return i + 1;
            }
            if (c == '\u001B' && i + 1 < len && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return len;
    }

    private static int skipEscFinal(String s, int i) {
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c >= 0x20 && c <= 0x2F) {
                i++;
                continue;
            }
            if (c >= 0x30 && c <= 0x7E) {
                return i + 1;
            }
            return i;
        }
        return len;
    }

    private static boolean isForbiddenFormatOrSeparator(char c) {
        return (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u061C'
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF';
    }
}
