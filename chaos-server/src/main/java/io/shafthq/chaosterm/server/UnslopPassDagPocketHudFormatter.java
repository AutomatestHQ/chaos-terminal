// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * SIGWINCH-free 4-color Quantum Mandate mobile terminal HUD formatter for P0..P9 and US01..US10.
 * Pure JDK 17, zero external dependencies.
 */
public final class UnslopPassDagPocketHudFormatter {
    public static final String ANSI_RESET = "\u001B[0m";
    public static final String ANSI_DIM = "\u001B[2;37m";
    public static final String ANSI_ACTIVE_BRIGHT = "\u001B[1;97m";
    public static final String ANSI_OK_EMERALD = "\u001B[38;2;16;185;129m";
    public static final String ANSI_WARN_AMBER = "\u001B[38;2;245;158;11m";
    public static final String ANSI_FAIL_CRIMSON = "\u001B[38;2;239;68;68m";
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;

    private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;
    private static final String LEGACY_BLUE_HEX = String.format(Locale.ROOT, "%06X", LEGACY_BLUE_RGB);
    private static final Pattern STRICT_HEX = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    public static final List<String> PASS_DAG = List.of(
            "P0_SUBTRACT",
            "P1_COPY_TRUTH",
            "P2_SILHOUETTE_LAYOUT",
            "P3_TYPE_SCALE",
            "P4_MACRO_MICRO_SPACING",
            "P5_OKLCH_COLOR_GRADIENT",
            "P6_ICON_CHIP_HYGIENE",
            "P7_TACTILE_GRAIN_SPECULAR",
            "P8_FOCAL_ANCHOR_MOMENT",
            "P9_MOTION_STAGGER");

    public record DiagnosticSummary(
            String tipCode,
            String summary,
            String accentHex) {
    }

    public record HudFrameInput(
            int activePassIndex,
            double worstStopWcag,
            double worstStopApcaLc,
            double midChromaRatio,
            List<DiagnosticSummary> diagnostics) {
    }

    private UnslopPassDagPocketHudFormatter() {
    }

    public static String formatFrame(HudFrameInput input) {
        if (input == null) {
            throw new IllegalArgumentException("input must not be null");
        }
        if (input.activePassIndex() < 0 || input.activePassIndex() >= PASS_DAG.size()) {
            throw new IllegalArgumentException("activePassIndex out of range: " + input.activePassIndex());
        }
        if (!Double.isFinite(input.worstStopWcag())
                || input.worstStopWcag() < 1.0
                || input.worstStopWcag() > 21.0) {
            throw new IllegalArgumentException("worstStopWcag must be finite in [1.0, 21.0]: " + input.worstStopWcag());
        }
        if (!Double.isFinite(input.worstStopApcaLc()) || Math.abs(input.worstStopApcaLc()) > 110.0) {
            throw new IllegalArgumentException(
                    "worstStopApcaLc must be finite with |Lc| <= 110.0: " + input.worstStopApcaLc());
        }
        if (!Double.isFinite(input.midChromaRatio())
                || input.midChromaRatio() < 0.0
                || input.midChromaRatio() > 1.0) {
            throw new IllegalArgumentException("midChromaRatio must be finite in [0.0, 1.0]: " + input.midChromaRatio());
        }

        StringBuilder sb = new StringBuilder(1024);
        String statusColor = (input.worstStopWcag() >= 4.5
                && Math.abs(input.worstStopApcaLc()) >= 60.0
                && input.midChromaRatio() >= 0.72) ? ANSI_OK_EMERALD : ANSI_FAIL_CRIMSON;
        sb.append(ANSI_ACTIVE_BRIGHT).append("[UNSLOP DAG]").append(ANSI_RESET)
                .append(' ')
                .append(statusColor)
                .append(String.format(
                        Locale.ROOT,
                        "WCAG %.2f | APCA %.1f | MID %.2f",
                        input.worstStopWcag(),
                        Math.abs(input.worstStopApcaLc()),
                        input.midChromaRatio()))
                .append(ANSI_RESET)
                .append('\n');

        for (int i = 0; i < PASS_DAG.size(); i++) {
            String name = PASS_DAG.get(i);
            if (i == input.activePassIndex()) {
                sb.append(ANSI_ACTIVE_BRIGHT).append("> ").append(name).append(" [ACTIVE]").append(ANSI_RESET);
            } else if (i < input.activePassIndex()) {
                sb.append(ANSI_OK_EMERALD).append("* ").append(name).append(" [DONE]").append(ANSI_RESET);
            } else {
                sb.append(ANSI_DIM).append(". ").append(name).append(" [QUEUED]").append(ANSI_RESET);
            }
            sb.append('\n');
        }

        if (input.diagnostics() != null) {
            for (DiagnosticSummary d : input.diagnostics()) {
                if (d == null) {
                    throw new IllegalArgumentException("diagnostic summary must not be null");
                }
                if (d.accentHex() != null) {
                    rejectDecorativeEmoji(d.accentHex(), "accentHex");
                    rejectLegacyBlue(d.accentHex(), "accentHex");
                    if (!STRICT_HEX.matcher(d.accentHex()).matches()) {
                        throw new IllegalArgumentException("accentHex must be strict #RRGGBB");
                    }
                    if (Integer.parseInt(d.accentHex().substring(1), 16) == LEGACY_BLUE_RGB) {
                        throw new IllegalArgumentException("forbidden legacy color in accentHex");
                    }
                }
                rejectDecorativeEmoji(d.tipCode(), "tipCode");
                rejectDecorativeEmoji(d.summary(), "summary");
                String rawTip = d.tipCode() == null ? "" : d.tipCode();
                String rawSummary = d.summary() == null ? "" : d.summary();
                String tip = sanitizeUnbrokenSoftWrap(rawTip);
                String summary = sanitizeUnbrokenSoftWrap(rawSummary);
                rejectLegacyBlue(rawTip, "tipCode");
                rejectLegacyBlue(tip, "tipCode");
                rejectLegacyBlue(rawSummary, "summary");
                rejectLegacyBlue(summary, "summary");
                String line = sanitizeUnbrokenSoftWrap(tip + ": " + summary);
                String rowColor = tip.startsWith("US") ? ANSI_WARN_AMBER : ANSI_DIM;
                sb.append(rowColor).append(line).append(ANSI_RESET).append('\n');
            }
        }

        String frame = sb.toString();
        int bytes = frame.getBytes(StandardCharsets.UTF_8).length;
        if (bytes > MAX_HUD_BYTES || bytes > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalArgumentException("HUD frame exceeded byte budget: " + bytes);
        }
        return frame;
    }

    private static void rejectLegacyBlue(String value, String field) {
        if (value == null) {
            return;
        }
        if (value.toUpperCase(Locale.ROOT).contains(LEGACY_BLUE_HEX)) {
            throw new IllegalArgumentException("forbidden legacy color in " + field);
        }
    }

    private static void rejectDecorativeEmoji(String value, String field) {
        if (value == null) {
            return;
        }
        for (int i = 0; i < value.length(); ) {
            int cp = value.codePointAt(i);
            if (cp == 0x2728
                    || cp == 0x2726
                    || cp == 0x2727
                    || cp == 0x2B50
                    || cp == 0x26A1
                    || cp == 0x2705
                    || cp == 0x274C
                    || cp == 0x26A0
                    || (cp >= 0x1F300 && cp <= 0x1FAFF)) {
                throw new IllegalArgumentException("decorative sparkle/emoji clutter forbidden in " + field);
            }
            i += Character.charCount(cp);
        }
    }

    private static String sanitizeUnbrokenSoftWrap(String raw) {
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char ch = stripped.charAt(i);
            if (ch == '\r' || ch == '\n') {
                sb.append(' ');
                continue;
            }
            if (isUnsafeControlOrBidi(ch)) {
                continue;
            }
            sb.append(ch);
        }
        return trimTrailingZwj(sb.toString().trim());
    }

    private static String trimTrailingZwj(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '\u200D') {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF'
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}
