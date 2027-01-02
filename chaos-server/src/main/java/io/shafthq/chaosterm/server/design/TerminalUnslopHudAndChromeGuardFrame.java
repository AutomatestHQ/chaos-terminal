// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server.design;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Clean-room terminal_tui anti-slop HUD and chrome guard frame. */
public final class TerminalUnslopHudAndChromeGuardFrame {
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int FROZEN_VERSION_CODE = 31;
    public static final String FROZEN_VERSION_NAME = "4.3.5";
    public static final Set<String> CALIBER_V21_PALETTE = Set.of("#0F172A", "#3C8527", "#4ADE32", "#C4162A");

    public record GuardResult(boolean ok, String sanitizedText, List<String> reasons) {
        public GuardResult {
            reasons = reasons == null ? List.of() : List.copyOf(reasons);
        }
    }

    private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;
    private static final String LEGACY_BLUE_HEX = String.format(Locale.ROOT, "%06x", LEGACY_BLUE_RGB);
    private static final Pattern STRICT_HEX = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");
    private static final String[] HYPE = {"revolutionary", "game-changing", "10x your", "unlock the power"};
    private static final String BOX_CHARS = "\u250c\u2510\u2514\u2518\u2500\u2502\u2554\u2557\u255a\u255d\u2550\u2551";

    private TerminalUnslopHudAndChromeGuardFrame() {
    }

    public static String sanitizeTerminalCopy(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        int boxCount = 0;
        for (int i = 0; i < stripped.length(); ) {
            int cp = stripped.codePointAt(i);
            int cc = Character.charCount(cp);
            if (cp == '\n') {
                sb.append('\n');
                i += cc;
                continue;
            }
            if (isUnsafeControlOrBidi(cp)
                    || cp == '\u2728'
                    || cp == '\u2726'
                    || cp == '\u2727'
                    || cp == '\u2B50'
                    || cp == '\u2705'
                    || cp == '\u274C'
                    || cp == '\u26A0'
                    || (cp >= 0x1F300 && cp <= 0x1FAFF)) {
                i += cc;
                continue;
            }
            if (cp <= 0xFFFF && BOX_CHARS.indexOf((char) cp) >= 0) {
                boxCount++;
                if (boxCount > 16) {
                    i += cc;
                    continue;
                }
            }
            sb.appendCodePoint(cp);
            i += cc;
        }
        return trimTrailingZwj(sb.toString());
    }

    public static GuardResult validateHudFrame(
            String rawHud,
            boolean altScreenSafe,
            boolean sigwinchFree,
            int mtlsFrameBytes,
            int versionCode,
            String versionName,
            Set<String> colorsHex) {
        List<String> reasons = new ArrayList<>();
        if (!altScreenSafe) {
            reasons.add("alt_screen_unsafe");
        }
        if (!sigwinchFree) {
            reasons.add("sigwinch_unsafe");
        }
        String safeHud = rawHud == null ? "" : rawHud;
        if (rawHud == null) {
            reasons.add("hud_null");
        }
        int hudBytes = safeHud.getBytes(StandardCharsets.UTF_8).length;
        if (hudBytes > MAX_HUD_BYTES) {
            reasons.add("hud_bytes_exceed_16384");
        }
        if (mtlsFrameBytes <= 0 || mtlsFrameBytes > MAX_MTLS_FRAME_BYTES) {
            reasons.add("mtls_frame_exceed_49152");
        }
        if (versionCode != FROZEN_VERSION_CODE || !FROZEN_VERSION_NAME.equals(versionName)) {
            reasons.add("version_mismatch");
        }

        boolean nonCaliber = false;
        boolean legacyBlue = false;
        if (colorsHex == null) {
            nonCaliber = true;
        } else {
            for (String c : colorsHex) {
                if (c == null || !STRICT_HEX.matcher(c).matches()) {
                    nonCaliber = true;
                    continue;
                }
                int rgb = Integer.parseInt(c.substring(1), 16);
                if (rgb == LEGACY_BLUE_RGB) {
                    legacyBlue = true;
                }
                if (!CALIBER_V21_PALETTE.contains(c.toUpperCase(Locale.ROOT))) {
                    nonCaliber = true;
                }
            }
        }
        if (nonCaliber) {
            reasons.add("palette_non_caliber");
        }

        String sanitized = sanitizeTerminalCopy(safeHud);
        String low = safeHud.toLowerCase(Locale.ROOT);
        String sanitizedLow = sanitized.toLowerCase(Locale.ROOT);
        for (String h : HYPE) {
            if (low.contains(h) || sanitizedLow.contains(h)) {
                reasons.add("hype_copy");
                break;
            }
        }
        if (legacyBlue || low.contains(LEGACY_BLUE_HEX) || sanitizedLow.contains(LEGACY_BLUE_HEX)) {
            reasons.add("legacy_blue_hex");
        }
        return new GuardResult(reasons.isEmpty(), sanitized, reasons);
    }

    private static String trimTrailingZwj(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '\u200D') {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeControlOrBidi(int cp) {
        return cp < 0x20
                || cp == 0x7F
                || (cp >= 0x80 && cp <= 0x9F)
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2066 && cp <= 0x2069)
                || cp == 0x200B
                || cp == 0x200C
                || cp == 0xFEFF
                || cp == 0x2028
                || cp == 0x2029
                || cp == 0x061C;
    }
}
