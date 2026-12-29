package io.shafthq.chaosterm.server;

import java.util.Map;

/**
 * Mobile drawer 54-col Tier-2 ASCII banner clamp, semantic 4-bit ANSI role
 * remapper, and zero-SIGWINCH DEC mode 2026 frame boundary validator.
 *
 * <p>Reuses {@link OntologyRcaHypothesisHudInspector#stripAnsiAndControls(String)} for linear
 * O(n) ANSI/OSC/CSI/control stripping with zero regexes.
 *
 * <p>Invariant: zero U+2014 em-dashes, zero legacy sapphire, and zero SIGWINCH resize reflows.
 */
public final class AdaptiveAsciiBannerAndAnsiRoleFrame {

    public static final int MOBILE_DRAWER_DEFAULT_COLS = 54;
    public static final String DEC_2026_START = "\u001B[?2026h";
    public static final String DEC_2026_END = "\u001B[?2026l";
    public static final String ANSI_RESET = "\u001B[0m";

    private static final Map<String, String> DARK_ROLES = Map.of(
            "brand_primary", "\u001B[92m",
            "brand_accent", "\u001B[96m",
            "text", "\u001B[97m",
            "muted", "\u001B[90m"
    );

    private static final Map<String, String> LIGHT_ROLES = Map.of(
            "brand_primary", "\u001B[32m",
            "brand_accent", "\u001B[36m",
            "text", "\u001B[30m",
            "muted", "\u001B[37m"
    );

    private AdaptiveAsciiBannerAndAnsiRoleFrame() {
    }

    /** Map semantic role name to 4-bit ANSI SGR code for Dark or Light theme. */
    public static String mapSemanticRoleSgr(String role, boolean darkTheme) {
        if (role == null) {
            throw new IllegalArgumentException("Unknown semantic ANSI role: null");
        }
        Map<String, String> table = darkTheme ? DARK_ROLES : LIGHT_ROLES;
        String code = table.get(role);
        if (code == null) {
            throw new IllegalArgumentException("Unknown semantic ANSI role: " + role);
        }
        return code;
    }

    /**
     * Strip ANSI/control sequences linearly and clamp a single banner line to {@code width - 1}
     * so soft-wrap copy stays unbroken without splitting UTF-16 surrogate pairs.
     */
    public static String clampLineWidthMinusOne(String line, int columns) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        String stripped = OntologyRcaHypothesisHudInspector.stripAnsiAndControls(line);
        StringBuilder singleLine = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c == '\r') {
                continue;
            }
            if (c == '\n' || c == '\t') {
                singleLine.append(' ');
            } else {
                singleLine.append(c);
            }
        }
        int limit = Math.max(1, columns - 1);
        if (singleLine.length() <= limit) {
            return singleLine.toString();
        }
        int end = limit;
        if (Character.isHighSurrogate(singleLine.charAt(end - 1))
                && Character.isLowSurrogate(singleLine.charAt(end))) {
            end--;
        }
        return singleLine.substring(0, end);
    }

    /**
     * Wrap frame payload in DEC mode 2026 synchronized output guards.
     * Rejects payloads containing embedded DEC-2026 start or end markers.
     */
    public static String wrapDec2026Frame(String payload) {
        String safePayload = (payload == null) ? "" : payload;
        if (safePayload.contains(DEC_2026_START) || safePayload.contains(DEC_2026_END)) {
            throw new IllegalArgumentException("Payload must not contain nested DEC mode 2026 markers");
        }
        return DEC_2026_START + safePayload + DEC_2026_END;
    }

    /** Validate balanced, non-nested DEC mode 2026 frame boundaries. */
    public static boolean hasValidDec2026Boundaries(String frame) {
        if (frame == null) {
            return false;
        }
        return frame.startsWith(DEC_2026_START)
                && frame.endsWith(DEC_2026_END)
                && frame.indexOf(DEC_2026_START, DEC_2026_START.length()) == -1
                && frame.indexOf(DEC_2026_END) == frame.length() - DEC_2026_END.length();
    }

    /**
     * Render mobile-safe Chaos Terminal banner without emitting SIGWINCH.
     * Auto-skips color and animation for --screen-reader or NO_COLOR.
     */
    public static String renderDrawerBanner(
            int columns,
            boolean darkTheme,
            boolean screenReader,
            boolean noColor,
            boolean syncFrame) {
        if (screenReader || noColor) {
            return "[Chaos Terminal] Caliber v2.1 | tier=5 | semantic-header";
        }
        int tier = (columns >= 88) ? 1 : (columns >= MOBILE_DRAWER_DEFAULT_COLS ? 2 : 3);
        String header = clampLineWidthMinusOne("Chaos Terminal | Caliber v2.1 | tier=" + tier, columns);
        String rule = clampLineWidthMinusOne("-".repeat(header.length()), columns);
        String sgr = mapSemanticRoleSgr("brand_primary", darkTheme);
        String accent = mapSemanticRoleSgr("brand_accent", darkTheme);
        String body = sgr + header + ANSI_RESET + "\n" + accent + rule + ANSI_RESET;
        return syncFrame ? wrapDec2026Frame(body) : body;
    }
}
