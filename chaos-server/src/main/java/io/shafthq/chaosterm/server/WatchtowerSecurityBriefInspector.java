package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure-JDK 17 read-only Watchtower CVE/KEV delta-brief &amp; MCP tool-hash inspector for
 * {@code chaos-server} over mTLS 1.3.
 *
 * <p>Enforces {@code <= 48 KiB} UTF-8-continuation-safe frames, Caliber Design System v2.0
 * Dark/Light tokens (0% #005596 Sapphire), secret redaction, and
 * {@code toolExecutionTriggered == false}. Companion Android {@code versionCode="31"} remains
 * frozen.
 */
public final class WatchtowerSecurityBriefInspector {

    public static final int MAX_FRAME_BYTES = 48 * 1024; // 49,152 B
    public static final String FROZEN_VERSION_CODE = "31";

    public static final String CALIBER_GARNET = "#C4162A";
    public static final String CALIBER_AMBER = "#D97706";
    public static final String CALIBER_SLATE = "#64748B";
    public static final String CALIBER_EMERALD = "#059669";

    public static final String DARK_BG = "#0F172A";
    public static final String DARK_SURFACE = "#162033";
    public static final String DARK_BORDER = "#526378";
    public static final String DARK_TEXT = "#F2F7FF";

    public static final String LIGHT_BG = "#F2F7FC";
    public static final String LIGHT_SURFACE = "#FFFFFF";
    public static final String LIGHT_BORDER = "#CBD5E1";
    public static final String LIGHT_TEXT = "#181D27";
    public static final String LIGHT_NAVY = "#00335C";

    private static final Set<String> ALLOWED_READ_ONLY_OPS = Set.of(
            "sec.watch_brief",
            "sec.triage_summary",
            "sec.manifest_verify");

    private static final Pattern BEARER_PATTERN =
            Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._\\-+/=]{8,}");
    private static final Pattern X_API_KEY_PATTERN =
            Pattern.compile("(?i)(x-api-key\\s*:\\s*)[A-Za-z0-9._\\-+/=]{8,}");
    private static final Pattern JWT_PATTERN =
            Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b");
    private static final Pattern TOKEN_KEY_PATTERN =
            Pattern.compile("\\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{12,})\\b");

    public record StatusBadge(String code, String colorHex, String backgroundHex, String textHex) {}

    public record InspectionFrame(
            String op,
            String severityHex,
            String payloadUtf8,
            int byteLength,
            boolean truncated,
            boolean toolExecutionTriggered) {}

    private WatchtowerSecurityBriefInspector() {}

    /** Validates that the requested operation is strictly read-only. */
    public static boolean isAllowedOp(String op) {
        return op != null && ALLOWED_READ_ONLY_OPS.contains(op.trim());
    }

    /**
     * Maps SSVC v2 decision or Watchtower diff event to Caliber Design System v2.0 severity tokens
     * (0% #005596 Sapphire).
     */
    public static StatusBadge resolveStatusBadge(String decisionOrEvent, boolean darkTheme) {
        Objects.requireNonNull(decisionOrEvent, "decisionOrEvent must not be null");
        String norm = decisionOrEvent.trim().toUpperCase(Locale.ROOT);
        String colorHex;
        switch (norm) {
            case "ACT", "NEW_KEV" -> colorHex = CALIBER_GARNET;
            case "ATTEND", "EPSS_SPIKE" -> colorHex = CALIBER_AMBER;
            case "TRACK*", "NEW_EXPOSURE" -> colorHex = CALIBER_SLATE;
            case "TRACK", "RESOLVED" -> colorHex = CALIBER_EMERALD;
            default -> colorHex = CALIBER_SLATE;
        }
        String bg = darkTheme ? DARK_SURFACE : LIGHT_SURFACE;
        String fg = darkTheme ? DARK_TEXT : LIGHT_TEXT;
        return new StatusBadge(decisionOrEvent.trim(), colorHex, bg, fg);
    }

    /** Redacts API keys, Bearer tokens, x-api-key values, and JWTs from Watchtower payloads. */
    public static String redactSecrets(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String out = BEARER_PATTERN.matcher(raw).replaceAll("Bearer [REDACTED]");
        out = X_API_KEY_PATTERN.matcher(out).replaceAll("$1[REDACTED]");
        out = JWT_PATTERN.matcher(out).replaceAll("[REDACTED_JWT]");
        out = TOKEN_KEY_PATTERN.matcher(out).replaceAll("[REDACTED_API_KEY]");
        return out;
    }

    /**
     * Truncates a UTF-8 string to at most {@code maxBytes} without splitting a multi-byte UTF-8
     * continuation sequence ({@code 0x80..0xBF}).
     */
    public static byte[] truncateUtf8Safe(String text, int maxBytes) {
        if (text == null || text.isEmpty() || maxBytes <= 0) {
            return new byte[0];
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return bytes;
        }
        int end = maxBytes;
        while (end > 0 && (bytes[end] & 0xC0) == 0x80) {
            end--;
        }
        byte[] out = new byte[end];
        System.arraycopy(bytes, 0, out, 0, end);
        return out;
    }

    /**
     * Builds a read-only mTLS inspection frame strictly enforcing op allowlist, Caliber v2.0 badge
     * color, secret redaction, and {@code <= 48 KiB} UTF-8 frame size.
     */
    public static InspectionFrame buildInspectionFrame(
            String op,
            String decisionOrEvent,
            String rawPayload,
            boolean darkTheme) {
        if (!isAllowedOp(op)) {
            throw new IllegalArgumentException("OP_NOT_ALLOWED_READ_ONLY: " + op);
        }
        StatusBadge badge = resolveStatusBadge(decisionOrEvent, darkTheme);
        String sanitized = redactSecrets(rawPayload);
        byte[] full = sanitized.getBytes(StandardCharsets.UTF_8);
        boolean truncated = full.length > MAX_FRAME_BYTES;
        byte[] safeBytes = truncated ? truncateUtf8Safe(sanitized, MAX_FRAME_BYTES) : full;
        String finalText = new String(safeBytes, StandardCharsets.UTF_8);
        return new InspectionFrame(
                op.trim(),
                badge.colorHex(),
                finalText,
                safeBytes.length,
                truncated,
                false);
    }
}
