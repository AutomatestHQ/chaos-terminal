package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Pure-JDK 17 read-only Watchtower CVE/KEV delta-brief &amp; MCP tool-hash inspector for
 * {@code chaos-server} over mTLS 1.3.
 *
 * <p>Enforces {@code <= 48 KiB} JSON-escaped UTF-8 wire frames (reserving {@value
 * #ENVELOPE_RESERVE_BYTES} bytes for the mTLS JSON envelope), Caliber Design System v2.0 Dark/Light
 * tokens (0% #005596 Sapphire), linear secret redaction, and {@code toolExecutionTriggered == false}.
 * Companion Android {@code versionCode="31"} remains frozen.
 */
public final class WatchtowerSecurityBriefInspector {

    public static final int MAX_FRAME_BYTES = 48 * 1024; // 49,152 B
    public static final int ENVELOPE_RESERVE_BYTES = 512;
    public static final int MAX_PAYLOAD_BYTES = MAX_FRAME_BYTES - ENVELOPE_RESERVE_BYTES; // 48,640 B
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

    /** Redacts PEM private keys, API keys, Bearer/Basic headers, x-api-key values, and JWTs/JWEs. */
    public static String redactSecrets(String raw) {
        return ForgeUndoDiffAndSwarmInspector.scrubSecretsWithTags(
                raw, "[REDACTED_JWT]", "[REDACTED_API_KEY]", "[REDACTED]");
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

    /** Returns the UTF-8 byte length of {@code text} once JSON-string escaped per RFC 8259. */
    static int jsonEscapedUtf8Length(String text) {
        int total = 0;
        int n = text.length();
        for (int i = 0; i < n; ) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(text.charAt(i + 1))) {
                total += 4;
                i += 2;
                continue;
            }
            if (Character.isSurrogate(c)) {
                total += 3; // U+FFFD
            } else {
                total += jsonEscapedCharBytes(c);
            }
            i++;
        }
        return total;
    }

    private static int jsonEscapedCharBytes(char c) {
        return switch (c) {
            case '"', '\\', '\b', '\f', '\n', '\r', '\t' -> 2;
            default -> c < 0x20 ? 6 : (c <= 0x7F ? 1 : (c <= 0x7FF ? 2 : 3));
        };
    }

    /**
     * Builds a read-only mTLS inspection frame strictly enforcing op allowlist, Caliber v2.0 badge
     * color, secret redaction, and {@code jsonEscapedUtf8Length(payloadUtf8) <= MAX_PAYLOAD_BYTES}
     * (leaving {@value #ENVELOPE_RESERVE_BYTES} B envelope headroom within the 48 KiB wire cap).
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
        int n = sanitized.length();
        int escapedBytes = 0;
        int cut = 0;
        boolean truncated = false;
        while (cut < n) {
            char c = sanitized.charAt(cut);
            int stepChars = 1;
            int stepEscaped;
            if (Character.isHighSurrogate(c) && cut + 1 < n && Character.isLowSurrogate(sanitized.charAt(cut + 1))) {
                stepChars = 2;
                stepEscaped = 4;
            } else if (Character.isSurrogate(c)) {
                stepEscaped = 3;
            } else {
                stepEscaped = jsonEscapedCharBytes(c);
            }
            if (escapedBytes + stepEscaped > MAX_PAYLOAD_BYTES) {
                truncated = true;
                break;
            }
            escapedBytes += stepEscaped;
            cut += stepChars;
        }
        String finalText = truncated ? sanitized.substring(0, cut) : sanitized;
        int rawUtf8Len = finalText.getBytes(StandardCharsets.UTF_8).length;
        return new InspectionFrame(
                op.trim(),
                badge.colorHex(),
                finalText,
                rawUtf8Len,
                truncated,
                false);
    }
}
