package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LinearSecretScrubber;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Secret-scrubbed mTLS 1.3 read-only code review digest frame exporter for Chaos Terminal (OCR-CT-E1).
 *
 * <p>Projects line-anchored review findings, 100% bundle-coverage ledgers, and asymmetric diff-only
 * falsification summaries to paired mobile clients within a strict {@code <= 48 KiB} ({@code 49,152} B)
 * UTF-8 codepoint-safe frame ceiling using Caliber v2.0 Dark and Light tokens ({@code 0} Sapphire,
 * {@code 0} SIGWINCH PTY resize events, {@code v4.3.5} / {@code versionCode=31} frozen).
 */
public final class OcrReviewDigestFrameExporter {

    public static final int MAX_FRAME_UTF8_BYTES = 49_152;
    public static final String DARK_BG_HEX = "#0F172A";
    public static final String DARK_CARD_HEX = "#162033";
    public static final String LIGHT_BG_HEX = "#F2F7FC";
    public static final String LIGHT_CARD_HEX = "#FFFFFF";
    public static final String LIGHT_INK_HEX = "#181D27";
    public static final String GARNET_ACCENT_HEX = "#C4162A";
    public static final String DEEP_NAVY_HEX = "#00335C";
    private static final String REDACTED_TAG = "[REDACTED_SECRET]";

    private OcrReviewDigestFrameExporter() {
    }

    public record DigestItem(String path, int line, String severity, String ruleId, String summary) {
        public DigestItem {
            Objects.requireNonNull(path, "path");
            Objects.requireNonNull(severity, "severity");
            Objects.requireNonNull(ruleId, "ruleId");
            Objects.requireNonNull(summary, "summary");
        }
    }

    public record CoverageStats(
            int totalCandidates,
            int reviewedCount,
            int skippedCount,
            int verifiedCount,
            int falsifiedDroppedCount,
            int staticZeroTokenCount) {
        public CoverageStats {
            if (totalCandidates < 0
                    || reviewedCount < 0
                    || skippedCount < 0
                    || verifiedCount < 0
                    || falsifiedDroppedCount < 0
                    || staticZeroTokenCount < 0) {
                throw new IllegalArgumentException("CoverageStats counts must be >= 0");
            }
        }

        public boolean coverageComplete() {
            return ((long) reviewedCount + (long) skippedCount) == (long) totalCandidates;
        }
    }

    /** Linear O(n) scrubber routing ANSI-sanitized input directly through {@link LinearSecretScrubber}. */
    public static String scrubSecrets(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String sanitized = TerminalHudTextSanitizer.sanitizeSecurityText(raw);
        return LinearSecretScrubber.scrubSecretsWithTags(
                sanitized, REDACTED_TAG, REDACTED_TAG, REDACTED_TAG, 4, true);
    }

    public static String truncateUtf8CodepointSafe(String input, int maxBytes) {
        if (input == null || maxBytes <= 0) {
            return "";
        }
        int byteCount = 0;
        int idx = 0;
        int len = input.length();
        while (idx < len) {
            int cp = input.codePointAt(idx);
            int cpBytes = cp <= 0x7F ? 1 : (cp <= 0x7FF ? 2 : (cp <= 0xFFFF ? 3 : 4));
            if (byteCount + cpBytes > maxBytes) {
                return input.substring(0, idx);
            }
            byteCount += cpBytes;
            idx += Character.charCount(cp);
        }
        return input;
    }

    private static String jsonEscape(String raw) {
        StringBuilder sb = new StringBuilder(raw.length() + 16);
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 < raw.length() && Character.isLowSurrogate(raw.charAt(i + 1))) {
                    sb.append(ch).append(raw.charAt(++i));
                } else {
                    sb.append("\\ufffd");
                }
                continue;
            }
            if (Character.isLowSurrogate(ch)) {
                sb.append("\\ufffd");
                continue;
            }
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20 || (ch >= 0x7F && ch <= 0x9F)) {
                        sb.append(' ');
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static String exportDigestJsonFrame(
            String campaignId,
            boolean darkMode,
            CoverageStats stats,
            List<DigestItem> items) {
        Objects.requireNonNull(campaignId, "campaignId");
        Objects.requireNonNull(stats, "stats");
        List<DigestItem> safeItems = List.copyOf(Objects.requireNonNull(items, "items"));

        String bgHex = darkMode ? DARK_BG_HEX : LIGHT_BG_HEX;
        String cardHex = darkMode ? DARK_CARD_HEX : LIGHT_CARD_HEX;
        String badgeHex = stats.verifiedCount() > 0 ? GARNET_ACCENT_HEX : DEEP_NAVY_HEX;
        String safeCampaign = jsonEscape(scrubSecrets(campaignId));

        String prefixFalse = buildEnvelopePrefix(safeCampaign, bgHex, cardHex, badgeHex, stats, false);
        String prefixTrue = buildEnvelopePrefix(safeCampaign, bgHex, cardHex, badgeHex, stats, true);
        String suffix = "]}";

        int prefixBudget = Math.max(
                prefixFalse.getBytes(StandardCharsets.UTF_8).length,
                prefixTrue.getBytes(StandardCharsets.UTF_8).length);
        int suffixBytes = suffix.getBytes(StandardCharsets.UTF_8).length;
        int maxFindingsBytes = MAX_FRAME_UTF8_BYTES - prefixBudget - suffixBytes;
        if (maxFindingsBytes < 0) {
            throw new IllegalStateException("FRAME_BUDGET_OVERFLOW");
        }

        StringBuilder findings = new StringBuilder(Math.min(4096, Math.max(64, maxFindingsBytes)));
        int usedBytes = 0;
        boolean truncated = false;

        for (DigestItem item : safeItems) {
            String safePath = jsonEscape(scrubSecrets(item.path()));
            String safeRule = jsonEscape(scrubSecrets(item.ruleId()));
            String safeSev = jsonEscape(scrubSecrets(item.severity()).toLowerCase(Locale.ROOT));
            String safeSummary = jsonEscape(truncateUtf8CodepointSafe(scrubSecrets(item.summary()), 360));
            String entryJson = "{\"path\":\"" + safePath + "\",\"line\":" + Math.max(1, item.line())
                    + ",\"severity\":\"" + safeSev + "\",\"ruleId\":\"" + safeRule
                    + "\",\"summary\":\"" + safeSummary + "\"}";
            int comma = usedBytes > 0 ? 1 : 0;
            int entryBytes = entryJson.getBytes(StandardCharsets.UTF_8).length;
            if (usedBytes + comma + entryBytes > maxFindingsBytes) {
                truncated = true;
                break;
            }
            if (comma > 0) {
                findings.append(',');
            }
            findings.append(entryJson);
            usedBytes += comma + entryBytes;
        }

        String finalFrame = (truncated ? prefixTrue : prefixFalse) + findings + suffix;
        if (finalFrame.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalStateException("FRAME_BUDGET_OVERFLOW");
        }
        return finalFrame;
    }

    private static String buildEnvelopePrefix(
            String safeCampaign,
            String bgHex,
            String cardHex,
            String badgeHex,
            CoverageStats stats,
            boolean truncated) {
        return "{\"frameType\":\"ocr.review_digest.v1\""
                + ",\"campaignId\":\"" + safeCampaign + '"'
                + ",\"readOnly\":true,\"sigwinchCount\":0"
                + ",\"theme\":{\"bg\":\"" + bgHex
                + "\",\"card\":\"" + cardHex
                + "\",\"badge\":\"" + badgeHex + "\"}"
                + ",\"coverage\":{\"total\":" + stats.totalCandidates()
                + ",\"reviewed\":" + stats.reviewedCount()
                + ",\"skipped\":" + stats.skippedCount()
                + ",\"complete\":" + stats.coverageComplete()
                + ",\"verified\":" + stats.verifiedCount()
                + ",\"falsifiedDropped\":" + stats.falsifiedDroppedCount()
                + ",\"staticZeroToken\":" + stats.staticZeroTokenCount()
                + '}'
                + ",\"truncated\":" + truncated
                + ",\"findings\":[";
    }
}
