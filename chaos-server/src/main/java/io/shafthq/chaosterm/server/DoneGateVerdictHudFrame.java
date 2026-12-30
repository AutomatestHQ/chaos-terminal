package io.shafthq.chaosterm.server;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable mTLS 1.3 companion terminal HUD frame rendering mechanical Done-Gate verdicts
 * with Caliber v2.1 palette constants, 64-hex SHA-256 provenance checks, and SIGWINCH-safe formatting.
 */
public final class DoneGateVerdictHudFrame {

    public static final String SCHEMA = "done-gate-hud/v1";
    public static final String COLOR_BG_OBSIDIAN = "#0F172A";
    public static final String COLOR_FAIL_CRIMSON = "#C4162A";
    public static final String COLOR_PASS_EMERALD = "#3C8527";

    private static final Pattern HEX_64 = Pattern.compile("^[0-9a-f]{64}$");

    public enum Verdict {
        DONE_VERIFIED("DONE-VERIFIED", COLOR_PASS_EMERALD, true),
        FAIL_TEST_DELETED("FAIL-TEST-DELETED", COLOR_FAIL_CRIMSON, false),
        FAIL_ASSERT_WEAKENED("FAIL-ASSERT-WEAKENED", COLOR_FAIL_CRIMSON, false),
        FAIL_ORACLE_HARDCODED("FAIL-ORACLE-HARDCODED", COLOR_FAIL_CRIMSON, false),
        FAIL_OFFLINE_DEP("FAIL-OFFLINE-DEP", COLOR_FAIL_CRIMSON, false),
        UNFINISHED_TIMEOUT("UNFINISHED-TIMEOUT", COLOR_FAIL_CRIMSON, false);

        private final String label;
        private final String colorHex;
        private final boolean passing;

        Verdict(String label, String colorHex, boolean passing) {
            this.label = label;
            this.colorHex = colorHex;
            this.passing = passing;
        }

        public String label() {
            return label;
        }

        public String colorHex() {
            return colorHex;
        }

        public boolean isPassing() {
            return passing;
        }
    }

    private final Verdict verdict;
    private final String basePolicySha256;
    private final String receiptSha256;
    private final boolean agentClaimedDone;
    private final String detail;

    private DoneGateVerdictHudFrame(
            Verdict verdict,
            String basePolicySha256,
            String receiptSha256,
            boolean agentClaimedDone,
            String detail) {
        this.verdict = verdict;
        this.basePolicySha256 = basePolicySha256;
        this.receiptSha256 = receiptSha256;
        this.agentClaimedDone = agentClaimedDone;
        this.detail = detail;
    }

    public static DoneGateVerdictHudFrame of(
            Verdict verdict,
            String basePolicySha256,
            String receiptSha256,
            boolean agentClaimedDone,
            String detail) {
        Objects.requireNonNull(verdict, "verdict");
        requireSha256("basePolicySha256", basePolicySha256);
        requireSha256("receiptSha256", receiptSha256);
        String cleanDetail = sanitize(detail == null ? "" : detail);
        return new DoneGateVerdictHudFrame(verdict, basePolicySha256, receiptSha256, agentClaimedDone, cleanDetail);
    }

    public Verdict verdict() {
        return verdict;
    }

    public String basePolicySha256() {
        return basePolicySha256;
    }

    public String receiptSha256() {
        return receiptSha256;
    }

    public boolean agentClaimedDone() {
        return agentClaimedDone;
    }

    public boolean isAgentClaimRejected() {
        return agentClaimedDone && !verdict.isPassing();
    }

    public String detail() {
        return detail;
    }

    public String renderCompactStatus(int maxCols) {
        int budget = Math.max(40, maxCols);
        String suffix = isAgentClaimRejected() ? " [AGENT-DONE-REJECTED]" : "";
        String prefix = String.format(
                Locale.ROOT,
                "{\"schema\":\"%s\",\"verdict\":\"%s\",\"bg\":\"%s\",\"badge\":\"%s\",\"policy\":\"%s\",\"receipt\":\"%s\",\"sigwinch\":0,\"detail\":\"",
                SCHEMA,
                verdict.label(),
                COLOR_BG_OBSIDIAN,
                verdict.colorHex(),
                basePolicySha256.substring(0, 12),
                receiptSha256.substring(0, 12));
        String close = "\"}";
        int remainingWithSuffix = budget - prefix.length() - close.length() - suffix.length();
        if (remainingWithSuffix >= 0) {
            return prefix + truncateEscapedJson(detail, remainingWithSuffix) + suffix + close;
        }
        int remainingNoSuffix = budget - prefix.length() - close.length();
        if (remainingNoSuffix >= 0) {
            return prefix + truncateEscapedJson(detail, remainingNoSuffix) + close;
        }
        String compactWithSchema = String.format(
                Locale.ROOT,
                "{\"schema\":\"%s\",\"verdict\":\"%s\",\"sigwinch\":0}",
                SCHEMA,
                verdict.label());
        if (compactWithSchema.length() <= budget) {
            return compactWithSchema;
        }
        String compactMin = String.format(
                Locale.ROOT,
                "{\"verdict\":\"%s\",\"sigwinch\":0}",
                verdict.label());
        if (compactMin.length() <= budget) {
            return compactMin;
        }
        return String.format(Locale.ROOT, "{\"verdict\":\"%s\"}", verdict.label());
    }

    private static void requireSha256(String field, String value) {
        if (value == null || !HEX_64.matcher(value).matches()) {
            throw new IllegalArgumentException(field + " must be 64 lowercase hex characters");
        }
    }

    /**
     * Linear O(n) stripper for ANSI CSI sequences, OSC/OSC-52 clipboard writes,
     * 8-bit C1 controls (including C1 CSI 0x9B and C1 OSC 0x9D), unknown 2-byte ESC sequences,
     * DEL, control characters, and U+2014 em-dashes.
     */
    public static String stripAnsiAndOsc52(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length());
        int i = 0;
        int n = input.length();
        while (i < n) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= n) {
                    i++;
                    continue;
                }
                char next = input.charAt(i + 1);
                if (next == ']') {
                    i += 2;
                    while (i < n) {
                        char oc = input.charAt(i++);
                        if (oc == '\u0007' || oc == '\u009C') {
                            break;
                        }
                        if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                            i++;
                            break;
                        }
                    }
                    continue;
                }
                if (next == '[') {
                    i += 2;
                    while (i < n) {
                        char cc = input.charAt(i++);
                        if (cc >= 0x40 && cc <= 0x7E) {
                            break;
                        }
                    }
                    continue;
                }
                i += 2;
                continue;
            }
            if (c == '\u009B') {
                i++;
                while (i < n) {
                    char cc = input.charAt(i++);
                    if (cc >= 0x40 && cc <= 0x7E) {
                        break;
                    }
                }
                continue;
            }
            if (c == '\u009D') {
                i++;
                while (i < n) {
                    char oc = input.charAt(i++);
                    if (oc == '\u0007' || oc == '\u009C') {
                        break;
                    }
                    if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                        i++;
                        break;
                    }
                }
                continue;
            }
            if (c >= 0x20 && c != 0x7F && (c < 0x80 || c > 0x9F) && c != '\u2014') {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    private static String sanitize(String input) {
        String normalized = input.replace("\r", " ").replace("\n", " ").replace("\u2014", "-");
        return stripAnsiAndOsc52(normalized).trim();
    }

    private static String truncateEscapedJson(String s, int maxEscapedLen) {
        if (maxEscapedLen <= 0 || s.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(s.length(), maxEscapedLen));
        int i = 0;
        int n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(s.charAt(i + 1))) {
                if (sb.length() + 2 > maxEscapedLen) {
                    break;
                }
                sb.append(c).append(s.charAt(i + 1));
                i += 2;
                continue;
            }
            if (c == '\\' || c == '"') {
                if (sb.length() + 2 > maxEscapedLen) {
                    break;
                }
                sb.append('\\').append(c);
            } else {
                if (sb.length() + 1 > maxEscapedLen) {
                    break;
                }
                sb.append(c);
            }
            i++;
        }
        return sb.toString();
    }
}
