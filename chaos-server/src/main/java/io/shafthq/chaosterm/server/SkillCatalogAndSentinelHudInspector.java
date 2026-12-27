// SPDX-License-Identifier: Apache-2.0
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Companion chaos-server read-only Skill Capsule shelf, non-author verifier badge,
 * and Sentinel approval-hold HUD inspector over mTLS 1.3.
 * Enforces {@code <= 49,152 B} UTF-8-safe frames, 0 ANSI escapes, 0 SIGWINCH,
 * and Caliber Design System v2.0 (0% #005596).
 */
public final class SkillCatalogAndSentinelHudInspector {

    public static final int MAX_FRAME_BYTES = 49_152;
    public static final int ENVELOPE_RESERVE_BYTES = 512;
    public static final int MAX_PAYLOAD_BYTES = MAX_FRAME_BYTES - ENVELOPE_RESERVE_BYTES;
    public static final Set<String> READ_ONLY_OPS = Set.of(
            "skills.list_capsules",
            "skills.inspect_verifier_ledger",
            "sentinel.list_approval_holds");
    private static final Pattern FORBIDDEN_SAPPHIRE = Pattern.compile(
            "(?i)#(?:[0-9a-f]{2})?005596(?![0-9a-f])");
    private static final Pattern OTP_REDACT = Pattern.compile(
            "(?i)\\botp[\"']?[ \\t]*[:= ][ \\t]*[\"']?\\d{6}(?!\\d)");
    private static final Pattern REFERRAL_REDACT = Pattern.compile("(?i)(?:3C77QC|N8DCUB)");

    private SkillCatalogAndSentinelHudInspector() {}

    public static boolean isAllowedReadOnlyOp(String op) {
        return op != null && READ_ONLY_OPS.contains(op.trim());
    }

    public static boolean isToolExecutionTriggered() {
        return false;
    }

    public static boolean isSigwinchEmitted() {
        return false;
    }

    public static boolean isCaliberV2PaletteClean(String cssOrJson) {
        return cssOrJson == null || !FORBIDDEN_SAPPHIRE.matcher(cssOrJson).find();
    }

    public static String sanitizeHudPayload(String raw) {
        if (raw == null) {
            return "";
        }
        String noAnsi = stripAnsiEscapes(raw);
        String scrubbed = ForgeUndoDiffAndSwarmInspector.scrubSecretsWithTags(
                noAnsi, "[REDACTED]", "[REDACTED]", "[REDACTED]");
        String noShortJwt = redactShortJwtRuns(scrubbed);
        String noOtp = OTP_REDACT.matcher(noShortJwt).replaceAll("[REDACTED]");
        String redacted = REFERRAL_REDACT.matcher(noOtp).replaceAll("[REDACTED]");
        return truncateJsonEscapedUtf8(redacted, MAX_PAYLOAD_BYTES);
    }

    /** Single-pass O(n) stripper for CSI, OSC, DCS/SOS/PM/APC, 2-byte/nF ESC, and C1 controls. */
    private static String stripAnsiEscapes(String raw) {
        int n = raw.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = raw.charAt(i);
            if (c == '\u001b') {
                if (i + 1 >= n) {
                    break;
                }
                char next = raw.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(raw, i + 2, n);
                } else if (next == ']') {
                    i = skipStringSequence(raw, i + 2, n, true);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringSequence(raw, i + 2, n, false);
                } else {
                    i = skipEscapeFinal(raw, i + 1, n);
                }
                continue;
            }
            if (c == '\u009b') {
                i = skipCsi(raw, i + 1, n);
                continue;
            }
            if (c == '\u009d') {
                i = skipStringSequence(raw, i + 1, n, true);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009e' || c == '\u009f') {
                i = skipStringSequence(raw, i + 1, n, false);
                continue;
            }
            if (c == '\u009c') {
                i++;
                continue;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static int skipCsi(String s, int i, int n) {
        while (i < n) {
            char ch = s.charAt(i);
            if (ch < 0x30 || ch > 0x3F) {
                break;
            }
            i++;
        }
        while (i < n) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch > 0x2F) {
                break;
            }
            i++;
        }
        if (i < n && s.charAt(i) >= 0x40 && s.charAt(i) <= 0x7E) {
            i++;
        }
        return i;
    }

    private static int skipStringSequence(String s, int i, int n, boolean allowBel) {
        while (i < n) {
            char ch = s.charAt(i);
            if ((allowBel && ch == '\u0007') || ch == '\u009c') {
                return i + 1;
            }
            if (ch == '\u001b' && i + 1 < n && s.charAt(i + 1) == '\\') {
                return i + 2;
            }
            i++;
        }
        return n;
    }

    private static int skipEscapeFinal(String s, int i, int n) {
        while (i < n && s.charAt(i) >= 0x20 && s.charAt(i) <= 0x2F) {
            i++;
        }
        if (i < n && s.charAt(i) >= 0x30 && s.charAt(i) <= 0x7E) {
            i++;
        }
        return i;
    }

    /** Linear O(n) redactor for 3-to-5-segment eyJ JWT/JWE tokens shorter than sibling >=8 threshold. */
    private static String redactShortJwtRuns(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            boolean leftOk = (i == 0 || !isAsciiAlphaNum(s.charAt(i - 1)));
            if (leftOk && s.startsWith("eyJ", i)) {
                int j = i + 3;
                int dots = 0;
                int segLen = 3;
                while (j < n) {
                    char ch = s.charAt(j);
                    if (isB64UrlChar(ch)) {
                        segLen++;
                        j++;
                    } else if (ch == '.' && dots < 4 && segLen > 0) {
                        dots++;
                        segLen = 0;
                        j++;
                    } else {
                        break;
                    }
                }
                if (segLen == 0 && dots > 0) {
                    dots--;
                    j--;
                }
                if (dots >= 2) {
                    out.append("[REDACTED]");
                    i = j;
                    continue;
                }
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static boolean isAsciiAlphaNum(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    private static boolean isB64UrlChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-';
    }

    private static String truncateJsonEscapedUtf8(String input, int maxEscapedBytes) {
        if (input == null || input.isEmpty() || maxEscapedBytes <= 0) {
            return "";
        }
        int n = input.length();
        int escapedBytes = 0;
        int cut = 0;
        while (cut < n) {
            char c = input.charAt(cut);
            int stepChars = 1;
            int stepEscaped;
            if (Character.isHighSurrogate(c)
                    && cut + 1 < n
                    && Character.isLowSurrogate(input.charAt(cut + 1))) {
                stepChars = 2;
                stepEscaped = 4;
            } else if (Character.isSurrogate(c)) {
                stepEscaped = 3;
            } else {
                stepEscaped = switch (c) {
                    case '"', '\\', '\b', '\f', '\n', '\r', '\t' -> 2;
                    default -> c < 0x20 ? 6 : (c <= 0x7F ? 1 : (c <= 0x7FF ? 2 : 3));
                };
            }
            if (escapedBytes + stepEscaped > maxEscapedBytes) {
                return input.substring(0, cut);
            }
            escapedBytes += stepEscaped;
            cut += stepChars;
        }
        return input;
    }

    public static String truncateUtf8Safe(String input, int maxBytes) {
        if (input == null || maxBytes <= 0) {
            return "";
        }
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return input;
        }
        int end = maxBytes;
        while (end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000) {
            end--;
        }
        return new String(bytes, 0, end, StandardCharsets.UTF_8);
    }

    private static String normalizeIdentity(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (Character.isWhitespace(c)
                    || c == '\u00a0'
                    || c == '\u200b'
                    || c == '\u200c'
                    || c == '\u200d'
                    || c == '\ufeff') {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    public static String renderVerifierBadge(String authorId, String verifierId, String verdict) {
        String normAuthor = normalizeIdentity(authorId);
        String normVerifier = normalizeIdentity(verifierId);
        if (normAuthor.isEmpty()
                || normVerifier.isEmpty()
                || normAuthor.equalsIgnoreCase(normVerifier)) {
            return "BLOCKED_SELF_VERIFY";
        }
        String normalizedVerdict = verdict == null ? "" : verdict.trim().toUpperCase(Locale.ROOT);
        if ("VERIFIED".equals(normalizedVerdict)) {
            return "VERIFIED_NON_AUTHOR";
        }
        return List.of("CANDIDATE", "REJECTED", "BLOCKED").contains(normalizedVerdict)
                ? normalizedVerdict
                : "UNKNOWN";
    }
}
