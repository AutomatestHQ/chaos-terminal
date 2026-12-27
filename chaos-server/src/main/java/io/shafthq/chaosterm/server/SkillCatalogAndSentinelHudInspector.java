// SPDX-License-Identifier: Apache-2.0
// Split-SPDX note: This #255 clean-room inspector carries Apache-2.0 under the repository MIT LICENSE.
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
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
            "(?i)(?:#(?:(?:[0-9a-f]{2})?005596|005596[0-9a-f]{2})(?![0-9a-f])"
                    + "|(?<![0-9a-f])0x(?:(?:[0-9a-f]{2})?005596|005596[0-9a-f]{2})(?![0-9a-f])"
                    + "|\\brgba?\\s*\\(\\s*(?:(?:0+(?:\\.0+)?|\\.0+)(?:\\s*,\\s*|\\s+)0*85(?:\\.0+)?"
                    + "(?:\\s*,\\s*|\\s+)0*150(?:\\.0+)?|(?:0+(?:\\.0+)?|\\.0+)%(?:\\s*,\\s*|\\s+)"
                    + "0*33\\.3\\d*%(?:\\s*,\\s*|\\s+)0*58\\.8\\d*%)(?:\\s*(?:,|/)[^)]*)?\\s*\\))");
    private static final Pattern OTP_REDACT = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])(?:t|h)?otp(?:\\\\*+[\"'])?(?:[ \\t]*+[:=][ \\t]*+|[ \\t]++)(?:\\\\*+[\"'])?"
                    + "(?:\\d{6,8}|\\d{3}[ -]\\d{3}|\\d{4}[ -]\\d{4})(?!\\d)");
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
                } else if (next == 'N' || next == 'O') {
                    i = skipSingleShift(raw, i + 2, n);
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
            if (c == '\u008e' || c == '\u008f') {
                i = skipSingleShift(raw, i + 1, n);
                continue;
            }
            if (c >= '\u0080' && c <= '\u009f') {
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

    private static int skipSingleShift(String s, int i, int n) {
        if (i < n) {
            char ch = s.charAt(i);
            if ((ch >= 0x20 && ch <= 0x7E) || (ch >= 0xA0 && ch <= 0xFF)) {
                return i + 1;
            }
        }
        return i;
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

    /** Strictly O(n) redactor for 3-to-5-segment eyJ JWT/JWE tokens (incl. alg:"dir" empty 2nd seg). */
    private static String redactShortJwtRuns(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            if (isJwtRunChar(s.charAt(i))) {
                int end = i + 1;
                while (end < n && isJwtRunChar(s.charAt(end))) {
                    end++;
                }
                out.append(redactShortJwtRun(s.substring(i, end)));
                i = end;
                continue;
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static String redactShortJwtRun(String run) {
        if (run.indexOf('.') < 0 || run.indexOf("eyJ") < 0) {
            return run;
        }
        String[] segs = run.split("\\.", -1);
        StringBuilder out = new StringBuilder(run.length());
        int k = 0;
        while (k < segs.length) {
            if (k > 0) {
                out.append('.');
            }
            String seg = segs[k];
            boolean isDirJwe5 = k + 4 < segs.length
                    && segs[k + 1].isEmpty()
                    && !segs[k + 2].isEmpty()
                    && !segs[k + 3].isEmpty()
                    && !segs[k + 4].isEmpty();
            boolean isStandardJwt = k + 2 < segs.length
                    && !segs[k + 1].isEmpty()
                    && !segs[k + 2].isEmpty();
            boolean isUnsignedJwt = k + 2 < segs.length
                    && !segs[k + 1].isEmpty()
                    && segs[k + 2].isEmpty();
            if (isDirJwe5 || isStandardJwt || isUnsignedJwt) {
                int jwtStart = findJwtHeaderStart(seg);
                if (jwtStart >= 0) {
                    int consume = isDirJwe5 ? 5 : 3;
                    if (isDirJwe5 || isStandardJwt) {
                        while (k + consume < segs.length && !segs[k + consume].isEmpty()) {
                            consume++;
                        }
                    }
                    if (jwtStart > 0) {
                        out.append(seg, 0, jwtStart);
                    }
                    out.append("[REDACTED]");
                    k += consume;
                    continue;
                }
            }
            out.append(seg);
            k++;
        }
        return out.toString();
    }

    private static int findJwtHeaderStart(String seg) {
        int len = seg.length();
        int from = 0;
        while (len - from > 3) {
            int pos = seg.indexOf("eyJ", from);
            if (pos < 0 || len - pos <= 3) {
                return -1;
            }
            if (pos == 0 || !isAsciiAlphaNum(seg.charAt(pos - 1))) {
                return pos;
            }
            from = pos + 3;
        }
        return -1;
    }

    private static boolean isAsciiAlphaNum(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    private static boolean isJwtRunChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-' || c == '.';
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
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String nfkc = Normalizer.normalize(raw, Normalizer.Form.NFKC);
        StringBuilder out = new StringBuilder(nfkc.length());
        for (int i = 0; i < nfkc.length(); ) {
            int cp = nfkc.codePointAt(i);
            i += Character.charCount(cp);
            int type = Character.getType(cp);
            if (Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp)
                    || type == Character.FORMAT
                    || type == Character.NON_SPACING_MARK) {
                continue;
            }
            out.appendCodePoint(cp);
        }
        return out.toString().toLowerCase(Locale.ROOT);
    }

    public static String renderVerifierBadge(String authorId, String verifierId, String verdict) {
        String normAuthor = normalizeIdentity(authorId);
        String normVerifier = normalizeIdentity(verifierId);
        if (normAuthor.isEmpty()
                || normVerifier.isEmpty()
                || normAuthor.equals(normVerifier)) {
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
