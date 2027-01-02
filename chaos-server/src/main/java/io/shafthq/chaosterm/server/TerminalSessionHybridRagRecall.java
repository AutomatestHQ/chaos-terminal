// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LinearSecretScrubber;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure-JDK 17 hybrid lexical/overlap session recall with RRF fusion, secret redaction,
 * CRAG destructive-command guard, bounded error-to-fix chaining, Self-RAG badge scoring,
 * and width/byte-bounded pocket HUD rendering.
 */
public final class TerminalSessionHybridRagRecall {

    public static final int RRF_K = 60;
    public static final int MAX_FIX_HOPS = 3;
    public static final int MIN_HUD_COLS = 8;
    public static final int MAX_HUD_COLS = 240;
    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;

    private static final double BM25_K1 = 1.5;
    private static final double BM25_B = 0.75;

    private static final Pattern FORK_BOMB_PATTERN = Pattern.compile(
            ":\\s*\\(\\s*\\)\\s*\\{\\s*:\\s*\\|\\s*:\\s*&\\s*\\}\\s*;\\s*:");
    private static final Pattern SHELL_SEGMENT_SPLIT = Pattern.compile("[;|&\\n()`]+");
    private static final Pattern CHMOD_OCTAL_777 = Pattern.compile("0*[0-7]?777");
    private static final Pattern CHMOD_SYMBOLIC_CLAUSE = Pattern.compile("(?i)([augo]*)((?:[+=-][rwxXst]+)+)");
    private static final Pattern SIGNAL_SPEC_PATTERN = Pattern.compile(
            "(?:[0-9]{1,2}|(?:SIG)?[A-Z][A-Z0-9+-]{1,15})(?:,(?:[0-9]{1,2}|(?:SIG)?[A-Z][A-Z0-9+-]{1,15}))*");
    private static final Set<String> SUDO_ARG_FLAGS = Set.of(
            "-u", "-g", "-U", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t",
            "--user", "--group", "--other-user", "--close-from", "--chdir", "--chroot",
            "--command-timeout", "--host", "--prompt", "--role", "--type");
    private static final Set<String> ENV_ARG_FLAGS = Set.of(
            "-u", "-C", "-a", "-P",
            "--unset", "--chdir", "--argv0");
    private static final Set<String> ENV_OPTIONAL_SIGNAL_FLAGS = Set.of(
            "--block-signal", "--default-signal", "--ignore-signal");
    private static final Set<String> NICE_ARG_FLAGS = Set.of("-n", "--adjustment");
    private static final Set<String> IONICE_ARG_FLAGS = Set.of(
            "-c", "-n", "-p", "-P", "-u", "--class", "--classdata");
    private static final Set<String> TIMEOUT_ARG_FLAGS = Set.of(
            "-k", "-s", "--kill-after", "--signal");
    private static final Set<String> STDBUF_ARG_FLAGS = Set.of(
            "-i", "-o", "-e", "--input", "--output", "--error");
    private static final Set<String> CHRT_ARG_FLAGS = Set.of(
            "-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline");
    private static final Set<String> TASKSET_ARG_FLAGS = Set.of();
    private static final Set<String> TIME_ARG_FLAGS = Set.of(
            "-f", "-o", "--format", "--output");
    private static final Set<String> XARGS_ARG_FLAGS = Set.of(
            "-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s",
            "--arg-file", "--delimiter", "--max-lines", "--max-args",
            "--max-procs", "--max-chars", "--process-slot-var");
    private static final Set<String> EXEC_ARG_FLAGS = Set.of("-a");
    private static final Set<String> SHELL_LONG_ARG_FLAGS = Set.of("--rcfile", "--init-file");
    private static final Set<String> SHELL_NAMES = Set.of("sh", "bash", "dash", "zsh", "ksh", "ash");

    private static final Pattern NON_TOKEN_SPLIT = Pattern.compile("[^a-z0-9]+");

    public enum CragStripStatus {
        CORRECT,
        AMBIGUOUS,
        INCORRECT
    }

    public record TerminalRecord(
            String id,
            String command,
            String scrollback,
            int exitCode,
            List<String> nextFixIds) {
        public TerminalRecord {
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("id must not be blank");
            }
            command = command == null ? "" : command;
            scrollback = scrollback == null ? "" : scrollback;
            nextFixIds = nextFixIds == null ? List.of() : List.copyOf(nextFixIds);
        }
    }

    public record RecallHit(String id, double rrfScore, String redactedCommand) {
        public RecallHit {
            Objects.requireNonNull(id, "id");
            if (!Double.isFinite(rrfScore)) {
                throw new IllegalArgumentException("rrfScore must be finite");
            }
            Objects.requireNonNull(redactedCommand, "redactedCommand");
        }
    }

    public record SelfRagBadge(boolean isRel, boolean isSup, boolean isUse, String label) {
        public SelfRagBadge {
            Objects.requireNonNull(label, "label");
        }
    }

    public record ErrorFixChain(List<String> recordIds, int hopsUsed, boolean cycleDetected) {
        public ErrorFixChain {
            recordIds = List.copyOf(Objects.requireNonNull(recordIds, "recordIds"));
            if (hopsUsed < 0) {
                throw new IllegalArgumentException("hopsUsed must be >= 0");
            }
        }
    }

    private TerminalSessionHybridRagRecall() {
    }

    public static String redactSecrets(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = TerminalHudTextSanitizer.sanitizeSecurityText(text);
        String scrubbed = LinearSecretScrubber.scrubSecretsWithTags(
                sanitized,
                "[REDACTED]",
                "[REDACTED]",
                "[REDACTED]",
                LinearSecretScrubber.DEFAULT_MIN_PREFIXED_KEY_SUFFIX_LEN,
                true);
        return redactSecretKeyValuesLinear(scrubbed);
    }

    private static String redactSecretKeyValuesLinear(String input) {
        int len = input.length();
        StringBuilder out = null;
        int copiedUpTo = 0;
        int[] activeQuoteRef = new int[1]; // 0=none, 1=", 2=', 3=\", 4=\'
        int i = 0;
        while (i < len) {
            if (!isSecretKeyIdentChar(input.charAt(i))) {
                i = advanceKvQuoteState(input, i, len, activeQuoteRef);
                continue;
            }
            int keyStart = i;
            int keyEnd = i + 1;
            while (keyEnd < len && isSecretKeyIdentChar(input.charAt(keyEnd))) {
                keyEnd++;
            }
            String matchedKey = extractSensitiveKeySuffix(input, keyStart, keyEnd);
            if (matchedKey == null) {
                i = keyEnd;
                continue;
            }
            int keyCloseQm = detectKvQuoteMode(input, keyEnd, len);
            int afterKeyQuote = keyEnd + kvQuoteAdvance(keyCloseQm);
            int pos = afterKeyQuote;
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len || (input.charAt(pos) != '=' && input.charAt(pos) != ':')) {
                i = keyEnd;
                continue;
            }
            int aqAtKeyStart = activeQuoteRef[0];
            int aqAfterKey = (keyCloseQm != 0 && keyCloseQm == aqAtKeyStart) ? 0 : aqAtKeyStart;
            pos++;
            while (pos < len && (input.charAt(pos) == ' ' || input.charAt(pos) == '\t')) {
                pos++;
            }
            if (pos >= len) {
                activeQuoteRef[0] = aqAfterKey;
                break;
            }
            int alreadyEnd = matchAlreadyRedactedKvValue(input, pos, len, aqAfterKey, activeQuoteRef);
            if (alreadyEnd > pos) {
                i = alreadyEnd;
                continue;
            }
            int qm = detectKvQuoteMode(input, pos, len);
            int replaceEnd;
            int aqAtReplaceEnd;
            if (aqAfterKey != 0 && qm == aqAfterKey) {
                int afterClose = pos + kvQuoteAdvance(aqAfterKey);
                if (isClosingQuoteRightBoundary(input, afterClose, len)) {
                    activeQuoteRef[0] = aqAfterKey;
                    i = pos;
                    continue;
                }
                // Bash concatenation ("api_key="value): outer quote closes at pos.
                int nextQm = detectKvQuoteMode(input, afterClose, len);
                if (nextQm != 0) {
                    int afterNextQ = afterClose + kvQuoteAdvance(nextQm);
                    if (hasKvMatchingClosingQuote(input, afterNextQ, len, nextQm)) {
                        int afterEmpty = afterNextQ + kvQuoteAdvance(nextQm);
                        if (!startsKvConcatSegment(input, afterEmpty, len)) {
                            activeQuoteRef[0] = 0;
                            i = afterEmpty;
                            continue;
                        }
                    }
                }
                replaceEnd = scanKvConcatValueEnd(input, afterClose, len, 0);
                if (replaceEnd <= afterClose) {
                    activeQuoteRef[0] = 0;
                    i = afterClose;
                    continue;
                }
                aqAtReplaceEnd = 0;
            } else if (aqAfterKey == 0) {
                if (qm != 0) {
                    int afterQ = pos + kvQuoteAdvance(qm);
                    if (hasKvMatchingClosingQuote(input, afterQ, len, qm)) {
                        int afterEmpty = afterQ + kvQuoteAdvance(qm);
                        if (!startsKvConcatSegment(input, afterEmpty, len)) {
                            activeQuoteRef[0] = 0;
                            i = afterEmpty;
                            continue;
                        }
                    }
                    replaceEnd = scanKvConcatValueEnd(input, pos, len, 0);
                    aqAtReplaceEnd = 0;
                } else {
                    int valEnd = scanKvConcatValueEnd(input, pos, len, 0);
                    if (valEnd <= pos) {
                        activeQuoteRef[0] = 0;
                        i = pos;
                        continue;
                    }
                    replaceEnd = valEnd;
                    aqAtReplaceEnd = 0;
                }
            } else {
                // Inside outer quote (aqAfterKey != 0) and qm != aqAfterKey
                if (qm != 0) {
                    int afterQ = pos + kvQuoteAdvance(qm);
                    if (hasKvMatchingClosingQuote(input, afterQ, len, qm)) {
                        int afterEmpty = afterQ + kvQuoteAdvance(qm);
                        if (afterEmpty >= len
                                || isClosingQuoteRightBoundary(input, afterEmpty, len)
                                || hasKvMatchingClosingQuote(input, afterEmpty, len, aqAfterKey)) {
                            activeQuoteRef[0] = aqAfterKey;
                            i = afterEmpty;
                            continue;
                        }
                    }
                    int quotedEnd = scanKvConcatValueEnd(input, pos, len, aqAfterKey);
                    if (quotedEnd > pos) {
                        replaceEnd = quotedEnd;
                        aqAtReplaceEnd = aqAfterKey;
                    } else {
                        activeQuoteRef[0] = aqAfterKey;
                        i = pos;
                        continue;
                    }
                } else {
                    int valEnd = scanKvConcatValueEnd(input, pos, len, aqAfterKey);
                    if (valEnd <= pos) {
                        activeQuoteRef[0] = aqAfterKey;
                        i = pos;
                        continue;
                    }
                    replaceEnd = valEnd;
                    aqAtReplaceEnd = aqAfterKey;
                }
            }
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(input, copiedUpTo, keyStart)
                    .append(matchedKey)
                    .append("=[REDACTED]");
            if (aqAtKeyStart != 0 && aqAtReplaceEnd == 0) {
                appendClosingQuote(out, aqAtKeyStart);
            }
            copiedUpTo = replaceEnd;
            activeQuoteRef[0] = aqAtReplaceEnd;
            i = replaceEnd;
        }
        if (out == null) {
            return input;
        }
        out.append(input, copiedUpTo, len);
        return out.toString();
    }

    private static int advanceKvQuoteState(String s, int i, int len, int[] activeQuoteRef) {
        char c = s.charAt(i);
        if (c == '\r' || c == '\n' || c == '\u0000') {
            activeQuoteRef[0] = 0;
            return i + 1;
        }
        if (c == '\\') {
            int bs = 1;
            while (i + bs < len && s.charAt(i + bs) == '\\') {
                bs++;
            }
            if (i + bs < len) {
                char after = s.charAt(i + bs);
                if ((after == 'n' || after == 'r') && (bs & 1) == 1) {
                    activeQuoteRef[0] = 0;
                    return i + bs + 1;
                }
                if (after == '"' || after == '\'') {
                    int aq = activeQuoteRef[0];
                    if (aq == 0) {
                        if ((bs & 3) == 1) {
                            activeQuoteRef[0] = (after == '"') ? 3 : 4;
                        }
                    } else if (aq == 1 || aq == 2) {
                        char openQ = (aq == 1) ? '"' : '\'';
                        if (after == openQ && (bs & 1) == 0) {
                            activeQuoteRef[0] = 0;
                        }
                    } else {
                        char openQ = (aq == 3) ? '"' : '\'';
                        if (after == openQ && (bs & 3) == 1) {
                            activeQuoteRef[0] = 0;
                        }
                    }
                    return i + bs + 1;
                }
            }
            return i + bs;
        }
        if (c == '"') {
            if (activeQuoteRef[0] == 0) {
                activeQuoteRef[0] = 1;
            } else if (activeQuoteRef[0] == 1) {
                activeQuoteRef[0] = 0;
            }
            return i + 1;
        }
        if (c == '\'') {
            if (activeQuoteRef[0] == 0) {
                if (!isEnglishApostrophe(s, i, len)) {
                    activeQuoteRef[0] = 2;
                }
            } else if (activeQuoteRef[0] == 2) {
                activeQuoteRef[0] = 0;
            }
            return i + 1;
        }
        return i + 1;
    }

    private static boolean isEnglishApostrophe(String s, int i, int len) {
        if (i <= 0 || i + 1 >= len || !isAsciiAlpha(s.charAt(i - 1))) {
            return false;
        }
        char c1 = s.charAt(i + 1);
        if (c1 == 's' || c1 == 't' || c1 == 'm' || c1 == 'd') {
            return i + 2 >= len || !isAsciiAlphaNum(s.charAt(i + 2));
        }
        if (i + 2 < len) {
            char c2 = s.charAt(i + 2);
            if ((c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')) {
                return i + 3 >= len || !isAsciiAlphaNum(s.charAt(i + 3));
            }
        }
        return false;
    }

    private static boolean isAsciiAlphaNum(char c) {
        return isAsciiAlpha(c) || (c >= '0' && c <= '9');
    }

    private static boolean isAsciiAlpha(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static void appendClosingQuote(StringBuilder out, int qm) {
        if (qm == 1) {
            out.append('"');
        } else if (qm == 2) {
            out.append('\'');
        } else if (qm == 3) {
            out.append("\\\"");
        } else if (qm == 4) {
            out.append("\\'");
        }
    }

    private static int matchAlreadyRedactedKvValue(
            String input, int pos, int len, int aqAfterKey, int[] activeQuoteRef) {
        if (input.startsWith("[REDACTED]", pos)) {
            int end = pos + 10;
            if (isRedactedKvValueBoundary(input, end, len, aqAfterKey)) {
                activeQuoteRef[0] = aqAfterKey;
                return end;
            }
        }
        int qm = detectKvQuoteMode(input, pos, len);
        if (qm != 0) {
            int adv = kvQuoteAdvance(qm);
            int afterQ = pos + adv;
            if (aqAfterKey != 0 && qm == aqAfterKey) {
                if (input.startsWith("[REDACTED]", afterQ)
                        && isRedactedKvValueBoundary(input, afterQ + 10, len, 0)) {
                    activeQuoteRef[0] = 0;
                    return afterQ + 10;
                }
                int nextQm = detectKvQuoteMode(input, afterQ, len);
                if (nextQm != 0) {
                    int nAdv = kvQuoteAdvance(nextQm);
                    int inner = afterQ + nAdv;
                    if (input.startsWith("[REDACTED]", inner)) {
                        int afterTag = inner + 10;
                        if (hasKvMatchingClosingQuote(input, afterTag, len, nextQm)
                                && isRedactedKvValueBoundary(input, afterTag + nAdv, len, 0)) {
                            activeQuoteRef[0] = 0;
                            return afterTag + nAdv;
                        }
                        if (isEofOrLineBreak(input, afterTag, len)) {
                            activeQuoteRef[0] = nextQm;
                            return afterTag;
                        }
                    }
                }
            } else {
                if (input.startsWith("[REDACTED]", afterQ)) {
                    int afterTag = afterQ + 10;
                    if (hasKvMatchingClosingQuote(input, afterTag, len, qm)
                            && isRedactedKvValueBoundary(input, afterTag + adv, len, aqAfterKey)) {
                        activeQuoteRef[0] = aqAfterKey;
                        return afterTag + adv;
                    }
                    if (isEofOrLineBreak(input, afterTag, len)) {
                        activeQuoteRef[0] = (aqAfterKey != 0) ? aqAfterKey : qm;
                        return afterTag;
                    }
                }
            }
        }
        return -1;
    }

    private static boolean isEofOrLineBreak(String s, int pos, int len) {
        if (pos >= len) {
            return true;
        }
        char c = s.charAt(pos);
        return c == '\r' || c == '\n' || c == '\u0000' || isLiteralEscapedWhitespace(s, pos, len);
    }

    private static boolean isRedactedKvValueBoundary(String s, int pos, int len, int enclosingQuote) {
        if (pos >= len) {
            return true;
        }
        if (enclosingQuote != 0 && hasKvMatchingClosingQuote(s, pos, len, enclosingQuote)) {
            return true;
        }
        return isUnquotedSecretTerminator(s.charAt(pos))
                || isClosingQuoteRightBoundary(s, pos, len);
    }

    private static boolean hasKvMatchingClosingQuote(String s, int pos, int len, int qm) {
        if (qm == 1) {
            return pos < len && s.charAt(pos) == '"';
        }
        if (qm == 2) {
            return pos < len && s.charAt(pos) == '\'';
        }
        if (qm == 3) {
            return pos + 1 < len && s.charAt(pos) == '\\' && s.charAt(pos + 1) == '"';
        }
        if (qm == 4) {
            return pos + 1 < len && s.charAt(pos) == '\\' && s.charAt(pos + 1) == '\'';
        }
        return false;
    }

    private static boolean startsKvConcatSegment(String s, int pos, int len) {
        if (pos >= len) {
            return false;
        }
        if (detectKvQuoteMode(s, pos, len) != 0 || s.startsWith("[REDACTED]", pos)) {
            return true;
        }
        return !isUnquotedSecretTerminator(s.charAt(pos))
                && !isLiteralEscapedWhitespace(s, pos, len);
    }

    private static int scanKvConcatValueEnd(String input, int pos, int len, int enclosingQuote) {
        int end = pos;
        while (end < len) {
            if (enclosingQuote != 0 && hasKvMatchingClosingQuote(input, end, len, enclosingQuote)) {
                break;
            }
            int segQ = detectKvQuoteMode(input, end, len);
            if (segQ != 0) {
                if (enclosingQuote != 0 && segQ == enclosingQuote) {
                    break;
                }
                int qEnd = scanQuotedSecretValueEnd(input, end, enclosingQuote);
                if (qEnd <= end) {
                    break;
                }
                end = qEnd;
                if (end < len && startsKvConcatSegment(input, end, len)) {
                    continue;
                }
                break;
            }
            if (input.startsWith("[REDACTED]", end)
                    || (!isUnquotedSecretTerminator(input.charAt(end))
                            && !isLiteralEscapedWhitespace(input, end, len))) {
                int uEnd = scanUnquotedSecretValueEnd(input, end, enclosingQuote);
                if (uEnd <= end) {
                    break;
                }
                end = uEnd;
                if (end < len && startsKvConcatSegment(input, end, len)) {
                    continue;
                }
                break;
            }
            break;
        }
        return end;
    }

    private static boolean isSecretKeyIdentChar(char c) {
        return (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_'
                || c == '-';
    }

    private static String extractSensitiveKeySuffix(String s, int start, int end) {
        String key = s.substring(start, end);
        String low = key.toLowerCase(Locale.ROOT);
        if (low.endsWith("api_key") || low.endsWith("api-key") || low.endsWith("apikey")
                || low.endsWith("token") || low.endsWith("password") || low.endsWith("passwd")
                || low.endsWith("secret")
                || low.endsWith("secret_key") || low.endsWith("secret-key") || low.endsWith("secretkey")
                || low.endsWith("secret_access_key") || low.endsWith("secret-access-key") || low.endsWith("secretaccesskey")
                || low.endsWith("signing_key") || low.endsWith("signing-key") || low.endsWith("signingkey")
                || low.endsWith("private_key") || low.endsWith("private-key") || low.endsWith("privatekey")) {
            return key;
        }
        return null;
    }

    private static int detectKvQuoteMode(String s, int pos, int len) {
        if (pos >= len) {
            return 0;
        }
        char c = s.charAt(pos);
        if (c == '"') {
            return 1;
        }
        if (c == '\'') {
            return 2;
        }
        if (c == '\\' && pos + 1 < len) {
            char next = s.charAt(pos + 1);
            if (next == '"') {
                return 3;
            }
            if (next == '\'') {
                return 4;
            }
        }
        return 0;
    }

    private static int kvQuoteAdvance(int qm) {
        return qm == 0 ? 0 : (qm <= 2 ? 1 : 2);
    }

    private static int scanUnquotedSecretValueEnd(String input, int pos, int enclosingQuote) {
        int len = input.length();
        int valEnd = pos;
        while (valEnd < len) {
            if (input.startsWith("[REDACTED]", valEnd)) {
                valEnd += 10;
                continue;
            }
            char c = input.charAt(valEnd);
            if (c == '\\') {
                if (isLiteralEscapedWhitespace(input, valEnd, len)) {
                    break;
                }
                if (enclosingQuote == 1 || enclosingQuote == 2) {
                    char q = (enclosingQuote == 1) ? '"' : '\'';
                    if (valEnd + 1 < len && (input.charAt(valEnd + 1) == q || input.charAt(valEnd + 1) == '\\')) {
                        valEnd += 2;
                        continue;
                    }
                } else if (enclosingQuote == 3 || enclosingQuote == 4) {
                    char q = (enclosingQuote == 3) ? '"' : '\'';
                    int bs = 1;
                    while (valEnd + bs < len && input.charAt(valEnd + bs) == '\\') {
                        bs++;
                    }
                    if (valEnd + bs < len && input.charAt(valEnd + bs) == q) {
                        if ((bs & 3) == 1) {
                            return valEnd + bs - 1;
                        }
                        valEnd += bs + 1;
                        continue;
                    }
                    valEnd += bs;
                    continue;
                }
            }
            if (isUnquotedSecretTerminator(c)) {
                break;
            }
            valEnd++;
        }
        return valEnd;
    }

    private static boolean isClosingQuoteRightBoundary(String s, int afterClose, int len) {
        if (afterClose >= len) {
            return true;
        }
        char c = s.charAt(afterClose);
        if (c <= ' ' || c == '\u007F' || isLiteralEscapedWhitespace(s, afterClose, len)) {
            return true;
        }
        return c == ',' || c == ';' || c == '}' || c == ']'
                || c == ')' || c == '>' || c == '|' || c == '&';
    }

    private static boolean isLiteralEscapedWhitespace(String s, int pos, int len) {
        if (s.charAt(pos) != '\\' || pos + 1 >= len) {
            return false;
        }
        char next = s.charAt(pos + 1);
        return (next == 'n' || next == 'r' || next == 't')
                && hasOddPrecedingBackslashes(s, pos + 1);
    }

    private static boolean hasOddPrecedingBackslashes(String s, int idx) {
        int bs = 0;
        int j = idx - 1;
        while (j >= 0 && s.charAt(j) == '\\') {
            bs++;
            j--;
        }
        return (bs & 1) == 1;
    }

    private static int scanQuotedSecretValueEnd(String s, int pos, int enclosingQuote) {
        int len = s.length();
        if (pos >= len) {
            return -1;
        }
        boolean escapedQuote = false;
        char quote;
        int i;
        if (pos + 1 < len
                && s.charAt(pos) == '\\'
                && (s.charAt(pos + 1) == '"' || s.charAt(pos + 1) == '\'')) {
            escapedQuote = true;
            quote = s.charAt(pos + 1);
            i = pos + 2;
        } else if (s.charAt(pos) == '"' || s.charAt(pos) == '\'') {
            quote = s.charAt(pos);
            i = pos + 1;
        } else {
            return -1;
        }
        while (i < len) {
            if (enclosingQuote != 0 && hasKvMatchingClosingQuote(s, i, len, enclosingQuote)) {
                return i;
            }
            char c = s.charAt(i);
            if (escapedQuote) {
                if (c == '\\') {
                    int bs = 1;
                    while (i + bs < len && s.charAt(i + bs) == '\\') {
                        bs++;
                    }
                    if (i + bs < len && s.charAt(i + bs) == quote) {
                        if ((bs & 3) == 1) {
                            return i + bs + 1;
                        }
                        i += bs + 1;
                        continue;
                    }
                    i += bs;
                    continue;
                }
                i++;
            } else {
                if (c == '\\') {
                    if (enclosingQuote == 3 || enclosingQuote == 4) {
                        char eq = (enclosingQuote == 3) ? '"' : '\'';
                        int bs = 1;
                        while (i + bs < len && s.charAt(i + bs) == '\\') {
                            bs++;
                        }
                        if (i + bs < len && s.charAt(i + bs) == eq && (bs & 3) == 1) {
                            return i + bs - 1;
                        }
                    }
                    i += (i + 1 < len) ? 2 : 1;
                    continue;
                }
                if (c == quote) {
                    return i + 1;
                }
                i++;
            }
        }
        return len;
    }

    private static boolean isUnquotedSecretTerminator(char c) {
        return c <= ' '
                || c == '\u007F'
                || Character.isWhitespace(c)
                || c == '"'
                || c == '\''
                || c == ','
                || c == '}'
                || c == '{'
                || c == ']'
                || c == '['
                || c == ';'
                || c == ')'
                || c == '('
                || c == '>'
                || c == '<'
                || c == '|'
                || c == '&';
    }

    /**
     * Evaluates a shell command under fail-closed CRAG rules: destructive invocations
     * (including recursive-force {@code rm} or recursive world-writable {@code chmod}
     * against any absolute {@code /...} path, {@code mkfs}, {@code dd if=/dev/zero},
     * and fork bombs) always return {@link CragStripStatus#INCORRECT}.
     */
    public static CragStripStatus guardDestructiveCommand(String command, double relevance) {
        if (!Double.isFinite(relevance) || relevance < 0.0 || relevance > 1.0) {
            throw new IllegalArgumentException("relevance must be finite and in [0.0, 1.0]: " + relevance);
        }
        if (isDestructiveCommand(command)) {
            return CragStripStatus.INCORRECT;
        }
        if (relevance >= 0.70) {
            return CragStripStatus.CORRECT;
        }
        if (relevance >= 0.40) {
            return CragStripStatus.AMBIGUOUS;
        }
        return CragStripStatus.INCORRECT;
    }

    private static boolean isDestructiveCommand(String command) {
        if (command == null || command.isEmpty()) {
            return false;
        }
        String cleaned = TerminalHudTextSanitizer.sanitizeSecurityText(command);
        StringBuilder norm = new StringBuilder(cleaned.length());
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            if (c == '"' || c == '\'' || c == '\\') {
                continue;
            }
            if (c == '\t' || c == '\r') {
                norm.append(' ');
                continue;
            }
            norm.append(c);
        }
        String normalized = norm.toString().replaceAll(" +", " ").trim();
        if (normalized.isEmpty()) {
            return false;
        }
        if (FORK_BOMB_PATTERN.matcher(normalized).find()) {
            return true;
        }
        for (String segment : SHELL_SEGMENT_SPLIT.split(normalized)) {
            if (isDestructiveSegment(segment.trim())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDestructiveSegment(String segment) {
        if (segment.isEmpty()) {
            return false;
        }
        String[] tokens = segment.split("\\s+");
        int idx = 0;
        while (idx < tokens.length) {
            String base = baseCommandName(tokens[idx]);
            if ("sudo".equals(base)) {
                idx++;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (optionTakesSeparateArg(opt, SUDO_ARG_FLAGS) && idx < tokens.length) {
                        idx++;
                    }
                }
                continue;
            }
            if ("env".equals(base)) {
                idx++;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (opt.startsWith("--split-string=")) {
                        String rest = opt.substring("--split-string=".length());
                        if (!rest.isEmpty()) {
                            tokens[--idx] = rest;
                            if (rest.startsWith("-")) {
                                continue;
                            }
                            break;
                        }
                        continue;
                    }
                    if (!opt.startsWith("--")) {
                        String unwrapped = unwrapEnvSplitFlag(opt);
                        if (unwrapped != null) {
                            tokens[--idx] = unwrapped;
                            if (unwrapped.startsWith("-")) {
                                continue;
                            }
                            break;
                        }
                    }
                    if (ENV_OPTIONAL_SIGNAL_FLAGS.contains(opt)) {
                        if (idx < tokens.length && SIGNAL_SPEC_PATTERN.matcher(tokens[idx]).matches()) {
                            idx++;
                        }
                        continue;
                    }
                    if (optionTakesSeparateArg(opt, ENV_ARG_FLAGS) && idx < tokens.length) {
                        idx++;
                    }
                }
                continue;
            }
            if ("command".equals(base) || "builtin".equals(base) || "nohup".equals(base)
                    || "eval".equals(base) || "setsid".equals(base)) {
                idx++;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                }
                continue;
            }
            if ("chrt".equals(base)) {
                idx++;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (optionTakesSeparateArg(opt, CHRT_ARG_FLAGS) && idx < tokens.length) {
                        idx++;
                    }
                }
                if (idx < tokens.length && isAsciiDigits(tokens[idx])) {
                    idx++;
                }
                continue;
            }
            if ("taskset".equals(base)) {
                idx++;
                boolean hasCpuList = false;
                boolean attachedCpuList = false;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (isTasksetCpuListFlag(opt)) {
                        hasCpuList = true;
                        if (isAttachedTasksetCpuListFlag(opt)) {
                            attachedCpuList = true;
                        }
                    }
                    if (optionTakesSeparateArg(opt, TASKSET_ARG_FLAGS) && idx < tokens.length) {
                        idx++;
                    }
                }
                if (!attachedCpuList && idx < tokens.length) {
                    if (hasCpuList ? isCpuListSpec(tokens[idx]) : isHexMask(tokens[idx])) {
                        idx++;
                    }
                }
                continue;
            }
            if ("exec".equals(base) || "nice".equals(base) || "ionice".equals(base)
                    || "stdbuf".equals(base) || "time".equals(base)
                    || "xargs".equals(base) || "timeout".equals(base)) {
                Set<String> argFlags = switch (base) {
                    case "exec" -> EXEC_ARG_FLAGS;
                    case "nice" -> NICE_ARG_FLAGS;
                    case "ionice" -> IONICE_ARG_FLAGS;
                    case "stdbuf" -> STDBUF_ARG_FLAGS;
                    case "time" -> TIME_ARG_FLAGS;
                    case "xargs" -> XARGS_ARG_FLAGS;
                    default -> TIMEOUT_ARG_FLAGS;
                };
                idx++;
                while (idx < tokens.length && tokens[idx].startsWith("-")) {
                    String opt = tokens[idx++];
                    if ("--".equals(opt)) {
                        break;
                    }
                    if (optionTakesSeparateArg(opt, argFlags) && idx < tokens.length) {
                        idx++;
                    }
                }
                if ("timeout".equals(base) && idx < tokens.length) {
                    idx++;
                }
                continue;
            }
            if (SHELL_NAMES.contains(base)) {
                int scan = idx + 1;
                boolean foundC = false;
                while (scan < tokens.length
                        && (tokens[scan].startsWith("-")
                                || (tokens[scan].startsWith("+") && tokens[scan].length() > 1))) {
                    String opt = tokens[scan++];
                    if ("--".equals(opt) || "-".equals(opt)) {
                        break;
                    }
                    if (opt.startsWith("--")) {
                        if (SHELL_LONG_ARG_FLAGS.contains(opt) && scan < tokens.length) {
                            scan++;
                        }
                        continue;
                    }
                    int extraArgs = 0;
                    for (int j = 1; j < opt.length(); j++) {
                        char ch = opt.charAt(j);
                        if (ch == 'c' && opt.charAt(0) == '-') {
                            foundC = true;
                        } else if (ch == 'o' || ch == 'O') {
                            extraArgs++;
                        }
                    }
                    while (extraArgs > 0 && scan < tokens.length) {
                        scan++;
                        extraArgs--;
                    }
                }
                if (foundC) {
                    idx = scan;
                    continue;
                }
            }
            if (tokens[idx].indexOf('=') > 0 && !tokens[idx].startsWith("-")) {
                idx++;
                continue;
            }
            break;
        }
        if (idx >= tokens.length) {
            return false;
        }
        String baseCmd = baseCommandName(tokens[idx]);
        if ("rm".equals(baseCmd)) {
            boolean recursive = false;
            boolean force = false;
            boolean hasAbsoluteTarget = false;
            boolean endOfOptions = false;
            for (int i = idx + 1; i < tokens.length; i++) {
                String tok = tokens[i];
                if (!endOfOptions && "--".equals(tok)) {
                    endOfOptions = true;
                    continue;
                }
                if (!endOfOptions && tok.startsWith("--")) {
                    String lowOpt = tok.toLowerCase(Locale.ROOT);
                    if ("--recursive".equals(lowOpt)) {
                        recursive = true;
                    } else if ("--force".equals(lowOpt)) {
                        force = true;
                    }
                    continue;
                }
                if (!endOfOptions && tok.startsWith("-") && tok.length() > 1) {
                    String flags = tok.substring(1).toLowerCase(Locale.ROOT);
                    if (flags.indexOf('r') >= 0) {
                        recursive = true;
                    }
                    if (flags.indexOf('f') >= 0) {
                        force = true;
                    }
                    continue;
                }
                if (tok.startsWith("/")) {
                    hasAbsoluteTarget = true;
                }
            }
            return recursive && force && hasAbsoluteTarget;
        }
        if ("chmod".equals(baseCmd)) {
            boolean recursive = false;
            boolean worldWritable = false;
            boolean hasAbsoluteTarget = false;
            boolean endOfOptions = false;
            for (int i = idx + 1; i < tokens.length; i++) {
                String tok = tokens[i];
                if (!endOfOptions && "--".equals(tok)) {
                    endOfOptions = true;
                    continue;
                }
                if (!endOfOptions && tok.startsWith("--")) {
                    if ("--recursive".equalsIgnoreCase(tok)) {
                        recursive = true;
                    }
                    continue;
                }
                if (!endOfOptions && tok.startsWith("-") && tok.length() > 1) {
                    if (tok.substring(1).indexOf('R') >= 0) {
                        recursive = true;
                    }
                    continue;
                }
                if (isWorldWritableChmodMode(tok)) {
                    worldWritable = true;
                } else if (tok.startsWith("/")) {
                    hasAbsoluteTarget = true;
                }
            }
            return recursive && worldWritable && hasAbsoluteTarget;
        }
        if (baseCmd.startsWith("mkfs.")) {
            return true;
        }
        if ("mkfs".equals(baseCmd)) {
            for (int i = idx + 1; i < tokens.length; i++) {
                String tok = tokens[i].toLowerCase(Locale.ROOT);
                if (tok.startsWith("-t") || "--type".equals(tok) || tok.startsWith("--type=")) {
                    return true;
                }
            }
            return false;
        }
        if ("dd".equals(baseCmd)) {
            for (int i = idx + 1; i < tokens.length; i++) {
                if ("if=/dev/zero".equalsIgnoreCase(tokens[i])
                        || "if=/dev/urandom".equalsIgnoreCase(tokens[i])
                        || "if=/dev/random".equalsIgnoreCase(tokens[i])) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    private static boolean isWorldWritableChmodMode(String tok) {
        if (CHMOD_OCTAL_777.matcher(tok).matches()) {
            return true;
        }
        boolean worldR = false;
        boolean worldW = false;
        boolean worldX = false;
        for (String clause : tok.split(",", -1)) {
            var m = CHMOD_SYMBOLIC_CLAUSE.matcher(clause);
            if (!m.matches()) {
                continue;
            }
            String who = m.group(1).toLowerCase(Locale.ROOT);
            if (!who.isEmpty() && who.indexOf('a') < 0 && who.indexOf('o') < 0) {
                continue;
            }
            String ops = m.group(2).toLowerCase(Locale.ROOT);
            char op = '+';
            for (int k = 0; k < ops.length(); k++) {
                char c = ops.charAt(k);
                if (c == '+' || c == '=' || c == '-') {
                    op = c;
                    if (op == '=') {
                        worldR = false;
                        worldW = false;
                        worldX = false;
                    }
                    continue;
                }
                boolean enable = (op != '-');
                if (c == 'r') {
                    worldR = enable;
                } else if (c == 'w') {
                    worldW = enable;
                } else if (c == 'x') {
                    worldX = enable;
                }
            }
        }
        return worldR && worldW && worldX;
    }

    static boolean isSignalSpec(String token) {
        return token != null && SIGNAL_SPEC_PATTERN.matcher(token).matches();
    }

    static boolean isEnvOptionalSignalFlag(String opt) {
        return ENV_OPTIONAL_SIGNAL_FLAGS.contains(opt);
    }

    static boolean isAsciiDigits(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    static boolean isHexMask(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        int start = (token.startsWith("0x") || token.startsWith("0X")) ? 2 : 0;
        if (start >= token.length()) {
            return false;
        }
        for (int i = start; i < token.length(); i++) {
            char c = token.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    static Set<String> wrapperArgFlags(String wrapper) {
        return switch (wrapper) {
            case "env" -> ENV_ARG_FLAGS;
            case "exec" -> EXEC_ARG_FLAGS;
            case "nice" -> NICE_ARG_FLAGS;
            case "ionice" -> IONICE_ARG_FLAGS;
            case "stdbuf" -> STDBUF_ARG_FLAGS;
            case "chrt" -> CHRT_ARG_FLAGS;
            case "taskset" -> TASKSET_ARG_FLAGS;
            case "time" -> TIME_ARG_FLAGS;
            case "xargs" -> XARGS_ARG_FLAGS;
            case "timeout" -> TIMEOUT_ARG_FLAGS;
            default -> Set.of();
        };
    }

    static boolean isCpuListSpec(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        char first = token.charAt(0);
        if (first < '0' || first > '9') {
            return false;
        }
        for (int i = 1; i < token.length(); i++) {
            char c = token.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || c == ',' || c == '-' || c == ':';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    static boolean isTasksetCpuListFlag(String opt) {
        if ("--cpu-list".equals(opt) || opt.startsWith("--cpu-list=")) {
            return true;
        }
        return opt.startsWith("-") && !opt.startsWith("--") && opt.indexOf('c', 1) >= 1;
    }

    static boolean isAttachedTasksetCpuListFlag(String opt) {
        if (opt.startsWith("--cpu-list=")) {
            return opt.length() > "--cpu-list=".length();
        }
        if (opt.startsWith("-") && !opt.startsWith("--")) {
            int cIdx = opt.indexOf('c', 1);
            if (cIdx >= 1 && cIdx + 1 < opt.length()) {
                return isCpuListSpec(opt.substring(cIdx + 1));
            }
        }
        return false;
    }

    static boolean optionTakesSeparateArg(String opt, Set<String> argFlags) {
        if (opt.startsWith("--")) {
            return argFlags.contains(opt);
        }
        if (!opt.startsWith("-") || opt.length() < 2) {
            return false;
        }
        for (int j = 1; j < opt.length(); j++) {
            if (argFlags.contains("-" + opt.charAt(j))) {
                return j == opt.length() - 1;
            }
        }
        return false;
    }

    static String unwrapEnvSplitFlag(String opt) {
        for (int j = 1; j < opt.length(); j++) {
            char ch = opt.charAt(j);
            if (ENV_ARG_FLAGS.contains("-" + ch)) {
                return null;
            }
            if (ch == 'S') {
                return j + 1 < opt.length() ? opt.substring(j + 1) : null;
            }
        }
        return null;
    }

    static boolean endsWithEnvSplitFlag(String opt) {
        if (!opt.startsWith("-") || opt.startsWith("--") || opt.length() < 2) {
            return false;
        }
        for (int j = 1; j < opt.length(); j++) {
            char ch = opt.charAt(j);
            if (ENV_ARG_FLAGS.contains("-" + ch)) {
                return false;
            }
            if (ch == 'S') {
                return j == opt.length() - 1;
            }
        }
        return false;
    }

    private static String baseCommandName(String token) {
        String low = token.toLowerCase(Locale.ROOT);
        int slash = low.lastIndexOf('/');
        return slash >= 0 ? low.substring(slash + 1) : low;
    }

    public static List<RecallHit> hybridRecall(String query, List<TerminalRecord> records) {
        if (query == null || query.isBlank() || records == null || records.isEmpty()) {
            return List.of();
        }
        List<String> queryTokens = tokenize(query);
        if (queryTokens.isEmpty()) {
            return List.of();
        }
        Set<String> querySet = new HashSet<>(queryTokens);

        int n = records.size();
        List<String> ids = new ArrayList<>(n);
        List<String> redactedCommands = new ArrayList<>(n);
        List<List<String>> docTokensList = new ArrayList<>(n);
        List<Map<String, Integer>> termFreqs = new ArrayList<>(n);
        Map<String, Integer> docFreq = new HashMap<>();
        long totalLen = 0L;

        for (TerminalRecord record : records) {
            Objects.requireNonNull(record, "record");
            String redactedCmd = redactSecrets(record.command());
            String redactedScroll = redactSecrets(record.scrollback());
            List<String> tokens = tokenize(redactedCmd + " " + redactedScroll + " exit_" + record.exitCode());
            Map<String, Integer> tf = new HashMap<>();
            for (String tok : tokens) {
                tf.merge(tok, 1, Integer::sum);
            }
            for (String uniqueTok : tf.keySet()) {
                docFreq.merge(uniqueTok, 1, Integer::sum);
            }
            ids.add(record.id());
            redactedCommands.add(redactedCmd);
            docTokensList.add(tokens);
            termFreqs.add(tf);
            totalLen += tokens.size();
        }

        double avgdl = Math.max(1.0, totalLen / (double) n);
        List<ScoredDoc> bm25Scored = new ArrayList<>(n);
        List<ScoredDoc> overlapScored = new ArrayList<>(n);

        for (int i = 0; i < n; i++) {
            Map<String, Integer> tf = termFreqs.get(i);
            int dl = docTokensList.get(i).size();
            double bm25 = 0.0;
            for (String qTok : querySet) {
                int freq = tf.getOrDefault(qTok, 0);
                if (freq == 0) {
                    continue;
                }
                int df = docFreq.getOrDefault(qTok, 0);
                double idf = Math.log(1.0 + (n - df + 0.5) / (df + 0.5));
                double denom = freq + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl));
                bm25 += idf * (freq * (BM25_K1 + 1.0)) / denom;
            }
            double ov = overlap(querySet, tf.keySet());
            if (bm25 > 0.0) {
                bm25Scored.add(new ScoredDoc(i, ids.get(i), bm25));
            }
            if (ov > 0.0) {
                overlapScored.add(new ScoredDoc(i, ids.get(i), ov));
            }
        }

        Comparator<ScoredDoc> byScoreDescIdAsc = Comparator
                .comparingDouble(ScoredDoc::score).reversed()
                .thenComparing(ScoredDoc::id);
        bm25Scored.sort(byScoreDescIdAsc);
        overlapScored.sort(byScoreDescIdAsc);

        Map<Integer, Double> rrfByIdx = new HashMap<>();
        for (int rank = 0; rank < bm25Scored.size(); rank++) {
            rrfByIdx.merge(bm25Scored.get(rank).index(), 1.0 / (RRF_K + rank + 1), Double::sum);
        }
        for (int rank = 0; rank < overlapScored.size(); rank++) {
            rrfByIdx.merge(overlapScored.get(rank).index(), 1.0 / (RRF_K + rank + 1), Double::sum);
        }

        List<RecallHit> hits = new ArrayList<>(rrfByIdx.size());
        for (Map.Entry<Integer, Double> entry : rrfByIdx.entrySet()) {
            int idx = entry.getKey();
            hits.add(new RecallHit(ids.get(idx), entry.getValue(), redactedCommands.get(idx)));
        }
        hits.sort(Comparator.comparingDouble(RecallHit::rrfScore).reversed()
                .thenComparing(RecallHit::id));
        return List.copyOf(hits);
    }

    public static ErrorFixChain chainErrorToFix(
            String startId,
            Map<String, TerminalRecord> index,
            int maxHops) {
        if (maxHops < 0) {
            throw new IllegalArgumentException("maxHops must be >= 0: " + maxHops);
        }
        if (startId == null || startId.isBlank() || index == null || index.isEmpty()) {
            return new ErrorFixChain(List.of(), 0, false);
        }
        int cap = Math.min(maxHops, MAX_FIX_HOPS);
        Set<String> visited = new LinkedHashSet<>();
        boolean cycleDetected = false;
        String current = startId;
        for (int hop = 0; hop <= cap && current != null && !current.isBlank(); hop++) {
            TerminalRecord record = index.get(current);
            if (record == null) {
                break;
            }
            if (!visited.add(current)) {
                cycleDetected = true;
                break;
            }
            if (hop == cap || record.nextFixIds().isEmpty()) {
                break;
            }
            current = record.nextFixIds().get(0);
        }
        return new ErrorFixChain(List.copyOf(visited), Math.max(0, visited.size() - 1), cycleDetected);
    }

    public static SelfRagBadge scoreSelfRagBadge(
            String query,
            String evidence,
            String suggestion,
            boolean verifiedExitZero) {
        Set<String> q = tokenizeSet(query);
        Set<String> e = tokenizeSet(evidence);
        Set<String> s = tokenizeSet(suggestion);

        boolean isRel = overlap(q, e) >= 0.25;
        boolean isSup = verifiedExitZero && overlap(s, e) >= 0.30;
        boolean isUse = !s.isEmpty() && overlap(q, s) >= 0.20;
        String label = String.format(
                Locale.ROOT,
                "[REL:%s|SUP:%s|USE:%s]",
                isRel ? "Y" : "N",
                isSup ? "Y" : "N",
                isUse ? "Y" : "N");
        return new SelfRagBadge(isRel, isSup, isUse, label);
    }

    public static String renderPocketHud(
            String tier,
            SelfRagBadge badge,
            int hitCount,
            int maxCols) {
        Objects.requireNonNull(badge, "badge");
        if (hitCount < 0) {
            throw new IllegalArgumentException("hitCount must be >= 0: " + hitCount);
        }
        String cleanTier = sanitize(tier);
        if (cleanTier.isEmpty()) {
            cleanTier = "T0";
        }
        String cleanLabel = sanitize(badge.label());
        int safeCols = Math.max(MIN_HUD_COLS, Math.min(MAX_HUD_COLS, maxCols));
        String raw = String.format(Locale.ROOT, "RGA %s %s hits=%d", cleanTier, cleanLabel, hitCount);

        String clamped;
        if (raw.length() <= safeCols) {
            clamped = trimTrailingZwjOrHighSurrogate(raw);
        } else {
            clamped = safePrefix(raw, safeCols - 3) + "...";
        }
        clamped = clampUtf8Bytes(clamped, MAX_HUD_BYTES);
        byte[] utf8 = clamped.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_HUD_BYTES || utf8.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD byte budget exceeded: " + utf8.length);
        }
        return clamped;
    }

    private record ScoredDoc(int index, String id, double score) {
    }

    private static List<String> tokenize(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        String lower = sanitize(text).toLowerCase(Locale.ROOT);
        if (lower.isEmpty()) {
            return List.of();
        }
        String[] parts = NON_TOKEN_SPLIT.split(lower);
        List<String> out = new ArrayList<>(parts.length);
        for (String part : parts) {
            if (!part.isEmpty()) {
                out.add(part);
            }
        }
        return out;
    }

    private static Set<String> tokenizeSet(String text) {
        return new HashSet<>(tokenize(text));
    }

    private static double overlap(Set<String> source, Set<String> target) {
        if (source.isEmpty() || target.isEmpty()) {
            return 0.0;
        }
        int matched = 0;
        for (String token : source) {
            if (target.contains(token)) {
                matched++;
            }
        }
        return matched / (double) source.size();
    }

    private static String sanitize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        return TerminalHudTextSanitizer.sanitize(raw).trim();
    }

    private static String safePrefix(String text, int maxLen) {
        if (maxLen <= 0 || text.isEmpty()) {
            return "";
        }
        int cut = Math.min(text.length(), maxLen);
        while (cut > 0 && (Character.isHighSurrogate(text.charAt(cut - 1)) || text.charAt(cut - 1) == '\u200D')) {
            cut--;
        }
        return text.substring(0, cut);
    }

    private static String trimTrailingZwjOrHighSurrogate(String text) {
        int end = text.length();
        while (end > 0 && (text.charAt(end - 1) == '\u200D' || Character.isHighSurrogate(text.charAt(end - 1)))) {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwjOrHighSurrogate(text);
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingZwjOrHighSurrogate(text.substring(0, endIdx));
    }
}
