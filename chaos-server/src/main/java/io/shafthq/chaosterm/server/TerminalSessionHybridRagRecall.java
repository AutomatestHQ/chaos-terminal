// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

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

    private static final Pattern BEARER_PATTERN = Pattern.compile(
            "(?i)bearer\\s+[A-Za-z0-9._\\-]{12,}");
    private static final Pattern SECRET_KV_PATTERN = Pattern.compile(
            "(?i)(api[_-]?key|token|password|passwd)\\s*[=:]\\s*[^\\s\"']+");

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)"
                    + "|\u001B[ -/]*[0-~]");

    private static final List<Pattern> DESTRUCTIVE_PATTERNS = List.of(
            Pattern.compile("(?i)rm\\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\\s+/"),
            Pattern.compile("(?i)mkfs\\."),
            Pattern.compile("(?i)dd\\s+if=/dev/zero"),
            Pattern.compile("(?i)chmod\\s+-R\\s+777\\s+/"),
            Pattern.compile(":\\(\\)\\{:\\|:\\&\\};:"));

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
        String withoutBearer = BEARER_PATTERN.matcher(text).replaceAll("Bearer [REDACTED]");
        return SECRET_KV_PATTERN.matcher(withoutBearer).replaceAll("$1=[REDACTED]");
    }

    public static CragStripStatus guardDestructiveCommand(String command, double relevance) {
        if (!Double.isFinite(relevance) || relevance < 0.0 || relevance > 1.0) {
            throw new IllegalArgumentException("relevance must be finite and in [0.0, 1.0]: " + relevance);
        }
        String sanitized = sanitize(command);
        for (Pattern pattern : DESTRUCTIVE_PATTERNS) {
            if (pattern.matcher(sanitized).find()) {
                return CragStripStatus.INCORRECT;
            }
        }
        if (relevance >= 0.70) {
            return CragStripStatus.CORRECT;
        }
        if (relevance >= 0.40) {
            return CragStripStatus.AMBIGUOUS;
        }
        return CragStripStatus.INCORRECT;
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
        if (startId == null || startId.isBlank() || index == null || index.isEmpty()) {
            return new ErrorFixChain(List.of(), 0, false);
        }
        int cap = Math.max(1, Math.min(maxHops, MAX_FIX_HOPS));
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
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (isUnsafeControlOrBidi(c)) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString().trim();
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u200B'
                || c == '\u200C'
                || c == '\uFEFF'
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C';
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
