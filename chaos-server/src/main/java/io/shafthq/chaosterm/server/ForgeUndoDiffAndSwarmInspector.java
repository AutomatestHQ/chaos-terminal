package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * [FRG-CT-E1] Compact, secret-scrubbed mTLS 1.3 drawer projector for Forge-style unified diff
 * hunks, bash-undo created/modified/deleted counts, SIGINT session checkpoints, and isolated
 * {@code /swarm} worktree status rows.
 *
 * <p>Strictly zero-dependency and caps every emitted JSON frame to {@value #MAX_FRAME_BYTES} bytes
 * without streaming raw {@code .git} blobs to mobile UI threads. Mirrors {@code cc#234}
 * {@code MAX_APPROVALS = 1}.
 */
public final class ForgeUndoDiffAndSwarmInspector {

    public static final int MAX_FRAME_BYTES = 48 * 1024;
    public static final int MAX_APPROVALS = 1;
    private static final String REDACTED = "[REDACTED_TOKEN]";
    private static final String[] KEY_PREFIXES = {
        "sk-ant-", "sk-or-", "sk-proj-", "sk-",
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "AKIA", "ASIA", "AIza"
    };

    private ForgeUndoDiffAndSwarmInspector() {}

    public record DiffHunkPreview(String path, int addedLines, int removedLines, String snippet) {
        public DiffHunkPreview {
            Objects.requireNonNull(path, "path");
            if (addedLines < 0 || removedLines < 0) {
                throw new IllegalArgumentException("line counts must be >= 0");
            }
            snippet = snippet == null ? "" : snippet;
        }
    }

    public record UndoCounts(int createdFiles, int modifiedFiles, int deletedFiles, int excludedSecrets) {
        public UndoCounts {
            if (createdFiles < 0 || modifiedFiles < 0 || deletedFiles < 0 || excludedSecrets < 0) {
                throw new IllegalArgumentException("undo counts must be >= 0");
            }
        }
    }

    public record InterruptCheckpointMeta(
            String sessionId, String reason, int turnWatermark, String undoSnapshotId, long savedAtEpoch) {
        public InterruptCheckpointMeta {
            Objects.requireNonNull(sessionId, "sessionId");
            Objects.requireNonNull(reason, "reason");
            if (turnWatermark < 0 || savedAtEpoch < 0L) {
                throw new IllegalArgumentException("watermark and epoch must be >= 0");
            }
            undoSnapshotId = undoSnapshotId == null ? "" : undoSnapshotId;
        }
    }

    public record SwarmWorkerRow(String workerId, String worktreeName, String state, String scopeSummary) {
        public SwarmWorkerRow {
            Objects.requireNonNull(workerId, "workerId");
            Objects.requireNonNull(worktreeName, "worktreeName");
            Objects.requireNonNull(state, "state");
            scopeSummary = scopeSummary == null ? "" : scopeSummary;
        }
    }

    public record ForgeDrawerSnapshot(
            String leaseDigest,
            int approvalsConsumed,
            UndoCounts undoCounts,
            InterruptCheckpointMeta checkpoint,
            List<DiffHunkPreview> diffHunks,
            List<SwarmWorkerRow> swarmWorkers) {
        public ForgeDrawerSnapshot {
            leaseDigest = leaseDigest == null ? "" : leaseDigest;
            if (approvalsConsumed < 0 || approvalsConsumed > MAX_APPROVALS) {
                throw new IllegalArgumentException("approvalsConsumed must be in [0, " + MAX_APPROVALS + "]");
            }
            Objects.requireNonNull(undoCounts, "undoCounts");
            Objects.requireNonNull(checkpoint, "checkpoint");
            diffHunks = List.copyOf(diffHunks == null ? List.of() : diffHunks);
            swarmWorkers = List.copyOf(swarmWorkers == null ? List.of() : swarmWorkers);
        }
    }

    /** Linear-time scrubber for PEM keys, JWTs/JWEs, BYOK keys, and Authorization/x-api-key headers. */
    public static String scrubSecrets(String raw) {
        return scrubSecretsWithTags(raw, REDACTED, REDACTED, REDACTED);
    }

    /** Shared zero-regex O(n) scrubber preserving 1:1 char offsets (safe with non-ASCII chars). */
    static String scrubSecretsWithTags(String raw, String jwtTag, String keyTag, String headerTag) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String step0 = scrubPemBlocksLinear(raw, keyTag);
        String step1 = scrubJwtsLinear(step0, jwtTag);
        String step2 = scrubPrefixedKeysLinear(step1, keyTag);
        return scrubAuthHeadersLinear(step2, headerTag);
    }

    private static String scrubPemBlocksLinear(String s, String keyTag) {
        int idx = s.indexOf("-----BEGIN ");
        if (idx < 0) {
            return s;
        }
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int pos = 0;
        while (idx >= 0) {
            int headerEnd = -1;
            int limit = Math.min(n, idx + 81);
            for (int k = idx + 11; k < limit; k++) {
                char c = s.charAt(k);
                if (c == '\n' || c == '\r') {
                    break;
                }
                if (c == '-' && s.startsWith("-----", k)) {
                    headerEnd = k;
                    break;
                }
            }
            if (headerEnd >= 0) {
                String label = s.substring(idx + 11, headerEnd);
                if (label.contains("PRIVATE KEY")) {
                    out.append(s, pos, idx);
                    out.append(keyTag);
                    String endMarker = "-----END " + label + "-----";
                    int endIdx = s.indexOf(endMarker, headerEnd + 5);
                    pos = (endIdx >= 0) ? endIdx + endMarker.length() : n;
                    idx = s.indexOf("-----BEGIN ", pos);
                    continue;
                }
            }
            out.append(s, pos, idx + 11);
            pos = idx + 11;
            idx = s.indexOf("-----BEGIN ", pos);
        }
        out.append(s, pos, n);
        return out.toString();
    }

    private static String scrubJwtsLinear(String s, String jwtTag) {
        if (!s.contains("eyJ")) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            if (isJwtRunChar(s.charAt(i))) {
                int j = i;
                while (j < n && isJwtRunChar(s.charAt(j))) {
                    j++;
                }
                out.append(redactJwtRun(s.substring(i, j), jwtTag));
                i = j;
            } else {
                out.append(s.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    private static String redactJwtRun(String run, String jwtTag) {
        if (!run.contains("eyJ")) {
            return run;
        }
        String[] segs = run.split("\\.", -1);
        List<String> out = new ArrayList<>(segs.length);
        int i = 0;
        while (i < segs.length) {
            String seg = segs[i];
            int pos = seg.indexOf("eyJ");
            boolean matched = false;
            while (pos != -1) {
                boolean leftBoundaryOk = (pos == 0 || !isAsciiAlphaNum(seg.charAt(pos - 1)));
                if (leftBoundaryOk && seg.length() - pos - 3 >= 8) {
                    boolean isJwe5 = i + 4 < segs.length
                            && (segs[i + 1].isEmpty() || segs[i + 1].length() >= 8)
                            && segs[i + 2].length() >= 8
                            && segs[i + 3].length() >= 8
                            && segs[i + 4].length() >= 8;
                    boolean isJws3 = i + 2 < segs.length
                            && segs[i + 1].length() >= 8
                            && segs[i + 2].length() >= 8;
                    boolean isUnsignedJws = i + 2 < segs.length
                            && segs[i + 1].length() >= 8
                            && segs[i + 2].isEmpty();
                    if (isJwe5) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        int consume = 5;
                        while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                            consume++;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                    if (isJws3) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        int consume = 3;
                        while (i + consume < segs.length && !segs[i + consume].isEmpty()) {
                            consume++;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                    if (isUnsignedJws) {
                        out.add(seg.substring(0, pos) + jwtTag);
                        i += 3;
                        matched = true;
                        break;
                    }
                }
                pos = seg.indexOf("eyJ", pos + 1);
            }
            if (!matched) {
                out.add(seg);
                i++;
            }
        }
        return String.join(".", out);
    }

    private static String scrubPrefixedKeysLinear(String s, String keyTag) {
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            int matchedEnd = -1;
            if (i == 0 || !isAsciiAlphaNum(s.charAt(i - 1))) {
                for (String prefix : KEY_PREFIXES) {
                    if (s.startsWith(prefix, i)) {
                        int j = i + prefix.length();
                        while (j < n && isKeyChar(s.charAt(j))) {
                            j++;
                        }
                        if (j - (i + prefix.length()) >= 8) {
                            matchedEnd = j;
                            break;
                        }
                    }
                }
            }
            if (matchedEnd >= 0) {
                out.append(keyTag);
                i = matchedEnd;
                continue;
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static String scrubAuthHeadersLinear(String s, String headerTag) {
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            boolean leftBoundaryOk = (i == 0 || !isAsciiAlphaNum(s.charAt(i - 1)));
            if (leftBoundaryOk) {
                int next = tryMatchHeaderOrBearer(s, i, n, out, headerTag);
                if (next > i) {
                    i = next;
                    continue;
                }
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static int tryMatchHeaderOrBearer(
            String s, int start, int n, StringBuilder out, String headerTag) {
        if (s.regionMatches(true, start, "x-api-key", 0, 9)) {
            int p = skipOptionalQuote(s, start + 9, n);
            p = skipHorizontalWs(s, p, n);
            if (p < n && s.charAt(p) == ':') {
                p = skipHorizontalWs(s, p + 1, n);
                int quoteMode = detectQuoteMode(s, p, n);
                int valStart = p + quoteAdvance(quoteMode);
                int valEnd = scanAuthValue(s, valStart, n, quoteMode);
                if (valEnd > valStart) {
                    out.append(s, start, valStart).append(headerTag);
                    return valEnd;
                }
                out.append(s, start, valStart);
                return valStart;
            }
            out.append(s, start, p);
            return p;
        }
        if (s.regionMatches(true, start, "authorization", 0, 13)) {
            int p = skipOptionalQuote(s, start + 13, n);
            p = skipHorizontalWs(s, p, n);
            if (p < n && s.charAt(p) == ':') {
                p = skipHorizontalWs(s, p + 1, n);
                p = skipOptionalQuote(s, p, n);
                int schemeLen = 0;
                if (s.regionMatches(true, p, "bearer", 0, 6)) {
                    schemeLen = 6;
                } else if (s.regionMatches(true, p, "basic", 0, 5)) {
                    schemeLen = 5;
                }
                if (schemeLen > 0) {
                    int afterScheme = p + schemeLen;
                    int afterWs = skipHorizontalWs(s, afterScheme, n);
                    if (afterWs > afterScheme) {
                        int quoteMode = detectQuoteMode(s, afterWs, n);
                        int valStart = afterWs + quoteAdvance(quoteMode);
                        int valEnd = scanAuthValue(s, valStart, n, quoteMode);
                        if (valEnd > valStart) {
                            out.append(s, start, valStart).append(headerTag);
                            return valEnd;
                        }
                        out.append(s, start, valStart);
                        return valStart;
                    }
                    out.append(s, start, afterWs);
                    return afterWs;
                }
                out.append(s, start, p);
                return p;
            }
            out.append(s, start, p);
            return p;
        }
        if (s.regionMatches(true, start, "bearer", 0, 6)) {
            int afterScheme = start + 6;
            int afterWs = skipHorizontalWs(s, afterScheme, n);
            if (afterWs > afterScheme) {
                int quoteMode = detectQuoteMode(s, afterWs, n);
                int valStart = afterWs + quoteAdvance(quoteMode);
                int valEnd = scanAuthValue(s, valStart, n, quoteMode);
                if (looksLikeBearerToken(s, valStart, valEnd)) {
                    out.append(s, start, valStart).append(headerTag);
                    return valEnd;
                }
            }
            out.append(s, start, afterWs);
            return afterWs;
        }
        return start;
    }

    /** 0 = unquoted, 1 = ", 2 = ', 3 = \", 4 = \'. */
    private static int detectQuoteMode(String s, int p, int n) {
        if (p >= n) {
            return 0;
        }
        char c = s.charAt(p);
        if (c == '"') {
            return 1;
        }
        if (c == '\'') {
            return 2;
        }
        if (c == '\\' && p + 1 < n) {
            char next = s.charAt(p + 1);
            if (next == '"') {
                return 3;
            }
            if (next == '\'') {
                return 4;
            }
        }
        return 0;
    }

    private static int quoteAdvance(int quoteMode) {
        return quoteMode == 0 ? 0 : (quoteMode <= 2 ? 1 : 2);
    }

    private static int skipOptionalQuote(String s, int p, int n) {
        return p + quoteAdvance(detectQuoteMode(s, p, n));
    }

    private static int skipHorizontalWs(String s, int p, int n) {
        while (p < n && (s.charAt(p) == ' ' || s.charAt(p) == '\t')) {
            p++;
        }
        return p;
    }

    private static int scanAuthValue(String s, int p, int n, int quoteMode) {
        while (p < n) {
            char c = s.charAt(p);
            if (c <= ' ' || c == '\u007F') {
                break;
            }
            if (quoteMode == 1) {
                if (c == '"') {
                    break;
                }
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == '"' || s.charAt(p + 1) == '\\')) {
                    p += 2;
                    continue;
                }
            } else if (quoteMode == 2) {
                if (c == '\'') {
                    break;
                }
            } else if (quoteMode == 3) {
                if (c == '\\' && p + 1 < n && s.charAt(p + 1) == '"') {
                    break;
                }
            } else if (quoteMode == 4) {
                if (c == '\\' && p + 1 < n && s.charAt(p + 1) == '\'') {
                    break;
                }
            } else {
                if (c == '"' || c == '\'' || c == ',' || c == ';' || c == '}' || c == '{'
                        || c == ']' || c == '[' || c == ')' || c == '<' || c == '>') {
                    break;
                }
            }
            p++;
        }
        return p;
    }

    private static boolean looksLikeBearerToken(String s, int start, int end) {
        int len = end - start;
        if (len < 8) {
            return false;
        }
        if (len >= 20) {
            return true;
        }
        for (int k = start; k < end; k++) {
            char c = s.charAt(k);
            if ((c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
                    || c == '+' || c == '/' || c == '=') {
                return true;
            }
        }
        return false;
    }

    private static boolean isAsciiAlphaNum(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9');
    }

    private static boolean isKeyChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-';
    }

    private static boolean isJwtRunChar(char c) {
        return isKeyChar(c) || c == '.';
    }

    private static String scrubTruncateEscape(String raw, int maxBytes, boolean[] truncFlag) {
        String scrubbed = scrubSecrets(raw);
        String bounded = truncateUtf8(scrubbed, maxBytes);
        if (bounded.length() < scrubbed.length()) {
            truncFlag[0] = true;
        }
        StringBuilder sb = new StringBuilder(bounded.length() + 8);
        for (int i = 0; i < bounded.length(); i++) {
            char c = bounded.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < bounded.length() && Character.isLowSurrogate(bounded.charAt(i + 1))) {
                    sb.append(c).append(bounded.charAt(++i));
                } else {
                    sb.append('\uFFFD');
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                sb.append('\uFFFD');
                continue;
            }
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> sb.append(c < 0x20 ? ' ' : c);
            }
        }
        return sb.toString();
    }

    private static String truncateUtf8(String s, int maxBytes) {
        if (maxBytes <= 0 || s.isEmpty()) {
            return "";
        }
        if (s.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return s;
        }
        int end = Math.min(s.length(), maxBytes);
        while (end > 0) {
            int safeEnd = end;
            if (safeEnd < s.length()
                    && Character.isHighSurrogate(s.charAt(safeEnd - 1))
                    && Character.isLowSurrogate(s.charAt(safeEnd))) {
                safeEnd--;
            }
            if (s.substring(0, safeEnd).getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
                return s.substring(0, safeEnd);
            }
            end -= Math.max(1, end / 16);
        }
        return "";
    }

    /** Project a snapshot into compact UTF-8 JSON guaranteed to be {@code <= MAX_FRAME_BYTES}. */
    public static String projectToJson(ForgeDrawerSnapshot snap) {
        Objects.requireNonNull(snap, "snap");
        int hunkLimit = Math.min(snap.diffHunks().size(), 64);
        int snippetCap = 512;
        boolean baseTruncated = snap.diffHunks().size() > hunkLimit || snap.swarmWorkers().size() > 16;

        while (true) {
            String candidate = buildJson(snap, hunkLimit, snippetCap, baseTruncated);
            if (candidate.getBytes(StandardCharsets.UTF_8).length <= MAX_FRAME_BYTES) {
                return candidate;
            }
            baseTruncated = true;
            if (snippetCap > 64) {
                snippetCap /= 2;
            } else if (hunkLimit > 0) {
                hunkLimit = Math.max(0, hunkLimit / 2 - (hunkLimit == 1 ? 1 : 0));
            } else {
                return buildJson(snap, 0, 0, true);
            }
        }
    }

    private static String buildJson(
            ForgeDrawerSnapshot snap, int hunkLimit, int snippetCap, boolean baseTruncated) {
        boolean[] truncFlag = {baseTruncated};
        String leaseEsc = scrubTruncateEscape(snap.leaseDigest(), 128, truncFlag);
        StringBuilder tail = new StringBuilder(1024);
        UndoCounts u = snap.undoCounts();
        tail.append(",\"undo\":{\"created\":").append(u.createdFiles())
                .append(",\"modified\":").append(u.modifiedFiles())
                .append(",\"deleted\":").append(u.deletedFiles())
                .append(",\"excludedSecrets\":").append(u.excludedSecrets()).append('}');
        InterruptCheckpointMeta c = snap.checkpoint();
        tail.append(",\"checkpoint\":{\"sessionId\":\"").append(scrubTruncateEscape(c.sessionId(), 64, truncFlag))
                .append("\",\"reason\":\"").append(scrubTruncateEscape(c.reason(), 48, truncFlag))
                .append("\",\"turnWatermark\":").append(c.turnWatermark())
                .append(",\"undoSnapshotId\":\"").append(scrubTruncateEscape(c.undoSnapshotId(), 64, truncFlag))
                .append("\",\"savedAtEpoch\":").append(c.savedAtEpoch()).append('}');
        tail.append(",\"hunks\":[");
        for (int i = 0; i < hunkLimit; i++) {
            if (i > 0) {
                tail.append(',');
            }
            DiffHunkPreview h = snap.diffHunks().get(i);
            tail.append("{\"path\":\"").append(scrubTruncateEscape(h.path(), 160, truncFlag))
                    .append("\",\"added\":").append(h.addedLines())
                    .append(",\"removed\":").append(h.removedLines())
                    .append(",\"snippet\":\"").append(scrubTruncateEscape(h.snippet(), snippetCap, truncFlag)).append("\"}");
        }
        tail.append("],\"swarm\":[");
        int swarmLimit = Math.min(snap.swarmWorkers().size(), 16);
        for (int i = 0; i < swarmLimit; i++) {
            if (i > 0) {
                tail.append(',');
            }
            SwarmWorkerRow w = snap.swarmWorkers().get(i);
            tail.append("{\"id\":\"").append(scrubTruncateEscape(w.workerId(), 48, truncFlag))
                    .append("\",\"worktree\":\"").append(scrubTruncateEscape(w.worktreeName(), 64, truncFlag))
                    .append("\",\"state\":\"").append(scrubTruncateEscape(w.state(), 32, truncFlag))
                    .append("\",\"scope\":\"").append(scrubTruncateEscape(w.scopeSummary(), 96, truncFlag)).append("\"}");
        }
        tail.append("]}");
        return "{\"leaseDigest\":\"" + leaseEsc
                + "\",\"approvalsConsumed\":" + snap.approvalsConsumed()
                + ",\"truncated\":" + truncFlag[0]
                + tail;
    }
}
