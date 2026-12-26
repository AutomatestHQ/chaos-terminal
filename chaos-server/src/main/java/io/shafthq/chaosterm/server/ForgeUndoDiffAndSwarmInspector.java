package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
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
        "AKIA", "AIza"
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

    /** Linear-time scrubber for JWTs, provider BYOK keys, and Bearer/x-api-key values. */
    public static String scrubSecrets(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String step1 = scrubJwtsLinear(raw);
        String step2 = scrubPrefixedKeysLinear(step1);
        return scrubAuthHeaders(step2);
    }

    private static String scrubJwtsLinear(String s) {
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
                out.append(redactJwtRun(s.substring(i, j)));
                i = j;
            } else {
                out.append(s.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    private static String redactJwtRun(String run) {
        if (!run.contains("eyJ")) {
            return run;
        }
        String[] segs = run.split("\\.", -1);
        List<String> out = new ArrayList<>(segs.length);
        int i = 0;
        while (i < segs.length) {
            String seg = segs[i];
            int pos = seg.indexOf("eyJ");
            if (pos != -1
                    && seg.length() - pos - 3 >= 10
                    && i + 2 < segs.length
                    && segs[i + 1].length() >= 10
                    && segs[i + 2].length() >= 10) {
                out.add(seg.substring(0, pos) + REDACTED);
                i += 3;
                continue;
            }
            out.add(seg);
            i++;
        }
        return String.join(".", out);
    }

    private static String scrubPrefixedKeysLinear(String s) {
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            String matched = null;
            for (String prefix : KEY_PREFIXES) {
                if (s.startsWith(prefix, i) && (i == 0 || !isAsciiAlphaNum(s.charAt(i - 1)))) {
                    matched = prefix;
                    break;
                }
            }
            if (matched != null) {
                int j = i + matched.length();
                while (j < n && isKeyChar(s.charAt(j))) {
                    j++;
                }
                if (j - (i + matched.length()) >= 8) {
                    out.append(REDACTED);
                    i = j;
                    continue;
                }
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static String scrubAuthHeaders(String s) {
        String lower = s.toLowerCase(Locale.ROOT);
        String[] markers = {"authorization: bearer ", "x-api-key: "};
        String cur = s;
        for (String marker : markers) {
            String curLower = lower;
            int idx = curLower.indexOf(marker);
            if (idx < 0) {
                continue;
            }
            StringBuilder sb = new StringBuilder(cur.length());
            int pos = 0;
            while (idx >= 0) {
                sb.append(cur, pos, idx + marker.length());
                int end = idx + marker.length();
                while (end < cur.length() && isAuthTokenChar(cur.charAt(end))) {
                    end++;
                }
                sb.append(REDACTED);
                pos = end;
                idx = curLower.indexOf(marker, pos);
            }
            sb.append(cur, pos, cur.length());
            cur = sb.toString();
            lower = cur.toLowerCase(Locale.ROOT);
        }
        return cur;
    }

    private static boolean isAsciiAlphaNum(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9');
    }

    private static boolean isKeyChar(char c) {
        return isAsciiAlphaNum(c)
                || c == '_'
                || c == '-';
    }

    private static boolean isAuthTokenChar(char c) {
        return isKeyChar(c) || c == '.' || c == '+' || c == '/' || c == '=';
    }

    private static boolean isJwtRunChar(char c) {
        return isKeyChar(c) || c == '.';
    }

    private static String scrubTruncateEscape(String raw, int maxBytes) {
        String scrubbed = scrubSecrets(raw);
        String bounded = truncateUtf8(scrubbed, maxBytes);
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
        boolean truncated = snap.diffHunks().size() > hunkLimit || snap.swarmWorkers().size() > 16;

        while (true) {
            String candidate = buildJson(snap, hunkLimit, snippetCap, truncated);
            if (candidate.getBytes(StandardCharsets.UTF_8).length <= MAX_FRAME_BYTES) {
                return candidate;
            }
            truncated = true;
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
            ForgeDrawerSnapshot snap, int hunkLimit, int snippetCap, boolean truncated) {
        StringBuilder sb = new StringBuilder(1024);
        sb.append("{\"leaseDigest\":\"").append(scrubTruncateEscape(snap.leaseDigest(), 128)).append('"');
        sb.append(",\"approvalsConsumed\":").append(snap.approvalsConsumed());
        sb.append(",\"truncated\":").append(truncated);
        UndoCounts u = snap.undoCounts();
        sb.append(",\"undo\":{\"created\":").append(u.createdFiles())
                .append(",\"modified\":").append(u.modifiedFiles())
                .append(",\"deleted\":").append(u.deletedFiles())
                .append(",\"excludedSecrets\":").append(u.excludedSecrets()).append('}');
        InterruptCheckpointMeta c = snap.checkpoint();
        sb.append(",\"checkpoint\":{\"sessionId\":\"").append(scrubTruncateEscape(c.sessionId(), 64))
                .append("\",\"reason\":\"").append(scrubTruncateEscape(c.reason(), 48))
                .append("\",\"turnWatermark\":").append(c.turnWatermark())
                .append(",\"undoSnapshotId\":\"").append(scrubTruncateEscape(c.undoSnapshotId(), 64))
                .append("\",\"savedAtEpoch\":").append(c.savedAtEpoch()).append('}');
        sb.append(",\"hunks\":[");
        for (int i = 0; i < hunkLimit; i++) {
            if (i > 0) {
                sb.append(',');
            }
            DiffHunkPreview h = snap.diffHunks().get(i);
            sb.append("{\"path\":\"").append(scrubTruncateEscape(h.path(), 160))
                    .append("\",\"added\":").append(h.addedLines())
                    .append(",\"removed\":").append(h.removedLines())
                    .append(",\"snippet\":\"").append(scrubTruncateEscape(h.snippet(), snippetCap)).append("\"}");
        }
        sb.append("],\"swarm\":[");
        int swarmLimit = Math.min(snap.swarmWorkers().size(), 16);
        for (int i = 0; i < swarmLimit; i++) {
            if (i > 0) {
                sb.append(',');
            }
            SwarmWorkerRow w = snap.swarmWorkers().get(i);
            sb.append("{\"id\":\"").append(scrubTruncateEscape(w.workerId(), 48))
                    .append("\",\"worktree\":\"").append(scrubTruncateEscape(w.worktreeName(), 64))
                    .append("\",\"state\":\"").append(scrubTruncateEscape(w.state(), 32))
                    .append("\",\"scope\":\"").append(scrubTruncateEscape(w.scopeSummary(), 96)).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }
}
