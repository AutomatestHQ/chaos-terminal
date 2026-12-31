package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LinearSecretScrubber;
import java.nio.charset.StandardCharsets;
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
    private static final String REDACTED = LinearSecretScrubber.DEFAULT_REDACTED_TAG;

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

    /** Linear-time scrubber for PEM keys, JWTs/JWEs, BYOK keys, auth/cookie headers, and URL credentials. */
    public static String scrubSecrets(String raw) {
        return scrubSecretsWithTags(raw, REDACTED, REDACTED, REDACTED);
    }

    /** Shared zero-regex O(n) scrubber preserving 1:1 char offsets (safe with non-ASCII chars). */
    static String scrubSecretsWithTags(String raw, String jwtTag, String keyTag, String headerTag) {
        return LinearSecretScrubber.scrubSecretsWithTags(raw, jwtTag, keyTag, headerTag);
    }

    /** Strict O(n) auth/cookie/X-API-Key/URL-credential scrubber delegating to {@link LinearSecretScrubber}. */
    static String scrubAuthHeadersLinear(String s, String headerTag) {
        return LinearSecretScrubber.scrubAuthHeadersLinear(s, headerTag);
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
