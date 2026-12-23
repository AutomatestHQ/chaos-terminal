package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.StreamingLeaseHud;
import io.shafthq.chaosterm.core.StrictJson;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import java.util.Set;

/**
 * Reads a zero-secret streaming-lease snapshot for the mobile HUD.
 *
 * <p>Priority: explicit {@code CHAOSTERM_STREAMING_LEASE_*} operator override, then a
 * bounded status JSON file, then the latest ChaosControl relay WORM denial record.
 * Campaign lease tokens and audit secrets are never copied into the snapshot.
 */
public final class StreamingLeaseLiveSource {

    public static final String ENV_TTL_MS = "CHAOSTERM_STREAMING_LEASE_TTL_MS";
    public static final String ENV_DENIAL = "CHAOSTERM_STREAMING_LEASE_DENIAL";
    public static final String ENV_STATUS_FILE = "CHAOSTERM_STREAMING_LEASE_STATUS_FILE";
    public static final String ENV_AUDIT_PATH = "CHAOS_RELAY_AUDIT_PATH";
    public static final long MAX_STATUS_FILE_BYTES = 4_096L;
    public static final long MAX_AUDIT_TAIL_BYTES = 65_536L;
    public static final long AUDIT_DENIAL_MAX_AGE_MS = 15_000L;

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    public record Snapshot(long remainingTtlMs, String denialLayer) {
        public Snapshot {
            remainingTtlMs = Math.max(0L, remainingTtlMs);
            denialLayer = StreamingLeaseHud.normalizeLayer(denialLayer);
        }

        public boolean visible() {
            return remainingTtlMs > 0L || !denialLayer.isEmpty();
        }
    }

    private StreamingLeaseLiveSource() {}

    public static Snapshot read(Map<String, String> env, long nowMs) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        Snapshot override = readEnvOverride(safeEnv);
        if (override != null) {
            return override;
        }
        Snapshot status = readStatusFile(safeEnv, nowMs);
        String auditLayer = readLatestAuditDenial(safeEnv, nowMs);
        if (status != null) {
            String layer = !status.denialLayer().isEmpty() ? status.denialLayer() : auditLayer;
            return new Snapshot(status.remainingTtlMs(), layer);
        }
        return new Snapshot(0L, auditLayer);
    }

    public static Path defaultAuditPath() {
        return Path.of(System.getProperty("java.io.tmpdir"), "chaos-control-relay", "access.jsonl");
    }

    private static Snapshot readEnvOverride(Map<String, String> env) {
        String denial = trimToEmpty(env.get(ENV_DENIAL));
        String ttlRaw = trimToEmpty(env.get(ENV_TTL_MS));
        if (denial.isEmpty() && ttlRaw.isEmpty()) {
            return null;
        }
        long ttlMs = 0L;
        if (!ttlRaw.isEmpty()) {
            try {
                ttlMs = Long.parseLong(ttlRaw);
            } catch (NumberFormatException ignored) {
                ttlMs = 0L;
            }
        }
        return new Snapshot(ttlMs, denial);
    }

    private static Snapshot readStatusFile(Map<String, String> env, long nowMs) {
        String rawPath = trimToEmpty(env.get(ENV_STATUS_FILE));
        if (rawPath.isEmpty()) {
            return null;
        }
        String json = readBoundedRegularFile(Path.of(rawPath), MAX_STATUS_FILE_BYTES);
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            Map<String, Object> obj = StrictJson.parseObject(json, (int) MAX_STATUS_FILE_BYTES, 4);
            long expires = longField(obj, "expires_at_ms", -1L);
            long remaining = longField(obj, "remainingTtlMs", -1L);
            if (expires >= 0L && nowMs >= expires) {
                remaining = 0L;
            } else if (remaining < 0L) {
                remaining = expires < 0L ? 0L : Math.max(0L, expires - nowMs);
            }
            Object layerRaw = obj.get("denialLayer");
            if (layerRaw == null) {
                layerRaw = obj.get("denial_layer");
            }
            String layer = layerRaw instanceof String s ? s : "";
            if (expires >= 0L && nowMs - expires > AUDIT_DENIAL_MAX_AGE_MS) {
                layer = "";
            }
            return new Snapshot(remaining, layer);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static String readLatestAuditDenial(Map<String, String> env, long nowMs) {
        String rawPath = trimToEmpty(env.get(ENV_AUDIT_PATH));
        if (rawPath.isEmpty()) {
            return "";
        }
        Path path = Path.of(rawPath);
        String tail = readBoundedTail(path, MAX_AUDIT_TAIL_BYTES);
        if (tail == null || tail.isBlank()) {
            return "";
        }
        String[] lines = tail.split("\n");
        for (int i = lines.length - 1; i >= 0; i--) {
            String line = lines[i].trim();
            if (line.isEmpty()) {
                continue;
            }
            try {
                Map<String, Object> obj = StrictJson.parseObject(line, (int) MAX_AUDIT_TAIL_BYTES, 6);
                Object decision = obj.get("decision");
                Object layer = obj.get("denial_layer");
                Object data = obj.get("data");
                if (data instanceof Map<?, ?> nested) {
                    if (!(decision instanceof String)) {
                        decision = nested.get("decision");
                    }
                    if (!(layer instanceof String nestedLayer) || nestedLayer.isEmpty()) {
                        layer = nested.get("denial_layer");
                    }
                }
                if (!(decision instanceof String decisionText)) {
                    return "";
                }
                if (!"DENY".equals(decisionText)) {
                    return "";
                }
                long tsMs = longField(obj, "ts_ms", -1L);
                if (tsMs < 0L && data instanceof Map<?, ?> nestedTs) {
                    Object nestedTsRaw = nestedTs.get("ts_ms");
                    if (nestedTsRaw instanceof Number n) {
                        tsMs = n.longValue();
                    }
                }
                if (tsMs < 0L || nowMs - tsMs > AUDIT_DENIAL_MAX_AGE_MS) {
                    return "";
                }
                return layer instanceof String s ? StreamingLeaseHud.normalizeLayer(s) : "";
            } catch (RuntimeException ignored) {
                return "";
            }
        }
        return "";
    }

    private static String readBoundedRegularFile(Path path, long maxBytes) {
        try {
            if (path == null
                    || Files.isSymbolicLink(path)
                    || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            long size = Files.size(path);
            if (size <= 0L || size > maxBytes) {
                return null;
            }
            try (InputStream in = Files.newInputStream(path, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                byte[] buf = in.readNBytes((int) maxBytes + 1);
                if (buf.length > maxBytes) {
                    return null;
                }
                return new String(buf, StandardCharsets.UTF_8);
            }
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    private static String readBoundedTail(Path path, long maxBytes) {
        try {
            if (path == null
                    || Files.isSymbolicLink(path)
                    || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            long size = Files.size(path);
            if (size <= 0L) {
                return null;
            }
            long start = Math.max(0L, size - maxBytes);
            try (InputStream in = Files.newInputStream(path, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                if (start > 0L) {
                    long skipped = in.skip(start);
                    if (skipped < start) {
                        return null;
                    }
                }
                byte[] buf = in.readNBytes((int) Math.min(maxBytes, size - start) + 1);
                String text = new String(buf, StandardCharsets.UTF_8);
                if (start > 0L) {
                    int nl = text.indexOf('\n');
                    if (nl >= 0 && nl + 1 < text.length()) {
                        text = text.substring(nl + 1);
                    }
                }
                return text;
            }
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    private static long longField(Map<String, Object> obj, String key, long fallback) {
        Object raw = obj.get(key);
        if (raw instanceof Number n) {
            return n.longValue();
        }
        if (raw instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    private static String trimToEmpty(String raw) {
        return raw == null ? "" : raw.trim();
    }
}
