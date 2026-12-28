package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.StrictJson;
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
 * Reads a short-lived Control-minted Live token. Never reads static {@code *_API_KEY}
 * environment variables and never accepts a raw {@code AIza} provider key.
 */
public final class LiveEphemeralTokenSource {

    public static final String ENV_TOKEN = "CHAOSTERM_LIVE_EPHEMERAL_TOKEN";
    public static final String ENV_LEDGER = "CHAOS_TOKEN_LEDGER";
    public static final String ENV_SURFACE = "CHAOSTERM_LIVE_SURFACE";
    public static final String ENV_WS_URL = "CHAOSTERM_LIVE_WS_URL";
    public static final String ENV_ZDR = "CHAOSTERM_LIVE_ZDR";
    public static final String ENV_MODEL = "CHAOSTERM_LIVE_MODEL";
    public static final String ENV_THINKING = "CHAOSTERM_LIVE_THINKING_LEVEL";
    public static final long MAX_LEDGER_BYTES = 1_048_576L;

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private LiveEphemeralTokenSource() {}

    public static String readToken(Map<String, String> env, long nowMs) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        String direct = acceptToken(safeEnv.get(ENV_TOKEN));
        if (direct != null) {
            return direct;
        }
        return readLedgerToken(safeEnv.get(ENV_LEDGER), nowMs);
    }

    public static boolean zdrMode(Map<String, String> env) {
        if (env == null) {
            return false;
        }
        String raw = trimToEmpty(env.get(ENV_ZDR)).toLowerCase(java.util.Locale.ROOT);
        return "1".equals(raw) || "true".equals(raw) || "yes".equals(raw);
    }

    static String acceptToken(String raw) {
        String token = trimToEmpty(raw);
        if (token.isEmpty()) {
            return null;
        }
        if (token.regionMatches(true, 0, "AIza", 0, 4)) {
            return null;
        }
        if (token.contains("_API_KEY")) {
            return null;
        }
        return token;
    }

    private static String readLedgerToken(String rawPath, long nowMs) {
        String pathText = trimToEmpty(rawPath);
        if (pathText.isEmpty()) {
            return null;
        }
        Path path = Path.of(pathText);
        try {
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            long size = Files.size(path);
            if (size <= 0L || size > MAX_LEDGER_BYTES) {
                return null;
            }
            byte[] raw;
            try (InputStream in = Files.newInputStream(path, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                raw = in.readNBytes((int) MAX_LEDGER_BYTES);
            }
            String json = new String(raw, StandardCharsets.UTF_8).trim();
            if (json.isEmpty()) {
                return null;
            }
            Map<String, Object> root =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            json, (int) MAX_LEDGER_BYTES, StrictJson.DEFAULT_MAX_DEPTH);
            Object tokensObj = root.get("tokens");
            if (!(tokensObj instanceof Map<?, ?> tokens)) {
                return null;
            }
            for (Map.Entry<?, ?> entry : tokens.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    continue;
                }
                String token = acceptToken(key);
                if (token == null) {
                    continue;
                }
                if (!(entry.getValue() instanceof Map<?, ?> meta)) {
                    continue;
                }
                if (Boolean.TRUE.equals(meta.get("revoked"))) {
                    continue;
                }
                long expires = asLong(meta.get("expires_at_ms"));
                if (expires > 0L && nowMs >= expires) {
                    continue;
                }
                return token;
            }
            return null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text) {
            try {
                return Long.parseLong(text.trim());
            } catch (NumberFormatException ignored) {
                return 0L;
            }
        }
        return 0L;
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }
}
