package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.StrictJson;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Pinned mTLS overlay ops. Forwards to Control {@code handle_overlay_step} when that
 * module is present. Missing Control, bad transport, or oversized payloads fail closed.
 */
public final class OverlayOpLiveHandler {

    public static final String ENV_CONTROL_ROOT = "CHAOS_CONTROL_ROOT";
    public static final int MAX_REQUEST_CHARS = 2_048;
    public static final int MAX_RESPONSE_CHARS = 4_096;
    public static final long HANDLER_TIMEOUT_MS = 5_000L;

    private static final String PYTHON_BRIDGE =
            "import json,sys\n"
                    + "from core.overlay_runtime import handle_overlay_step\n"
                    + "step=json.load(sys.stdin)\n"
                    + "json.dump(handle_overlay_step(step), sys.stdout, separators=(',', ':'), sort_keys=True)\n";

    private OverlayOpLiveHandler() {}

    public static String handle(String requestJson, Map<String, String> env) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        String raw = requestJson == null ? "" : requestJson.trim();
        if (raw.isEmpty() || raw.length() > MAX_REQUEST_CHARS || raw.charAt(0) != '{') {
            return errorJson("", "BAD_REQUEST");
        }
        Map<String, Object> step;
        try {
            step =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            raw, MAX_REQUEST_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
        } catch (RuntimeException ignored) {
            return errorJson("", "BAD_REQUEST");
        }
        String cmd = stringField(step, "op", "cmd");
        if (!isOverlayOp(cmd)) {
            return errorJson(cmd, "OVERLAY_OP_UNKNOWN");
        }
        String transport = stringField(step, "transport");
        if (!MobileOverlayInspectors.TRANSPORT_MTLS.equals(transport)) {
            return errorJson(cmd, "TRANSPORT_PIN_REQUIRED");
        }
        if (egressForbidden(step.get("cloud_key_upload"))
                || egressForbidden(step.get("remote_tunnel"))) {
            return errorJson(cmd, "OVERLAY_EGRESS_FORBIDDEN");
        }
        Path root = resolveControlRoot(safeEnv);
        if (root == null) {
            return errorJson(cmd, "HANDLER_UNAVAILABLE");
        }
        String python = resolvePython();
        if (python.isEmpty()) {
            return errorJson(cmd, "HANDLER_UNAVAILABLE");
        }
        return invokeControl(python, root, raw, cmd, safeEnv);
    }

    static Path resolveControlRoot(Map<String, String> env) {
        String override = trim(env.get(ENV_CONTROL_ROOT));
        if (!override.isEmpty()) {
            return usableControlRoot(Path.of(override));
        }
        String home = System.getProperty("user.home");
        if (home == null || home.trim().isEmpty()) {
            return null;
        }
        return usableControlRoot(Path.of(home, ".local", "share", "chaos-control"));
    }

    private static Path usableControlRoot(Path root) {
        if (root == null) {
            return null;
        }
        try {
            if (Files.isSymbolicLink(root) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            Path core = root.resolve("core");
            if (Files.isSymbolicLink(core) || !Files.isDirectory(core, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            Path module = core.resolve("overlay_runtime.py");
            if (Files.isSymbolicLink(module)
                    || !Files.isRegularFile(module, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            return root.toAbsolutePath().normalize();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static String invokeControl(
            String python, Path root, String requestJson, String cmd, Map<String, String> env) {
        Process process = null;
        try {
            List<String> argv = new ArrayList<String>();
            argv.add(python);
            argv.add("-c");
            argv.add(PYTHON_BRIDGE);
            ProcessBuilder builder = new ProcessBuilder(argv);
            builder.directory(root.toFile());
            builder.redirectErrorStream(true);
            Map<String, String> procEnv = builder.environment();
            procEnv.put("PYTHONPATH", root.toString());
            copyEnv(procEnv, env, "CHAOS_CONTROL_OVERLAY_DIR");
            copyEnv(procEnv, env, "CHAOS_CONTROL_OVERLAY_WORKSPACE");
            process = builder.start();
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write(requestJson.getBytes(StandardCharsets.UTF_8));
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(HANDLER_TIMEOUT_MS);
            try (InputStream stdout = process.getInputStream()) {
                byte[] buf = new byte[512];
                while (true) {
                    while (stdout.available() > 0) {
                        int n = stdout.read(buf, 0, Math.min(buf.length, stdout.available()));
                        if (n < 0) {
                            break;
                        }
                        if (out.size() + n > MAX_RESPONSE_CHARS) {
                            process.destroyForcibly();
                            return errorJson(cmd, "HANDLER_RESPONSE_TOO_LARGE");
                        }
                        out.write(buf, 0, n);
                    }
                    if (process.waitFor(20L, TimeUnit.MILLISECONDS)) {
                        int n;
                        while ((n = stdout.read(buf)) >= 0) {
                            if (out.size() + n > MAX_RESPONSE_CHARS) {
                                return errorJson(cmd, "HANDLER_RESPONSE_TOO_LARGE");
                            }
                            out.write(buf, 0, n);
                        }
                        break;
                    }
                    if (System.nanoTime() >= deadlineNs) {
                        process.destroyForcibly();
                        return errorJson(cmd, "HANDLER_TIMEOUT");
                    }
                }
            }
            String body = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            if (body.isEmpty() || body.charAt(0) != '{' || body.length() > MAX_RESPONSE_CHARS) {
                return errorJson(cmd, "HANDLER_FAILED");
            }
            StrictJson.parseObjectRejectingDuplicateKeys(
                    body, MAX_RESPONSE_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
            return body;
        } catch (Exception ignored) {
            if (process != null) {
                process.destroyForcibly();
            }
            return errorJson(cmd, "HANDLER_FAILED");
        }
    }

    private static void copyEnv(Map<String, String> procEnv, Map<String, String> env, String key) {
        String value = trim(env.get(key));
        if (!value.isEmpty()) {
            procEnv.put(key, value);
        }
    }

    static String resolvePython() {
        String os = System.getProperty("os.name", "");
        boolean windows = os.toLowerCase(java.util.Locale.ROOT).contains("win");
        if (!windows) {
            String trusted = HostSudoSupport.resolveTrustedPython3BinaryPath();
            return trusted == null ? "" : trusted;
        }
        String[] names = new String[] {"python3.exe", "python.exe", "python3", "python"};
        String path = System.getenv("PATH");
        if (path == null || path.isEmpty()) {
            return "";
        }
        String[] dirs = path.split(java.io.File.pathSeparator);
        for (int i = 0; i < names.length; i++) {
            for (int j = 0; j < dirs.length; j++) {
                if (dirs[j] == null || dirs[j].isEmpty()) {
                    continue;
                }
                Path candidate = Path.of(dirs[j], names[i]);
                try {
                    if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                        return candidate.toAbsolutePath().toString();
                    }
                } catch (RuntimeException ignored) {
                    // Try the next PATH entry.
                }
            }
        }
        return "";
    }

    private static boolean egressForbidden(Object value) {
        if (value == null || Boolean.FALSE.equals(value)) {
            return false;
        }
        return true;
    }

    private static boolean isOverlayOp(String cmd) {
        return MobileOverlayInspectors.OP_CHILD_CANCEL.equals(cmd)
                || MobileOverlayInspectors.OP_SHADOW_RESTORE.equals(cmd)
                || MobileOverlayInspectors.OP_MEMFS_RECOMPILE.equals(cmd)
                || MobileOverlayInspectors.OP_LOOP_HALT.equals(cmd);
    }

    private static String stringField(Map<String, Object> map, String... keys) {
        if (map == null) {
            return "";
        }
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof String) {
                return ((String) value).trim();
            }
        }
        return "";
    }

    private static String errorJson(String cmd, String code) {
        StringBuilder sb = new StringBuilder(96);
        sb.append("{\"ok\":false,\"cmd\":");
        appendJson(sb, cmd);
        sb.append(",\"error_code\":");
        appendJson(sb, code);
        sb.append('}');
        return sb.toString();
    }

    private static void appendJson(StringBuilder sb, String value) {
        sb.append('"');
        String text = value == null ? "" : value;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c >= 0x20 && c < 0x7f) {
                sb.append(c);
            }
        }
        sb.append('"');
    }

    private static String trim(String raw) {
        return raw == null ? "" : raw.trim();
    }
}
