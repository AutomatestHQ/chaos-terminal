package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.BrowserGuardPillMapper;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Bounded companion HUD probe for {@code --status-json} and the live overlay broadcast.
 * Emits no paths, cmdlines, or secrets. Optional operator overrides win over local {@code /proc} scans.
 */
public final class CompanionHudLiveSource {

    public static final String ENV_MCP_ALERT = "CHAOSTERM_MCP_POLICY_ALERT";
    public static final String ENV_MCP_ALLOWLIST = "CHAOSTERM_MCP_POLICY_ALLOWLIST";
    public static final String ENV_MCP_AUDIT_HOST = "CHAOSTERM_MCP_AUDIT_HOST";
    public static final String ENV_LSP_HEAP = "CHAOSTERM_LSP_HEAP_ALERT";
    private static final int MAX_PROC_CMDLINE_BYTES = 2_048;
    private static final int MAX_PROC_META_BYTES = 4_096;
    private static final Set<String> VALUE_TAKING_LAUNCHER_FLAGS =
            Set.of(
                    "--registry",
                    "--cache",
                    "--index-url",
                    "--extra-index-url",
                    "--default-index",
                    "--env-file",
                    "--python",
                    "-w",
                    "--workspace",
                    "--with-requirements",
                    "--with-editable",
                    "--find-links",
                    "-f",
                    "--config",
                    "--script-shell",
                    "--call",
                    "-c",
                    "--userconfig",
                    "--prefix",
                    "-C",
                    "--dir",
                    "--loglevel");
    public static final String ENV_BROWSER_GUARD = "CHAOSTERM_BROWSER_GUARD_JSON";
    public static final String ENV_STATUS_FILE = "CHAOSTERM_COMPANION_STATUS_FILE";
    public static final String ENV_STATUS_ROOT = "CHAOSTERM_COMPANION_STATUS_ROOT";
    public static final String ENV_CONTROL_STATUS_FILE = "CHAOS_CONTROL_HUD_STATUS_FILE";
    public static final String ENV_KEEPALIVE_URL = "CHAOSTERM_MCP_KEEPALIVE_URL";
    public static final String ENV_ACP_ERROR_CODE = "CHAOSTERM_ACP_ERROR_CODE";
    public static final String ENV_MODEL_LIFECYCLE_JSON = "CHAOSTERM_MODEL_LIFECYCLE_JSON";
    public static final long LSP_HEAP_ALERT_BYTES = 1_536L * 1024L * 1024L;
    public static final int MAX_PROC_SCAN = 1_024;
    public static final long MAX_STATUS_FILE_BYTES = 4_096L;
    public static final long DEFAULT_CONTROL_HUD_MAX_AGE_MS = 120_000L;
    public static final int KEEPALIVE_TIMEOUT_MS = 200;

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private CompanionHudLiveSource() {}

    static final class McpPolicyFinding {
        final String alert;
        final String pkg;
        final String scope;

        McpPolicyFinding(String alert, String pkg, String scope) {
            this.alert = alert;
            this.pkg = CompanionHudAlerts.sanitizeMcpPackage(pkg);
            this.scope = CompanionHudAlerts.normalizeMcpScope(scope);
        }

        static McpPolicyFinding none() {
            return new McpPolicyFinding(null, "", "");
        }
    }

    public static CompanionHudAlerts.Snapshot read(Map<String, String> env) {
        return read(env, Collections.emptySet());
    }

    public static CompanionHudAlerts.Snapshot read(
            Map<String, String> env, Set<Long> managedSessionRootPids) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        CompanionHudAlerts.Snapshot fileSnap = readStatusFile(safeEnv);
        String mcp = CompanionHudAlerts.normalizeMcpAlert(trimToEmpty(safeEnv.get(ENV_MCP_ALERT)));
        String mcpPkg = "";
        String mcpScope = "";
        Boolean lspOverride = parseBoolOverride(safeEnv.get(ENV_LSP_HEAP));
        BrowserGuardPillMapper.GuardSnapshot guard = parseGuardOverride(safeEnv.get(ENV_BROWSER_GUARD));
        CompanionHudAlerts.KernelSandbox kernel = CompanionHudAlerts.KernelSandbox.empty();
        CompanionHudAlerts.CwvLast cwv = CompanionHudAlerts.CwvLast.empty();
        CompanionHudAlerts.MobileBridge bridge = CompanionHudAlerts.MobileBridge.empty();
        CompanionHudAlerts.DurableQueue dq = CompanionHudAlerts.DurableQueue.empty();
        CompanionHudAlerts.UsageBudget budget = CompanionHudAlerts.UsageBudget.empty();
        CompanionHudAlerts.StuckDetector stuck = CompanionHudAlerts.StuckDetector.empty();
        String tier = "";
        if (fileSnap != null) {
            if (mcp == null) {
                mcp = fileSnap.mcpPolicyAlert();
                mcpPkg = fileSnap.mcpPolicyPackage();
                mcpScope = fileSnap.mcpPolicyScope();
            }
            if (lspOverride == null) {
                lspOverride = Boolean.valueOf(fileSnap.lspHeapAlert());
            }
            if (guard == null) {
                guard = fileSnap.browserGuard();
            }
            kernel = fileSnap.kernelSandbox();
            cwv = fileSnap.cwvLast();
            bridge = fileSnap.mobileBridge();
            dq = fileSnap.durableQueue();
            budget = fileSnap.usageBudget();
            stuck = fileSnap.stuckDetector();
            tier = fileSnap.isolationTier();
        }
        CompanionHudAlerts.Snapshot controlSnap = readControlHudFile(safeEnv);
        if (controlSnap != null && hasControlHudFields(controlSnap)) {
            if (controlSnap.kernelSandbox().visible()) {
                kernel = controlSnap.kernelSandbox();
            }
            if (controlSnap.cwvLast().sampled()) {
                cwv = controlSnap.cwvLast();
            }
            if (controlSnap.mobileBridge().visible()) {
                bridge = controlSnap.mobileBridge();
            }
            if (controlSnap.durableQueue().visible()) {
                dq = controlSnap.durableQueue();
            }
            if (controlSnap.usageBudget().visible()) {
                budget = controlSnap.usageBudget();
            }
            if (controlSnap.stuckDetector().visible()) {
                stuck = controlSnap.stuckDetector();
            }
            if (!controlSnap.isolationTier().isEmpty()) {
                tier = controlSnap.isolationTier();
            }
        }
        if (mcp == null) {
            Set<String> allowlist = parseMcpAllowlist(safeEnv.get(ENV_MCP_ALLOWLIST));
            boolean auditHost = Boolean.TRUE.equals(parseBoolOverride(safeEnv.get(ENV_MCP_AUDIT_HOST)));
            McpPolicyFinding finding =
                    scanMcpPolicy(Path.of("/proc"), managedSessionRootPids, allowlist, auditHost);
            mcp = finding.alert;
            mcpPkg = finding.pkg;
            mcpScope = finding.scope;
        }
        boolean lsp = lspOverride != null ? lspOverride.booleanValue() : scanLspHeapAlert();
        if (guard == null) {
            guard = BrowserGuardPillMapper.GuardSnapshot.empty();
        }
        Integer acpOverride = parseIntOverride(safeEnv.get(ENV_ACP_ERROR_CODE));
        if (acpOverride != null) {
            budget = new CompanionHudAlerts.UsageBudget(budget.pct(), acpOverride.intValue());
        }
        return new CompanionHudAlerts.Snapshot(
                mcp, lsp, guard, kernel, cwv, bridge, dq, budget, stuck, tier, mcpPkg, mcpScope);
    }

    public static MobileOverlayInspectors.Snapshot readOverlay(Map<String, String> env) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        MobileOverlayInspectors.Snapshot overlay = MobileOverlayInspectors.Snapshot.empty();
        String companionJson = readBoundedRawJson(resolveCompanionStatusPath(safeEnv));
        if (companionJson != null) {
            overlay = MobileOverlayInspectors.parseStatusJson(companionJson);
        }
        String controlJson = readControlHudRawJson(safeEnv, System.currentTimeMillis());
        if (controlJson != null) {
            MobileOverlayInspectors.Snapshot controlOverlay =
                    MobileOverlayInspectors.parseStatusJson(controlJson);
            if (controlOverlay.visible()) {
                overlay = controlOverlay;
            }
        }
        return overlay;
    }

    public static String readPublishedOverlayJson(Map<String, String> env) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        String controlJson = readControlHudRawJson(safeEnv, System.currentTimeMillis());
        if (controlJson != null) {
            return controlJson;
        }
        String companionJson = readBoundedRawJson(resolveCompanionStatusPath(safeEnv));
        return companionJson == null ? "" : companionJson;
    }

    /**
     * Reads optional model lifecycle JSON from {@link #ENV_MODEL_LIFECYCLE_JSON} or from the
     * {@code model_lifecycle} object in the companion status file, validates it through
     * {@link ModelLifecycleAndEvalDeltaFrame#buildHudFrameJson}, and returns the UTF-8 JSON string.
     * Returns {@code null} when absent or invalid so callers fail safe.
     */
    public static String readModelLifecycleFrameJson(Map<String, String> env) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        try {
            Map<?, ?> obj = null;
            String rawEnv = trimToEmpty(safeEnv.get(ENV_MODEL_LIFECYCLE_JSON));
            if (!rawEnv.isEmpty()) {
                obj =
                        StrictJson.parseObjectRejectingDuplicateKeys(
                                rawEnv, (int) MAX_STATUS_FILE_BYTES, StrictJson.DEFAULT_MAX_DEPTH);
            } else {
                String companionJson = readBoundedRawJson(resolveCompanionStatusPath(safeEnv));
                if (companionJson != null) {
                    Map<String, Object> root =
                            StrictJson.parseObjectRejectingDuplicateKeys(
                                    companionJson,
                                    (int) MAX_STATUS_FILE_BYTES,
                                    StrictJson.DEFAULT_MAX_DEPTH);
                    Object nested = root.get("model_lifecycle");
                    if (nested instanceof Map<?, ?> nestedMap) {
                        obj = nestedMap;
                    }
                }
            }
            if (obj == null) {
                return null;
            }
            String label = StrictJson.reqString(obj, "label");
            ModelLifecycleAndEvalDeltaFrame.LifecycleStage stage =
                    ModelLifecycleAndEvalDeltaFrame.LifecycleStage.valueOf(
                            StrictJson.reqString(obj, "stage").trim().toUpperCase(Locale.ROOT));
            ModelLifecycleAndEvalDeltaFrame.CostTier costTier =
                    ModelLifecycleAndEvalDeltaFrame.CostTier.valueOf(
                            StrictJson.reqString(obj, "costTier").trim().toUpperCase(Locale.ROOT));
            String accentHex = StrictJson.reqString(obj, "accentHex");
            Integer vramUsedMib = StrictJson.optInt(obj, "vramUsedMib");
            if (vramUsedMib == null) {
                return null;
            }
            double spentCredits = reqFiniteDouble(obj, "spentCredits");
            double budgetCredits = reqFiniteDouble(obj, "budgetCredits");
            double evalDelta = reqFiniteDouble(obj, "evalDelta");
            byte[] frameBytes =
                    ModelLifecycleAndEvalDeltaFrame.buildHudFrameJson(
                            label,
                            stage,
                            costTier,
                            accentHex,
                            vramUsedMib.intValue(),
                            spentCredits,
                            budgetCredits,
                            evalDelta);
            return new String(frameBytes, StandardCharsets.UTF_8);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static double reqFiniteDouble(Map<?, ?> map, String key) {
        Object v = map.get(key);
        if (!(v instanceof Number n)) {
            throw new IllegalArgumentException("Expected numeric field for " + key);
        }
        double d = n.doubleValue();
        if (!Double.isFinite(d)) {
            throw new IllegalArgumentException("Expected finite numeric field for " + key);
        }
        return d;
    }

    public static boolean pingKeepAlive(Map<String, String> env, TransportRetryPolicy policy, long nowMs) {
        String url = env == null ? "" : trimToEmpty(env.get(ENV_KEEPALIVE_URL));
        if (url.isEmpty()) {
            if (policy != null) {
                policy.onHealthy(nowMs);
            }
            return true;
        }
        HttpURLConnection conn = null;
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                if (policy != null) {
                    policy.onDrop();
                }
                return false;
            }
            if (!isLoopbackKeepAliveTarget(uri)) {
                if (policy != null) {
                    policy.onDrop();
                }
                return false;
            }
            conn = (HttpURLConnection) uri.toURL().openConnection();
            conn.setConnectTimeout(KEEPALIVE_TIMEOUT_MS);
            conn.setReadTimeout(KEEPALIVE_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("GET");
            int status = conn.getResponseCode();
            boolean ok = TransportRetryPolicy.isKeepAliveAccepted(status);
            if (policy != null) {
                if (ok) {
                    policy.onHealthy(nowMs);
                } else {
                    policy.onDrop();
                }
            }
            return ok;
        } catch (Exception ignored) {
            if (policy != null) {
                policy.onDrop();
            }
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    static String scanMcpPolicyAlert() {
        return scanMcpPolicy(Path.of("/proc"), Collections.emptySet(), Collections.emptySet(), false).alert;
    }

    static McpPolicyFinding scanMcpPolicy(
            Path proc, Set<Long> managedSessionRootPids, Set<String> allowlist) {
        return scanMcpPolicy(proc, managedSessionRootPids, allowlist, false);
    }

    static McpPolicyFinding scanMcpPolicy(
            Path proc,
            Set<Long> managedSessionRootPids,
            Set<String> allowlist,
            boolean auditHost) {
        if (proc == null || !Files.isDirectory(proc)) {
            return McpPolicyFinding.none();
        }
        Map<Long, List<Long>> childrenByParent = new HashMap<>();
        List<Long> unpinnedPids = new ArrayList<>();
        Map<Long, String> unpinnedPkgByPid = new HashMap<>();
        int scanned = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(proc)) {
            for (Path pidDir : stream) {
                if (scanned >= MAX_PROC_SCAN) {
                    break;
                }
                String name = pidDir.getFileName().toString();
                if (!isPidName(name)) {
                    continue;
                }
                scanned++;
                long pid;
                try {
                    pid = Long.parseLong(name);
                } catch (NumberFormatException ignored) {
                    continue;
                }
                String cmdline = readCmdline(pidDir.resolve("cmdline"));
                if (cmdline.isEmpty()) {
                    continue;
                }
                String lower = cmdline.toLowerCase(Locale.ROOT);
                if (looksCopyleft(lower)) {
                    return new McpPolicyFinding(CompanionHudAlerts.ALERT_COPYLEFT, "", "");
                }
                long ppid = readPpid(pidDir.resolve("stat"));
                if (ppid > 0L) {
                    childrenByParent.computeIfAbsent(ppid, k -> new ArrayList<>()).add(pid);
                }
                String offendingPkg = findUnpinnedMcpPackage(cmdline, allowlist);
                if (offendingPkg != null) {
                    unpinnedPids.add(pid);
                    unpinnedPkgByPid.put(pid, offendingPkg);
                }
            }
        } catch (IOException ignored) {
            return resolveUnpinnedFinding(
                    unpinnedPids,
                    unpinnedPkgByPid,
                    childrenByParent,
                    managedSessionRootPids,
                    auditHost);
        }
        return resolveUnpinnedFinding(
                unpinnedPids,
                unpinnedPkgByPid,
                childrenByParent,
                managedSessionRootPids,
                auditHost);
    }

    private static McpPolicyFinding resolveUnpinnedFinding(
            List<Long> unpinnedPids,
            Map<Long, String> unpinnedPkgByPid,
            Map<Long, List<Long>> childrenByParent,
            Set<Long> managedSessionRootPids,
            boolean auditHost) {
        if (unpinnedPids.isEmpty()) {
            return McpPolicyFinding.none();
        }
        Collections.sort(unpinnedPids);
        Set<Long> sessionPids = computeSessionTreePids(managedSessionRootPids, childrenByParent);
        for (Long pid : unpinnedPids) {
            if (sessionPids.contains(pid)) {
                return new McpPolicyFinding(
                        CompanionHudAlerts.ALERT_UNPINNED,
                        unpinnedPkgByPid.getOrDefault(pid, ""),
                        CompanionHudAlerts.SCOPE_SESSION);
            }
        }
        if (!auditHost) {
            return McpPolicyFinding.none();
        }
        Long hostPid = unpinnedPids.get(0);
        return new McpPolicyFinding(
                CompanionHudAlerts.ALERT_UNPINNED,
                unpinnedPkgByPid.getOrDefault(hostPid, ""),
                CompanionHudAlerts.SCOPE_HOST);
    }

    private static Set<Long> computeSessionTreePids(
            Set<Long> roots, Map<Long, List<Long>> childrenByParent) {
        if (roots == null || roots.isEmpty()) {
            return Collections.emptySet();
        }
        Set<Long> visited = new HashSet<>();
        Deque<Long> queue = new ArrayDeque<>();
        for (Long root : roots) {
            if (root != null && root > 0L && visited.add(root)) {
                queue.add(root);
            }
        }
        while (!queue.isEmpty()) {
            Long current = queue.poll();
            List<Long> children = childrenByParent.get(current);
            if (children == null) {
                continue;
            }
            for (Long child : children) {
                if (visited.size() >= MAX_PROC_SCAN) {
                    return visited;
                }
                if (visited.add(child)) {
                    queue.add(child);
                }
            }
        }
        return visited;
    }

    static Set<String> parseMcpAllowlist(String raw) {
        String trimmed = trimToEmpty(raw);
        if (trimmed.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> out = new HashSet<>();
        String[] parts = trimmed.split(",");
        for (String part : parts) {
            String clean = CompanionHudAlerts.sanitizeMcpPackage(part);
            if (!clean.isEmpty()) {
                out.add(clean.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    static boolean isAllowlisted(String sanitizedPkg, Set<String> allowlist) {
        if (sanitizedPkg == null || sanitizedPkg.isEmpty() || allowlist == null || allowlist.isEmpty()) {
            return false;
        }
        String lower = sanitizedPkg.toLowerCase(Locale.ROOT);
        if (allowlist.contains(lower)) {
            return true;
        }
        // Bare package name in allowlist (e.g., "chrome-devtools-mcp" or "@scope/pkg")
        // matches any version/tag suffix (e.g., "chrome-devtools-mcp@latest").
        int tagAt = lower.indexOf('@', lower.startsWith("@") ? 1 : 0);
        if (tagAt > 0 && !lower.startsWith("git+https://")) {
            return allowlist.contains(lower.substring(0, tagAt));
        }
        return false;
    }

    static boolean scanLspHeapAlert() {
        Path proc = Path.of("/proc");
        if (!Files.isDirectory(proc)) {
            return false;
        }
        long rssBytes = 0L;
        int scanned = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(proc)) {
            for (Path pidDir : stream) {
                if (scanned >= MAX_PROC_SCAN) {
                    break;
                }
                String name = pidDir.getFileName().toString();
                if (!isPidName(name)) {
                    continue;
                }
                scanned++;
                String cmdline = readCmdline(pidDir.resolve("cmdline")).toLowerCase(Locale.ROOT);
                if (!looksLanguageServer(cmdline)) {
                    continue;
                }
                rssBytes += readVmRssBytes(pidDir.resolve("status"));
                if (rssBytes > LSP_HEAP_ALERT_BYTES) {
                    return true;
                }
            }
        } catch (IOException ignored) {
            return false;
        }
        return rssBytes > LSP_HEAP_ALERT_BYTES;
    }

    private static CompanionHudAlerts.Snapshot readStatusFile(Map<String, String> env) {
        return readBoundedHudJson(resolveCompanionStatusPath(env));
    }

    private static Path resolveCompanionStatusPath(Map<String, String> env) {
        String rawPath = trimToEmpty(env.get(ENV_STATUS_FILE));
        if (rawPath.isEmpty()) {
            return null;
        }
        return resolveStatusFile(safePath(rawPath), env);
    }

    static Path controlHudPath(Map<String, String> env) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        if (!safeEnv.containsKey(ENV_CONTROL_STATUS_FILE)) {
            return null;
        }
        String raw = trimToEmpty(safeEnv.get(ENV_CONTROL_STATUS_FILE));
        return raw.isEmpty() ? null : safePath(raw);
    }

    static boolean isFreshControlHudFile(Path path, boolean explicitEnvOverride, long nowMs) {
        if (path == null) {
            return false;
        }
        if (explicitEnvOverride) {
            return true;
        }
        try {
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            long mtimeMs = Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).toMillis();
            return (nowMs - mtimeMs) <= DEFAULT_CONTROL_HUD_MAX_AGE_MS;
        } catch (Exception ignored) {
            return false;
        }
    }

    static String readControlHudRawJson(Map<String, String> env, long nowMs) {
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        boolean explicit = safeEnv.containsKey(ENV_CONTROL_STATUS_FILE);
        Path path = controlHudPath(safeEnv);
        if (!isFreshControlHudFile(path, explicit, nowMs)) {
            return null;
        }
        return readBoundedRawJson(path);
    }

    private static CompanionHudAlerts.Snapshot readControlHudFile(Map<String, String> env) {
        String json = readControlHudRawJson(env, System.currentTimeMillis());
        return parseBoundedHudJsonString(json);
    }

    private static boolean hasControlHudFields(CompanionHudAlerts.Snapshot snap) {
        return snap.kernelSandbox().visible()
                || snap.cwvLast().sampled()
                || snap.mobileBridge().visible()
                || snap.durableQueue().visible()
                || snap.usageBudget().visible()
                || snap.stuckDetector().visible()
                || !snap.isolationTier().isEmpty();
    }

    private static CompanionHudAlerts.Snapshot readBoundedHudJson(Path path) {
        return parseBoundedHudJsonString(readBoundedRawJson(path));
    }

    private static CompanionHudAlerts.Snapshot parseBoundedHudJsonString(String json) {
        if (json == null) {
            return null;
        }
        try {
            Map<String, Object> map =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            json, (int) MAX_STATUS_FILE_BYTES, StrictJson.DEFAULT_MAX_DEPTH);
            return CompanionHudAlerts.fromMap(map);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String readBoundedRawJson(Path path) {
        if (path == null) {
            return null;
        }
        try {
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            long size = Files.size(path);
            if (size <= 0L || size > MAX_STATUS_FILE_BYTES) {
                return null;
            }
            byte[] raw;
            try (InputStream in = Files.newInputStream(path, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                raw = in.readNBytes((int) MAX_STATUS_FILE_BYTES);
            }
            String json = new String(raw, StandardCharsets.UTF_8).trim();
            return json.isEmpty() ? null : json;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static BrowserGuardPillMapper.GuardSnapshot parseGuardOverride(String raw) {
        String trimmed = trimToEmpty(raw);
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            Object parsed = StrictJson.parse(trimmed, 1_024, 4);
            return BrowserGuardPillMapper.parse(parsed);
        } catch (RuntimeException ignored) {
            return BrowserGuardPillMapper.GuardSnapshot.empty();
        }
    }

    private static Boolean parseBoolOverride(String raw) {
        String trimmed = trimToEmpty(raw);
        if (trimmed.isEmpty()) {
            return null;
        }
        if ("true".equalsIgnoreCase(trimmed) || "1".equals(trimmed)) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(trimmed) || "0".equals(trimmed)) {
            return Boolean.FALSE;
        }
        return null;
    }

    private static Integer parseIntOverride(String raw) {
        String trimmed = trimToEmpty(raw);
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            return Integer.valueOf(Integer.parseInt(trimmed));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static boolean looksCopyleft(String cmdline) {
        return cmdline.contains("serena-agent")
                || cmdline.contains("oraios/serena")
                || cmdline.contains("gpl-3.0")
                || cmdline.contains("agpl-3.0");
    }

    static boolean looksUnpinned(String cmdline) {
        return findUnpinnedMcpPackage(cmdline, Collections.emptySet()) != null;
    }

    /**
     * Inspects an argv/cmdline string and returns a sanitized offending package specifier ONLY
     * when it is an actual unpinned MCP/package launcher invocation ({@code npx}, {@code npm exec},
     * {@code uvx}, {@code pnpm dlx}, or {@code bunx}) with {@code @latest} or an unpinned
     * {@code git+https://} specifier. Returns {@code null} when clean or allowlisted.
     */
    static String findUnpinnedMcpPackage(String cmdline, Set<String> allowlist) {
        if (cmdline == null || cmdline.isEmpty()) {
            return null;
        }
        List<String> tokens = splitWhitespaceTokens(cmdline);
        int idx = skipEnvPrefix(tokens);
        if (idx >= tokens.size()) {
            return null;
        }
        String exe = executableBasename(tokens.get(idx)).toLowerCase(Locale.ROOT);
        int argStart;
        if ("npx".equals(exe) || "uvx".equals(exe) || "bunx".equals(exe)) {
            argStart = idx + 1;
        } else if ("npm".equals(exe)
                && idx + 1 < tokens.size()
                && "exec".equals(tokens.get(idx + 1).toLowerCase(Locale.ROOT))) {
            argStart = idx + 2;
        } else if ("pnpm".equals(exe)
                && idx + 1 < tokens.size()
                && "dlx".equals(tokens.get(idx + 1).toLowerCase(Locale.ROOT))) {
            argStart = idx + 2;
        } else {
            return null;
        }

        boolean afterDoubleDash = false;
        boolean sawPositionalSpec = false;
        for (int i = argStart; i < tokens.size(); i++) {
            String tok = tokens.get(i);
            if (!afterDoubleDash && "--".equals(tok)) {
                afterDoubleDash = true;
                continue;
            }
            if (!afterDoubleDash && tok.startsWith("-")) {
                String lowerFlag = tok.toLowerCase(Locale.ROOT);
                if (lowerFlag.startsWith("--package=") || lowerFlag.startsWith("--from=")) {
                    String val = tok.substring(tok.indexOf('=') + 1);
                    String hit = checkUnpinnedSpecToken(val, allowlist);
                    if (hit != null) {
                        return hit;
                    }
                    continue;
                }
                if ("-p".equals(lowerFlag)
                        || "--package".equals(lowerFlag)
                        || "--from".equals(lowerFlag)
                        || "--with".equals(lowerFlag)) {
                    if (i + 1 < tokens.size()) {
                        String hit = checkUnpinnedSpecToken(tokens.get(++i), allowlist);
                        if (hit != null) {
                            return hit;
                        }
                    }
                    continue;
                }
                if (VALUE_TAKING_LAUNCHER_FLAGS.contains(lowerFlag)
                        || ("-C".equals(tok) || "-c".equals(tok) || "-w".equals(tok) || "-f".equals(tok))) {
                    if (i + 1 < tokens.size()) {
                        i++;
                    }
                    continue;
                }
                continue;
            }
            if (!sawPositionalSpec) {
                sawPositionalSpec = true;
                return checkUnpinnedSpecToken(tok, allowlist);
            }
        }
        return null;
    }

    private static String checkUnpinnedSpecToken(String rawSpec, Set<String> allowlist) {
        if (rawSpec == null || rawSpec.isEmpty()) {
            return null;
        }
        String lower = rawSpec.toLowerCase(Locale.ROOT);
        boolean unpinnedLatest = hasLatestTag(lower);
        boolean unpinnedGit =
                lower.startsWith("git+https://")
                        && !lower.contains("@sha256:")
                        && !hasGitCommitPin(lower);
        if (!unpinnedLatest && !unpinnedGit) {
            return null;
        }
        String sanitized = CompanionHudAlerts.sanitizeMcpPackage(rawSpec);
        if (!sanitized.isEmpty() && isAllowlisted(sanitized, allowlist)) {
            return null;
        }
        return sanitized;
    }

    private static boolean hasLatestTag(String lowerSpec) {
        int tagAt = lowerSpec.indexOf('@', lowerSpec.startsWith("@") ? 1 : 0);
        while (tagAt >= 0) {
            int afterTag = tagAt + 7; // "@latest".length()
            if (lowerSpec.startsWith("@latest", tagAt)) {
                if (afterTag == lowerSpec.length()) {
                    return true;
                }
                char next = lowerSpec.charAt(afterTag);
                if (next == '/' || next == ':' || next == ',' || next == '#' || next == '?' || next == ';') {
                    return true;
                }
            }
            tagAt = lowerSpec.indexOf('@', tagAt + 1);
        }
        return false;
    }

    private static List<String> splitWhitespaceTokens(String cmdline) {
        List<String> tokens = new ArrayList<>();
        int n = cmdline.length();
        int i = 0;
        while (i < n) {
            while (i < n && Character.isWhitespace(cmdline.charAt(i))) {
                i++;
            }
            if (i >= n) {
                break;
            }
            int start = i;
            while (i < n && !Character.isWhitespace(cmdline.charAt(i))) {
                i++;
            }
            tokens.add(cmdline.substring(start, i));
        }
        return tokens;
    }

    private static int skipEnvPrefix(List<String> tokens) {
        int i = 0;
        while (i < tokens.size()) {
            String base = executableBasename(tokens.get(i)).toLowerCase(Locale.ROOT);
            if (!"env".equals(base)) {
                break;
            }
            i++;
            while (i < tokens.size()) {
                String tok = tokens.get(i);
                if ("--".equals(tok)) {
                    i++;
                    break;
                }
                if ("-u".equals(tok)
                        || "-C".equals(tok)
                        || "-S".equals(tok)
                        || "--unset".equals(tok)
                        || "--chdir".equals(tok)
                        || "--split-string".equals(tok)
                        || isClusteredEnvArgFlag(tok)) {
                    i += 2;
                    continue;
                }
                if (tok.startsWith("-") || isEnvAssignment(tok)) {
                    i++;
                    continue;
                }
                break;
            }
        }
        return i;
    }

    private static boolean isClusteredEnvArgFlag(String token) {
        if (token == null || token.length() < 3 || token.charAt(0) != '-' || token.charAt(1) == '-') {
            return false;
        }
        char last = token.charAt(token.length() - 1);
        if (last != 'C' && last != 'u' && last != 'S') {
            return false;
        }
        for (int i = 1; i < token.length() - 1; i++) {
            char c = token.charAt(i);
            if (c != 'i' && c != '0' && c != 'v') {
                return false;
            }
        }
        return true;
    }

    private static boolean isEnvAssignment(String token) {
        int eq = token.indexOf('=');
        if (eq <= 0) {
            return false;
        }
        char first = token.charAt(0);
        if (!Character.isLetter(first) && first != '_') {
            return false;
        }
        for (int i = 1; i < eq; i++) {
            char c = token.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') {
                return false;
            }
        }
        return true;
    }

    private static String executableBasename(String token) {
        if (token == null || token.isEmpty()) {
            return "";
        }
        int slash = Math.max(token.lastIndexOf('/'), token.lastIndexOf('\\'));
        return slash >= 0 ? token.substring(slash + 1) : token;
    }

    private static boolean hasGitCommitPin(String lowerGitSpec) {
        int schemeEnd = lowerGitSpec.indexOf("://");
        int pathStart = schemeEnd >= 0 ? lowerGitSpec.indexOf('/', schemeEnd + 3) : 0;
        if (pathStart < 0) {
            return false;
        }
        // Fail closed on query parameters (e.g. ?ref=main or ?branch=main) which can override refs.
        if (lowerGitSpec.indexOf('?', pathStart) >= 0) {
            return false;
        }
        int end = lowerGitSpec.length();
        int hashIdx = lowerGitSpec.indexOf('#', pathStart);
        if (hashIdx >= 0) {
            // Allow only pip/uvx metadata fragments (subdirectory=..., egg=...); reject bare #committish refs.
            String fragment = lowerGitSpec.substring(hashIdx + 1);
            if (!isSafeGitMetadataFragment(fragment)) {
                return false;
            }
            end = hashIdx;
        }
        int at = lowerGitSpec.lastIndexOf('@', end - 1);
        if (at <= pathStart) {
            return false;
        }
        int refLen = end - (at + 1);
        if (refLen < 7 || refLen > 40) {
            return false;
        }
        for (int i = at + 1; i < end; i++) {
            char c = lowerGitSpec.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSafeGitMetadataFragment(String lowerFragment) {
        if (lowerFragment == null || lowerFragment.isEmpty()) {
            return false;
        }
        String[] parts = lowerFragment.split("&", -1);
        for (String part : parts) {
            if (part.isEmpty() || part.indexOf('#') >= 0) {
                return false;
            }
            int eq = part.indexOf('=');
            if (eq <= 0 || eq == part.length() - 1) {
                return false;
            }
            String key = part.substring(0, eq);
            if (!"subdirectory".equals(key) && !"egg".equals(key)) {
                return false;
            }
        }
        return true;
    }

    private static long readPpid(Path statPath) {
        byte[] raw = readBoundedBytes(statPath, MAX_PROC_META_BYTES);
        if (raw.length == 0) {
            return 0L;
        }
        String text = new String(raw, StandardCharsets.US_ASCII);
        int closeParen = text.lastIndexOf(')');
        if (closeParen < 0 || closeParen + 2 >= text.length()) {
            return 0L;
        }
        // Format after ") ": "<state> <ppid> ..."
        int i = closeParen + 1;
        while (i < text.length() && text.charAt(i) == ' ') {
            i++;
        }
        // Skip state char
        while (i < text.length() && text.charAt(i) != ' ') {
            i++;
        }
        while (i < text.length() && text.charAt(i) == ' ') {
            i++;
        }
        long ppid = 0L;
        int digits = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') {
                break;
            }
            ppid = ppid * 10L + (c - '0');
            digits++;
            i++;
        }
        return digits > 0 ? ppid : 0L;
    }

    private static boolean looksLanguageServer(String cmdline) {
        return cmdline.contains("jdtls")
                || cmdline.contains("eclipse.jdt")
                || cmdline.contains("pylsp")
                || cmdline.contains("pyright")
                || cmdline.contains("rust-analyzer")
                || cmdline.contains("gopls")
                || cmdline.contains("clangd")
                || cmdline.contains("typescript-language-server")
                || cmdline.contains("lua-language-server")
                || cmdline.contains("kotlin-language-server");
    }

    private static String readCmdline(Path path) {
        byte[] raw = readBoundedBytes(path, MAX_PROC_CMDLINE_BYTES);
        if (raw.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length);
        for (int i = 0; i < raw.length; i++) {
            byte b = raw[i];
            sb.append(b == 0 ? ' ' : (char) (b & 0xff));
        }
        return sb.toString();
    }

    private static long readVmRssBytes(Path statusPath) {
        byte[] raw = readBoundedBytes(statusPath, MAX_PROC_META_BYTES);
        if (raw.length == 0) {
            return 0L;
        }
        String text = new String(raw, StandardCharsets.US_ASCII);
        int idx = text.indexOf("VmRSS:");
        if (idx < 0) {
            return 0L;
        }
        int i = idx + 6;
        while (i < text.length() && (text.charAt(i) == ' ' || text.charAt(i) == '\t')) {
            i++;
        }
        long kb = 0L;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') {
                break;
            }
            kb = kb * 10L + (c - '0');
            i++;
        }
        return kb * 1024L;
    }

    private static byte[] readBoundedBytes(Path path, int maxBytes) {
        try {
            if (path == null || !Files.isReadable(path)) {
                return new byte[0];
            }
            try (InputStream in = Files.newInputStream(path)) {
                return in.readNBytes(maxBytes);
            }
        } catch (IOException ignored) {
            return new byte[0];
        }
    }

    private static boolean isPidName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    static boolean isLoopbackKeepAliveTarget(URI uri) {
        if (uri == null || uri.getUserInfo() != null) {
            return false;
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            return false;
        }
        String lower = host.toLowerCase(Locale.ROOT);
        return "localhost".equals(lower)
                || "127.0.0.1".equals(lower)
                || "::1".equals(lower)
                || "[::1]".equals(lower);
    }

    static Path resolveStatusFile(Path requested, Map<String, String> env) {
        if (requested == null) {
            return null;
        }
        try {
            Path root = statusRoot(env);
            Path resolved =
                    requested.isAbsolute()
                            ? requested.toAbsolutePath().normalize()
                            : root.resolve(requested).toAbsolutePath().normalize();
            if (!resolved.startsWith(root)) {
                return null;
            }
            return resolved;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static Path statusRoot(Map<String, String> env) {
        String raw = env == null ? "" : trimToEmpty(env.get(ENV_STATUS_ROOT));
        Path root = raw.isEmpty() ? Path.of("").toAbsolutePath() : Path.of(raw).toAbsolutePath();
        return root.normalize();
    }

    private static Path safePath(String rawPath) {
        try {
            return Path.of(rawPath);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static String trimToEmpty(String raw) {
        return raw == null ? "" : raw.trim();
    }
}
