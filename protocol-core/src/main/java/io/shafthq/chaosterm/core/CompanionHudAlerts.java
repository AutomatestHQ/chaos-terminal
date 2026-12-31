package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Zero-SIGWINCH companion HUD snapshot: MCP policy, LSP heap, and browser-guard pills.
 * Status-json parsing tolerates omitted fields and unknown keys.
 */
public final class CompanionHudAlerts {

    public static final String ALERT_UNPINNED = "UNPINNED_GIT_OR_LATEST";
    public static final String ALERT_COPYLEFT = "COPYLEFT_BLOCKED";
    public static final String PILL_MCP_UNPINNED = "MCP-UNPINNED";
    public static final String PILL_MCP_COPYLEFT = "MCP-COPYLEFT";
    public static final String PILL_LSP_HEAP = "LSP-HEAP";
    public static final String PILL_SBX_BLK = "SBX-BLK";
    public static final String PILL_CWV = "CLS";
    public static final String PILL_VD = "VD";
    public static final String PILL_BINDER = "BINDER";
    public static final String PILL_FLAG_SECURE = "FLAG-SECURE";
    public static final String PILL_DLQ = "DLQ";
    public static final String PILL_QUOTA = "QUOTA";
    public static final String PILL_ACP_QUOTA = "QUOTA-32003";
    public static final int ACP_QUOTA_ERROR_CODE = -32003;
    public static final String PILL_STUCK = "STUCK";
    public static final String PILL_TIER = "TIER";
    public static final String SCOPE_SESSION = "session";
    public static final String SCOPE_HOST = "host";
    public static final String TONE_RED = "red";
    public static final String TONE_GREEN = "green";
    public static final int MAX_JSON_CHARS = 4_096;
    public static final int MAX_MCP_PACKAGE_CHARS = 80;
    private static final Pattern MCP_PKG_SCOPED =
            Pattern.compile("^@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:@[A-Za-z0-9._:+-]+)?$");
    private static final Pattern MCP_PKG_UNSCOPED =
            Pattern.compile("^[A-Za-z0-9._-]+(?:@[A-Za-z0-9._:+-]+)?$");
    private static final Pattern MCP_PKG_GIT_HTTPS =
            Pattern.compile("^git\\+https://[A-Za-z0-9._-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+){1,3}(?:@[A-Za-z0-9._:+-]+)?$");

    public record KernelSandbox(boolean active, int violations, boolean usernsReady) {
        public KernelSandbox {
            violations = Math.max(0, violations);
        }
        public static KernelSandbox empty() { return new KernelSandbox(false, 0, false); }
        public boolean visible() { return violations > 0 || (active && !usernsReady); }
    }

    public record CwvLast(int clsMilli, int lcpMs, boolean passed, boolean sampled) {
        public CwvLast {
            clsMilli = Math.max(0, clsMilli);
            lcpMs = Math.max(0, lcpMs);
        }
        public static CwvLast empty() { return new CwvLast(0, 0, false, false); }
        public boolean visible() { return sampled; }
    }

    public record MobileBridge(boolean vdActive, boolean binderAlive, boolean flagSecureHit) {
        public static MobileBridge empty() { return new MobileBridge(false, false, false); }
        public boolean visible() { return vdActive || binderAlive || flagSecureHit; }
    }

    public record DurableQueue(int deadLetters) {
        public DurableQueue { deadLetters = Math.max(0, deadLetters); }
        public static DurableQueue empty() { return new DurableQueue(0); }
        public boolean visible() { return deadLetters > 0; }
    }

    public record UsageBudget(int pct, int acpErrorCode) {
        public UsageBudget { pct = Math.max(0, Math.min(100, pct)); }
        public UsageBudget(int pct) { this(pct, 0); }
        public static UsageBudget empty() { return new UsageBudget(0, 0); }
        public boolean quotaExhausted() { return acpErrorCode == ACP_QUOTA_ERROR_CODE; }
        public boolean visible() { return pct > 0 || quotaExhausted(); }
    }

    public record StuckDetector(boolean alert, String pattern) {
        public StuckDetector { pattern = normalizePattern(pattern); alert = alert && !pattern.isEmpty(); }
        public static StuckDetector empty() { return new StuckDetector(false, ""); }
        public boolean visible() { return alert && !pattern.isEmpty(); }
    }

    public record Snapshot(
            String mcpPolicyAlert,
            boolean lspHeapAlert,
            BrowserGuardPillMapper.GuardSnapshot browserGuard,
            KernelSandbox kernelSandbox,
            CwvLast cwvLast,
            MobileBridge mobileBridge,
            DurableQueue durableQueue,
            UsageBudget usageBudget,
            StuckDetector stuckDetector,
            String isolationTier,
            String mcpPolicyPackage,
            String mcpPolicyScope) {
        public Snapshot {
            mcpPolicyAlert = normalizeMcpAlert(mcpPolicyAlert);
            browserGuard =
                    browserGuard == null
                            ? BrowserGuardPillMapper.GuardSnapshot.empty()
                            : browserGuard;
            kernelSandbox = kernelSandbox == null ? KernelSandbox.empty() : kernelSandbox;
            cwvLast = cwvLast == null ? CwvLast.empty() : cwvLast;
            mobileBridge = mobileBridge == null ? MobileBridge.empty() : mobileBridge;
            durableQueue = durableQueue == null ? DurableQueue.empty() : durableQueue;
            usageBudget = usageBudget == null ? UsageBudget.empty() : usageBudget;
            stuckDetector = stuckDetector == null ? StuckDetector.empty() : stuckDetector;
            isolationTier = normalizeTier(isolationTier);
            mcpPolicyPackage = sanitizeMcpPackage(mcpPolicyPackage);
            mcpPolicyScope = normalizeMcpScope(mcpPolicyScope);
        }

        public Snapshot(
                String mcpPolicyAlert,
                boolean lspHeapAlert,
                BrowserGuardPillMapper.GuardSnapshot browserGuard,
                KernelSandbox kernelSandbox,
                CwvLast cwvLast,
                MobileBridge mobileBridge,
                DurableQueue durableQueue,
                UsageBudget usageBudget,
                StuckDetector stuckDetector,
                String isolationTier) {
            this(mcpPolicyAlert, lspHeapAlert, browserGuard,
                    kernelSandbox, cwvLast, mobileBridge,
                    durableQueue, usageBudget, stuckDetector, isolationTier, "", "");
        }

        public Snapshot(String mcpPolicyAlert, boolean lspHeapAlert,
                BrowserGuardPillMapper.GuardSnapshot browserGuard) {
            this(mcpPolicyAlert, lspHeapAlert, browserGuard,
                    KernelSandbox.empty(), CwvLast.empty(), MobileBridge.empty(),
                    DurableQueue.empty(), UsageBudget.empty(), StuckDetector.empty(), "", "", "");
        }

        public static Snapshot empty() {
            return new Snapshot(null, false, BrowserGuardPillMapper.GuardSnapshot.empty(),
                    KernelSandbox.empty(), CwvLast.empty(), MobileBridge.empty(),
                    DurableQueue.empty(), UsageBudget.empty(), StuckDetector.empty(), "", "", "");
        }

        public boolean visible() {
            return mcpPolicyAlert != null || lspHeapAlert || browserGuard.visible()
                    || kernelSandbox.visible() || cwvLast.visible() || mobileBridge.visible()
                    || durableQueue.visible() || usageBudget.visible() || stuckDetector.visible()
                    || !isolationTier.isEmpty();
        }
    }

    private CompanionHudAlerts() {}

    public static Snapshot parseStatusJson(String json) {
        if (json == null) {
            return Snapshot.empty();
        }
        String trimmed = json.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_JSON_CHARS) {
            return Snapshot.empty();
        }
        try {
            Map<String, Object> map =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            trimmed, MAX_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
            return fromMap(map);
        } catch (RuntimeException ignored) {
            return Snapshot.empty();
        }
    }

    public static Snapshot fromMap(Map<String, Object> map) {
        if (map == null) {
            return Snapshot.empty();
        }
        String mcp = stringField(map, "mcp_policy_alert", "mcpPolicyAlert");
        boolean lsp = boolField(map, "lsp_heap_alert", "lspHeapAlert");
        Object guard = map.get("browser_guard");
        if (guard == null) {
            guard = map.get("browserGuard");
        }
        KernelSandbox kernel = parseKernel(map.get("kernel_sandbox"));
        if (!kernel.visible() && map.get("kernel_sandbox") == null) {
            kernel = parseSandboxViolations(map.get("sandbox_violations"));
        }
        CwvLast cwv = parseCwv(map.get("cwv_last"));
        if (map.get("cwv_last") == null && !cwv.sampled()) {
            cwv = parseCwvGate(map.get("cwv_gate"), cwv);
        }
        MobileBridge bridge = parseBridge(map.get("mobile_bridge"));
        DurableQueue dq = parseQueue(map.get("durable_queue"));
        UsageBudget budget = parseBudget(map.get("usage_budget"), map);
        StuckDetector stuck = parseStuck(map.get("stuck_detector"));
        String tier = normalizeTier(stringField(map, "isolation_tier", "isolationTier"));
        String mcpPkg = sanitizeMcpPackage(stringField(map, "mcp_policy_package", "mcpPolicyPackage"));
        String mcpScope = normalizeMcpScope(stringField(map, "mcp_policy_scope", "mcpPolicyScope"));
        return new Snapshot(mcp, lsp, BrowserGuardPillMapper.parse(guard), kernel, cwv, bridge, dq, budget, stuck, tier, mcpPkg, mcpScope);
    }

    public static String toJson(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        StringBuilder sb = new StringBuilder(512);
        sb.append("{\"mcp_policy_alert\":");
        if (snap.mcpPolicyAlert() == null) {
            sb.append("null");
        } else {
            sb.append('"').append(snap.mcpPolicyAlert()).append('"');
        }
        sb.append(",\"lsp_heap_alert\":").append(snap.lspHeapAlert());
        BrowserGuardPillMapper.GuardSnapshot guard = snap.browserGuard();
        sb.append(",\"browser_guard\":{\"domain_blocks\":")
                .append(guard.domainBlocks())
                .append(",\"secret_taint_active\":")
                .append(guard.secretTaintActive())
                .append(",\"orphan_reaps\":")
                .append(guard.orphanReaps())
                .append("}");
        sb.append(",\"kernel_sandbox\":{\"active\":").append(snap.kernelSandbox().active())
                .append(",\"violations\":").append(snap.kernelSandbox().violations())
                .append(",\"userns_ready\":").append(snap.kernelSandbox().usernsReady()).append("}");
        sb.append(",\"cwv_last\":{\"cls_milli\":").append(snap.cwvLast().clsMilli())
                .append(",\"lcp_ms\":").append(snap.cwvLast().lcpMs())
                .append(",\"passed\":").append(snap.cwvLast().passed())
                .append(",\"sampled\":").append(snap.cwvLast().sampled()).append("}");
        sb.append(",\"mobile_bridge\":{\"vd_active\":").append(snap.mobileBridge().vdActive())
                .append(",\"binder_alive\":").append(snap.mobileBridge().binderAlive())
                .append(",\"flag_secure_hit\":").append(snap.mobileBridge().flagSecureHit()).append("}");
        sb.append(",\"durable_queue\":{\"dead_letters\":").append(snap.durableQueue().deadLetters()).append("}");
        sb.append(",\"usage_budget\":{\"pct\":").append(snap.usageBudget().pct())
                .append(",\"acp_error_code\":").append(snap.usageBudget().acpErrorCode()).append("}");
        sb.append(",\"stuck_detector\":{\"alert\":").append(snap.stuckDetector().alert())
                .append(",\"pattern\":");
        appendJsonString(sb, snap.stuckDetector().pattern());
        sb.append("}");
        sb.append(",\"isolation_tier\":");
        appendJsonString(sb, snap.isolationTier());
        if (!snap.mcpPolicyPackage().isEmpty()) {
            sb.append(",\"mcp_policy_package\":");
            appendJsonString(sb, snap.mcpPolicyPackage());
        }
        if (!snap.mcpPolicyScope().isEmpty()) {
            sb.append(",\"mcp_policy_scope\":");
            appendJsonString(sb, snap.mcpPolicyScope());
        }
        sb.append("}");
        return sb.toString();
    }

    public static List<BrowserGuardPillMapper.Pill> pills(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.visible()) {
            return Collections.emptyList();
        }
        List<BrowserGuardPillMapper.Pill> out = new ArrayList<BrowserGuardPillMapper.Pill>(12);
        if (ALERT_UNPINNED.equals(snap.mcpPolicyAlert())) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_MCP_UNPINNED, BrowserGuardPillMapper.TONE_AMBER));
        } else if (ALERT_COPYLEFT.equals(snap.mcpPolicyAlert())) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_MCP_COPYLEFT, TONE_RED));
        }
        if (snap.lspHeapAlert()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_LSP_HEAP, BrowserGuardPillMapper.TONE_AMBER));
        }
        out.addAll(BrowserGuardPillMapper.pills(snap.browserGuard()));
        if (snap.kernelSandbox().violations() > 0) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_SBX_BLK + ":" + snap.kernelSandbox().violations(), BrowserGuardPillMapper.TONE_AMBER));
        } else if (snap.kernelSandbox().active() && !snap.kernelSandbox().usernsReady()) {
            out.add(new BrowserGuardPillMapper.Pill("SBX-USERNS", BrowserGuardPillMapper.TONE_AMBER));
        }
        if (snap.cwvLast().sampled()) {
            String label = PILL_CWV + ":" + formatCls(snap.cwvLast().clsMilli()) + "/" + (snap.cwvLast().lcpMs() / 1000.0) + "s";
            out.add(new BrowserGuardPillMapper.Pill(label, snap.cwvLast().passed() ? TONE_GREEN : TONE_RED));
        }
        if (snap.mobileBridge().vdActive()) {
            out.add(new BrowserGuardPillMapper.Pill("VD-OFFSCREEN", BrowserGuardPillMapper.TONE_BLUE));
        }
        if (snap.mobileBridge().binderAlive()) {
            out.add(new BrowserGuardPillMapper.Pill("SHIZUKU-OK", TONE_GREEN));
        }
        if (snap.mobileBridge().flagSecureHit()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_FLAG_SECURE, BrowserGuardPillMapper.TONE_AMBER));
        }
        if (snap.durableQueue().deadLetters() > 0) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_DLQ + ":" + snap.durableQueue().deadLetters(), BrowserGuardPillMapper.TONE_AMBER));
        }
        if (snap.usageBudget().quotaExhausted()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_ACP_QUOTA, BrowserGuardPillMapper.TONE_AMBER));
        }
        if (snap.usageBudget().pct() > 0) {
            String tone = snap.usageBudget().pct() >= 90 ? TONE_RED : BrowserGuardPillMapper.TONE_AMBER;
            out.add(new BrowserGuardPillMapper.Pill(PILL_QUOTA + ":" + snap.usageBudget().pct() + "%", tone));
        }
        if (snap.stuckDetector().visible()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_STUCK + ":" + snap.stuckDetector().pattern(), TONE_RED));
        }
        if (!snap.isolationTier().isEmpty()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_TIER + ":" + snap.isolationTier().toUpperCase(java.util.Locale.ROOT), BrowserGuardPillMapper.TONE_BLUE));
        }
        return out;
    }

    public static String formatPillBar(Snapshot snapshot) {
        List<BrowserGuardPillMapper.Pill> pills = pills(snapshot);
        if (pills.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < pills.size(); i++) {
            if (i > 0) {
                sb.append(" · ");
            }
            sb.append(pills.get(i).label());
        }
        return sb.toString();
    }

    public static String dominantTone(Snapshot snapshot) {
        List<BrowserGuardPillMapper.Pill> pills = pills(snapshot);
        boolean amber = false;
        boolean blue = false;
        boolean green = false;
        for (int i = 0; i < pills.size(); i++) {
            String tone = pills.get(i).tone();
            if (TONE_RED.equals(tone)) {
                return TONE_RED;
            }
            if (BrowserGuardPillMapper.TONE_AMBER.equals(tone)) {
                amber = true;
            }
            if (BrowserGuardPillMapper.TONE_BLUE.equals(tone)) {
                blue = true;
            }
            if (TONE_GREEN.equals(tone)) {
                green = true;
            }
        }
        if (amber) {
            return BrowserGuardPillMapper.TONE_AMBER;
        }
        if (blue) {
            return BrowserGuardPillMapper.TONE_BLUE;
        }
        return green ? TONE_GREEN : BrowserGuardPillMapper.TONE_AMBER;
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    public static String normalizeMcpAlert(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || "null".equalsIgnoreCase(trimmed)) {
            return null;
        }
        if (ALERT_UNPINNED.equals(trimmed) || ALERT_COPYLEFT.equals(trimmed)) {
            return trimmed;
        }
        return null;
    }

    public static String normalizeMcpScope(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim().toLowerCase(java.util.Locale.ROOT);
        if (SCOPE_SESSION.equals(trimmed) || SCOPE_HOST.equals(trimmed)) {
            return trimmed;
        }
        return "";
    }

    /**
     * Strictly sanitizes an MCP package specifier for HUD/inspector display:
     * allows only {@code [A-Za-z0-9@._/+:-]} bounded to {@value #MAX_MCP_PACKAGE_CHARS} chars,
     * strips git URL userinfo/query/fragment, and rejects flags, filesystem paths, and secrets.
     */
    public static String sanitizeMcpPackage(String raw) {
        if (raw == null) {
            return "";
        }
        String candidate = raw.trim();
        if (candidate.isEmpty() || candidate.charAt(0) == '-') {
            return "";
        }
        String lower = candidate.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("git+https://")) {
            candidate = stripGitUrlSecrets(candidate);
            if (candidate.isEmpty()) {
                return "";
            }
            if (candidate.length() > MAX_MCP_PACKAGE_CHARS
                    || candidate.indexOf("..") >= 0
                    || !MCP_PKG_GIT_HTTPS.matcher(candidate).matches()) {
                return "";
            }
            String afterScheme = candidate.substring("git+https://".length());
            String redactedTail = SensitiveTokenRedactor.redact(afterScheme);
            return afterScheme.equals(redactedTail) ? candidate : "";
        } else {
            if (candidate.length() > MAX_MCP_PACKAGE_CHARS
                    || candidate.indexOf("..") >= 0
                    || candidate.indexOf("://") >= 0
                    || candidate.indexOf('\\') >= 0
                    || candidate.indexOf('?') >= 0
                    || candidate.indexOf('#') >= 0
                    || candidate.indexOf('=') >= 0
                    || candidate.startsWith("/")
                    || candidate.startsWith("./")
                    || candidate.startsWith("~")) {
                return "";
            }
            boolean matchesScoped = MCP_PKG_SCOPED.matcher(candidate).matches();
            boolean matchesUnscoped = !matchesScoped && MCP_PKG_UNSCOPED.matcher(candidate).matches();
            if (!matchesScoped && !matchesUnscoped) {
                return "";
            }
        }
        String redacted = SensitiveTokenRedactor.redact(candidate);
        return candidate.equals(redacted) ? candidate : "";
    }

    private static String stripGitUrlSecrets(String raw) {
        String prefix = raw.substring(0, "git+https://".length()).toLowerCase(java.util.Locale.ROOT);
        String rest = raw.substring("git+https://".length());
        int q = rest.indexOf('?');
        if (q >= 0) {
            rest = rest.substring(0, q);
        }
        int frag = rest.indexOf('#');
        if (frag >= 0) {
            rest = rest.substring(0, frag);
        }
        int firstSlash = rest.indexOf('/');
        if (firstSlash <= 0) {
            return "";
        }
        String authority = rest.substring(0, firstSlash);
        int userAt = authority.lastIndexOf('@');
        if (userAt >= 0) {
            authority = authority.substring(userAt + 1);
        }
        if (authority.isEmpty()) {
            return "";
        }
        return prefix + authority + rest.substring(firstSlash);
    }

    public static String formatMcpUnpinnedExplanation() {
        return "An MCP server launcher is running with an unpinned @latest or unpinned git+https:// ref, "
                + "which can silently pull unreviewed updates.";
    }

    public static String formatMcpUnpinnedRemediation() {
        return "Pin an explicit version or commit SHA, or allowlist if host-managed.";
    }

    public static String formatMcpUnpinnedInspector(Snapshot snapshot) {
        if (snapshot == null || !ALERT_UNPINNED.equals(snapshot.mcpPolicyAlert())) {
            return "";
        }
        return PILL_MCP_UNPINNED + formatMcpUnpinnedScopeSuffix(snapshot)
                + '\n' + formatMcpUnpinnedDetails(snapshot);
    }

    /**
     * Body copy for inspector cards that already render {@link #PILL_MCP_UNPINNED} as the heading.
     */
    public static String formatMcpUnpinnedDetails(Snapshot snapshot) {
        if (snapshot == null || !ALERT_UNPINNED.equals(snapshot.mcpPolicyAlert())) {
            return "";
        }
        StringBuilder sb = new StringBuilder(256);
        if (SCOPE_SESSION.equals(snapshot.mcpPolicyScope())) {
            sb.append("Scope: session (inside ChaosTerminal)\n");
        } else if (SCOPE_HOST.equals(snapshot.mcpPolicyScope())) {
            sb.append("Scope: host (outside ChaosTerminal sessions)\n");
        }
        sb.append(formatMcpUnpinnedExplanation());
        if (!snapshot.mcpPolicyPackage().isEmpty()) {
            sb.append("\nPackage: ").append(snapshot.mcpPolicyPackage());
        }
        sb.append("\nFix: ").append(formatMcpUnpinnedRemediation());
        return sb.toString();
    }

    private static String formatMcpUnpinnedScopeSuffix(Snapshot snapshot) {
        if (SCOPE_SESSION.equals(snapshot.mcpPolicyScope())) {
            return " · Scope: session (inside ChaosTerminal)";
        }
        if (SCOPE_HOST.equals(snapshot.mcpPolicyScope())) {
            return " · Scope: host (outside ChaosTerminal sessions)";
        }
        return "";
    }

    public static String dismissKeyForMcpUnpinned(Snapshot snapshot) {
        if (snapshot == null || !ALERT_UNPINNED.equals(snapshot.mcpPolicyAlert())) {
            return "";
        }
        return PILL_MCP_UNPINNED + "|" + snapshot.mcpPolicyScope() + "|" + snapshot.mcpPolicyPackage();
    }

    /**
     * Scopes dismissal globally for {@link #SCOPE_HOST} advisories (so tab switches never
     * resurrect a dismissed host warning) and per session for {@link #SCOPE_SESSION} alerts.
     */
    public static String scopedDismissKeyForMcpUnpinned(String sessionId, Snapshot snapshot) {
        String alertKey = dismissKeyForMcpUnpinned(snapshot);
        if (alertKey.isEmpty()) {
            return "";
        }
        if (SCOPE_HOST.equals(snapshot.mcpPolicyScope())) {
            return SCOPE_HOST + "|" + alertKey;
        }
        String sid = (sessionId == null || sessionId.isEmpty()) ? "__global__" : sessionId;
        return sid + "|" + alertKey;
    }

    public static Snapshot withoutMcpAlert(Snapshot snapshot) {
        if (snapshot == null) {
            return Snapshot.empty();
        }
        if (snapshot.mcpPolicyAlert() == null
                && snapshot.mcpPolicyPackage().isEmpty()
                && snapshot.mcpPolicyScope().isEmpty()) {
            return snapshot;
        }
        return new Snapshot(
                null,
                snapshot.lspHeapAlert(),
                snapshot.browserGuard(),
                snapshot.kernelSandbox(),
                snapshot.cwvLast(),
                snapshot.mobileBridge(),
                snapshot.durableQueue(),
                snapshot.usageBudget(),
                snapshot.stuckDetector(),
                snapshot.isolationTier(),
                "",
                "");
    }

    static String normalizeTier(String raw) {
        if (raw == null) {
            return "";
        }
        String t = raw.trim().toLowerCase(java.util.Locale.ROOT);
        if ("kernel_sandbox".equals(t) || "sandbox".equals(t) || "host".equals(t)) {
            return t;
        }
        return "";
    }

    static String normalizePattern(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < trimmed.length() && sb.length() < 32; i++) {
            char c = trimmed.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static KernelSandbox parseKernel(Object raw) {
        if (!(raw instanceof Map)) {
            return KernelSandbox.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new KernelSandbox(boolField(m, "active"), intField(m, "violations"), boolField(m, "userns_ready", "usernsReady"));
    }

    private static KernelSandbox parseSandboxViolations(Object raw) {
        if (raw instanceof Number) {
            int count = Math.max(0, ((Number) raw).intValue());
            return new KernelSandbox(count > 0, count, true);
        }
        return KernelSandbox.empty();
    }

    private static CwvLast parseCwvGate(Object raw, CwvLast fallback) {
        if (!(raw instanceof Map)) {
            return fallback == null ? CwvLast.empty() : fallback;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        if (!m.containsKey("cls_ok") && !m.containsKey("lcp_ms")) {
            return fallback == null ? CwvLast.empty() : fallback;
        }
        int lcp = intField(m, "lcp_ms", "lcpMs");
        boolean clsOk = boolField(m, "cls_ok", "clsOk");
        if (lcp <= 0 && !clsOk) {
            return fallback == null ? CwvLast.empty() : fallback;
        }
        return new CwvLast(clsOk ? 0 : 101, lcp, clsOk && lcp <= 2500, true);
    }

    private static CwvLast parseCwv(Object raw) {
        if (!(raw instanceof Map)) {
            return CwvLast.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new CwvLast(intField(m, "cls_milli", "clsMilli"), intField(m, "lcp_ms", "lcpMs"),
                boolField(m, "passed"), boolField(m, "sampled"));
    }

    private static MobileBridge parseBridge(Object raw) {
        if (!(raw instanceof Map)) {
            return MobileBridge.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new MobileBridge(boolField(m, "vd_active", "vdActive"), boolField(m, "binder_alive", "binderAlive"),
                boolField(m, "flag_secure_hit", "flagSecureHit"));
    }

    private static DurableQueue parseQueue(Object raw) {
        if (!(raw instanceof Map)) {
            return DurableQueue.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new DurableQueue(intField(m, "dead_letters", "deadLetters"));
    }

    private static UsageBudget parseBudget(Object raw, Map<String, Object> root) {
        int pct = 0;
        int acpCode = 0;
        if (raw instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) raw;
            pct = intField(m, "pct");
            acpCode = intField(m, "acp_error_code", "acpErrorCode", "error_code");
        }
        if (acpCode == 0 && root != null) {
            acpCode = intField(root, "acp_error_code", "acpErrorCode", "rpc_error_code");
            if (acpCode == 0 && root.get("rpc_error") instanceof Map) {
                Map<?, ?> rpc = (Map<?, ?>) root.get("rpc_error");
                acpCode = intField(rpc, "code", "error_code");
            }
            if (acpCode == 0 && root.get("error") instanceof Map) {
                Map<?, ?> err = (Map<?, ?>) root.get("error");
                acpCode = intField(err, "code", "error_code");
            }
        }
        return new UsageBudget(pct, acpCode);
    }

    private static StuckDetector parseStuck(Object raw) {
        if (!(raw instanceof Map)) {
            return StuckDetector.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new StuckDetector(boolField(m, "alert"), stringField(m, "pattern"));
    }

    private static String stringField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof String) {
                return (String) value;
            }
        }
        return null;
    }

    private static boolean boolField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Boolean) {
                return ((Boolean) value).booleanValue();
            }
            if (value instanceof String) {
                return "true".equalsIgnoreCase(((String) value).trim());
            }
        }
        return false;
    }

    private static int intField(Map<?, ?> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Number) {
                return ((Number) value).intValue();
            }
            if (value instanceof String) {
                try {
                    return Integer.parseInt(((String) value).trim());
                } catch (NumberFormatException ignored) {
                    return 0;
                }
            }
        }
        return 0;
    }

    private static String formatCls(int clsMilli) {
        return String.format(java.util.Locale.ROOT, "%.2f", clsMilli / 1000.0d);
    }

    private static void appendJsonString(StringBuilder sb, String value) {
        if (value == null || value.isEmpty()) {
            sb.append("\"\"");
            return;
        }
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c >= 0x20 && c < 0x7f) {
                sb.append(c);
            }
        }
        sb.append('"');
    }
}
