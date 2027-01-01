package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Bounded, zero-subprocess Linux {@code /proc} process-tree inspector resolving AI CLI agent
 * entrypoints ({@code agy}, {@code claude}, {@code codex}, {@code grok},
 * {@code copilot}, {@code opencode}, {@code cursor}), manual {@code ?1049h} editors/pagers,
 * MCP/LSP persistent sidecars, multi-threaded {@code /proc/<pid>/task/<tid>/children} forks,
 * PID-reuse-safe {@code (pid, startTimeTicks)} CPU tracking (RETRO-CARBON-09), and 15-second
 * 0-jiffy idle child graduation.
 */
public final class LinuxProcTreeInspector {

    public static final int MAX_PROC_NODES = 128;
    public static final int MAX_TREE_DEPTH = 12;
    public static final long SIDECAR_IDLE_GRADUATION_MS = 15_000L;
    public static final long TOOL_CHILD_IDLE_GRADUATION_MS = 120_000L;
    private static final Set<String> PLAIN_SHELL_BINS = Set.of(
            "sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "csh", "tcsh", "ash", "nu", "pwsh", "powershell", "cmd");
    public static final long SIDECAR_REWAKE_MIN_JIFFIES = 5L;

    private static final Set<String> INTERPRETER_WRAPPERS = Set.of(
            "node", "nodejs", "bun", "deno",
            "python", "python3",
            "npx", "pnpm", "yarn", "uv", "uvx", "env");

    private static final Set<String> WRAPPER_SUBCOMMANDS = Set.of(
            "tool", "run", "dlx", "exec", "x");

    private static final Set<String> WRAPPER_ARG_FLAGS = Set.of(
            "-p", "--package", "-r", "--require", "--import", "--loader",
            "--from", "--with", "--python", "-C", "--dir", "--prefix");

    private static final Pattern PYTHON_VERSIONED_PATTERN = Pattern.compile("^python3\\.[0-9]+$");

    private static final Set<String> MANUAL_ALT_TUI_BINS = Set.of(
            "vim", "nvim", "vi", "view", "vimdiff", "nano", "emacs", "emacsclient",
            "hx", "helix", "micro", "joe", "kak",
            "less", "more", "most", "man", "info", "pinfo",
            "top", "htop", "btop", "atop", "nvtop", "iotop", "iftop", "nethogs", "watch",
            "mc", "ranger", "yazi", "nnn", "lf", "ncdu",
            "lazygit", "tig", "gitui", "k9s", "alsamixer", "pulsemixer", "nmtui", "tmux");

    private static final Set<String> SIDECAR_EXACT_BINS = Set.of(
            "rust-analyzer", "pyright", "pyright-langserver", "tsserver",
            "typescript-language-server", "jdtls", "clangd", "gopls",
            "eslint_d", "watchman", "gradle-daemon", "kotlin-compiler-daemon",
            "pylsp", "lua-language-server", "bash-language-server",
            "gitstatusd", "ssh-agent", "gpg-agent", "dbus-daemon",
            "fswatch", "inotifywait", "copilot-language-server", "copilot-languag");

    private static final Pattern SIDECAR_TOKEN_PATH_PATTERN = Pattern.compile(
            "(?i)(?:@modelcontextprotocol/|modelcontextprotocol|"
                    + "(?:^|[/\\\\._\\-])(mcp|lsp|language[-_]server|langserver)(?:$|[/\\\\._\\-]))");

    private static final Pattern DAEMON_OR_HELPER_NAME_PATTERN = Pattern.compile(
            "(?i)(?:^|[/\\\\._\\-])(daemon|helper|watcher|service|broker|proxy|monitor|agentd)(?:$|[/\\\\._\\-])");

    private static final Set<String> OTHER_AGENT_BINS = Set.of(
            "aider", "goose", "cline", "amp", "qwen");

    private static final Set<String> SUBAGENT_NON_INTERACTIVE_FLAGS = Set.of(
            "-p", "--print", "exec", "--headless", "--subagent", "--non-interactive", "--batch");

    private static final Pattern AGY_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(agy|antigravity)(?:-cli)?(?:[/\\\\]|$|\\.(?:js|mjs|cjs|py)$)");
    private static final Pattern CLAUDE_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:@anthropic-ai/claude-code|(?:^|[/\\\\])(claude|claude-code)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$))");
    private static final Pattern CLI_AGENT_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(cli-agent)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$)");
    private static final Pattern CODEX_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:@openai/codex|(?:^|[/\\\\])(codex|codex-cli|codex-(?:[a-z0-9_]+-)*linux(?:-[a-z0-9_]+)*)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$))");
    private static final Pattern GROK_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(grok|grok-cli|grok-build)(?:[/\\\\]|$|\\.(?:js|mjs|cjs|py)$)");
    private static final Pattern COPILOT_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:@github/copilot(?:-cli)?|(?:^|[/\\\\])(copilot|gh-copilot)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$))");
    private static final Pattern OPENCODE_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(opencode|opencode-ai|opencode-native(?:-[a-z0-9_]+)*)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$)");
    private static final Pattern OPENCODE_BINARY_BASENAME = Pattern.compile(
            "(?i)^opencode(?:-(?:ai|native(?:-[a-z0-9_]+)*))?$");
    private static final Pattern CRUSH_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(crush)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$)");
    private static final Pattern CURSOR_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:(?:^|[/\\\\])(cursor-agent)(?:[/\\\\]|$|\\.(?:js|mjs|cjs)$)|[/\\\\]\\.cursor[/\\\\](?:bin[/\\\\])?agent(?:$|[/\\\\]))");
    private static final Pattern GROK_BOT_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:^|[/\\\\])(grok-bot)(?:[/\\\\]|$|\\.(?:js|mjs|cjs|py)$)");
    private static final Pattern OPENBOT_PATH_SEGMENT = Pattern.compile(
            "(?i)(?:@copilotkit/openbot|(?:^|[/\\\\])(openbot)(?:[/\\\\]|$|\\.(?:js|mjs|cjs|py)$))");

    private static final Pattern CODEX_BINARY_BASENAME = Pattern.compile(
            "(?i)^codex(?:-(?:cli|(?:[a-z0-9_]+-)*linux(?:-[a-z0-9_]+)*))?$");

    public record ClassifiedCommand(
            AgentKind agentKind,
            String normalizedName,
            boolean manualAltTui,
            boolean persistentSidecar) {}

    record RawProcStat(
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long cpuJiffies,
            long startTimeTicks) {}

    private static final class ProcNode {
        final RawProcStat stat;
        final List<String> argv;
        final ClassifiedCommand classified;
        final int depth;

        ProcNode(RawProcStat stat, List<String> argv, ClassifiedCommand classified, int depth) {
            this.stat = stat;
            this.argv = argv;
            this.classified = classified;
            this.depth = depth;
        }
    }

    private static final class ChildCpuState {
        final long startTimeTicks;
        long lastJiffies;
        long zeroDeltaSinceMs;
        boolean graduatedIdle;

        ChildCpuState(long startTimeTicks, long jiffies, long nowMillis) {
            this.startTimeTicks = startTimeTicks;
            this.lastJiffies = jiffies;
            this.zeroDeltaSinceMs = nowMillis;
            this.graduatedIdle = false;
        }
    }

    private final Path procRoot;
    private final ConcurrentHashMap<String, Map<Long, ChildCpuState>> sessionChildCpuByPid =
            new ConcurrentHashMap<>();

    public LinuxProcTreeInspector() {
        this(Path.of("/proc"));
    }

    public LinuxProcTreeInspector(Path procRoot) {
        this.procRoot = Objects.requireNonNull(procRoot, "procRoot must not be null");
    }

    public Path procRoot() {
        return procRoot;
    }

    public void forgetSession(String sessionId) {
        if (sessionId != null) {
            sessionChildCpuByPid.remove(sessionId);
        }
    }

    /**
     * Collects bounded process-group and descendant PIDs -> {@code startTimeTicks} belonging
     * strictly to {@code rootPid} (excluding PID <= 1 and the current daemon JVM PID) for
     * PID-reuse-safe (RETRO-CARBON-09) per-worktree session disposal.
     *
     * <p>Only scans process-group siblings when {@code rootPid} is the actual PGID leader
     * ({@code rootStat.pgrp == rootStat.pid}) AND the daemon's own {@code /proc/<self>/stat}
     * is readable (failing closed otherwise).
     */
    public Map<Long, Long> collectProcessGroupStartTicks(long rootPid) {
        if (rootPid <= 1L || !Files.isDirectory(procRoot)) {
            return Collections.emptyMap();
        }
        RawProcStat rootStat = readStat(rootPid);
        if (rootStat == null) {
            return Collections.emptyMap();
        }
        long selfPid = ProcessHandle.current().pid();
        Map<Long, Long> pidStartTicks = new HashMap<>();
        for (ProcNode node : collectSubtree(rootStat)) {
            long p = node.stat.pid;
            if (p > 1L && p != selfPid && node.stat.state != 'Z') {
                pidStartTicks.put(p, node.stat.startTimeTicks);
            }
        }
        long targetPgrp = rootStat.pgrp;
        RawProcStat selfStat = readStat(selfPid);
        // Require true PGID leader AND verifiable selfPgrp (fail closed if selfStat is unreadable)
        if (selfStat != null && targetPgrp == rootStat.pid && targetPgrp > 1L && targetPgrp != selfStat.pgrp) {
            try (DirectoryStream<Path> dirs = Files.newDirectoryStream(procRoot)) {
                for (Path entry : dirs) {
                    if (pidStartTicks.size() >= MAX_PROC_NODES) {
                        break;
                    }
                    long pid = parsePositiveLong(entry.getFileName().toString());
                    if (pid <= 1L || pid == selfPid || pidStartTicks.containsKey(pid)) {
                        continue;
                    }
                    RawProcStat st = readStat(pid);
                    if (st != null && st.pgrp == targetPgrp && st.state != 'Z') {
                        pidStartTicks.put(pid, st.startTimeTicks);
                    }
                }
            } catch (IOException ignored) {
            }
        }
        return Collections.unmodifiableMap(pidStartTicks);
    }

    public Set<Long> collectProcessGroupPids(long rootPid) {
        return collectProcessGroupStartTicks(rootPid).keySet();
    }

    /**
     * Re-verifies {@code (pid, startTimeTicks)} immediately before issuing {@code SIGKILL} so a
     * recycled PID belonging to an unrelated process is never killed (RETRO-CARBON-09).
     */
    public boolean matchesStartTimeTicks(long pid, long expectedStartTimeTicks) {
        if (pid <= 1L || expectedStartTimeTicks <= 0L || !Files.isDirectory(procRoot)) {
            return false;
        }
        RawProcStat st = readStat(pid);
        return st != null && st.state != 'Z' && st.startTimeTicks == expectedStartTimeTicks;
    }

    public long resolveDirectPtyShellChildPid(long bridgePid) {
        if (bridgePid <= 0L || !Files.isDirectory(procRoot)) {
            return 0L;
        }
        List<Long> taskChildren = readDirectChildrenFromAllTasks(bridgePid);
        if (taskChildren != null && !taskChildren.isEmpty()) {
            return taskChildren.get(0);
        }
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(procRoot)) {
            for (Path entry : dirs) {
                long pid = parsePositiveLong(entry.getFileName().toString());
                if (pid <= 0L || pid == bridgePid) {
                    continue;
                }
                RawProcStat st = readStat(pid);
                if (st != null && st.ppid == bridgePid && st.state != 'Z') {
                    return pid;
                }
            }
        } catch (IOException ignored) {
        }
        return 0L;
    }

    public ProcSnapshot inspectSessionTree(String sessionId, long rootShellPid, long nowMillis) {
        return inspectSessionTrees(sessionId, rootShellPid, Collections.emptyList(), nowMillis);
    }

    public ProcSnapshot inspectSessionTrees(
            String sessionId, long rootShellPid, List<Long> extraPanePids, long nowMillis) {
        if (rootShellPid <= 0L || !Files.isDirectory(procRoot)) {
            return ProcSnapshot.empty(nowMillis);
        }
        RawProcStat rootStat = readStat(rootShellPid);
        if (rootStat == null) {
            return ProcSnapshot.empty(nowMillis);
        }

        List<ProcNode> treeNodes = collectSubtree(rootStat);
        if (treeNodes.isEmpty()) {
            return ProcSnapshot.empty(nowMillis);
        }

        long fgPgid = rootStat.tpgid > 0L ? rootStat.tpgid : rootStat.pgrp;
        ProcNode rootNode = treeNodes.get(0);
        ProcNode agentNode = null;
        ProcNode fgLeafNode = rootNode;

        for (ProcNode node : treeNodes) {
            if (node.stat.state == 'Z') {
                continue;
            }
            if (node.classified.agentKind() != AgentKind.NONE && !node.classified.persistentSidecar()) {
                if (agentNode == null) {
                    agentNode = node;
                } else if (node.classified.agentKind() == agentNode.classified.agentKind()
                        && node.stat.ppid == agentNode.stat.pid
                        && isWrapperToNativeHandoff(agentNode, node)) {
                    agentNode = node;
                }
            }
            if (fgPgid > 0L && node.stat.pgrp == fgPgid && node.depth >= fgLeafNode.depth) {
                fgLeafNode = node;
            }
        }
        if (fgLeafNode == rootNode && treeNodes.size() > 1) {
            for (ProcNode node : treeNodes) {
                if (node.stat.state != 'Z' && !node.classified.persistentSidecar() && node.depth > fgLeafNode.depth) {
                    fgLeafNode = node;
                }
            }
        }

        boolean manualAltTuiActive = false;
        for (ProcNode node : treeNodes) {
            if (node.stat.pid == rootShellPid || node.stat.state == 'Z') {
                continue;
            }
            boolean ownsForeground = (fgPgid > 0L && node.stat.pgrp == fgPgid)
                    || (agentNode != null && node.depth > agentNode.depth);
            if (ownsForeground && node.classified.manualAltTui()) {
                manualAltTuiActive = true;
                fgLeafNode = node;
                break;
            }
        }

        long toolParentAnchorPid = (agentNode != null) ? agentNode.stat.pid : rootShellPid;
        Set<Long> toolSubtreePids = computeDescendantsOf(toolParentAnchorPid, treeNodes);

        String sidKey = (sessionId == null || sessionId.isEmpty()) ? ("pid-" + rootShellPid) : sessionId;
        Map<Long, ChildCpuState> cpuMap = sessionChildCpuByPid.computeIfAbsent(sidKey, k -> new HashMap<>());

        int activeToolChildCount = 0;
        String activeToolCommand = "";
        int bestToolDepth = -1;
        Set<Long> liveTrackedPids = new HashSet<>();

        synchronized (cpuMap) {
            for (ProcNode node : treeNodes) {
                long pid = node.stat.pid;
                if (!toolSubtreePids.contains(pid) || node.stat.state == 'Z') {
                    continue;
                }
                if (node.classified.persistentSidecar()) {
                    continue;
                }
                boolean isSpawnedSubagent = node.classified.agentKind() != AgentKind.NONE;
                boolean isActivelyExecutingState = node.stat.state == 'R' || node.stat.state == 'D';
                liveTrackedPids.add(pid);
                ChildCpuState tracker = cpuMap.get(pid);
                // RETRO-CARBON-09: Key ChildCpuState on (pid, startTimeTicks) to defeat PID reuse false-idle
                if (tracker == null || tracker.startTimeTicks != node.stat.startTimeTicks) {
                    tracker = new ChildCpuState(node.stat.startTimeTicks, node.stat.cpuJiffies, nowMillis);
                    cpuMap.put(pid, tracker);
                } else if (isSpawnedSubagent || isActivelyExecutingState) {
                    tracker.lastJiffies = Math.max(tracker.lastJiffies, node.stat.cpuJiffies);
                    tracker.zeroDeltaSinceMs = nowMillis;
                    tracker.graduatedIdle = false;
                } else if (node.stat.cpuJiffies > tracker.lastJiffies) {
                    long deltaJiffies = node.stat.cpuJiffies - tracker.lastJiffies;
                    tracker.lastJiffies = node.stat.cpuJiffies;
                    long minRewakeJiffies = isLikelyDaemonOrHelper(node) ? SIDECAR_REWAKE_MIN_JIFFIES : 1L;
                    if (!tracker.graduatedIdle || deltaJiffies >= minRewakeJiffies) {
                        tracker.zeroDeltaSinceMs = nowMillis;
                        tracker.graduatedIdle = false;
                    }
                } else {
                    long graduationThresholdMs = isLikelyDaemonOrHelper(node)
                            ? SIDECAR_IDLE_GRADUATION_MS
                            : TOOL_CHILD_IDLE_GRADUATION_MS;
                    if ((nowMillis - tracker.zeroDeltaSinceMs) >= graduationThresholdMs) {
                        tracker.graduatedIdle = true;
                    }
                }

                if (!tracker.graduatedIdle) {
                    activeToolChildCount++;
                    if (node.depth >= bestToolDepth) {
                        bestToolDepth = node.depth;
                        activeToolCommand = node.classified.normalizedName();
                    }
                }
            }

            if (extraPanePids != null && !extraPanePids.isEmpty()) {
                Set<Long> primarySeenPids = new HashSet<>(treeNodes.size() * 2);
                for (ProcNode pn : treeNodes) {
                    primarySeenPids.add(pn.stat.pid);
                }
                for (Long extraPidObj : extraPanePids) {
                    if (extraPidObj == null || extraPidObj <= 0L || primarySeenPids.contains(extraPidObj)) {
                        continue;
                    }
                    RawProcStat extraRootStat = readStat(extraPidObj);
                    if (extraRootStat == null || extraRootStat.state == 'Z') {
                        continue;
                    }
                    List<ProcNode> extraNodes = collectSubtree(extraRootStat);
                    for (ProcNode extraNode : extraNodes) {
                        long pid = extraNode.stat.pid;
                        if (!primarySeenPids.add(pid) || extraNode.stat.state == 'Z') {
                            continue;
                        }
                        if (extraNode.classified.persistentSidecar() || extraNode.classified.manualAltTui()) {
                            continue;
                        }
                        if (pid == extraPidObj
                                && extraNode.classified.agentKind() == AgentKind.NONE
                                && PLAIN_SHELL_BINS.contains(extraNode.classified.normalizedName())) {
                            // Idle sibling shell root pane adds 0; only its active descendants count.
                            continue;
                        }
                        if (pid == extraPidObj && extraNode.classified.agentKind() != AgentKind.NONE) {
                            // Sibling interactive agent root without active child tasks should only count
                            // when actively running ('R'/'D') or running tool children beneath it.
                            if (extraNode.stat.state != 'R' && extraNode.stat.state != 'D') {
                                continue;
                            }
                        }
                        boolean isSpawnedSubagent = pid != extraPidObj
                                && extraNode.classified.agentKind() != AgentKind.NONE;
                        boolean isActivelyExecutingState = extraNode.stat.state == 'R' || extraNode.stat.state == 'D';
                        liveTrackedPids.add(pid);
                        ChildCpuState tracker = cpuMap.get(pid);
                        if (tracker == null || tracker.startTimeTicks != extraNode.stat.startTimeTicks) {
                            tracker = new ChildCpuState(extraNode.stat.startTimeTicks, extraNode.stat.cpuJiffies, nowMillis);
                            cpuMap.put(pid, tracker);
                        } else if (isSpawnedSubagent || isActivelyExecutingState) {
                            tracker.lastJiffies = Math.max(tracker.lastJiffies, extraNode.stat.cpuJiffies);
                            tracker.zeroDeltaSinceMs = nowMillis;
                            tracker.graduatedIdle = false;
                        } else if (extraNode.stat.cpuJiffies > tracker.lastJiffies) {
                            long deltaJiffies = extraNode.stat.cpuJiffies - tracker.lastJiffies;
                            tracker.lastJiffies = extraNode.stat.cpuJiffies;
                            long minRewakeJiffies = isLikelyDaemonOrHelper(extraNode) ? SIDECAR_REWAKE_MIN_JIFFIES : 1L;
                            if (!tracker.graduatedIdle || deltaJiffies >= minRewakeJiffies) {
                                tracker.zeroDeltaSinceMs = nowMillis;
                                tracker.graduatedIdle = false;
                            }
                        } else {
                            long graduationThresholdMs = isLikelyDaemonOrHelper(extraNode)
                                    ? SIDECAR_IDLE_GRADUATION_MS
                                    : TOOL_CHILD_IDLE_GRADUATION_MS;
                            if ((nowMillis - tracker.zeroDeltaSinceMs) >= graduationThresholdMs) {
                                tracker.graduatedIdle = true;
                            }
                        }
                        if (!tracker.graduatedIdle) {
                            activeToolChildCount++;
                            if (activeToolCommand.isEmpty()) {
                                activeToolCommand = extraNode.classified.normalizedName();
                            }
                        }
                    }
                }
            }
            cpuMap.keySet().retainAll(liveTrackedPids);
        }

        AgentKind agentKind = (agentNode != null) ? agentNode.classified.agentKind() : AgentKind.NONE;
        String agentCmd = (agentNode != null) ? agentNode.classified.normalizedName() : "";
        String fgCmd = fgLeafNode.classified.normalizedName();

        return new ProcSnapshot(
                rootShellPid,
                fgPgid,
                fgCmd,
                agentKind,
                agentCmd,
                activeToolChildCount,
                activeToolCommand,
                manualAltTuiActive,
                nowMillis);
    }

    public static ClassifiedCommand classifyArgv(String comm, List<String> argv) {
        String safeComm = comm == null ? "" : comm.trim();
        String arg0 = (argv != null && !argv.isEmpty() && argv.get(0) != null && !argv.get(0).isBlank())
                ? argv.get(0).trim()
                : safeComm;
        String base0 = stripLoginDash(basename(arg0));
        String base0Low = base0.toLowerCase(Locale.ROOT);

        boolean isManualTui = MANUAL_ALT_TUI_BINS.contains(base0Low);
        if (isManualTui) {
            return new ClassifiedCommand(AgentKind.NONE, base0Low, true, false);
        }

        boolean directSidecar = isExecutableOrScriptSidecar(arg0, base0Low, argv);
        if (directSidecar && !isInterpreterWrapper(base0Low)) {
            return new ClassifiedCommand(AgentKind.NONE, base0Low, false, true);
        }

        AgentMatch directMatch = matchAgentToken(arg0, base0Low);
        if (directMatch != null) {
            return new ClassifiedCommand(directMatch.kind, directMatch.label, false, false);
        }

        if (isInterpreterWrapper(base0Low)) {
            int idx = 1;
            String effectiveRunnerLow = base0Low;
            String targetToken = null;

            if ("env".equals(base0Low) && argv != null) {
                while (idx < argv.size()) {
                    String t = argv.get(idx);
                    if (t == null || t.isBlank() || t.startsWith("-") || t.indexOf('=') > 0) {
                        idx++;
                        continue;
                    }
                    String envBinBase = stripLoginDash(basename(t)).toLowerCase(Locale.ROOT);
                    if (MANUAL_ALT_TUI_BINS.contains(envBinBase)) {
                        return new ClassifiedCommand(AgentKind.NONE, envBinBase, true, false);
                    }
                    if (isExecutableOrScriptSidecar(t, envBinBase, argv.subList(idx, argv.size()))) {
                        return new ClassifiedCommand(AgentKind.NONE, envBinBase, false, true);
                    }
                    AgentMatch envDirect = matchAgentToken(t, envBinBase);
                    if (envDirect != null) {
                        return new ClassifiedCommand(envDirect.kind, envDirect.label, false, false);
                    }
                    effectiveRunnerLow = envBinBase;
                    idx++;
                    break;
                }
            }

            if (isInterpreterWrapper(effectiveRunnerLow) && argv != null) {
                while (idx < argv.size()) {
                    String tok = argv.get(idx);
                    idx++;
                    if (tok == null || tok.isBlank()) {
                        continue;
                    }
                    if ("-e".equals(tok) || "-c".equals(tok) || "--eval".equals(tok)) {
                        break;
                    }
                    if (tok.startsWith("-")) {
                        if (tok.indexOf('=') < 0 && WRAPPER_ARG_FLAGS.contains(tok) && idx < argv.size()) {
                            String flagVal = argv.get(idx++);
                            if (flagVal != null && ("-p".equals(tok) || "--package".equals(tok) || "--from".equals(tok))) {
                                String pkgBase = stripScriptExt(basename(flagVal).toLowerCase(Locale.ROOT));
                                if (isSidecarScriptOrPackageToken(flagVal, pkgBase)) {
                                    directSidecar = true;
                                } else {
                                    AgentMatch pkgAgent = matchAgentToken(flagVal, pkgBase);
                                    if (pkgAgent != null) {
                                        return new ClassifiedCommand(pkgAgent.kind, pkgAgent.label, false, false);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    String tokLow = tok.trim().toLowerCase(Locale.ROOT);
                    if (WRAPPER_SUBCOMMANDS.contains(tokLow)) {
                        continue;
                    }
                    targetToken = tok;
                    String tokBaseLow = stripScriptExt(basename(tok).toLowerCase(Locale.ROOT));
                    if (MANUAL_ALT_TUI_BINS.contains(tokBaseLow)) {
                        return new ClassifiedCommand(AgentKind.NONE, tokBaseLow, true, false);
                    }
                    if (isSidecarScriptOrPackageToken(tok, tokBaseLow)) {
                        directSidecar = true;
                    } else if ("tool".equals(tokBaseLow)) {
                        for (int subIdx = idx; subIdx < argv.size(); subIdx++) {
                            String subTok = argv.get(subIdx);
                            if (subTok == null || subTok.isBlank() || subTok.startsWith("-")) {
                                continue;
                            }
                            if ("mcp".equalsIgnoreCase(subTok.trim())) {
                                directSidecar = true;
                            }
                            break;
                        }
                    }
                    if (!directSidecar) {
                        AgentMatch scriptMatch = matchAgentToken(tok, tokBaseLow);
                        if (scriptMatch != null) {
                            return new ClassifiedCommand(scriptMatch.kind, scriptMatch.label, false, false);
                        }
                    }
                    break;
                }
            }

            if (!directSidecar && !safeComm.isEmpty()) {
                String commLow = safeComm.toLowerCase(Locale.ROOT);
                if (isExactOrDelimitedComm(commLow, "claude") || isExactOrDelimitedComm(commLow, "claude-code")) {
                    return new ClassifiedCommand(AgentKind.CLAUDE, "claude", false, false);
                }
                if (isExactOrDelimitedComm(commLow, "codex") || isExactOrDelimitedComm(commLow, "codex-cli")) {
                    return new ClassifiedCommand(AgentKind.CODEX, "codex", false, false);
                }
                if (isExactOrDelimitedComm(commLow, "antigravity")
                        || commLow.equals("agy")
                        || commLow.equals("agy-cli")) {
                    return new ClassifiedCommand(AgentKind.AGY, "agy", false, false);
                }
                if (isExactOrDelimitedComm(commLow, "opencode")
                        || isExactOrDelimitedComm(commLow, "opencode-ai")
                        || isExactOrDelimitedComm(commLow, "opencode-native")) {
                    return new ClassifiedCommand(AgentKind.OPENCODE, "opencode", false, false);
                }
                if (isExactOrDelimitedComm(commLow, "crush")) {
                    return new ClassifiedCommand(AgentKind.CRUSH, "crush", false, false);
                }
                if ((isExactOrDelimitedComm(commLow, "copilot") || isExactOrDelimitedComm(commLow, "gh-copilot"))
                        && !commLow.contains("language-server")
                        && !commLow.startsWith("copilot-languag")) {
                    return new ClassifiedCommand(AgentKind.COPILOT, "copilot", false, false);
                }
                if (commLow.equals("cursor-agent")) {
                    return new ClassifiedCommand(AgentKind.CURSOR, "cursor", false, false);
                }
                if (commLow.equals("cli-agent")) {
                    return new ClassifiedCommand(AgentKind.CLI_AGENT, "cli-agent", false, false);
                }
                if (commLow.equals("grok-bot") || isExactOrDelimitedComm(commLow, "grok-bot")) {
                    return new ClassifiedCommand(AgentKind.GROK_BOT, "grok-bot", false, false);
                }
                if (commLow.equals("grok") || commLow.equals("grok-cli") || commLow.equals("grok-build")) {
                    return new ClassifiedCommand(AgentKind.GROK, "grok", false, false);
                }
                if (isExactOrDelimitedComm(commLow, "openbot")) {
                    return new ClassifiedCommand(AgentKind.OPENBOT, "openbot", false, false);
                }
            }
            String resolvedName = effectiveRunnerLow;
            if (targetToken != null && !isInterpreterWrapper(effectiveRunnerLow)) {
                resolvedName = stripScriptExt(basename(targetToken).toLowerCase(Locale.ROOT));
            }
            return new ClassifiedCommand(AgentKind.NONE, resolvedName, false, directSidecar);
        }

        if ("gh".equals(base0Low) && argv != null) {
            for (int ghIdx = 1; ghIdx < argv.size(); ghIdx++) {
                String ghArg = argv.get(ghIdx);
                if (ghArg == null || ghArg.isBlank() || ghArg.startsWith("-")) {
                    continue;
                }
                if ("copilot".equalsIgnoreCase(ghArg.trim())) {
                    return new ClassifiedCommand(AgentKind.COPILOT, "copilot", false, false);
                }
                break;
            }
        }
        String norm = base0Low.isEmpty() ? "shell" : base0Low;
        return new ClassifiedCommand(AgentKind.NONE, norm, false, directSidecar);
    }

    private record AgentMatch(AgentKind kind, String label) {}

    private static AgentMatch matchAgentToken(String fullToken, String baseLowerNoLogin) {
        String cleanBase = stripScriptExt(stripNpmVersionSuffix(baseLowerNoLogin));
        if ("agy".equals(cleanBase) || "agy-cli".equals(cleanBase)
                || "antigravity".equals(cleanBase) || "antigravity-cli".equals(cleanBase)
                || (fullToken != null && AGY_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.AGY, "agy");
        }
        if ("claude".equals(cleanBase) || "claude-code".equals(cleanBase)
                || (fullToken != null && CLAUDE_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.CLAUDE, "claude");
        }
        if ("cli-agent".equals(cleanBase)
                || (fullToken != null && CLI_AGENT_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.CLI_AGENT, "cli-agent");
        }
        if (CODEX_BINARY_BASENAME.matcher(cleanBase).matches()
                || (fullToken != null && CODEX_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.CODEX, "codex");
        }
        if ("grok".equals(cleanBase) || "grok-cli".equals(cleanBase) || "grok-build".equals(cleanBase)
                || (fullToken != null && GROK_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.GROK, "grok");
        }
        if ("copilot".equals(cleanBase) || "gh-copilot".equals(cleanBase)
                || (fullToken != null && COPILOT_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.COPILOT, "copilot");
        }
        if (OPENCODE_BINARY_BASENAME.matcher(cleanBase).matches()
                || (fullToken != null && OPENCODE_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.OPENCODE, "opencode");
        }
        if ("crush".equals(cleanBase)
                || (fullToken != null && CRUSH_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.CRUSH, "crush");
        }
        if ("cursor-agent".equals(cleanBase)
                || (fullToken != null && CURSOR_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.CURSOR, "cursor");
        }
        if ("grok-bot".equals(cleanBase)
                || (fullToken != null && GROK_BOT_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.GROK_BOT, "grok-bot");
        }
        if ("openbot".equals(cleanBase)
                || (fullToken != null && OPENBOT_PATH_SEGMENT.matcher(fullToken).find())) {
            return new AgentMatch(AgentKind.OPENBOT, "openbot");
        }
        if (OTHER_AGENT_BINS.contains(cleanBase)) {
            return new AgentMatch(AgentKind.OTHER_AGENT, cleanBase);
        }
        return null;
    }

    private static boolean isExactOrDelimitedComm(String commLow, String token) {
        return commLow.equals(token)
                || commLow.startsWith(token + "-")
                || commLow.startsWith(token + "_")
                || commLow.startsWith(token + " ");
    }

    private static String stripNpmVersionSuffix(String tokenBase) {
        if (tokenBase == null || tokenBase.isEmpty()) {
            return "";
        }
        int at = tokenBase.indexOf('@', 1);
        return at > 0 ? tokenBase.substring(0, at) : tokenBase;
    }

    private static boolean isWrapperToNativeHandoff(ProcNode parent, ProcNode child) {
        if (parent == null || child == null) {
            return false;
        }
        String parentArg0 = (parent.argv != null && !parent.argv.isEmpty() && parent.argv.get(0) != null)
                ? stripLoginDash(basename(parent.argv.get(0).trim())).toLowerCase(Locale.ROOT)
                : "";
        String childArg0 = (child.argv != null && !child.argv.isEmpty() && child.argv.get(0) != null)
                ? stripLoginDash(basename(child.argv.get(0).trim())).toLowerCase(Locale.ROOT)
                : "";
        boolean parentIsWrapper = isInterpreterWrapper(parentArg0)
                || "sh".equals(parentArg0)
                || "bash".equals(parentArg0);
        if (!parentIsWrapper || isInterpreterWrapper(childArg0)) {
            return false;
        }
        if (child.argv != null) {
            for (int i = 1; i < child.argv.size(); i++) {
                String tok = child.argv.get(i);
                if (tok != null && SUBAGENT_NON_INTERACTIVE_FLAGS.contains(tok.trim().toLowerCase(Locale.ROOT))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isLikelyDaemonOrHelper(ProcNode node) {
        if (node == null) {
            return false;
        }
        if (node.stat.comm != null && DAEMON_OR_HELPER_NAME_PATTERN.matcher(node.stat.comm).find()) {
            return true;
        }
        if (node.argv != null) {
            int limit = Math.min(node.argv.size(), 4);
            for (int i = 0; i < limit; i++) {
                String tok = node.argv.get(i);
                if (tok != null && DAEMON_OR_HELPER_NAME_PATTERN.matcher(tok).find()) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isInterpreterWrapper(String baseLow) {
        return INTERPRETER_WRAPPERS.contains(baseLow) || PYTHON_VERSIONED_PATTERN.matcher(baseLow).matches();
    }

    private static boolean isExecutableOrScriptSidecar(String execPath, String base0Low, List<String> argv) {
        String cleanBase = stripScriptExt(base0Low);
        if (SIDECAR_EXACT_BINS.contains(cleanBase)
                || SIDECAR_EXACT_BINS.contains(base0Low)
                || cleanBase.startsWith("gitstatusd")) {
            return true;
        }
        if ("esbuild".equals(cleanBase) && argv != null) {
            for (String a : argv) {
                if ("--service".equals(a)) {
                    return true;
                }
            }
        }
        return isSidecarScriptOrPackageToken(execPath, cleanBase);
    }

    private static boolean isSidecarScriptOrPackageToken(String tokenPath, String cleanBaseLow) {
        if (cleanBaseLow != null && SIDECAR_EXACT_BINS.contains(cleanBaseLow)) {
            return true;
        }
        if (cleanBaseLow != null && SIDECAR_TOKEN_PATH_PATTERN.matcher(cleanBaseLow).find()) {
            return true;
        }
        return tokenPath != null && SIDECAR_TOKEN_PATH_PATTERN.matcher(tokenPath).find();
    }

    private List<ProcNode> collectSubtree(RawProcStat rootStat) {
        Path rootTaskDir = procRoot.resolve(Long.toString(rootStat.pid)).resolve("task");
        if (Files.isDirectory(rootTaskDir)) {
            List<ProcNode> fast = collectSubtreeViaTaskChildren(rootStat);
            if (fast != null) {
                return fast;
            }
        }
        return collectSubtreeViaProcScan(rootStat);
    }

    /**
     * Unions child PIDs across every {@code /proc/<pid>/task/<tid>/children} thread entry
     * (RETRO-CARBON-09) so tools spawned by worker threads in Node.js, Go, Tokio, JVM, or Python
     * runtimes are never missed. Returns {@code null} if {@code task} is absent or an existing
     * thread's {@code children} file is unreadable (e.g. setuid boundary) so the caller falls back
     * to a full {@code /proc} PPID scan.
     */
    private List<Long> readDirectChildrenFromAllTasks(long pid) {
        Path procDir = procRoot.resolve(Long.toString(pid));
        Path taskRoot = procDir.resolve("task");
        if (!Files.isDirectory(taskRoot)) {
            return Files.exists(procDir) ? null : Collections.emptyList();
        }
        List<Long> children = new ArrayList<>(4);
        boolean sawTask = false;
        try (DirectoryStream<Path> tidStream = Files.newDirectoryStream(taskRoot)) {
            for (Path tidDir : tidStream) {
                long tid = parsePositiveLong(tidDir.getFileName().toString());
                if (tid <= 0L) {
                    continue;
                }
                sawTask = true;
                Path chPath = tidDir.resolve("children");
                if (!Files.isReadable(chPath)) {
                    if (Files.exists(tidDir)) {
                        return null;
                    }
                    continue;
                }
                try {
                    String raw = Files.readString(chPath, StandardCharsets.UTF_8).trim();
                    if (!raw.isEmpty()) {
                        for (String tok : raw.split("\\s+")) {
                            long cpid = parsePositiveLong(tok);
                            if (cpid > 0L && !children.contains(cpid)) {
                                children.add(cpid);
                            }
                        }
                    }
                } catch (IOException e) {
                    if (Files.exists(tidDir)) {
                        return null;
                    }
                }
            }
        } catch (IOException e) {
            return Files.exists(procDir) ? null : Collections.emptyList();
        }
        if (!sawTask && Files.exists(procDir)) {
            return null;
        }
        return children;
    }

    private List<ProcNode> collectSubtreeViaTaskChildren(RawProcStat rootStat) {
        List<ProcNode> result = new ArrayList<>(16);
        Set<Long> visited = new HashSet<>(16);
        ArrayDeque<Map.Entry<RawProcStat, Integer>> queue = new ArrayDeque<>();
        queue.add(Map.entry(rootStat, 0));
        visited.add(rootStat.pid);

        while (!queue.isEmpty() && result.size() < MAX_PROC_NODES) {
            Map.Entry<RawProcStat, Integer> cur = queue.pollFirst();
            RawProcStat st = cur.getKey();
            int depth = cur.getValue();
            List<String> argv = readCmdline(st.pid, st.comm);
            result.add(new ProcNode(st, argv, classifyArgv(st.comm, argv), depth));
            if (depth >= MAX_TREE_DEPTH) {
                continue;
            }
            List<Long> childPids = readDirectChildrenFromAllTasks(st.pid);
            if (childPids == null) {
                return null;
            }
            for (Long cpid : childPids) {
                if (cpid > 0L && visited.add(cpid)) {
                    RawProcStat childStat = readStat(cpid);
                    if (childStat != null) {
                        queue.addLast(Map.entry(childStat, depth + 1));
                    }
                }
            }
        }
        return result;
    }

    private List<ProcNode> collectSubtreeViaProcScan(RawProcStat rootStat) {
        Map<Long, List<RawProcStat>> childrenByPpid = new HashMap<>(64);
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(procRoot)) {
            for (Path entry : dirs) {
                long pid = parsePositiveLong(entry.getFileName().toString());
                if (pid <= 0L || pid == rootStat.pid) {
                    continue;
                }
                RawProcStat st = readStat(pid);
                if (st != null) {
                    childrenByPpid.computeIfAbsent(st.ppid, k -> new ArrayList<>(4)).add(st);
                }
            }
        } catch (IOException ignored) {
        }

        List<ProcNode> result = new ArrayList<>(16);
        Set<Long> visited = new HashSet<>(16);
        ArrayDeque<Map.Entry<RawProcStat, Integer>> queue = new ArrayDeque<>();
        queue.add(Map.entry(rootStat, 0));
        visited.add(rootStat.pid);

        while (!queue.isEmpty() && result.size() < MAX_PROC_NODES) {
            Map.Entry<RawProcStat, Integer> cur = queue.pollFirst();
            RawProcStat st = cur.getKey();
            int depth = cur.getValue();
            List<String> argv = readCmdline(st.pid, st.comm);
            result.add(new ProcNode(st, argv, classifyArgv(st.comm, argv), depth));
            if (depth >= MAX_TREE_DEPTH) {
                continue;
            }
            List<RawProcStat> kids = childrenByPpid.get(st.pid);
            if (kids != null) {
                for (RawProcStat kid : kids) {
                    if (visited.add(kid.pid)) {
                        queue.addLast(Map.entry(kid, depth + 1));
                    }
                }
            }
        }
        return result;
    }

    private static Set<Long> computeDescendantsOf(long anchorPid, List<ProcNode> treeNodes) {
        Map<Long, List<Long>> kidsByPpid = new HashMap<>();
        for (ProcNode n : treeNodes) {
            if (n.stat.pid != anchorPid) {
                kidsByPpid.computeIfAbsent(n.stat.ppid, k -> new ArrayList<>(4)).add(n.stat.pid);
            }
        }
        Set<Long> desc = new HashSet<>();
        ArrayDeque<Long> q = new ArrayDeque<>();
        List<Long> direct = kidsByPpid.get(anchorPid);
        if (direct != null) {
            for (Long d : direct) {
                if (desc.add(d)) {
                    q.addLast(d);
                }
            }
        }
        while (!q.isEmpty()) {
            long cur = q.pollFirst();
            List<Long> next = kidsByPpid.get(cur);
            if (next != null) {
                for (Long c : next) {
                    if (desc.add(c)) {
                        q.addLast(c);
                    }
                }
            }
        }
        return desc;
    }

    private RawProcStat readStat(long pid) {
        Path statPath = procRoot.resolve(Long.toString(pid)).resolve("stat");
        if (!Files.isReadable(statPath)) {
            return null;
        }
        try {
            String line = Files.readString(statPath, StandardCharsets.UTF_8).trim();
            return parseProcStatContent(pid, line);
        } catch (IOException e) {
            return null;
        }
    }

    static RawProcStat parseProcStatContent(long pid, String line) {
        if (line == null || line.isEmpty()) {
            return null;
        }
        int openParen = line.indexOf('(');
        int closeParen = line.lastIndexOf(')');
        if (openParen < 0 || closeParen <= openParen || closeParen + 2 >= line.length()) {
            return null;
        }
        String comm = line.substring(openParen + 1, closeParen);
        String after = line.substring(closeParen + 1).trim();
        String[] f = after.split("\\s+");
        if (f.length < 13) {
            return null;
        }
        char state = f[0].isEmpty() ? 'S' : f[0].charAt(0);
        long ppid = parseSignedLong(f[1], 0L);
        long pgrp = parseSignedLong(f[2], 0L);
        long tpgid = parseSignedLong(f[5], -1L);
        long utime = parseSignedLong(f[11], 0L);
        long stime = parseSignedLong(f[12], 0L);
        // Field 22 of /proc/<pid>/stat is index 19 after "(comm)"
        long startTimeTicks = (f.length > 19) ? parseSignedLong(f[19], 0L) : 0L;
        return new RawProcStat(pid, comm, state, ppid, pgrp, tpgid, Math.max(0L, utime + stime), startTimeTicks);
    }

    private List<String> readCmdline(long pid, String fallbackComm) {
        Path cmdPath = procRoot.resolve(Long.toString(pid)).resolve("cmdline");
        if (!Files.isReadable(cmdPath)) {
            return fallbackComm.isEmpty() ? Collections.emptyList() : List.of(fallbackComm);
        }
        try {
            byte[] raw = Files.readAllBytes(cmdPath);
            if (raw.length == 0) {
                return fallbackComm.isEmpty() ? Collections.emptyList() : List.of(fallbackComm);
            }
            List<String> args = new ArrayList<>(6);
            int start = 0;
            for (int i = 0; i < raw.length; i++) {
                if (raw[i] == 0) {
                    if (i > start) {
                        args.add(new String(raw, start, i - start, StandardCharsets.UTF_8));
                    }
                    start = i + 1;
                }
            }
            if (start < raw.length) {
                args.add(new String(raw, start, raw.length - start, StandardCharsets.UTF_8));
            }
            return args.isEmpty()
                    ? (fallbackComm.isEmpty() ? Collections.emptyList() : List.of(fallbackComm))
                    : args;
        } catch (IOException e) {
            return fallbackComm.isEmpty() ? Collections.emptyList() : List.of(fallbackComm);
        }
    }

    private static String basename(String path) {
        if (path == null || path.isEmpty()) {
            return "";
        }
        int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return (slash >= 0 && slash + 1 < path.length()) ? path.substring(slash + 1) : path;
    }

    private static String stripLoginDash(String name) {
        return (name.length() > 1 && name.charAt(0) == '-') ? name.substring(1) : name;
    }

    private static String stripScriptExt(String name) {
        for (String ext : List.of(".mjs", ".cjs", ".js", ".py", ".sh")) {
            if (name.length() > ext.length() && name.endsWith(ext)) {
                return name.substring(0, name.length() - ext.length());
            }
        }
        return name;
    }

    static long parsePositiveLong(String s) {
        if (s == null || s.isEmpty()) {
            return -1L;
        }
        long acc = 0L;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return -1L;
            }
            int digit = c - '0';
            if (acc > (Long.MAX_VALUE - digit) / 10L) {
                return -1L;
            }
            acc = acc * 10L + digit;
        }
        return acc;
    }

    private static long parseSignedLong(String s, long fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
