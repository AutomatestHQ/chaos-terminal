package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Deterministic synthetic {@code /proc} verification suite (T10 & T16b) for {@link LinuxProcTreeInspector}.
 */
public final class LinuxProcTreeInspectorTest {

    @Test
    public void syntheticProcTree_parensInComm_interpreters_andMcpSidecarGraduation() throws Exception {
        Path fakeProc = Files.createTempDirectory("chaosterm-fake-proc-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L,
                    List.of("/bin/bash", "--login", "-i"));

            writeSyntheticProc(fakeProc, 200L, "node (claude)", 'S', 100L, 200L, 200L, 120L, 30L,
                    List.of("node", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"));

            writeSyntheticProc(fakeProc, 201L, "node", 'S', 200L, 200L, 200L, 40L, 10L,
                    List.of("node", "/opt/craft-ai-mcp/index.js", "--stdio"));

            writeSyntheticProc(fakeProc, 202L, "node", 'S', 200L, 200L, 200L, 25L, 5L,
                    List.of("node", "/opt/tools/custom-helper.js"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);

            ProcSnapshot snap0 = inspector.inspectSessionTree("sess-1", 100L, 1_000L);
            Assertions.assertThat(snap0.agentKind()).isEqualTo(AgentKind.CLAUDE);
            Assertions.assertThat(snap0.agentCommand()).isEqualTo("claude");
            Assertions.assertThat(snap0.manualAltTuiActive()).isFalse();
            Assertions.assertThat(snap0.activeToolChildCount()).as("%s", "MCP sidecar must be excluded immediately").isEqualTo(1);
            Assertions.assertThat(snap0.activeToolCommand()).isEqualTo("node");

            ProcSnapshot snap14999 = inspector.inspectSessionTree("sess-1", 100L, 15_999L);
            Assertions.assertThat(snap14999.activeToolChildCount()).isEqualTo(1);

            writeSyntheticProc(fakeProc, 203L, "python3", 'R', 200L, 200L, 200L, 4L, 2L,
                    List.of("python3", "build.py", "--release"));

            ProcSnapshot snap15000 = inspector.inspectSessionTree("sess-1", 100L, 16_000L);
            Assertions.assertThat(snap15000.agentKind()).isEqualTo(AgentKind.CLAUDE);
            Assertions.assertThat(snap15000.activeToolChildCount()).as("%s", "custom-helper.js must graduate at 15,000ms leaving only python3 build.py").isEqualTo(1);
            Assertions.assertThat(snap15000.activeToolCommand()).isEqualTo("python3");

            LinuxProcTreeInspector.ClassifiedCommand vimClaude =
                    LinuxProcTreeInspector.classifyArgv("vim", List.of("vim", "CLAUDE.md"));
            Assertions.assertThat(vimClaude.agentKind()).as("%s", "vim CLAUDE.md must NOT classify as CLAUDE").isEqualTo(AgentKind.NONE);
            Assertions.assertThat(vimClaude.manualAltTui()).isTrue();

            LinuxProcTreeInspector.ClassifiedCommand npxCodex =
                    LinuxProcTreeInspector.classifyArgv("node", List.of("npx", "-y", "@openai/codex"));
            Assertions.assertThat(npxCodex.agentKind()).isEqualTo(AgentKind.CODEX);
            Assertions.assertThat(npxCodex.normalizedName()).isEqualTo("codex");

            LinuxProcTreeInspector.ClassifiedCommand pyAgy =
                    LinuxProcTreeInspector.classifyArgv("python3.11", List.of("python3.11", "/opt/agy/agy.py"));
            Assertions.assertThat(pyAgy.agentKind()).isEqualTo(AgentKind.AGY);
            Assertions.assertThat(pyAgy.normalizedName()).isEqualTo("agy");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void procInspector100NodeLatencyBudget() throws Exception {
        Path fakeProc = Files.createTempDirectory("chaosterm-bench-proc-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 200L, "codex", 'S', 100L, 200L, 200L, 50L, 10L, List.of("codex"));
            for (int i = 1; i <= 98; i++) {
                long pid = 200L + i;
                long ppid = (i <= 10) ? 200L : (200L + (i % 10) + 1);
                writeSyntheticProc(fakeProc, pid, "worker-" + i, 'S', ppid, 200L, 200L, i, 1L,
                        List.of("/usr/bin/git", "status"));
            }

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            for (int w = 0; w < 15; w++) {
                inspector.inspectSessionTree("bench", 100L, 1_000L + w * 10L);
            }
            long[] samplesNs = new long[50];
            for (int i = 0; i < samplesNs.length; i++) {
                long t0 = System.nanoTime();
                ProcSnapshot snap = inspector.inspectSessionTree("bench", 100L, 5_000L + i * 10L);
                samplesNs[i] = System.nanoTime() - t0;
                Assertions.assertThat(snap.agentKind()).isEqualTo(AgentKind.CODEX);
                Assertions.assertThat(snap.activeToolChildCount()).isEqualTo(98);
            }
            java.util.Arrays.sort(samplesNs);
            double p50Ms = samplesNs[25] / 1_000_000.0;
            Assertions.assertThat(p50Ms < 25.0).as("%s", "100-node /proc walk too slow: p50=" + p50Ms + " ms").isTrue();
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void pdca2ProcInspectorAdversarialRegressions_mcpFlags_wrappers_selfChild_andSuFallback() throws Exception {
        var cMcp = LinuxProcTreeInspector.classifyArgv(
                "claude", List.of("/home/user/.local/bin/claude", "--mcp-config", "/home/user/.claude/mcp.json"));
        Assertions.assertThat(cMcp.agentKind()).isEqualTo(AgentKind.CLAUDE);
        Assertions.assertThat(cMcp.persistentSidecar()).isFalse();

        var cLspPrompt = LinuxProcTreeInspector.classifyArgv(
                "codex", List.of("codex", "fix lsp hover bug"));
        Assertions.assertThat(cLspPrompt.agentKind()).isEqualTo(AgentKind.CODEX);
        Assertions.assertThat(cLspPrompt.persistentSidecar()).isFalse();

        var cMvnMcp = LinuxProcTreeInspector.classifyArgv(
                "java", List.of("mvn", "test", "-Dtest=McpServerTest"));
        Assertions.assertThat(cMvnMcp.agentKind()).isEqualTo(AgentKind.NONE);
        Assertions.assertThat(cMvnMcp.normalizedName()).isEqualTo("mvn");
        Assertions.assertThat(cMvnMcp.persistentSidecar()).isFalse();

        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("uv", List.of("uv", "tool", "run", "claude")).agentKind()).isEqualTo(AgentKind.CLAUDE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("pnpm", List.of("pnpm", "dlx", "@anthropic-ai/claude-code")).agentKind()).isEqualTo(AgentKind.CLAUDE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("node", List.of("npx", "-p", "@openai/codex", "codex")).agentKind()).isEqualTo(AgentKind.CODEX);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("codex-x86_64-un", List.of("/usr/local/bin/codex-x86_64-unknown-linux-musl")).agentKind()).isEqualTo(AgentKind.CODEX);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("node", List.of("/home/user/.nvm/versions/node/v22.0.0/bin/node", "/opt/antigravity-cli/dist/index.js")).agentKind()).isEqualTo(AgentKind.AGY);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("cli-agent", List.of("cli-agent")).agentKind()).isEqualTo(AgentKind.CLI_AGENT);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("grok", List.of("grok-build")).agentKind()).isEqualTo(AgentKind.GROK);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("copilot", List.of("gh-copilot")).agentKind()).isEqualTo(AgentKind.COPILOT);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("opencode", List.of("opencode-ai")).agentKind()).isEqualTo(AgentKind.OPENCODE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("cursor-agent", List.of("cursor-agent")).agentKind()).isEqualTo(AgentKind.CURSOR);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("cursor", List.of("cursor", ".")).agentKind()).as("%s", "Bare cursor GUI launcher must NOT classify as CURSOR agent TUI").isEqualTo(AgentKind.NONE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("my-claude-notes", List.of("node", "/tmp/helper.js")).agentKind()).as("%s", "Unrelated comm substring must NOT falsely classify as CLAUDE").isEqualTo(AgentKind.NONE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("copilot-languag", List.of("node", "/tmp/server.js")).agentKind()).as("%s", "Linux 15-char truncated copilot-languag comm must NOT classify as COPILOT").isEqualTo(AgentKind.NONE);
        Assertions.assertThat(LinuxProcTreeInspector.classifyArgv("agent", List.of("/home/dev/.cursor/extensions/ext/agent.js")).agentKind()).as("%s", "Unrelated extension script under .cursor/extensions must NOT classify as CURSOR").isEqualTo(AgentKind.NONE);

        Path fakeCodex = Files.createTempDirectory("chaosterm-pdca2-codex-");
        try {
            writeSyntheticProcWithTaskChildren(fakeCodex, 100L, "bash", 'S', 1L, 100L, 101L, 10L, 1L,
                    List.of("/bin/bash"), List.of(101L), true);
            writeSyntheticProcWithTaskChildren(fakeCodex, 101L, "node", 'S', 100L, 101L, 101L, 5L, 1L,
                    List.of("node", "/usr/lib/node_modules/@openai/codex/bin/codex.js"), List.of(102L), true);
            writeSyntheticProcWithTaskChildren(fakeCodex, 102L, "codex", 'S', 101L, 101L, 101L, 25L, 1L,
                    List.of("/usr/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex"), List.of(), true);
            ProcSnapshot snap = new LinuxProcTreeInspector(fakeCodex).inspectSessionTree("s-codex", 100L, 1_000L);
            Assertions.assertThat(snap.agentKind()).isEqualTo(AgentKind.CODEX);
            Assertions.assertThat(snap.activeToolChildCount()).as("%s", "Runtime TUI child of same AgentKind must be excluded").isEqualTo(0);
        } finally {
            deleteRecursively(fakeCodex);
        }

        Path fakeSu = Files.createTempDirectory("chaosterm-pdca2-su-");
        try {
            writeSyntheticProcWithTaskChildren(fakeSu, 200L, "bash", 'S', 1L, 200L, 202L, 10L, 1L,
                    List.of("/bin/bash"), List.of(201L), true);
            writeSyntheticProcWithTaskChildren(fakeSu, 201L, "su", 'S', 200L, 201L, 202L, 2L, 1L,
                    List.of("su", "-"), List.of(202L), false);
            writeSyntheticProcWithTaskChildren(fakeSu, 202L, "claude", 'S', 201L, 202L, 202L, 40L, 1L,
                    List.of("/home/user/.local/bin/claude"), List.of(), true);
            ProcSnapshot snapSu = new LinuxProcTreeInspector(fakeSu).inspectSessionTree("s-su", 200L, 1_000L);
            Assertions.assertThat(snapSu.agentKind()).isEqualTo(AgentKind.CLAUDE);
            Assertions.assertThat(snapSu.foregroundCommand()).isEqualTo("claude");
        } finally {
            deleteRecursively(fakeSu);
        }
    }

    @Test
    public void persistentDaemonsExcludedAndGraduatedSidecarIgnoresHeartbeat() throws Exception {
        for (String daemon : List.of(
                "gitstatusd", "gitstatusd-linux-x86_64", "ssh-agent", "gpg-agent",
                "dbus-daemon", "fswatch", "inotifywait", "copilot-language-server")) {
            var classified = LinuxProcTreeInspector.classifyArgv(daemon, List.of("/usr/bin/" + daemon));
            Assertions.assertThat(classified.persistentSidecar()).as("%s", "Persistent daemon " + daemon + " must be excluded as sidecar").isTrue();
        }
        // R1 regression: sidecars installed inside agent directories must NOT be misclassified as spawned subagents.
        var agyLs = LinuxProcTreeInspector.classifyArgv(
                "language_server", List.of("/opt/antigravity/bin/language_server_linux_x64"));
        Assertions.assertThat(agyLs.persistentSidecar()).isTrue();
        Assertions.assertThat(agyLs.agentKind()).isEqualTo(AgentKind.NONE);

        var claudeMcp = LinuxProcTreeInspector.classifyArgv(
                "node", List.of("node", "/usr/lib/claude-code/mcp.js"));
        Assertions.assertThat(claudeMcp.persistentSidecar()).isTrue();
        Assertions.assertThat(claudeMcp.agentKind()).isEqualTo(AgentKind.NONE);

        var toolMcp = LinuxProcTreeInspector.classifyArgv(
                "python3", List.of("python3", "/home/user/.antigravity/harness/tool.py", "mcp"));
        Assertions.assertThat(toolMcp.persistentSidecar()).isTrue();
        Assertions.assertThat(toolMcp.agentKind()).isEqualTo(AgentKind.NONE);

        Path fakeProc = Files.createTempDirectory("chaosterm-sidecar-hysteresis-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 80L, 10L,
                    List.of("claude"));
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'S', 200L, 200L, 200L, 20L, 5L,
                    List.of("/opt/custom-daemon"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            Assertions.assertThat(inspector.inspectSessionTree("s-hyst", 100L, 1_000L).activeToolChildCount()).isEqualTo(1);

            // Graduate after 15,000ms of zero CPU delta
            Assertions.assertThat(inspector.inspectSessionTree("s-hyst", 100L, 16_000L).activeToolChildCount()).as("%s", "Sleeping sidecar must graduate at 15,000ms").isEqualTo(0);

            // 1-jiffy periodic heartbeat (utime 20 -> 21, delta=1 < 5) must NOT un-graduate it
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'S', 200L, 200L, 200L, 21L, 5L,
                    List.of("/opt/custom-daemon"));
            Assertions.assertThat(inspector.inspectSessionTree("s-hyst", 100L, 17_000L).activeToolChildCount()).as("%s", "1-jiffy periodic heartbeat must NOT un-graduate an idle sidecar").isEqualTo(0);

            // Genuine >= 5-jiffy burst (utime 21 -> 27, delta=6 >= 5) must re-activate it
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'R', 200L, 200L, 200L, 27L, 5L,
                    List.of("/opt/custom-daemon"));
            Assertions.assertThat(inspector.inspectSessionTree("s-hyst", 100L, 18_000L).activeToolChildCount()).as("%s", "Genuine >= 5-jiffy CPU burst must re-activate graduated child").isEqualTo(1);
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    private static void writeSyntheticProcWithTaskChildren(
            Path procRoot,
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long utime,
            long stime,
            List<String> argv,
            List<Long> children,
            boolean readable) throws IOException {
        writeSyntheticProc(procRoot, pid, comm, state, ppid, pgrp, tpgid, utime, stime, argv);
        Path taskDir = Files.createDirectories(
                procRoot.resolve(Long.toString(pid)).resolve("task").resolve(Long.toString(pid)));
        Path chFile = taskDir.resolve("children");
        StringBuilder sb = new StringBuilder();
        for (Long c : children) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(c);
        }
        Files.writeString(chFile, sb.toString(), StandardCharsets.UTF_8);
        if (!readable) {
            if (chFile.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(
                        chFile, java.nio.file.attribute.PosixFilePermissions.fromString("---------"));
            } else {
                Files.deleteIfExists(chFile);
            }
        }
    }

    private static void writeSyntheticProc(
            Path procRoot,
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long utime,
            long stime,
            List<String> argv) throws IOException {
        Path dir = Files.createDirectories(procRoot.resolve(Long.toString(pid)));
        String stat = pid + " (" + comm + ") " + state + " " + ppid + " " + pgrp
                + " " + pgrp + " 34816 " + tpgid + " 4194304 100 0 0 0 " + utime + " " + stime
                + " 0 0 20 0 1 0 12345 10485760 2048\n";
        Files.writeString(dir.resolve("stat"), stat, StandardCharsets.UTF_8);

        StringBuilder cmd = new StringBuilder();
        for (String arg : argv) {
            cmd.append(arg).append('\0');
        }
        Files.write(dir.resolve("cmdline"), cmd.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }

    @Test
    public void multiPaneTmuxSession_idleSiblingShellAddsZero_activeSiblingTaskKeepsWorking() throws Exception {
        Path fakeProc = Files.createTempDirectory("chaosterm-multipane-proc-");
        try {
            // Pane 1 (primary): bash (100) -> claude (200) with 0 active children
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 50L, 10L, List.of("claude"));

            // Pane 2 (sibling split): idle zsh (300) sitting at prompt with 0 children
            writeSyntheticProc(fakeProc, 300L, "zsh", 'S', 1L, 300L, 300L, 6L, 2L, List.of("/bin/zsh"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            ProcSnapshot idleSplitSnap = inspector.inspectSessionTrees("s-mp", 100L, List.of(300L), 1_000L);
            Assertions.assertThat(idleSplitSnap.agentKind()).isEqualTo(AgentKind.CLAUDE);
            Assertions.assertThat(idleSplitSnap.activeToolChildCount()).as("%s", "Idle sibling split shell pane must add 0 to activeToolChildCount").isEqualTo(0);

            // Now Pane 2 spawns `python3 render_v4.py` (301) -> session must detect 1 active task!
            writeSyntheticProc(fakeProc, 301L, "python3", 'S', 300L, 301L, 301L, 15L, 3L,
                    List.of("python3", "render_v4.py"));
            ProcSnapshot activeSplitSnap = inspector.inspectSessionTrees("s-mp", 100L, List.of(300L), 2_000L);
            Assertions.assertThat(activeSplitSnap.activeToolChildCount()).as("%s", "Running task in sibling tmux split pane must count as active work").isEqualTo(1);
            Assertions.assertThat(activeSplitSnap.activeToolCommand()).isEqualTo("python3");
        } finally {
            deleteRecursively(fakeProc);
        }
    }
}
