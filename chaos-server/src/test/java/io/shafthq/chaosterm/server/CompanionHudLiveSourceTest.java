package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class CompanionHudLiveSourceTest {

    @Test
    public void envOverridesSurfaceHudAlertsWithoutLeakingPaths() {
        CompanionHudAlerts.Snapshot snap =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_MCP_ALERT,
                                CompanionHudAlerts.ALERT_COPYLEFT,
                                CompanionHudLiveSource.ENV_LSP_HEAP,
                                "true",
                                CompanionHudLiveSource.ENV_BROWSER_GUARD,
                                "{\"domain_blocks\":3,\"secret_taint_active\":true,\"orphan_reaps\":2}"));
        Assertions.assertThat(snap.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_COPYLEFT);
        Assertions.assertThat(snap.lspHeapAlert()).isTrue();
        Assertions.assertThat(snap.browserGuard().domainBlocks()).isEqualTo(3);
        Assertions.assertThat(snap.browserGuard().secretTaintActive()).isTrue();
        Assertions.assertThat(snap.browserGuard().orphanReaps()).isEqualTo(2);
        String json = CompanionHudAlerts.toJson(snap);
        Assertions.assertThat(json.contains("/home/")).isFalse();
        Assertions.assertThat(json.contains("cmdline")).isFalse();
    }

    @Test
    public void keepAliveTreatsMissingUrlAsHealthyAndNeverLocksOut() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        policy.onDrop();
        Assertions.assertThat(CompanionHudLiveSource.pingKeepAlive(Map.of(), policy, 5_000L)).isTrue();
        Assertions.assertThat(policy.permanentlyLockedOut()).isFalse();
    }

    @Test
    public void keepAliveRejectsNonLoopbackTargetsWithoutFetching() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        Assertions.assertThat(CompanionHudLiveSource.pingKeepAlive(
                        Map.of(CompanionHudLiveSource.ENV_KEEPALIVE_URL, "http://example.test/mcp"),
                        policy,
                        5_000L)).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.isLoopbackKeepAliveTarget(
                        java.net.URI.create("https://169.254.169.254/latest"))).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.isLoopbackKeepAliveTarget(
                        java.net.URI.create("http://127.0.0.1:9/health"))).isTrue();
        Assertions.assertThat(policy.attempts()).isEqualTo(1);
    }

    @Test
    public void statusFileOutsideRootIsIgnored() throws Exception {
        Path root = Files.createTempDirectory("chaosterm-hud-root");
        Path outside = Files.createTempFile("chaosterm-hud-outside", ".json");
        Files.writeString(
                outside,
                "{\"mcp_policy_alert\":\"COPYLEFT_BLOCKED\",\"lsp_heap_alert\":true}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot snap =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                outside.toAbsolutePath().toString()));
        Assertions.assertThat(snap.mcpPolicyAlert()).isNull();
        Path inside = root.resolve("companion-status.json");
        Files.writeString(
                inside,
                "{\"mcp_policy_alert\":\"COPYLEFT_BLOCKED\",\"lsp_heap_alert\":false}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot allowed =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                inside.toAbsolutePath().toString()));
        Assertions.assertThat(allowed.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_COPYLEFT);
    }

    @Test
    public void controlHudFileSurfacesKernelAndStuckPillsWithoutFollowingSymlinks() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-control-hud");
        Path status = dir.resolve("terminal-hud.json");
        Files.writeString(
                status,
                "{\"kernel_sandbox\":{\"active\":true,\"violations\":2,\"userns_ready\":false},"
                        + "\"stuck_detector\":{\"alert\":true,\"pattern\":\"plan.loop\"},"
                        + "\"isolation_tier\":\"sandbox\"}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot snap =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(snap.kernelSandbox().violations()).isEqualTo(2);
        Assertions.assertThat(snap.stuckDetector().visible()).isTrue();
        Assertions.assertThat(snap.isolationTier()).isEqualTo("sandbox");
        String bar = CompanionHudAlerts.formatPillBar(snap);
        Assertions.assertThat(bar.contains("SBX-BLK:2")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("STUCK:plan.loop")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("TIER:SANDBOX")).as("%s", bar).isTrue();

        Path link = dir.resolve("hud-link.json");
        Files.createSymbolicLink(link, status);
        CompanionHudAlerts.Snapshot blocked =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assertions.assertThat(blocked.kernelSandbox().violations()).isEqualTo(0);
        Assertions.assertThat(blocked.stuckDetector().visible()).isFalse();
        Assertions.assertThat(blocked.isolationTier().isEmpty()).isTrue();

        Files.writeString(
                status,
                "{\"cwv_last\":{\"cls_milli\":0,\"lcp_ms\":0,\"passed\":false,\"sampled\":false},"
                        + "\"cwv_gate\":{\"cls_ok\":false,\"lcp_ms\":0},"
                        + "\"isolation_tier\":\"kernel_sandbox\"}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot unsampled =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(unsampled.cwvLast().sampled()).isFalse();
        String unsampledBar = CompanionHudAlerts.formatPillBar(unsampled);
        Assertions.assertThat(unsampledBar.contains("CLS:")).as("%s", unsampledBar).isFalse();
        Assertions.assertThat(unsampledBar.contains("TIER:KERNEL_SANDBOX")).as("%s", unsampledBar).isTrue();
    }

    @Test
    public void malformedOrEmptyControlHudLeavesCompanionFields() throws Exception {
        Path root = Files.createTempDirectory("chaosterm-hud-keep");
        Path companion = root.resolve("companion-status.json");
        Files.writeString(
                companion,
                "{\"mcp_policy_alert\":\"COPYLEFT_BLOCKED\",\"kernel_sandbox\":{\"active\":true,\"violations\":4,\"userns_ready\":true}}",
                StandardCharsets.UTF_8);
        Path control = root.resolve("terminal-hud.json");
        Files.writeString(control, "{not-json", StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot malformed =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                companion.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                control.toAbsolutePath().toString()));
        Assertions.assertThat(malformed.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_COPYLEFT);
        Assertions.assertThat(malformed.kernelSandbox().violations()).isEqualTo(4);

        Files.writeString(control, "{}", StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot empty =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                companion.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                control.toAbsolutePath().toString()));
        Assertions.assertThat(empty.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_COPYLEFT);
        Assertions.assertThat(empty.kernelSandbox().violations()).isEqualTo(4);
    }

    @Test
    public void overlayFieldsStayHiddenUntilStatusFilePublishesThem() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-overlay-hud");
        Path status = dir.resolve("terminal-hud.json");
        Files.writeString(
                status,
                "{\"kernel_sandbox\":{\"active\":true,\"violations\":1,\"userns_ready\":true}}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot hidden =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(hidden.visible()).isFalse();

        Files.writeString(
                status,
                "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,\"preview\":\"step ok\"},"
                        + "\"memfs\":{\"used_chars\":10,\"max_chars\":100,\"stale\":false,\"recompile_needed\":false},"
                        + "\"otel\":{\"llm_calls\":1,\"tool_calls\":2,\"loop_warning\":true}}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot shown =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(shown.visible()).isTrue();
        String bar = MobileOverlayInspectors.formatPillBar(shown);
        Assertions.assertThat(bar.contains("DIFF:+1/~0/-0")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("MEMFS:10/100")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("LOOP")).as("%s", bar).isTrue();

        Path link = dir.resolve("overlay-link.json");
        Files.createSymbolicLink(link, status);
        MobileOverlayInspectors.Snapshot blocked =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assertions.assertThat(blocked.visible()).isFalse();

        Files.writeString(
                status,
                "{\"diff_state\":{\"added\":0,\"changed\":0,\"removed\":0,\"preview\":\"\",\"recovery_note\":\"\"},"
                        + "\"memfs\":{\"used_chars\":0,\"max_chars\":8000,\"stale\":false,\"recompile_needed\":false}}",
                StandardCharsets.UTF_8);
        String published =
                CompanionHudLiveSource.readPublishedOverlayJson(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        String echoed =
                MobileOverlayInspectors.includePublishedDiffState("{\"status\":\"HEALTHY\"}", published);
        Assertions.assertThat(echoed.contains("\"diff_state\"")).as("%s", echoed).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(echoed).diffState().visible()).isFalse();
    }

    @Test
    public void staleImplicitControlHudFileIsIgnoredWhileFreshOrExplicitRemainsActive() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-stale-hud");
        Path status = dir.resolve("terminal-hud.json");
        Files.writeString(
                status,
                "{\"stuck_detector\":{\"alert\":true,\"pattern\":\"ui.type\"},\"usage_budget\":{\"pct\":100}}",
                StandardCharsets.UTF_8);
        long nowMs = 2_000_000_000_000L;
        Files.setLastModifiedTime(
                status,
                java.nio.file.attribute.FileTime.fromMillis(
                        nowMs - CompanionHudLiveSource.DEFAULT_CONTROL_HUD_MAX_AGE_MS - 5_000L));
        Assertions.assertThat(CompanionHudLiveSource.isFreshControlHudFile(status, false, nowMs)).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.isFreshControlHudFile(status, true, nowMs)).isTrue();
        Files.setLastModifiedTime(
                status,
                java.nio.file.attribute.FileTime.fromMillis(nowMs - 5_000L));
        Assertions.assertThat(CompanionHudLiveSource.isFreshControlHudFile(status, false, nowMs)).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.controlHudPath(Map.of())).isNull();
    }

    @Test
    public void wave6CacheEpochPassesThroughRejectsSymlinksAndDuplicateKeys() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-wave6-hud");
        Path status = dir.resolve("terminal-hud.json");
        Files.writeString(
                status,
                "{\"cache_hit_pct\":64,\"token_budget_mode\":\"ultra-lean\","
                        + "\"compaction_epoch\":\"CE-EPOCH-0123abcd\",\"pending_sweep_bytes\":512,"
                        + "\"compaction_reset_unverified\":false}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot snap =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(snap.cacheEpoch().visible()).isTrue();
        Assertions.assertThat(snap.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(snap.cacheEpoch().compactionEpoch()).isEqualTo("CE-EPOCH-0123abcd");
        Assertions.assertThat(snap.cacheEpoch().tokenBudgetMode()).isEqualTo("ultra-lean");
        Assertions.assertThat(snap.cacheEpoch().pendingSweepBytes()).isEqualTo(512L);
        Assertions.assertThat(snap.cacheEpoch().compactionResetUnverified()).isFalse();

        // O_NOFOLLOW blocks symlink
        Path link = dir.resolve("wave6-link.json");
        Files.createSymbolicLink(link, status);
        MobileOverlayInspectors.Snapshot blocked =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assertions.assertThat(blocked.cacheEpoch().visible()).isFalse();

        // Duplicate JSON keys rejected fail-closed
        Files.writeString(
                status,
                "{\"cache_hit_pct\":64,\"cache_hit_pct\":95}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot dup =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(dup.visible()).isFalse();
    }

    @Test
    public void acpQuota32003PropagatesFromControlHudAndEnvOverride() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-acp32003-hud");
        Path status = dir.resolve("terminal-hud.json");
        Files.writeString(
                status,
                "{\"usage_budget\":{\"pct\":80,\"acp_error_code\":-32003}}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot fromFile =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assertions.assertThat(fromFile.usageBudget().quotaExhausted()).isTrue();
        Assertions.assertThat(CompanionHudAlerts.formatPillBar(fromFile).contains("QUOTA-32003")).isTrue();

        CompanionHudAlerts.Snapshot fromEnv =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_ACP_ERROR_CODE, "-32003"));
        Assertions.assertThat(fromEnv.usageBudget().quotaExhausted()).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(fromEnv)).isEqualTo("amber");

        // Explicit ENV_ACP_ERROR_CODE="0" clears a file-sourced -32003
        CompanionHudAlerts.Snapshot cleared =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                status.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_ACP_ERROR_CODE,
                                "0"));
        Assertions.assertThat(cleared.usageBudget().quotaExhausted()).isFalse();
        Assertions.assertThat(cleared.usageBudget().pct()).isEqualTo(80);

        // Control HUD without usage_budget must NOT wipe companion status file's usage_budget
        Path companion = dir.resolve("companion-status.json");
        Files.writeString(
                companion,
                "{\"usage_budget\":{\"pct\":75,\"acp_error_code\":-32003}}",
                StandardCharsets.UTF_8);
        Path controlOnlyTier = dir.resolve("control-tier.json");
        Files.writeString(
                controlOnlyTier,
                "{\"isolation_tier\":\"sandbox\"}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot preserved =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                dir.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                companion.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                controlOnlyTier.toAbsolutePath().toString()));
        Assertions.assertThat(preserved.isolationTier()).isEqualTo("sandbox");
        Assertions.assertThat(preserved.usageBudget().pct()).isEqualTo(75);
        Assertions.assertThat(preserved.usageBudget().quotaExhausted()).isTrue();
    }

    @Test
    public void looksUnpinnedMatchesOnlyActualMcpLaunchersAndEliminatesFalsePositives() {
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx -y chrome-devtools-mcp@latest --port 9222", java.util.Set.of()))
                .isEqualTo("chrome-devtools-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("/usr/bin/npx --yes @modelcontextprotocol/server-filesystem@latest /tmp", java.util.Set.of()))
                .isEqualTo("@modelcontextprotocol/server-filesystem@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env FOO=bar npm exec -- @scope/mcp@latest", java.util.Set.of()))
                .isEqualTo("@scope/mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("uvx mcp-server@latest", java.util.Set.of()))
                .isEqualTo("mcp-server@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("uvx --from git+https://github.com/org/repo.git my-mcp", java.util.Set.of()))
                .isEqualTo("git+https://github.com/org/repo.git");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("pnpm dlx foo-mcp@latest", java.util.Set.of()))
                .isEqualTo("foo-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("bunx bar-mcp@latest", java.util.Set.of()))
                .isEqualTo("bar-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx --package=opt-pkg@latest my-bin", java.util.Set.of()))
                .isEqualTo("opt-pkg@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx -p opt-pkg@latest my-bin", java.util.Set.of()))
                .isEqualTo("opt-pkg@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx --registry https://registry.npmjs.org reg-pkg@latest", java.util.Set.of()))
                .isEqualTo("reg-pkg@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("uvx --python 3.12 --index-url https://pypi.org/simple py-mcp@latest", java.util.Set.of()))
                .isEqualTo("py-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx -w app ws-mcp@latest", java.util.Set.of()))
                .isEqualTo("ws-mcp@latest");
        // Hex-looking git userinfo must NOT be mistaken for a commit pin, and userinfo must be stripped
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("npx git+https://deadbeef@github.com/org/repo.git", java.util.Set.of()))
                .isEqualTo("git+https://github.com/org/repo.git");

        // False positives that previously triggered MCP-UNPINNED must stay clean
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx foo@latest-next")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx foo@latest2")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("echo chrome-devtools-mcp@latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("grep -rn @latest src/")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("vim README.md @latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("bash -c echo npx foo@latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npm install foo@latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("pnpm add foo@latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx -y chrome-devtools-mcp@1.2.3")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx -y chrome-devtools-mcp@1.2.3 --docs foo@latest")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@abc1234")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@0123456789abcdef0123456789abcdef01234567")).isFalse();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("uvx --from=git+https://github.com/org/repo.git@sha256:0123456789abcdef my-mcp")).isFalse();

        // #379: Mutable branch refs starting with >=7 hex chars, bare #ref fragments, and query overrides MUST NOT pass
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@deadbeef-main")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@deadbeef/feature")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@abcdef1234567890abcdef1234567890abcdef123")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@abc123")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@deadbeef#main")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("npx git+https://github.com/org/repo.git@deadbeef?ref=main")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("uvx --from=git+https://github.com/org/repo.git@deadbeef#subdirectory=sub#main my-mcp")).isTrue();
        Assertions.assertThat(CompanionHudLiveSource.looksUnpinned("uvx --from=git+https://github.com/org/repo.git@deadbeef#subdirectory=packages/mcp my-mcp")).isFalse();

        // #379: GNU env -C / --chdir / clustered -iC flag parsing must skip directory argument,
        // while attached inline values (-uNODE_OPTIONS, -C/opt/SRC) must NOT skip the launcher!
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env -C /tmp npx -y chdir-mcp@latest", java.util.Set.of()))
                .isEqualTo("chdir-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env -iC /tmp npx -y clustered-mcp@latest", java.util.Set.of()))
                .isEqualTo("clustered-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env -uNODE_OPTIONS npx -y attached-u-mcp@latest", java.util.Set.of()))
                .isEqualTo("attached-u-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env -C/opt/SRC npx -y attached-c-mcp@latest", java.util.Set.of()))
                .isEqualTo("attached-c-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env --chdir /tmp uvx chdir-py-mcp@latest", java.util.Set.of()))
                .isEqualTo("chdir-py-mcp@latest");
        Assertions.assertThat(CompanionHudLiveSource.findUnpinnedMcpPackage("env --chdir=/tmp npx -y eq-mcp@latest", java.util.Set.of()))
                .isEqualTo("eq-mcp@latest");
    }

    @Test
    public void scanMcpPolicyDistinguishesSessionVsHostAppliesAllowlistAndStripsPaths() throws Exception {
        Path proc = Files.createTempDirectory("chaosterm-fake-proc");
        // Shell PID 100 (managed session root) -> child 101 (npx unpinned inside session)
        writeFakeProc(proc, 100, 1, "bash", "bash");
        writeFakeProc(proc, 101, 100, "npx", "npx\0-y\0session-mcp@latest\0");
        // Unrelated host PID 200 -> children 201 and 202 (deterministic lowest PID wins)
        writeFakeProc(proc, 200, 1, "ide", "ide");
        writeFakeProc(proc, 202, 200, "npx", "npx\0-y\0zzz-host-mcp@latest\0");
        writeFakeProc(proc, 201, 200, "npx", "npx\0-y\0chrome-devtools-mcp@latest\0");
        // Noise process mentioning @latest (must be ignored)
        writeFakeProc(proc, 300, 1, "grep", "grep\0-rn\0@latest\0/home/secret\0");

        CompanionHudLiveSource.McpPolicyFinding sessionHit =
                CompanionHudLiveSource.scanMcpPolicy(proc, java.util.Set.of(100L), java.util.Set.of());
        Assertions.assertThat(sessionHit.alert).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(sessionHit.pkg).isEqualTo("session-mcp@latest");
        Assertions.assertThat(sessionHit.scope).isEqualTo(CompanionHudAlerts.SCOPE_SESSION);

        // By default (auditHost=false), allowlisting the session launcher suppresses unrelated host alerts
        java.util.Set<String> allowSession = CompanionHudLiveSource.parseMcpAllowlist("session-mcp@latest,*,/bad/path,--flag");
        CompanionHudLiveSource.McpPolicyFinding hostSuppressed =
                CompanionHudLiveSource.scanMcpPolicy(proc, java.util.Set.of(100L), allowSession);
        Assertions.assertThat(hostSuppressed.alert).isNull();
        Assertions.assertThat(hostSuppressed.pkg).isEmpty();
        Assertions.assertThat(hostSuppressed.scope).isEmpty();

        // With opt-in auditHost=true, lowest matching host PID is selected deterministically
        CompanionHudLiveSource.McpPolicyFinding hostHit =
                CompanionHudLiveSource.scanMcpPolicy(proc, java.util.Set.of(100L), allowSession, true);
        Assertions.assertThat(hostHit.alert).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(hostHit.pkg).isEqualTo("chrome-devtools-mcp@latest");
        Assertions.assertThat(hostHit.scope).isEqualTo(CompanionHudAlerts.SCOPE_HOST);

        // Bare package name in allowlist suppresses any @tag suffix even with auditHost=true
        java.util.Set<String> allowAll =
                CompanionHudLiveSource.parseMcpAllowlist("session-mcp,chrome-devtools-mcp,zzz-host-mcp");
        CompanionHudLiveSource.McpPolicyFinding clean =
                CompanionHudLiveSource.scanMcpPolicy(proc, java.util.Set.of(100L), allowAll, true);
        Assertions.assertThat(clean.alert).isNull();
        Assertions.assertThat(clean.pkg).isEmpty();
        Assertions.assertThat(clean.scope).isEmpty();

        // Filesystem path token with auditHost=true flags unpinned with empty sanitized package (zero path leakage)
        Path pathProc = Files.createTempDirectory("chaosterm-path-proc");
        writeFakeProc(pathProc, 400, 1, "npx", "npx\0-y\0/home/alice/secret-mcp@latest\0");
        CompanionHudLiveSource.McpPolicyFinding pathHit =
                CompanionHudLiveSource.scanMcpPolicy(pathProc, java.util.Set.of(), java.util.Set.of(), true);
        Assertions.assertThat(pathHit.alert).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(pathHit.pkg).isEmpty();
        Assertions.assertThat(pathHit.scope).isEqualTo(CompanionHudAlerts.SCOPE_HOST);

        // PPID cycles must terminate cleanly without hanging
        Path cycleProc = Files.createTempDirectory("chaosterm-cycle-proc");
        writeFakeProc(cycleProc, 500, 501, "bash", "bash");
        writeFakeProc(cycleProc, 501, 500, "npx", "npx\0-y\0cycle-mcp@latest\0");
        CompanionHudLiveSource.McpPolicyFinding cycleHit =
                CompanionHudLiveSource.scanMcpPolicy(cycleProc, java.util.Set.of(500L), java.util.Set.of(), false);
        Assertions.assertThat(cycleHit.alert).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(cycleHit.pkg).isEqualTo("cycle-mcp@latest");
        Assertions.assertThat(cycleHit.scope).isEqualTo(CompanionHudAlerts.SCOPE_SESSION);
    }

    @Test
    public void statusFilePreservesMcpPackageAndScopeMetadata() throws Exception {
        Path root = Files.createTempDirectory("chaosterm-mcp-meta-root");
        Path inside = root.resolve("companion-status.json");
        Files.writeString(
                inside,
                "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                        + "\"mcp_policy_package\":\"chrome-devtools-mcp@latest\","
                        + "\"mcp_policy_scope\":\"session\"}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot snap =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                inside.toAbsolutePath().toString()),
                        java.util.Set.of());
        Assertions.assertThat(snap.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(snap.mcpPolicyPackage()).isEqualTo("chrome-devtools-mcp@latest");
        Assertions.assertThat(snap.mcpPolicyScope()).isEqualTo(CompanionHudAlerts.SCOPE_SESSION);
    }

    private static void writeFakeProc(Path proc, int pid, int ppid, String comm, String cmdline)
            throws Exception {
        Path dir = proc.resolve(Integer.toString(pid));
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("cmdline"), cmdline, StandardCharsets.US_ASCII);
        Files.writeString(dir.resolve("stat"), pid + " (" + comm + ") S " + ppid + " 1 1 0\n", StandardCharsets.US_ASCII);
    }

    private static Map<String, String> isolated(String... kv) {
        Map<String, String> env = new HashMap<String, String>();
        env.put(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, "/no/such/chaosterm-control-hud.json");
        for (int i = 0; i + 1 < kv.length; i += 2) {
            env.put(kv[i], kv[i + 1]);
        }
        return env;
    }
}
