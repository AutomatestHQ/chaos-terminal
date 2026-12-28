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

    private static Map<String, String> isolated(String... kv) {
        Map<String, String> env = new HashMap<String, String>();
        env.put(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, "/no/such/chaosterm-control-hud.json");
        for (int i = 0; i + 1 < kv.length; i += 2) {
            env.put(kv[i], kv[i + 1]);
        }
        return env;
    }
}
