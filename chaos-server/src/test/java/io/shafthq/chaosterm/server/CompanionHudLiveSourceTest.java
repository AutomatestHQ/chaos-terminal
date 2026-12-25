package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.testng.Assert;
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
        Assert.assertEquals(snap.mcpPolicyAlert(), CompanionHudAlerts.ALERT_COPYLEFT);
        Assert.assertTrue(snap.lspHeapAlert());
        Assert.assertEquals(snap.browserGuard().domainBlocks(), 3);
        Assert.assertTrue(snap.browserGuard().secretTaintActive());
        Assert.assertEquals(snap.browserGuard().orphanReaps(), 2);
        String json = CompanionHudAlerts.toJson(snap);
        Assert.assertFalse(json.contains("/home/"));
        Assert.assertFalse(json.contains("cmdline"));
    }

    @Test
    public void keepAliveTreatsMissingUrlAsHealthyAndNeverLocksOut() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        policy.onDrop();
        Assert.assertTrue(CompanionHudLiveSource.pingKeepAlive(Map.of(), policy, 5_000L));
        Assert.assertFalse(policy.permanentlyLockedOut());
    }

    @Test
    public void keepAliveRejectsNonLoopbackTargetsWithoutFetching() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        Assert.assertFalse(
                CompanionHudLiveSource.pingKeepAlive(
                        Map.of(CompanionHudLiveSource.ENV_KEEPALIVE_URL, "http://example.test/mcp"),
                        policy,
                        5_000L));
        Assert.assertFalse(
                CompanionHudLiveSource.isLoopbackKeepAliveTarget(
                        java.net.URI.create("https://169.254.169.254/latest")));
        Assert.assertTrue(
                CompanionHudLiveSource.isLoopbackKeepAliveTarget(
                        java.net.URI.create("http://127.0.0.1:9/health")));
        Assert.assertEquals(policy.attempts(), 1);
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
        Assert.assertNull(snap.mcpPolicyAlert());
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
        Assert.assertEquals(allowed.mcpPolicyAlert(), CompanionHudAlerts.ALERT_COPYLEFT);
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
        Assert.assertEquals(snap.kernelSandbox().violations(), 2);
        Assert.assertTrue(snap.stuckDetector().visible());
        Assert.assertEquals(snap.isolationTier(), "sandbox");
        String bar = CompanionHudAlerts.formatPillBar(snap);
        Assert.assertTrue(bar.contains("SBX-BLK:2"), bar);
        Assert.assertTrue(bar.contains("STUCK:plan.loop"), bar);
        Assert.assertTrue(bar.contains("TIER:SANDBOX"), bar);

        Path link = dir.resolve("hud-link.json");
        Files.createSymbolicLink(link, status);
        CompanionHudAlerts.Snapshot blocked =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assert.assertEquals(blocked.kernelSandbox().violations(), 0);
        Assert.assertFalse(blocked.stuckDetector().visible());
        Assert.assertTrue(blocked.isolationTier().isEmpty());

        Files.writeString(
                status,
                "{\"cwv_last\":{\"cls_milli\":0,\"lcp_ms\":0,\"passed\":false,\"sampled\":false},"
                        + "\"cwv_gate\":{\"cls_ok\":false,\"lcp_ms\":0},"
                        + "\"isolation_tier\":\"kernel_sandbox\"}",
                StandardCharsets.UTF_8);
        CompanionHudAlerts.Snapshot unsampled =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assert.assertFalse(unsampled.cwvLast().sampled());
        String unsampledBar = CompanionHudAlerts.formatPillBar(unsampled);
        Assert.assertFalse(unsampledBar.contains("CLS:"), unsampledBar);
        Assert.assertTrue(unsampledBar.contains("TIER:KERNEL_SANDBOX"), unsampledBar);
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
        Assert.assertEquals(malformed.mcpPolicyAlert(), CompanionHudAlerts.ALERT_COPYLEFT);
        Assert.assertEquals(malformed.kernelSandbox().violations(), 4);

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
        Assert.assertEquals(empty.mcpPolicyAlert(), CompanionHudAlerts.ALERT_COPYLEFT);
        Assert.assertEquals(empty.kernelSandbox().violations(), 4);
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
        Assert.assertFalse(hidden.visible());

        Files.writeString(
                status,
                "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,\"preview\":\"step ok\"},"
                        + "\"memfs\":{\"used_chars\":10,\"max_chars\":100,\"stale\":false,\"recompile_needed\":false},"
                        + "\"otel\":{\"llm_calls\":1,\"tool_calls\":2,\"loop_warning\":true}}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot shown =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assert.assertTrue(shown.visible());
        String bar = MobileOverlayInspectors.formatPillBar(shown);
        Assert.assertTrue(bar.contains("DIFF:+1/~0/-0"), bar);
        Assert.assertTrue(bar.contains("MEMFS:10/100"), bar);
        Assert.assertTrue(bar.contains("LOOP"), bar);

        Path link = dir.resolve("overlay-link.json");
        Files.createSymbolicLink(link, status);
        MobileOverlayInspectors.Snapshot blocked =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assert.assertFalse(blocked.visible());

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
        Assert.assertTrue(echoed.contains("\"diff_state\""), echoed);
        Assert.assertFalse(MobileOverlayInspectors.parseStatusJson(echoed).diffState().visible());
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
        Assert.assertFalse(CompanionHudLiveSource.isFreshControlHudFile(status, false, nowMs));
        Assert.assertTrue(CompanionHudLiveSource.isFreshControlHudFile(status, true, nowMs));
        Files.setLastModifiedTime(
                status,
                java.nio.file.attribute.FileTime.fromMillis(nowMs - 5_000L));
        Assert.assertTrue(CompanionHudLiveSource.isFreshControlHudFile(status, false, nowMs));
        Assert.assertNull(CompanionHudLiveSource.controlHudPath(Map.of()));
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
        Assert.assertTrue(snap.cacheEpoch().visible());
        Assert.assertTrue(snap.cacheEpoch().isAlert());
        Assert.assertEquals(snap.cacheEpoch().compactionEpoch(), "CE-EPOCH-0123abcd");
        Assert.assertEquals(snap.cacheEpoch().tokenBudgetMode(), "ultra-lean");
        Assert.assertEquals(snap.cacheEpoch().pendingSweepBytes(), 512L);
        Assert.assertFalse(snap.cacheEpoch().compactionResetUnverified());

        // O_NOFOLLOW blocks symlink
        Path link = dir.resolve("wave6-link.json");
        Files.createSymbolicLink(link, status);
        MobileOverlayInspectors.Snapshot blocked =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, link.toAbsolutePath().toString()));
        Assert.assertFalse(blocked.cacheEpoch().visible());

        // Duplicate JSON keys rejected fail-closed
        Files.writeString(
                status,
                "{\"cache_hit_pct\":64,\"cache_hit_pct\":95}",
                StandardCharsets.UTF_8);
        MobileOverlayInspectors.Snapshot dup =
                CompanionHudLiveSource.readOverlay(
                        isolated(CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE, status.toAbsolutePath().toString()));
        Assert.assertFalse(dup.visible());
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
        Assert.assertTrue(fromFile.usageBudget().quotaExhausted());
        Assert.assertTrue(CompanionHudAlerts.formatPillBar(fromFile).contains("QUOTA-32003"));

        CompanionHudAlerts.Snapshot fromEnv =
                CompanionHudLiveSource.read(
                        isolated(CompanionHudLiveSource.ENV_ACP_ERROR_CODE, "-32003"));
        Assert.assertTrue(fromEnv.usageBudget().quotaExhausted());
        Assert.assertEquals(CompanionHudAlerts.dominantTone(fromEnv), "amber");

        // Explicit ENV_ACP_ERROR_CODE="0" clears a file-sourced -32003
        CompanionHudAlerts.Snapshot cleared =
                CompanionHudLiveSource.read(
                        isolated(
                                CompanionHudLiveSource.ENV_CONTROL_STATUS_FILE,
                                status.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_ACP_ERROR_CODE,
                                "0"));
        Assert.assertFalse(cleared.usageBudget().quotaExhausted());
        Assert.assertEquals(cleared.usageBudget().pct(), 80);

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
        Assert.assertEquals(preserved.isolationTier(), "sandbox");
        Assert.assertEquals(preserved.usageBudget().pct(), 75);
        Assert.assertTrue(preserved.usageBudget().quotaExhausted());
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
