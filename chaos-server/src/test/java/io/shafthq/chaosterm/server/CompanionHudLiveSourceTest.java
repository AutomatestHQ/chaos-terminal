package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class CompanionHudLiveSourceTest {

    @Test
    public void envOverridesSurfaceHudAlertsWithoutLeakingPaths() {
        CompanionHudAlerts.Snapshot snap =
                CompanionHudLiveSource.read(
                        Map.of(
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
                        Map.of(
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
                        Map.of(
                                CompanionHudLiveSource.ENV_STATUS_ROOT,
                                root.toAbsolutePath().toString(),
                                CompanionHudLiveSource.ENV_STATUS_FILE,
                                inside.toAbsolutePath().toString()));
        Assert.assertEquals(allowed.mcpPolicyAlert(), CompanionHudAlerts.ALERT_COPYLEFT);
    }
}
