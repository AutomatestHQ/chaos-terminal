package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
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
}
