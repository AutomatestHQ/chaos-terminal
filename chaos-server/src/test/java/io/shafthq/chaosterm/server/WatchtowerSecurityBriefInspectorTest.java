package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

/** TestNG verification suite for {@link WatchtowerSecurityBriefInspector} ([CVE-CT-E1]). */
public final class WatchtowerSecurityBriefInspectorTest {

    @Test
    public void enforcesReadOnlyOpAllowlistAndNeverTriggersExecution() {
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.watch_brief", "NEW_KEV", "CVE-2026-0001 summary", true);
        Assert.assertEquals(frame.op(), "sec.watch_brief");
        Assert.assertFalse(frame.toolExecutionTriggered(), "must never trigger tool execution");
        Assert.assertTrue(WatchtowerSecurityBriefInspector.isAllowedOp("sec.triage_summary"));
        Assert.assertTrue(WatchtowerSecurityBriefInspector.isAllowedOp("sec.manifest_verify"));
        Assert.assertFalse(WatchtowerSecurityBriefInspector.isAllowedOp(null));

        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> WatchtowerSecurityBriefInspector.buildInspectionFrame("sec.exec", "Act", "rm -rf /", true));
    }

    @Test
    public void mapsCaliberV2SeverityTokensWithoutSapphire() {
        var act = WatchtowerSecurityBriefInspector.resolveStatusBadge("Act", true);
        var newKev = WatchtowerSecurityBriefInspector.resolveStatusBadge("NEW_KEV", false);
        var attend = WatchtowerSecurityBriefInspector.resolveStatusBadge("Attend", true);
        var trackStar = WatchtowerSecurityBriefInspector.resolveStatusBadge("Track*", true);
        var resolved = WatchtowerSecurityBriefInspector.resolveStatusBadge("RESOLVED", false);

        Assert.assertEquals(act.colorHex(), "#C4162A");
        Assert.assertEquals(newKev.colorHex(), "#C4162A");
        Assert.assertEquals(attend.colorHex(), "#D97706");
        Assert.assertEquals(trackStar.colorHex(), "#64748B");
        Assert.assertEquals(resolved.colorHex(), "#059669");
        Assert.assertFalse(act.backgroundHex().equalsIgnoreCase("#005596"));
        Assert.assertFalse(newKev.backgroundHex().equalsIgnoreCase("#005596"));
    }

    @Test
    public void redactsBearerJwtAndApiKeys() {
        String fakeAnt = "sk-" + "ant-" + "ABCDEFGHIJ1234";
        String fakeProj = "sk-" + "proj1234567890abcdef";
        String fakePat = "github_" + "pat_1234567890abcdef";
        String fakeAws = "AKIA" + "0123456789ABCDEF";
        String fakeJwt = "eyJ" + "a".repeat(12) + "." + "b".repeat(12) + "." + "c".repeat(12);
        String raw = "Authorization: Bearer mySuperSecretToken1234= x-api-key: syntheticHdrVal123 "
                + fakeAnt + " " + fakeProj + " " + fakePat + " " + fakeAws + " " + fakeJwt;
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.triage_summary", "EPSS_SPIKE", raw, true);

        for (String secret : new String[]{"mySuperSecretToken1234=", "syntheticHdrVal123", fakeAnt, fakeProj, fakePat, fakeAws, fakeJwt}) {
            Assert.assertFalse(frame.payloadUtf8().contains(secret), "secret leaked: " + secret);
        }
        Assert.assertTrue(frame.payloadUtf8().contains("[REDACTED"));
    }

    @Test
    public void truncatesUtf8SafelyWithin48KiBAndHandlesNull() {
        Assert.assertEquals(WatchtowerSecurityBriefInspector.truncateUtf8Safe(null, 64).length, 0);
        String emoji = "\uD83D\uDEE1"; // 4 bytes in UTF-8
        String big = emoji.repeat(13_000); // 52,000 UTF-8 bytes > 49,152 B
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.manifest_verify", "Track*", big, false);
        Assert.assertTrue(frame.truncated());
        Assert.assertTrue(frame.byteLength() <= WatchtowerSecurityBriefInspector.MAX_FRAME_BYTES);
        Assert.assertEquals(frame.byteLength() % 4, 0, "must not split 4-byte UTF-8 sequence");
        Assert.assertEquals(
                frame.payloadUtf8().getBytes(StandardCharsets.UTF_8).length,
                frame.byteLength());
    }
}
