// SPDX-License-Identifier: Apache-2.0
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

public class SkillCatalogAndSentinelHudInspectorTest {

    @Test
    public void restrictsToThreeReadOnlyOpsOnly() {
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp("skills.list_capsules"));
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(
                        "skills.inspect_verifier_ledger"));
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(
                        "sentinel.list_approval_holds"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp("skills.execute"));
        Assert.assertFalse(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(null));
        Assert.assertFalse(SkillCatalogAndSentinelHudInspector.isToolExecutionTriggered());
        Assert.assertFalse(SkillCatalogAndSentinelHudInspector.isSigwinchEmitted());
    }

    @Test
    public void enforcesCaliberV2Zero005596() {
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("color: #005596;"));
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("color: #C4162A;"));
        Assert.assertTrue(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(null));
    }

    @Test
    public void stripsAnsiEscapes() {
        String out =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "\u001b[31mALERT\u001b[?25l\u001b[0m");
        Assert.assertEquals(out, "ALERT");
    }

    @Test
    public void redactsJwtTokensOtpAndReferralCodes() {
        String out =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "eyJabc.def123.ghi456 ghp_1234567890abcdef OTP: 123456 code 3C77QC N8DCUB");
        Assert.assertFalse(out.contains("eyJabc"));
        Assert.assertFalse(out.contains("ghp_"));
        Assert.assertFalse(out.contains("123456"));
        Assert.assertFalse(out.contains("3C77QC"));
        Assert.assertFalse(out.contains("N8DCUB"));
    }

    @Test
    public void truncatesUtf8SafelyWithin49152Bytes() {
        String big = "\u00e9".repeat(30_000);
        String out =
                SkillCatalogAndSentinelHudInspector.truncateUtf8Safe(
                        big, SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES);
        Assert.assertTrue(
                out.getBytes(StandardCharsets.UTF_8).length
                        <= SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES);
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.truncateUtf8Safe("\u00e9", 1), "");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.truncateUtf8Safe("\u00e9", 2), "\u00e9");
    }

    @Test
    public void rendersVerifierBadgeWithoutSelfVerify() {
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "a", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", " a ", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(" ", "b", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "VERIFIED"),
                "VERIFIED_NON_AUTHOR");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "candidate"),
                "CANDIDATE");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "other"),
                "UNKNOWN");
    }
}
