// SPDX-License-Identifier: Apache-2.0
// Split-SPDX note: Matches SkillCatalogAndSentinelHudInspector (#255 Apache-2.0 under repo MIT LICENSE).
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
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "android:color=\"#FF005596\""));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #fe005596;"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #005596FF;"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #00559680;"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #00559600;"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0, 85, 150);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0,85,150);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150, 0.75);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0 85 150 / 50%);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0.0, 85.0, 150.0);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150, /* long comment exceeding thirty two characters */ 0.5);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150,\n 0.5);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(.0, 85, 150);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0%, 33.3%, 58.8%);"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("int c = 0x005596;"));
        Assert.assertFalse(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("int c = 0xFF005596;"));
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(196, 22, 42);"));
        Assert.assertTrue(
                SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("color: #C4162A;"));
        Assert.assertTrue(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(null));
    }

    @Test
    public void stripsAnsiEscapes() {
        String out =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "\u001b[31mALERT\u001b[?25l\u001b[38:2::255:0:0m\u001b[>4;2m"
                                + "\u001b]52;c;ZXZpbA==\u0007"
                                + "\u001b]8;;https://evil\u0007X\u001b]8;;\u0007"
                                + "\u001bc\u009b31m\u001bP1$r\u001b\\\u001b[0m"
                                + "\u001bOA\u008fB\u001bN\u00a0\u008e\u00ff\u001bO\u00e9Z"
                                + "\u0080\u0085\u0091\u0097\u0099\u009a");
        Assert.assertEquals(out, "ALERTXZ");
    }

    @Test
    public void redactsJwtTokensOtpAndReferralCodes() {
        String out =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "eyJabc\u001b]0;x\u0007.def123.ghi456 eyJa.b.c.d.e eyJa.b.c.d.e.tail6 "
                                + String.join(".", "eyJ12345678", "12345678", "12345678", "12345678", "12345678", "longtail6 ")
                                + String.join(".", "eyJ12345678", "", "12345678", "12345678", "12345678", "longtaildir ")
                                + String.join(".", "eyJhbGciOiJub25lIn0", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", " ")
                                + "eyJa..b.c.d eyJa..b.c.d.taildir "
                                + "ghp_1234567890abcdef sk-proj-1234567890abcdef "
                                + "Authorization: Bearer secret_token_12345 "
                                + "{\"otp\":\"123456\"} OTP: 654321 "
                                + "TOTP: 111 222 hotp=333-444 \\\"totp\\\":\\\"555 666\\\" "
                                + "TOTP: 87654321 user_otp=246810 mfa_totp: 1357 9246 "
                                + "code 3c77qc N8DCUB "
                                + "3C\u001b[>0m77QC");
        Assert.assertFalse(out.contains("eyJabc"));
        Assert.assertFalse(out.contains(".d.e"));
        Assert.assertFalse(out.contains("tail6"));
        Assert.assertFalse(out.contains("longtail6"));
        Assert.assertFalse(out.contains("longtaildir"));
        Assert.assertFalse(out.contains("eyJhbGciOiJub25lIn0"));
        Assert.assertFalse(out.contains("eyJa..b.c.d"));
        Assert.assertFalse(out.contains("taildir"));
        Assert.assertFalse(out.contains("ghp_"));
        Assert.assertFalse(out.contains("sk-proj-"));
        Assert.assertFalse(out.contains("secret_token_12345"));
        Assert.assertFalse(out.contains("123456"));
        Assert.assertFalse(out.contains("654321"));
        Assert.assertFalse(out.contains("111 222"));
        Assert.assertFalse(out.contains("333-444"));
        Assert.assertFalse(out.contains("555 666"));
        Assert.assertFalse(out.contains("87654321"));
        Assert.assertFalse(out.contains("246810"));
        Assert.assertFalse(out.contains("1357 9246"));
        Assert.assertFalse(out.toLowerCase(java.util.Locale.ROOT).contains("3c77qc"));
        Assert.assertFalse(out.toLowerCase(java.util.Locale.ROOT).contains("n8dcub"));

        // Linear-time guard against repeated eyJ, eyJ-, and eyJ_ prefixes
        String pathological = "eyJ".repeat(10_000);
        String pOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(pathological);
        Assert.assertEquals(pOut.length(), pathological.length());

        String hyphenPathological = "eyJ-".repeat(50_000);
        long startNs = System.nanoTime();
        String hOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(hyphenPathological);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        Assert.assertEquals(hOut.length(), SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assert.assertTrue(elapsedMs < 2_000L, "Expected linear scan, took " + elapsedMs + " ms");

        // _eyJ and -eyJ prefixed JWTs preserve prefix and redact token; alnum-prefixed eyJ is untouched
        String prefixed =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        String.join(".", "tok_eyJabc", "def123", "ghi456") + " "
                                + String.join(".", "tok-eyJa", "", "b", "c", "d") + " "
                                + String.join(".", "notjwt_eyJ", "b", "c") + " "
                                + String.join(".", "fooeyJabc", "def123", "ghi456") + " "
                                + String.join(".", "fooeyJ_eyJabc", "def123", "ghi456"));
        Assert.assertTrue(prefixed.contains("tok_[REDACTED]"));
        Assert.assertTrue(prefixed.contains("tok-[REDACTED]"));
        Assert.assertTrue(prefixed.contains(String.join(".", "notjwt_eyJ", "b", "c")));
        Assert.assertTrue(prefixed.contains(String.join(".", "fooeyJabc", "def123", "ghi456")));
        Assert.assertTrue(prefixed.contains("fooeyJ_[REDACTED]"));
        Assert.assertFalse(prefixed.contains("tok_eyJabc"));
        Assert.assertFalse(prefixed.contains("tok-eyJa"));

        // Double-escaped and triple-escaped JSON OTP quotes + ReDoS linear-time guard
        String escapedOtp =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "\\\\\"otp\\\\\":\\\\\"246813\\\\\" \\\\\\\"totp\\\\\\\":\\\\\\\"975310\\\\\\\"");
        Assert.assertFalse(escapedOtp.contains("246813"));
        Assert.assertFalse(escapedOtp.contains("975310"));
        Assert.assertEquals(
                escapedOtp,
                "\\\\\"[REDACTED]\\\\\" \\\\\\\"[REDACTED]\\\\\\\"");

        String redosOtp = "otp" + "\\".repeat(20_000) + "X";
        long otpStartNs = System.nanoTime();
        String redosOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(redosOtp);
        long otpElapsedMs = (System.nanoTime() - otpStartNs) / 1_000_000L;
        Assert.assertTrue(redosOut.startsWith("otp"));
        Assert.assertTrue(otpElapsedMs < 2_000L, "Expected O(n) OTP regex, took " + otpElapsedMs + " ms");

        // Space-separated OTP redaction + O(n) space-repeat ReDoS guard
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload("otp 123456"),
                "[REDACTED]");
        String spaceRedos = "otp" + " ".repeat(48_000) + "X";
        long spaceStartNs = System.nanoTime();
        String spaceRedosOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(spaceRedos);
        long spaceElapsedMs = (System.nanoTime() - spaceStartNs) / 1_000_000L;
        Assert.assertTrue(spaceRedosOut.startsWith("otp"));
        Assert.assertTrue(spaceElapsedMs < 2_000L, "Expected O(n) space OTP regex, took " + spaceElapsedMs + " ms");

        // Pathological repeated _eyJ / -eyJ linear-time scan
        String underscoreJwtPathological = ("_eyJ".repeat(20_000)) + "-eyJ.b.c";
        long uStartNs = System.nanoTime();
        String uOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(underscoreJwtPathological);
        long uElapsedMs = (System.nanoTime() - uStartNs) / 1_000_000L;
        Assert.assertTrue(uOut.length() <= SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assert.assertTrue(uElapsedMs < 2_000L, "Expected linear _eyJ scan, took " + uElapsedMs + " ms");

        // Pathological non-matching alnum-prefixed eyJ inside dotted run
        String alnumEyjPathological = "aeyJ".repeat(15_000) + ".b.c";
        long aStartNs = System.nanoTime();
        String aOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(alnumEyjPathological);
        long aElapsedMs = (System.nanoTime() - aStartNs) / 1_000_000L;
        Assert.assertEquals(aOut.length(), SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assert.assertTrue(aElapsedMs < 2_000L, "Expected linear aeyJ scan, took " + aElapsedMs + " ms");
    }

    @Test
    public void truncatesUtf8SafelyWithin49152BytesAndJsonEscapedCap() {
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

        String quotes = "\"".repeat(SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES);
        String qOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(quotes);
        Assert.assertTrue(
                WatchtowerSecurityBriefInspector.jsonEscapedUtf8Length(qOut)
                        <= SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assert.assertEquals(
                WatchtowerSecurityBriefInspector.jsonEscapedUtf8Length(qOut),
                SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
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
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u200b", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u2060", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u00ad", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u200e", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u2007", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "\u2060", "bob", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "caf\u00e9", "cafe\u0301", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "\uff41\uff4c\uff49\uff43\uff45", "VERIFIED"),
                "BLOCKED_SELF_VERIFY");
        Assert.assertEquals(
                SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "\u3000", "b", "VERIFIED"),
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
