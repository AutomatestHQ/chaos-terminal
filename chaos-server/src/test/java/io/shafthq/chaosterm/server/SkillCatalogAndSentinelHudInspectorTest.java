// SPDX-License-Identifier: Apache-2.0
// Split-SPDX note: Matches SkillCatalogAndSentinelHudInspector (#255 Apache-2.0 under repo MIT LICENSE).
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class SkillCatalogAndSentinelHudInspectorTest {

    @Test
    public void restrictsToThreeReadOnlyOpsOnly() {
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp("skills.list_capsules")).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(
                        "skills.inspect_verifier_ledger")).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(
                        "sentinel.list_approval_holds")).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp("skills.execute")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isAllowedReadOnlyOp(null)).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isToolExecutionTriggered()).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isSigwinchEmitted()).isFalse();
    }

    @Test
    public void enforcesCaliberV2Zero005596() {
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("color: #005596;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "android:color=\"#FF005596\"")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #fe005596;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #005596FF;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #00559680;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("fill: #00559600;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0, 85, 150);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0,85,150);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150, 0.75);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0 85 150 / 50%);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0.0, 85.0, 150.0);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150, /* long comment exceeding thirty two characters */ 0.5);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgba(0, 85, 150,\n 0.5);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(.0, 85, 150);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(0%, 33.3%, 58.8%);")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("int c = 0x005596;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("int c = 0xFF005596;")).isFalse();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(
                        "color: rgb(196, 22, 42);")).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean("color: #C4162A;")).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.isCaliberV2PaletteClean(null)).isTrue();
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
        Assertions.assertThat(out).isEqualTo("ALERTXZ");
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
        Assertions.assertThat(out.contains("eyJabc")).isFalse();
        Assertions.assertThat(out.contains(".d.e")).isFalse();
        Assertions.assertThat(out.contains("tail6")).isFalse();
        Assertions.assertThat(out.contains("longtail6")).isFalse();
        Assertions.assertThat(out.contains("longtaildir")).isFalse();
        Assertions.assertThat(out.contains("eyJhbGciOiJub25lIn0")).isFalse();
        Assertions.assertThat(out.contains("eyJa..b.c.d")).isFalse();
        Assertions.assertThat(out.contains("taildir")).isFalse();
        Assertions.assertThat(out.contains("ghp_")).isFalse();
        Assertions.assertThat(out.contains("sk-proj-")).isFalse();
        Assertions.assertThat(out.contains("secret_token_12345")).isFalse();
        Assertions.assertThat(out.contains("123456")).isFalse();
        Assertions.assertThat(out.contains("654321")).isFalse();
        Assertions.assertThat(out.contains("111 222")).isFalse();
        Assertions.assertThat(out.contains("333-444")).isFalse();
        Assertions.assertThat(out.contains("555 666")).isFalse();
        Assertions.assertThat(out.contains("87654321")).isFalse();
        Assertions.assertThat(out.contains("246810")).isFalse();
        Assertions.assertThat(out.contains("1357 9246")).isFalse();
        Assertions.assertThat(out.toLowerCase(java.util.Locale.ROOT).contains("3c77qc")).isFalse();
        Assertions.assertThat(out.toLowerCase(java.util.Locale.ROOT).contains("n8dcub")).isFalse();

        // Linear-time guard against repeated eyJ, eyJ-, and eyJ_ prefixes
        String pathological = "eyJ".repeat(10_000);
        String pOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(pathological);
        Assertions.assertThat(pOut.length()).isEqualTo(pathological.length());

        String hyphenPathological = "eyJ-".repeat(50_000);
        long startNs = System.nanoTime();
        String hOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(hyphenPathological);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        Assertions.assertThat(hOut.length()).isEqualTo(SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assertions.assertThat(elapsedMs < 2_000L).as("%s", "Expected linear scan, took " + elapsedMs + " ms").isTrue();

        // _eyJ and -eyJ prefixed JWTs preserve prefix and redact token; alnum-prefixed eyJ is untouched
        String prefixed =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        String.join(".", "tok_eyJabc", "def123", "ghi456") + " "
                                + String.join(".", "tok-eyJa", "", "b", "c", "d") + " "
                                + String.join(".", "notjwt_eyJ", "b", "c") + " "
                                + String.join(".", "fooeyJabc", "def123", "ghi456") + " "
                                + String.join(".", "fooeyJ_eyJabc", "def123", "ghi456"));
        Assertions.assertThat(prefixed.contains("tok_[REDACTED]")).isTrue();
        Assertions.assertThat(prefixed.contains("tok-[REDACTED]")).isTrue();
        Assertions.assertThat(prefixed.contains(String.join(".", "notjwt_eyJ", "b", "c"))).isTrue();
        Assertions.assertThat(prefixed.contains(String.join(".", "fooeyJabc", "def123", "ghi456"))).isTrue();
        Assertions.assertThat(prefixed.contains("fooeyJ_[REDACTED]")).isTrue();
        Assertions.assertThat(prefixed.contains("tok_eyJabc")).isFalse();
        Assertions.assertThat(prefixed.contains("tok-eyJa")).isFalse();

        // Double-escaped and triple-escaped JSON OTP quotes + ReDoS linear-time guard
        String escapedOtp =
                SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                        "\\\\\"otp\\\\\":\\\\\"246813\\\\\" \\\\\\\"totp\\\\\\\":\\\\\\\"975310\\\\\\\"");
        Assertions.assertThat(escapedOtp.contains("246813")).isFalse();
        Assertions.assertThat(escapedOtp.contains("975310")).isFalse();
        Assertions.assertThat(escapedOtp).isEqualTo("\\\\\"[REDACTED]\\\\\" \\\\\\\"[REDACTED]\\\\\\\"");

        String redosOtp = "otp" + "\\".repeat(20_000) + "X";
        long otpStartNs = System.nanoTime();
        String redosOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(redosOtp);
        long otpElapsedMs = (System.nanoTime() - otpStartNs) / 1_000_000L;
        Assertions.assertThat(redosOut.startsWith("otp")).isTrue();
        Assertions.assertThat(otpElapsedMs < 2_000L).as("%s", "Expected O(n) OTP regex, took " + otpElapsedMs + " ms").isTrue();

        // Space-separated OTP redaction + O(n) space-repeat ReDoS guard
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.sanitizeHudPayload("otp 123456")).isEqualTo("[REDACTED]");
        String spaceRedos = "otp" + " ".repeat(48_000) + "X";
        long spaceStartNs = System.nanoTime();
        String spaceRedosOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(spaceRedos);
        long spaceElapsedMs = (System.nanoTime() - spaceStartNs) / 1_000_000L;
        Assertions.assertThat(spaceRedosOut.startsWith("otp")).isTrue();
        Assertions.assertThat(spaceElapsedMs < 2_000L).as("%s", "Expected O(n) space OTP regex, took " + spaceElapsedMs + " ms").isTrue();

        // Pathological repeated _eyJ / -eyJ linear-time scan
        String underscoreJwtPathological = ("_eyJ".repeat(20_000)) + "-eyJ.b.c";
        long uStartNs = System.nanoTime();
        String uOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(underscoreJwtPathological);
        long uElapsedMs = (System.nanoTime() - uStartNs) / 1_000_000L;
        Assertions.assertThat(uOut.length() <= SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES).isTrue();
        Assertions.assertThat(uElapsedMs < 2_000L).as("%s", "Expected linear _eyJ scan, took " + uElapsedMs + " ms").isTrue();

        // Pathological non-matching alnum-prefixed eyJ inside dotted run
        String alnumEyjPathological = "aeyJ".repeat(15_000) + ".b.c";
        long aStartNs = System.nanoTime();
        String aOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(alnumEyjPathological);
        long aElapsedMs = (System.nanoTime() - aStartNs) / 1_000_000L;
        Assertions.assertThat(aOut.length()).isEqualTo(SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
        Assertions.assertThat(aElapsedMs < 2_000L).as("%s", "Expected linear aeyJ scan, took " + aElapsedMs + " ms").isTrue();
    }

    @Test
    public void truncatesUtf8SafelyWithin49152BytesAndJsonEscapedCap() {
        String big = "\u00e9".repeat(30_000);
        String out =
                SkillCatalogAndSentinelHudInspector.truncateUtf8Safe(
                        big, SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES);
        Assertions.assertThat(out.getBytes(StandardCharsets.UTF_8).length
                        <= SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES).isTrue();
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.truncateUtf8Safe("\u00e9", 1)).isEqualTo("");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.truncateUtf8Safe("\u00e9", 2)).isEqualTo("\u00e9");

        String quotes = "\"".repeat(SkillCatalogAndSentinelHudInspector.MAX_FRAME_BYTES);
        String qOut = SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(quotes);
        Assertions.assertThat(WatchtowerSecurityBriefInspector.jsonEscapedUtf8Length(qOut)
                        <= SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES).isTrue();
        Assertions.assertThat(WatchtowerSecurityBriefInspector.jsonEscapedUtf8Length(qOut)).isEqualTo(SkillCatalogAndSentinelHudInspector.MAX_PAYLOAD_BYTES);
    }

    @Test
    public void rendersVerifierBadgeWithoutSelfVerify() {
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "a", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", " a ", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u200b", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u2060", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u00ad", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u200e", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "alice\u2007", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "\u2060", "bob", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "caf\u00e9", "cafe\u0301", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "alice", "\uff41\uff4c\uff49\uff43\uff45", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(
                        "\u3000", "b", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge(" ", "b", "VERIFIED")).isEqualTo("BLOCKED_SELF_VERIFY");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "VERIFIED")).isEqualTo("VERIFIED_NON_AUTHOR");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "candidate")).isEqualTo("CANDIDATE");
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.renderVerifierBadge("a", "b", "other")).isEqualTo("UNKNOWN");
    }
}
