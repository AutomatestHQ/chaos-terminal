package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.DrawerStatusBadge;
import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.EncodedHudFrame;
import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.EvidencePill;
import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.FlywheelAction;
import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.FlywheelFeedbackPayload;
import io.shafthq.chaosterm.server.OntologyRcaHypothesisHudInspector.HudHypothesisCard;
import java.util.ArrayList;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class OntologyRcaHypothesisHudInspectorTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "00" + "5596";

    @Test
    public void encodesHudCardWithin48KiBWithZeroSigwinch() {
        HudHypothesisCard card = new HudHypothesisCard(
                "hyp:checkout:FAST_10M",
                "checkout-api",
                "FAST_10M",
                0.7825d,
                "deploy v4.2 (-12m) \u001b[31mred\u001b[0m",
                DrawerStatusBadge.ALERT_RED,
                List.of(
                        new EvidencePill("ev-1", "obo_dep", true),
                        new EvidencePill("ev-fake", "obo_log", false)
                )
        );
        EncodedHudFrame frame = OntologyRcaHypothesisHudInspector.encodeHudFrame(
                1_766_700_000_000L, "1.0.0", List.of(card));
        Assertions.assertThat(frame.utf8Bytes() <= OntologyRcaHypothesisHudInspector.MAX_FRAME_UTF8_BYTES).isTrue();
        Assertions.assertThat(frame.truncated()).isFalse();
        Assertions.assertThat(frame.jsonPayload().contains("\u001b")).isFalse();
        Assertions.assertThat(frame.jsonPayload().contains("\u009b")).isFalse();
        Assertions.assertThat(frame.jsonPayload().contains("[31m")).isFalse();
        Assertions.assertThat(frame.jsonPayload().contains("ev-1")).isTrue();
        Assertions.assertThat(frame.jsonPayload().contains("ev-fake")).isFalse();
    }

    @Test
    public void truncatesOversizedPayloadStrictlyUnder49152Utf8Bytes() {
        List<HudHypothesisCard> cards = new ArrayList<>();
        String longBadge = "delta-\u0645\u0631".repeat(120);
        for (int i = 0; i < 60; i++) {
            cards.add(new HudHypothesisCard(
                    "hyp-" + i, "svc-" + i, "SLOW_6H", Double.NaN, longBadge,
                    DrawerStatusBadge.ATTENTION_AMBER,
                    List.of(new EvidencePill("ev-" + i, "obo_met", true))));
        }
        EncodedHudFrame frame = OntologyRcaHypothesisHudInspector.encodeHudFrame(
                1_766_700_000_000L, "1.0.0", cards);
        Assertions.assertThat(frame.truncated()).isTrue();
        Assertions.assertThat(frame.utf8Bytes() <= 49152).isTrue();
        Assertions.assertThat(frame.jsonPayload().contains("\"truncated\":true")).isTrue();
        Assertions.assertThat(frame.jsonPayload().endsWith("]}")).isTrue();

        EncodedHudFrame giantSemVer = OntologyRcaHypothesisHudInspector.encodeHudFrame(
                1_766_700_000_000L, "v".repeat(60_000), List.of());
        Assertions.assertThat(giantSemVer.truncated()).isTrue();
        Assertions.assertThat(giantSemVer.utf8Bytes() <= 49152).isTrue();
    }

    @Test
    public void scrubsSecretsEmailsAndAnsiLinearly() {
        String fakeBearer = "Bearer " + "tok" + "12345";
        String fakePat = "ghp_" + "sec" + "ret999";
        String fakeKey = "sk-" + "ab" + "cd";
        String fakeJwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3OCJ9" + ".sig0123456789";
        String fakeCookie = "Cookie: session=" + "sessVal999";
        String fakeJsonAuth = "{\\\"authorization\\\":\\\"Bearer " + "hdrTok77\\\"}";
        String raw = "\u001b]0;title\u0007\u009d1;t\u0007\u001bP1;2|q\u001b\\"
                + fakeBearer + "\tsrc/" + fakeKey + ".java a&ghp_" + "12" + "34&b "
                + "sk-\u001bc12" + "345 " + "ghp_\u001b[0m" + "0123456789ab "
                + "(" + fakePat + "), " + fakeJwt + " " + fakeCookie + "\n"
                + fakeJsonAuth + " Bearer ... nextWord alice@example.com. node@20.11 ok";
        String scrubbed = OntologyRcaHypothesisHudInspector.scrubSecrets(raw);
        String twice = OntologyRcaHypothesisHudInspector.scrubSecrets(scrubbed);
        Assertions.assertThat(twice).isEqualTo(scrubbed);
        Assertions.assertThat(scrubbed.contains("tok12345")).isFalse();
        Assertions.assertThat(scrubbed.contains("[[REDACTED]]")).isFalse();
        Assertions.assertThat(scrubbed.contains("secret999")).isFalse();
        Assertions.assertThat(scrubbed.contains("sk-abcd")).isFalse();
        Assertions.assertThat(scrubbed.contains("ghp_1234")).isFalse();
        Assertions.assertThat(scrubbed.contains("c12345")).isFalse();
        Assertions.assertThat(scrubbed.contains("0123456789ab")).isFalse();
        Assertions.assertThat(scrubbed.contains("hbGciOiJIUzI1NiJ9")).isFalse();
        Assertions.assertThat(scrubbed.contains("sessVal999")).isFalse();
        Assertions.assertThat(scrubbed.contains("hdrTok77")).isFalse();
        Assertions.assertThat(scrubbed.contains("{\\\"authorization\\\":\\\"Bearer [REDACTED]\\\"}")).isTrue();
        Assertions.assertThat(scrubbed.contains("nextWord")).isTrue();
        Assertions.assertThat(scrubbed.contains("alice@example.com")).isFalse();
        Assertions.assertThat(scrubbed.contains("node@20.11")).isTrue();
        Assertions.assertThat(scrubbed.contains("\u001b")).isFalse();
        Assertions.assertThat(scrubbed.contains("\u009d")).isFalse();
        Assertions.assertThat(scrubbed.contains("P1;2|q")).isFalse();
        Assertions.assertThat(scrubbed.contains("[REDACTED]")).isTrue();
        Assertions.assertThat(scrubbed.contains("[EMAIL_REDACTED]")).isTrue();
    }

    @Test
    public void scrubsUnquotedQuotedAndEscapedJsonAuthHeaderTailsLinearly() {
        String sk = "sk-" + "99887766";
        String jwt = "eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc";
        String tail = "tail_secret";
        String[][] vectors = {
            {"unquoted-auth-bearer-sk-slash", "Authorization: Bearer " + sk + "/" + tail, "Authorization: Bearer [REDACTED]"},
            {"quoted-auth-bearer-sk-slash", "{\"Authorization\": \"Bearer " + sk + "/" + tail + "\"}", "{\"Authorization\": \"Bearer [REDACTED]\"}"},
            {"unquoted-auth-bearer-plain-slash", "Authorization: Bearer abcdef12345/" + tail, "Authorization: Bearer [REDACTED]"},
            {"quoted-auth-bearer-plain-slash", "{\"Authorization\": \"Bearer abcdef12345/" + tail + "\"}", "{\"Authorization\": \"Bearer [REDACTED]\"}"},
            {"unquoted-auth-bearer-sk-plus", "Authorization: Bearer " + sk + "+" + tail, "Authorization: Bearer [REDACTED]"},
            {"unquoted-auth-bearer-sk-dot", "Authorization: Bearer " + sk + "." + tail, "Authorization: Bearer [REDACTED]"},
            {"unquoted-bare-bearer-sk-slash", "Bearer " + sk + "/" + tail, "Bearer [REDACTED]"},
            {"unquoted-auth-bearer-sk-colon", "Authorization: Bearer " + sk + ":" + tail, "Authorization: Bearer [REDACTED]"},
            {"unquoted-auth-bearer-sk-zwsp-slash", "Authorization: Bearer " + sk + "\u200B/" + tail, "Authorization: Bearer [REDACTED]"},
            {"dcs-can-unquoted-auth-bearer-sk-slash", "\u001BPd\u0018Authorization: Bearer " + sk + "/" + tail, "Authorization: Bearer [REDACTED]"},
            {"unquoted-x-api-key-sk-slash", "x-api-key: " + sk + "/" + tail, "x-api-key: [REDACTED]"},
            {"unquoted-auth-bearer-jwt-slash", "Authorization: Bearer " + jwt + "/" + tail, "Authorization: Bearer [REDACTED]"},
            {"unquoted-auth-basic-sk-colon", "Authorization: Basic " + sk + ":" + tail, "Authorization: Basic [REDACTED]"},
            {"unquoted-auth-bearer-sk-eq", "Authorization: Bearer " + sk + "=" + tail, "Authorization: Bearer [REDACTED]"},
            {"quoted-auth-bearer-sk-escaped-json", "{\\\"Authorization\\\": \\\"Bearer " + sk + "/" + tail + "\\\"}", "{\\\"Authorization\\\": \\\"Bearer [REDACTED]\\\"}"}
        };
        for (String[] v : vectors) {
            String out = OntologyRcaHypothesisHudInspector.scrubSecrets(v[1]);
            Assertions.assertThat(out)
                    .as(v[0])
                    .isEqualTo(v[2])
                    .doesNotContain(tail)
                    .doesNotContain("99887766");
            Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(out))
                    .as(v[0] + " idempotent")
                    .isEqualTo(out);
        }
        // R1 P2 regressions: escaped quotes inside single-quoted and escaped-JSON Authorization values
        String escJsonInnerQuote = "{\\\"Authorization\\\": \\\"Bearer " + sk + "\\\\\\\"" + tail + "\\\"}";
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(escJsonInnerQuote))
                .isEqualTo("{\\\"Authorization\\\": \\\"Bearer [REDACTED]\\\"}")
                .doesNotContain(tail);
        String singleQuotedEsc = "Authorization: 'Bearer " + sk + "\\'" + tail + "'";
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(singleQuotedEsc))
                .isEqualTo("Authorization: 'Bearer [REDACTED]'")
                .doesNotContain(tail);
        String escJsonTailBs = "{\\\"Authorization\\\": \\\"Bearer " + sk + "\\\\\\\\\\\",\\\"ok\\\":true}";
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(escJsonTailBs))
                .isEqualTo("{\\\"Authorization\\\": \\\"Bearer [REDACTED]\\\",\\\"ok\\\":true}")
                .doesNotContain("99887766");

        // 100k O(n) latency gate (< 0.1s)
        String big = "a".repeat(49_950) + " Authorization: Bearer " + sk + "/" + tail + " " + "b".repeat(49_950);
        OntologyRcaHypothesisHudInspector.scrubSecrets(big);
        long t0 = System.nanoTime();
        String bigOut = OntologyRcaHypothesisHudInspector.scrubSecrets(big);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assertions.assertThat(bigOut).doesNotContain(tail).doesNotContain("99887766").contains("[REDACTED]");
        Assertions.assertThat(elapsedMs)
                .as("100k OntologyRcaHypothesisHudInspector scrub must stay < 100ms (was %d ms)", elapsedMs)
                .isLessThan(100L);
    }

    @Test
    public void roundTripsOneTapFlywheelApproveAndRejectPayloadWithEscapes() {
        FlywheelFeedbackPayload orig = new FlywheelFeedbackPayload(
                FlywheelAction.REJECT_HYPOTHESIS,
                "hyp:auth:FAST_10M",
                "auth-svc",
                1_766_700_123_000L,
                "line1\nfalse \"alarm\"\tby ops@example.com");
        String encoded = OntologyRcaHypothesisHudInspector.encodeFlywheelFeedback(orig);
        FlywheelFeedbackPayload decoded = OntologyRcaHypothesisHudInspector.decodeFlywheelFeedback(encoded);
        Assertions.assertThat(decoded.action()).isEqualTo(FlywheelAction.REJECT_HYPOTHESIS);
        Assertions.assertThat(decoded.hypothesisId()).isEqualTo("hyp:auth:FAST_10M");
        Assertions.assertThat(decoded.targetId()).isEqualTo("auth-svc");
        Assertions.assertThat(decoded.decidedEpochMs()).isEqualTo(1_766_700_123_000L);
        Assertions.assertThat(decoded.operatorNote()).isEqualTo("line1\nfalse \"alarm\"\tby [EMAIL_REDACTED]");
    }

    @Test
    public void rejectsMalformedSpoofedOrTrailingFlywheelJson() {
        String spoofed = "{\"note\":\"\\\"action\\\":\\\"APPROVE_HYPOTHESIS\\\"\",\"type\":\"ODO_FLYWHEEL_FEEDBACK\","
                + "\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h1\",\"targetId\":\"t1\",\"decidedEpochMs\":1}";
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.decodeFlywheelFeedback(spoofed).action()).isEqualTo(FlywheelAction.REJECT_HYPOTHESIS);

        for (String bad : List.of(
                "{}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"n\"} trailing",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"action\":\"APPROVE_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"n\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":-1,\"note\":\"n\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":01,\"note\":\"n\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":-0,\"note\":\"n\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"\\u+041\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"\\u-001\"}",
                "{\"type\":\"WRONG\",\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"n\"}",
                "{\"action\":\"REJECT_HYPOTHESIS\",\"hypothesisId\":\"h\",\"targetId\":\"t\",\"decidedEpochMs\":1,\"note\":\"n\",\"extra\":1}"
        )) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> OntologyRcaHypothesisHudInspector.decodeFlywheelFeedback(bad));
        }
    }

    @Test
    public void usesCaliberV2TokensWithZeroSapphire() {
        EncodedHudFrame frame = OntologyRcaHypothesisHudInspector.encodeHudFrame(
                1_766_700_000_000L, "1.0.0", List.of());
        Assertions.assertThat(frame.jsonPayload().contains("#0F172A")).isTrue();
        Assertions.assertThat(frame.jsonPayload().contains("#C4162A")).isTrue();
        Assertions.assertThat(frame.jsonPayload().contains("#F2F7FC")).isTrue();
        Assertions.assertThat(frame.jsonPayload().toUpperCase(java.util.Locale.ROOT).contains(FORBIDDEN_SAPPHIRE)).isFalse();
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.FROZEN_VERSION_CODE).isEqualTo(31);
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.FROZEN_APP_VERSION).isEqualTo("4.3.5");
    }
}
