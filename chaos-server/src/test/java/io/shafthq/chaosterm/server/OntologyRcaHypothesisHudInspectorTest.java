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

        // #446 regressions: schemeless & custom-scheme Authorization headers across both OntologyRcaHypothesisHudInspector and OcrReviewDigestFrameExporter
        String[][] issue446Vectors = {
            {"raw-sk-slash", "Authorization: " + sk + "/" + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-plus", "Authorization: " + sk + "+" + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-dot", "Authorization: " + sk + "." + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-colon", "Authorization: " + sk + ":" + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-eq", "Authorization: " + sk + "=" + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-slash-ok", "Authorization: " + sk + "/" + tail + " ok", "Authorization: [REDACTED] ok", "Authorization: [REDACTED_SECRET] ok"},
            {"raw-sk-slash-kv", "Authorization: " + sk + "/" + tail + " status=200 user=alice", "Authorization: [REDACTED] status=200 user=alice", "Authorization: [REDACTED_SECRET] status=200 user=alice"},
            {"custom-dpop-sk-slash", "Authorization: DPoP " + sk + "/" + tail, "Authorization: DPoP [REDACTED]", "Authorization: DPoP [REDACTED_SECRET]"},
            {"raw-jwt-slash", "Authorization: " + jwt + "/" + tail, "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"raw-plainsecret", "Authorization: plainsecret123", "Authorization: [REDACTED]", "Authorization: [REDACTED_SECRET]"},
            {"cookie-idempotent", "Cookie: session=sessVal999", "Cookie: [REDACTED]", "Cookie: [REDACTED_SECRET]"},
            {"digest-idempotent", "Authorization: Digest username=\"alice\", response=\"deadbeef\"", "Authorization: Digest [REDACTED]", "Authorization: Digest [REDACTED_SECRET]"},
            // R1 P1-1 & P1-2 regressions across both HUD and OCR scrubbers
            {"json-bare-bearer-esc-quote", "{\"msg\": \"Bearer " + sk + "\\\"" + tail + "\"}", "{\"msg\": \"Bearer [REDACTED]\"}", "{\"msg\": \"Bearer [REDACTED_SECRET]\"}"},
            {"esc-json-bare-bearer-esc-quote", "{\\\"msg\\\": \\\"Bearer " + sk + "\\\\\\\"" + tail + "\\\"}", "{\\\"msg\\\": \\\"Bearer [REDACTED]\\\"}" , "{\\\"msg\\\": \\\"Bearer [REDACTED_SECRET]\\\"}"} ,
            {"single-quoted-bare-bearer-esc", "curl -H 'Bearer " + sk + "\\'" + tail + "'", "curl -H 'Bearer [REDACTED]'", "curl -H 'Bearer [REDACTED_SECRET]'"},
            {"raw-compound-slash-ok", "Authorization: abc12345/" + tail + " ok", "Authorization: [REDACTED] ok", "Authorization: [REDACTED_SECRET] ok"},
            {"raw-compound-plus-ok", "Authorization: abc12345+" + tail + " ok", "Authorization: [REDACTED] ok", "Authorization: [REDACTED_SECRET] ok"},
            // R2 P1-1 & P1-2 regressions across both HUD and OCR scrubbers
            {"r2-nested-single-bearer", "{\"a\":\"'Bearer " + sk + "\",\"b\":\"safe\"}", "{\"a\":\"'Bearer [REDACTED]\",\"b\":\"safe\"}", "{\"a\":\"'Bearer [REDACTED_SECRET]\",\"b\":\"safe\"}"},
            {"r2-nested-esc-dquote-bearer", "{\"a\":\"\\\"Bearer " + sk + "\",\"b\":\"safe\"}", "{\"a\":\"\\\"Bearer [REDACTED]\",\"b\":\"safe\"}", "{\"a\":\"\\\"Bearer [REDACTED_SECRET]\",\"b\":\"safe\"}"},
            {"r2-closing-dquote-bearer", "\"foo\"Bearer " + sk + ",\"bar\":1", "\"foo\"Bearer [REDACTED],\"bar\":1", "\"foo\"Bearer [REDACTED_SECRET],\"bar\":1"},
            {"r2-unclosed-single-bearer", "'Bearer " + sk + ", \"b\":\"safe\"", "'Bearer [REDACTED], \"b\":\"safe\"", "'Bearer [REDACTED_SECRET], \"b\":\"safe\""},
            {"r2-curl-dquote-cookie", "curl -H \"Cookie: sid=abc12345\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r2-curl-squote-cookie", "curl -H 'Cookie: sid=abc12345' -X POST https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' -X POST https://api.example.com/v1", "curl -H 'Cookie: [REDACTED_SECRET]' -X POST https://api.example.com/v1"},
            {"r2-json-header-cookie", "{\"header\": \"Cookie: sid=abc12345\", \"next\": \"safe\"}", "{\"header\": \"Cookie: [REDACTED]\", \"next\": \"safe\"}", "{\"header\": \"Cookie: [REDACTED_SECRET]\", \"next\": \"safe\"}"},
            {"r2-json-header-set-cookie", "{\"header\": \"Set-Cookie: sid=abc12345; HttpOnly\", \"status\": 200}", "{\"header\": \"Set-Cookie: [REDACTED]\", \"status\": 200}", "{\"header\": \"Set-Cookie: [REDACTED_SECRET]\", \"status\": 200}"},
            {"r2-esc-json-header-cookie", "{\\\"header\\\": \\\"Cookie: sid=abc12345\\\", \\\"next\\\": \\\"safe\\\"}", "{\\\"header\\\": \\\"Cookie: [REDACTED]\\\", \\\"next\\\": \\\"safe\\\"}", "{\\\"header\\\": \\\"Cookie: [REDACTED_SECRET]\\\", \\\"next\\\": \\\"safe\\\"}"},
            {"r2-curl-dquote-auth-esc", "curl -H \"Authorization: Bearer " + sk + "\\\"" + tail + "\"", "curl -H \"Authorization: Bearer [REDACTED]\"", "curl -H \"Authorization: Bearer [REDACTED_SECRET]\""},
            {"r2-curl-squote-auth-esc", "curl -H 'Authorization: Bearer " + sk + "\\'" + tail + "'", "curl -H 'Authorization: Bearer [REDACTED]'", "curl -H 'Authorization: Bearer [REDACTED_SECRET]'"},
            {"r2-json-header-auth-esc", "{\"header\": \"Authorization: Bearer " + sk + "\\\"" + tail + "\"}", "{\"header\": \"Authorization: Bearer [REDACTED]\"}", "{\"header\": \"Authorization: Bearer [REDACTED_SECRET]\"}"},
            {"r2-curl-dquote-digest-esc", "curl -H \"Authorization: Digest username=\\\"alice\\\", response=\\\"deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: Digest [REDACTED]\" https://api.example.com/v1", "curl -H \"Authorization: Digest [REDACTED_SECRET]\" https://api.example.com/v1"},
            // R3 P1-1 & P2-1 regressions across both HUD and OCR scrubbers
            {"r3-empty-json-auth-space", "{\"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"header\": \"Authorization: \", \"next\": \"safe\"}"},
            {"r3-empty-curl-cookie", "curl -H \"Cookie:\" https://api.example.com/v1", "curl -H \"Cookie:\" https://api.example.com/v1", "curl -H \"Cookie:\" https://api.example.com/v1"},
            {"r3-empty-json-cookie", "{\"header\": \"Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-set-cookie", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-xapikey", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}"},
            {"r3-cookie-esc-inner-quote", "curl -H \"Cookie: \\\"sid=abc12345\\\"; secret=xyz999\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r3-json-bare-bearer-ws-tail", "{\"msg\": \"Bearer " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Bearer [REDACTED] failed\"}", "{\"msg\": \"Bearer [REDACTED_SECRET] failed\"}"},
            {"r3-json-auth-bearer-ws-tail", "{\"msg\": \"Authorization: Bearer " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Authorization: Bearer [REDACTED] failed\"}", "{\"msg\": \"Authorization: Bearer [REDACTED_SECRET] failed\"}"},
            {"r3-json-xapikey-ws-tail", "{\"msg\": \"X-API-Key: " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"X-API-Key: [REDACTED] failed\"}", "{\"msg\": \"X-API-Key: [REDACTED_SECRET] failed\"}"},
            {"r3-curl-squote-auth-ws-tail", "curl -H 'Authorization: Bearer " + sk + "\\'" + tail + " extra'", "curl -H 'Authorization: Bearer [REDACTED] extra'", "curl -H 'Authorization: Bearer [REDACTED_SECRET] extra'"},
            // R4 P1-1 & P2-1 regressions + preemptive unclosed X-API-Key across HUD & OCR
            {"r4-auth-esc-inner-bearer", "curl -H \"Authorization: \\\"Bearer myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Bearer [REDACTED]\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Bearer [REDACTED_SECRET]\\\"\" https://api.example.com/v1"},
            {"r4-auth-esc-inner-digest", "curl -H \"Authorization: \\\"Digest username=alice, response=deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Digest [REDACTED]\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Digest [REDACTED_SECRET]\\\"\" https://api.example.com/v1"},
            {"r4-unclosed-xapikey-esc-inner", "curl -H \"X-API-Key: \\\"myval99887766\\\" extra", "curl -H \"X-API-Key: \\\"[REDACTED]\\\" extra", "curl -H \"X-API-Key: \\\"[REDACTED_SECRET]\\\" extra"},
            {"r4-cookie-squote-inner-dquote", "curl -H 'Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED_SECRET]' https://api.example.com/v1"},
            {"r4-cookie-dquote-inner-squote", "curl -H \"Cookie: 'sid=abc12345'; auth=xyz999888\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r4-set-cookie-squote-inner-dquote", "curl -H 'Set-Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Set-Cookie: [REDACTED]' https://api.example.com/v1", "curl -H 'Set-Cookie: [REDACTED_SECRET]' https://api.example.com/v1"},
            // R5 P1-1 & P1-2 regressions across HUD & OCR
            {"r5-dbl-esc-auth-bearer", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer [REDACTED]\\\"}" , "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer [REDACTED_SECRET]\\\"}"} ,
            {"r5-dbl-esc-auth-digest", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest username=alice, response=deadbeef\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest [REDACTED]\\\"}" , "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest [REDACTED_SECRET]\\\"}"} ,
            {"r5-bash-concat-xapikey", "curl -H \"X-API-Key: \"myval99887766 https://api.example.com/v1", "curl -H \"X-API-Key: \"[REDACTED] https://api.example.com/v1", "curl -H \"X-API-Key: \"[REDACTED_SECRET] https://api.example.com/v1"},
            {"r5-bash-concat-cookie", "curl -H \"Cookie: \"sid=abc12345 https://api.example.com/v1", "curl -H \"Cookie: \"[REDACTED] https://api.example.com/v1", "curl -H \"Cookie: \"[REDACTED_SECRET] https://api.example.com/v1"},
            {"r5-post-bang-xapikey", "\"foo!\"X-API-Key: \"myval99887766\"", "\"foo!\"X-API-Key: \"[REDACTED]\"", "\"foo!\"X-API-Key: \"[REDACTED_SECRET]\""},
            {"r5-post-bang-cookie", "\"foo!\"Cookie: \"sid=abc12345; auth=xyz999888\"", "\"foo!\"Cookie: \"[REDACTED]\"", "\"foo!\"Cookie: \"[REDACTED_SECRET]\""},
            {"r5-post-bang-auth-digest", "\"foo!\"Authorization: \"Digest username=alice, response=deadbeef\"", "\"foo!\"Authorization: \"Digest [REDACTED]\"", "\"foo!\"Authorization: \"Digest [REDACTED_SECRET]\""},
            // R6 P1-1 & P1-2 regressions across HUD & OCR
            {"r6-dbl-esc-prose-bearer", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer [REDACTED]\\\"}" , "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer [REDACTED_SECRET]\\\"}"} ,
            {"r6-dbl-esc-quoted-key-bearer", "{\\\"Authorization\\\": \\\\\\\"Bearer myval99887766\\\\\\\"}", "{\\\"Authorization\\\": \\\\\\\"Bearer [REDACTED]}" , "{\\\"Authorization\\\": \\\\\\\"Bearer [REDACTED_SECRET]}"} ,
            {"r6-bash-mixed-xapikey-ds", "curl -H \"X-API-Key: \"'myval99887766' https://api.example.com/v1", "curl -H \"X-API-Key: \"'[REDACTED]' https://api.example.com/v1", "curl -H \"X-API-Key: \"'[REDACTED_SECRET]' https://api.example.com/v1"},
            {"r6-bash-mixed-xapikey-sd", "curl -H 'X-API-Key: '\"myval99887766\" https://api.example.com/v1", "curl -H 'X-API-Key: '\"[REDACTED]\" https://api.example.com/v1", "curl -H 'X-API-Key: '\"[REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r6-bash-mixed-auth-ds", "curl -H \"Authorization: \"'myval99887766' https://api.example.com/v1", "curl -H \"Authorization: \"'[REDACTED]' https://api.example.com/v1", "curl -H \"Authorization: \"'[REDACTED_SECRET]' https://api.example.com/v1"},
            {"r6-post-space-bearer-quoted", "\"foo \"Bearer \"myval99887766\"", "\"foo \"Bearer \"[REDACTED]\"", "\"foo \"Bearer \"[REDACTED_SECRET]\""},
            {"r6-bash-mixed-bearer-ds", "curl -H \"Bearer \"'myval99887766'", "curl -H \"Bearer \"'[REDACTED]'", "curl -H \"Bearer \"'[REDACTED_SECRET]'"},
            {"r6-bash-same-xapikey-dd", "curl -H \"X-API-Key: \"\"myval99887766\"", "curl -H \"X-API-Key: \"\"[REDACTED]\"", "curl -H \"X-API-Key: \"\"[REDACTED_SECRET]\""},
            {"r6-bash-same-cookie-dd", "curl -H \"Cookie: \"\"sid=abc12345\"", "curl -H \"Cookie: \"\"[REDACTED]\"", "curl -H \"Cookie: \"\"[REDACTED_SECRET]\""},
            // Pivot-R1 P1-1..P1-4, P2-1, P2-2 regressions across HUD & OCR
            {"pr1-json-auth-leading-semi", "{\"Authorization\": \";secret99887766\", \"ok\": true}", "{\"Authorization\": \"[REDACTED]\", \"ok\": true}", "{\"Authorization\": \"[REDACTED_SECRET]\", \"ok\": true}"},
            {"pr1-json-cookie-leading-semi", "{\"Cookie\": \";sid=secret99887766\", \"ok\": true}", "{\"Cookie\": \"[REDACTED]\", \"ok\": true}", "{\"Cookie\": \"[REDACTED_SECRET]\", \"ok\": true}"},
            {"pr1-json-xapikey-leading-comma", "{\"X-API-Key\": \",secret99887766\", \"ok\": true}", "{\"X-API-Key\": \"[REDACTED]\", \"ok\": true}", "{\"X-API-Key\": \"[REDACTED_SECRET]\", \"ok\": true}"},
            {"pr1-auth-quoted-leading-space-basic", "Authorization: \" Basic dXNlcjpwYXNzMTIz\"", "Authorization: \" Basic [REDACTED]\"", "Authorization: \" Basic [REDACTED_SECRET]\""},
            {"pr1-empty-inner-cookie-sq-dq", "curl -H 'Cookie: \"\"' https://api.example.com/v1", "curl -H 'Cookie: \"\"' https://api.example.com/v1", "curl -H 'Cookie: \"\"' https://api.example.com/v1"},
            {"pr1-empty-inner-json-xapikey", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}"},
            {"pr1-bash-concat-cookie-header", "curl -H \"Cookie: \"sid=abc12345 --header \"Accept: application/json\"", "curl -H \"Cookie: \"[REDACTED] --header \"Accept: application/json\"", "curl -H \"Cookie: \"[REDACTED_SECRET] --header \"Accept: application/json\""},
            {"pr1-bash-concat-auth-digest-hdr1", "curl -H \"Authorization: \"Digest username=alice, response=deadbeef --header \"Accept: application/json\"", "curl -H \"Authorization: \"Digest [REDACTED] --header \"Accept: application/json\"", "curl -H \"Authorization: \"Digest [REDACTED_SECRET] --header \"Accept: application/json\""},
            {"pr1-bash-concat-xapikey-json-comma", "{\"a\":\"X-API-Key: \"myval99887766,\"b\":\"safe\"}", "{\"a\":\"X-API-Key: \"[REDACTED],\"b\":\"safe\"}", "{\"a\":\"X-API-Key: \"[REDACTED_SECRET],\"b\":\"safe\"}"},
            {"pr1-hud-cookie-lit-nl-email", "Cookie: \\nalice@example.com", "Cookie: \\n[EMAIL_REDACTED]", "Cookie: \\nalice@example.com"},
            {"pr1-hud-set-cookie-lit-tab-email", "Set-Cookie: sid=abc\\talice@example.com", "Set-Cookie: [REDACTED]\\t[EMAIL_REDACTED]", "Set-Cookie: [REDACTED_SECRET]\\talice@example.com"},
            {"pr1-cookie-ws-before-semi", "curl -H 'Cookie: \"sid=abc12345\" ; auth=secret99887766' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED_SECRET]' https://api.example.com/v1"},
            {"pr1-multi-seg-xapikey", "X-API-Key: 'part1'\"secret99887766\"", "X-API-Key: [REDACTED]", "X-API-Key: [REDACTED_SECRET]"},
            {"pr1-multi-seg-auth-bearer", "Authorization: Bearer 'part1'\"secret99887766\"", "Authorization: Bearer [REDACTED]", "Authorization: Bearer [REDACTED_SECRET]"}
        };
        for (String[] v : issue446Vectors) {
            String hudOut = OntologyRcaHypothesisHudInspector.scrubSecrets(v[1]);
            Assertions.assertThat(hudOut)
                    .as("HUD " + v[0])
                    .isEqualTo(v[2])
                    .doesNotContain(tail)
                    .doesNotContain("99887766")
                    .doesNotContain("plainsecret123")
                    .doesNotContain("]]");
            Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(hudOut))
                    .as("HUD " + v[0] + " idempotent")
                    .isEqualTo(hudOut);

            String ocrOut = OcrReviewDigestFrameExporter.scrubSecrets(v[1]);
            Assertions.assertThat(ocrOut)
                    .as("OCR " + v[0])
                    .isEqualTo(v[3])
                    .doesNotContain(tail)
                    .doesNotContain("99887766")
                    .doesNotContain("plainsecret123")
                    .doesNotContain("]]");
            Assertions.assertThat(OcrReviewDigestFrameExporter.scrubSecrets(ocrOut))
                    .as("OCR " + v[0] + " idempotent")
                    .isEqualTo(ocrOut);
        }

        // 40k & 100k O(n) latency gates (< 50ms)
        String big = "a".repeat(49_950) + " Authorization: Bearer " + sk + "/" + tail + " " + "b".repeat(49_950);
        String ws40k = "authorization:" + " ".repeat(40_000) + "X";
        String ws100k = "authorization:" + " ".repeat(100_000) + "X";
        OntologyRcaHypothesisHudInspector.scrubSecrets(big);
        OntologyRcaHypothesisHudInspector.scrubSecrets(ws40k);
        OntologyRcaHypothesisHudInspector.scrubSecrets(ws100k);
        long t0 = System.nanoTime();
        String bigOut = OntologyRcaHypothesisHudInspector.scrubSecrets(big);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assertions.assertThat(bigOut).doesNotContain(tail).doesNotContain("99887766").contains("[REDACTED]");
        Assertions.assertThat(elapsedMs)
                .as("100k OntologyRcaHypothesisHudInspector scrub must stay < 50ms (was %d ms)", elapsedMs)
                .isLessThan(50L);

        long t40 = System.nanoTime();
        String ws40Out = OntologyRcaHypothesisHudInspector.scrubSecrets(ws40k);
        long ms40 = (System.nanoTime() - t40) / 1_000_000L;
        Assertions.assertThat(ws40Out).endsWith("[REDACTED]");
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(ws40Out)).isEqualTo(ws40Out);
        Assertions.assertThat(ms40)
                .as("40k authorization whitespace payload must stay < 50ms (was %d ms)", ms40)
                .isLessThan(50L);

        long t100 = System.nanoTime();
        String ws100Out = OntologyRcaHypothesisHudInspector.scrubSecrets(ws100k);
        long ms100 = (System.nanoTime() - t100) / 1_000_000L;
        Assertions.assertThat(ws100Out).endsWith("[REDACTED]");
        Assertions.assertThat(OntologyRcaHypothesisHudInspector.scrubSecrets(ws100Out)).isEqualTo(ws100Out);
        Assertions.assertThat(ms100)
                .as("100k authorization whitespace payload must stay < 50ms (was %d ms)", ms100)
                .isLessThan(50L);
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
