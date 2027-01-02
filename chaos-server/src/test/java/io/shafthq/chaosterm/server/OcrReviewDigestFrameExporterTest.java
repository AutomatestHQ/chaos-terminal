package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.OcrReviewDigestFrameExporter.CoverageStats;
import io.shafthq.chaosterm.server.OcrReviewDigestFrameExporter.DigestItem;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class OcrReviewDigestFrameExporterTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "00" + "5596";

    @Test
    public void exportsReadOnlyFrameWithCompleteCoverageAndZeroSapphire() {
        CoverageStats stats = new CoverageStats(12, 10, 2, 2, 4, 1);
        List<DigestItem> items = List.of(
                new DigestItem("src/Auth.java", 44, "HIGH", "CWE-89", "SQL string concatenation detected.\u001b[31m\u009b31m"));

        String darkJson = OcrReviewDigestFrameExporter.exportDigestJsonFrame("camp-ocr-ct", true, stats, items);
        String lightJson = OcrReviewDigestFrameExporter.exportDigestJsonFrame("camp-ocr-ct", false, stats, items);

        Assertions.assertThat(darkJson.contains("\"complete\":true")).isTrue();
        Assertions.assertThat(darkJson.contains("\"readOnly\":true")).isTrue();
        Assertions.assertThat(darkJson.contains("\"sigwinchCount\":0")).isTrue();
        Assertions.assertThat(darkJson.contains("\"#C4162A\"")).isTrue();
        Assertions.assertThat(lightJson.contains("\"#F2F7FC\"")).isTrue();
        Assertions.assertThat(darkJson.contains("\u001b")).isFalse();
        Assertions.assertThat(darkJson.contains("\u009b")).isFalse();
        Assertions.assertThat(darkJson.contains("\\u001b")).isFalse();
        Assertions.assertThat(darkJson.contains("\\u009b")).isFalse();
        Assertions.assertThat(darkJson.toUpperCase(Locale.ROOT).contains(FORBIDDEN_SAPPHIRE)).isFalse();
        Assertions.assertThat(lightJson.toUpperCase(Locale.ROOT).contains(FORBIDDEN_SAPPHIRE)).isFalse();
    }

    @Test
    public void scrubsBearerJwtAndPatTokensFromSummaryPathAndCampaign() {
        CoverageStats stats = new CoverageStats(1, 1, 0, 1, 0, 1);
        String fakePat = "ghp_" + "01234567" + "89abcdef" + "01234567";
        String fakeAnsiPat = "ghp_\u001b[0m" + "fedcba987654";
        String fakeShortPat = "ghp_" + "1234567";
        String fakeBearer = "Bearer " + "mySecretTokenVal";
        String fakeCookie = "Cookie: session=" + "cookieVal99";
        String fakeJwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3OCJ9" + ".sig0123456789";
        String fakeKey = "sk-" + "proj-" + "0123456789abcdef";
        String secretText = "Leak " + fakePat + " " + fakeAnsiPat + " " + fakeShortPat
                + " and " + fakeBearer + " and " + fakeCookie + " and " + fakeJwt;
        String frame = OcrReviewDigestFrameExporter.exportDigestJsonFrame(
                "camp-" + fakeKey,
                true,
                stats,
                List.of(new DigestItem("src/" + fakePat + ".java", 0, "CRITICAL", "SEC-1", secretText)));

        Assertions.assertThat(frame.contains("0123456789abcdef")).isFalse();
        Assertions.assertThat(frame.contains("fedcba987654")).isFalse();
        Assertions.assertThat(frame.contains("1234567")).isFalse();
        Assertions.assertThat(frame.contains("mySecretTokenVal")).isFalse();
        Assertions.assertThat(frame.contains("cookieVal99")).isFalse();
        Assertions.assertThat(frame.contains("hbGciOiJIUzI1NiJ9")).isFalse();
        Assertions.assertThat(frame.contains("\"line\":1")).isTrue();
        Assertions.assertThat(frame.contains("[REDACTED_SECRET]")).isTrue();
    }

    @Test
    public void scrubsSchemelessCustomSchemeAndBearerTailVectorsIdempotentlyInLinearTime() {
        String sk = "sk-" + "99887766";
        String jwt = "eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc";
        String tail = "tail_secret";
        String[][] vectors = {
            {"raw-sk-slash", "Authorization: " + sk + "/" + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-plus", "Authorization: " + sk + "+" + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-dot", "Authorization: " + sk + "." + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-colon", "Authorization: " + sk + ":" + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-eq", "Authorization: " + sk + "=" + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-sk-slash-ok", "Authorization: " + sk + "/" + tail + " ok", "Authorization: [REDACTED_SECRET] ok"},
            {"raw-sk-slash-kv", "Authorization: " + sk + "/" + tail + " status=200 user=alice", "Authorization: [REDACTED_SECRET] status=200 user=alice"},
            {"custom-dpop-sk-slash", "Authorization: DPoP " + sk + "/" + tail, "Authorization: DPoP [REDACTED_SECRET]"},
            {"raw-jwt-slash", "Authorization: " + jwt + "/" + tail, "Authorization: [REDACTED_SECRET]"},
            {"raw-plainsecret", "Authorization: plainsecret123", "Authorization: [REDACTED_SECRET]"},
            {"bearer-esc-json", "{\\\"Authorization\\\": \\\"Bearer " + sk + "\\\\\\\"" + tail + "\\\"}", "{\\\"Authorization\\\": \\\"Bearer [REDACTED_SECRET]\\\"}"} ,
            {"r2-curl-dquote-cookie", "curl -H \"Cookie: sid=abc12345\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r2-json-header-set-cookie", "{\"header\": \"Set-Cookie: sid=abc12345; HttpOnly\", \"status\": 200}", "{\"header\": \"Set-Cookie: [REDACTED_SECRET]\", \"status\": 200}"},
            {"r2-curl-dquote-auth-esc", "curl -H \"Authorization: Bearer " + sk + "\\\"" + tail + "\"", "curl -H \"Authorization: Bearer [REDACTED_SECRET]\""},
            {"r2-nested-single-bearer", "{\"a\":\"'Bearer " + sk + "\",\"b\":\"safe\"}", "{\"a\":\"'Bearer [REDACTED_SECRET]\",\"b\":\"safe\"}"},
            {"r3-empty-json-auth-space", "{\"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"header\": \"Authorization: \", \"next\": \"safe\"}"},
            {"r3-cookie-esc-inner-quote", "curl -H \"Cookie: \\\"sid=abc12345\\\"; secret=xyz999\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED_SECRET]\" https://api.example.com/v1"},
            {"r3-json-auth-bearer-ws-tail", "{\"msg\": \"Authorization: Bearer " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Authorization: Bearer [REDACTED_SECRET] failed\"}"},
            {"r4-auth-esc-inner-bearer", "curl -H \"Authorization: \\\"Bearer myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Bearer [REDACTED_SECRET]\\\"\" https://api.example.com/v1"},
            {"r4-cookie-squote-inner-dquote", "curl -H 'Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED_SECRET]' https://api.example.com/v1"},
            {"r4-unclosed-xapikey-esc-inner", "curl -H \"X-API-Key: \\\"myval99887766\\\" extra", "curl -H \"X-API-Key: \\\"[REDACTED_SECRET]\\\" extra"},
            {"r5-dbl-esc-auth-bearer", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer [REDACTED_SECRET]\\\"}"} ,
            {"r5-bash-concat-xapikey", "curl -H \"X-API-Key: \"myval99887766 https://api.example.com/v1", "curl -H \"X-API-Key: \"[REDACTED_SECRET] https://api.example.com/v1"},
            {"r5-post-bang-cookie", "\"foo!\"Cookie: \"sid=abc12345; auth=xyz999888\"", "\"foo!\"Cookie: \"[REDACTED_SECRET]\""}
        };
        for (String[] v : vectors) {
            String out = OcrReviewDigestFrameExporter.scrubSecrets(v[1]);
            Assertions.assertThat(out)
                    .as(v[0])
                    .isEqualTo(v[2])
                    .doesNotContain(tail)
                    .doesNotContain("99887766")
                    .doesNotContain("plainsecret123")
                    .doesNotContain("]]");
            Assertions.assertThat(OcrReviewDigestFrameExporter.scrubSecrets(out))
                    .as(v[0] + " 2nd-pass idempotent")
                    .isEqualTo(out);
        }
        String ws40k = "authorization:" + " ".repeat(40_000) + "X";
        String ws100k = "authorization:" + " ".repeat(100_000) + "X";
        OcrReviewDigestFrameExporter.scrubSecrets(ws40k);
        OcrReviewDigestFrameExporter.scrubSecrets(ws100k);
        long t0 = System.nanoTime();
        String out40 = OcrReviewDigestFrameExporter.scrubSecrets(ws40k);
        long ms40 = (System.nanoTime() - t0) / 1_000_000L;
        Assertions.assertThat(out40).endsWith("[REDACTED_SECRET]");
        Assertions.assertThat(OcrReviewDigestFrameExporter.scrubSecrets(out40)).isEqualTo(out40);
        Assertions.assertThat(ms40).as("40k OCR scrub must stay < 50ms (was %d ms)", ms40).isLessThan(50L);

        long t1 = System.nanoTime();
        String out100 = OcrReviewDigestFrameExporter.scrubSecrets(ws100k);
        long ms100 = (System.nanoTime() - t1) / 1_000_000L;
        Assertions.assertThat(out100).endsWith("[REDACTED_SECRET]");
        Assertions.assertThat(OcrReviewDigestFrameExporter.scrubSecrets(out100)).isEqualTo(out100);
        Assertions.assertThat(ms100).as("100k OCR scrub must stay < 50ms (was %d ms)", ms100).isLessThan(50L);
    }

    @Test
    public void enforces48KibCeilingWithValidClosedJsonAndTruncatedFlag() {
        CoverageStats stats = new CoverageStats(400, 400, 0, 400, 50, 120);
        List<DigestItem> huge = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            huge.add(new DigestItem(
                    "module/sub/ServiceFile" + i + ".java",
                    i + 1,
                    "MEDIUM",
                    "OCR-RULE-" + i,
                    "Detailed line-anchored explanation for coupled bundle verification item #" + i
                            + " with Arabic \u0645\u0631\u0627\u062c\u0639\u0629 text."));
        }
        String frame = OcrReviewDigestFrameExporter.exportDigestJsonFrame("camp-cap", true, stats, huge);
        int utf8Len = frame.getBytes(StandardCharsets.UTF_8).length;
        Assertions.assertThat(utf8Len <= OcrReviewDigestFrameExporter.MAX_FRAME_UTF8_BYTES).isTrue();
        Assertions.assertThat(frame.contains("\"truncated\":true")).isTrue();
        Assertions.assertThat(frame.endsWith("]}")).isTrue();
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> OcrReviewDigestFrameExporter.exportDigestJsonFrame("c".repeat(50_000), true, stats, List.of()));
    }

    @Test
    public void utf8CodepointSafeTruncationNeverSplitsSurrogatePairsOrArabicChars() {
        String sample = "AB\u0645\u0631\uD83D\uDE80CD";
        String cut7 = OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(sample, 7);
        Assertions.assertThat(cut7).isEqualTo("AB\u0645\u0631");
        Assertions.assertThat(cut7.getBytes(StandardCharsets.UTF_8).length <= 7).isTrue();
        Assertions.assertThat(OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(sample, 0)).isEqualTo("");
        Assertions.assertThat(OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(null, 10)).isEqualTo("");
        String lone = "A\uD800B";
        String cutLone = OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(lone, 4);
        Assertions.assertThat(cutLone.getBytes(StandardCharsets.UTF_8).length <= 4).isTrue();
    }

    @Test
    public void incompleteCoverageAndOverflowReportFalse() {
        CoverageStats incomplete = new CoverageStats(10, 7, 1, 0, 0, 0);
        String frame = OcrReviewDigestFrameExporter.exportDigestJsonFrame("camp-inc", false, incomplete, List.of());
        Assertions.assertThat(frame.contains("\"complete\":false")).isTrue();
        Assertions.assertThat(frame.contains("\"#00335C\"")).isTrue();
        CoverageStats overflow = new CoverageStats(Integer.MAX_VALUE, Integer.MAX_VALUE, 1, 0, 0, 0);
        Assertions.assertThat(overflow.coverageComplete()).isFalse();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new CoverageStats(1, 1, 0, -1, 0, 0));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new CoverageStats(1, 1, 0, 0, -1, 0));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new CoverageStats(1, 1, 0, 0, 0, -1));
    }
}
