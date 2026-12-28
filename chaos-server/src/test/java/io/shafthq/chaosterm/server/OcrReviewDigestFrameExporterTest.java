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
