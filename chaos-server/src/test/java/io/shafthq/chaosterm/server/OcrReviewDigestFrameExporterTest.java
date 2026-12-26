package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.OcrReviewDigestFrameExporter.CoverageStats;
import io.shafthq.chaosterm.server.OcrReviewDigestFrameExporter.DigestItem;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.testng.Assert;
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

        Assert.assertTrue(darkJson.contains("\"complete\":true"));
        Assert.assertTrue(darkJson.contains("\"readOnly\":true"));
        Assert.assertTrue(darkJson.contains("\"sigwinchCount\":0"));
        Assert.assertTrue(darkJson.contains("\"#C4162A\""));
        Assert.assertTrue(lightJson.contains("\"#F2F7FC\""));
        Assert.assertFalse(darkJson.contains("\u001b"));
        Assert.assertFalse(darkJson.contains("\u009b"));
        Assert.assertFalse(darkJson.contains("\\u001b"));
        Assert.assertFalse(darkJson.contains("\\u009b"));
        Assert.assertFalse(darkJson.toUpperCase(Locale.ROOT).contains(FORBIDDEN_SAPPHIRE));
        Assert.assertFalse(lightJson.toUpperCase(Locale.ROOT).contains(FORBIDDEN_SAPPHIRE));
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

        Assert.assertFalse(frame.contains("0123456789abcdef"));
        Assert.assertFalse(frame.contains("fedcba987654"));
        Assert.assertFalse(frame.contains("1234567"));
        Assert.assertFalse(frame.contains("mySecretTokenVal"));
        Assert.assertFalse(frame.contains("cookieVal99"));
        Assert.assertFalse(frame.contains("hbGciOiJIUzI1NiJ9"));
        Assert.assertTrue(frame.contains("\"line\":1"));
        Assert.assertTrue(frame.contains("[REDACTED_SECRET]"));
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
        Assert.assertTrue(utf8Len <= OcrReviewDigestFrameExporter.MAX_FRAME_UTF8_BYTES);
        Assert.assertTrue(frame.contains("\"truncated\":true"));
        Assert.assertTrue(frame.endsWith("]}"));
        Assert.assertThrows(
                IllegalStateException.class,
                () -> OcrReviewDigestFrameExporter.exportDigestJsonFrame("c".repeat(50_000), true, stats, List.of()));
    }

    @Test
    public void utf8CodepointSafeTruncationNeverSplitsSurrogatePairsOrArabicChars() {
        String sample = "AB\u0645\u0631\uD83D\uDE80CD";
        String cut7 = OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(sample, 7);
        Assert.assertEquals(cut7, "AB\u0645\u0631");
        Assert.assertTrue(cut7.getBytes(StandardCharsets.UTF_8).length <= 7);
        Assert.assertEquals(OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(sample, 0), "");
        Assert.assertEquals(OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(null, 10), "");
        String lone = "A\uD800B";
        String cutLone = OcrReviewDigestFrameExporter.truncateUtf8CodepointSafe(lone, 4);
        Assert.assertTrue(cutLone.getBytes(StandardCharsets.UTF_8).length <= 4);
    }

    @Test
    public void incompleteCoverageAndOverflowReportFalse() {
        CoverageStats incomplete = new CoverageStats(10, 7, 1, 0, 0, 0);
        String frame = OcrReviewDigestFrameExporter.exportDigestJsonFrame("camp-inc", false, incomplete, List.of());
        Assert.assertTrue(frame.contains("\"complete\":false"));
        Assert.assertTrue(frame.contains("\"#00335C\""));
        CoverageStats overflow = new CoverageStats(Integer.MAX_VALUE, Integer.MAX_VALUE, 1, 0, 0, 0);
        Assert.assertFalse(overflow.coverageComplete());
        Assert.assertThrows(IllegalArgumentException.class, () -> new CoverageStats(1, 1, 0, -1, 0, 0));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CoverageStats(1, 1, 0, 0, -1, 0));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CoverageStats(1, 1, 0, 0, 0, -1));
    }
}
