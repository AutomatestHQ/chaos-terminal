package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public class RemotionTerminalSceneExporterTest {

    @Test
    public void exportsCaliberTokensAndScrubsSecrets() {
        String fakeGhToken = "ghp_" + "01234567" + "89abcdef" + "01234567";
        String fakeJwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3OCJ9" + ".sig0123456789";
        String fakeApiKey = "sk-" + "proj-" + "0123456789abcdef";
        String fakeBasic = "dXNlcjpw" + "YXNzMTIz";
        var exporter = new RemotionTerminalSceneExporter();
        var beats = List.of(
                new RemotionTerminalSceneExporter.PtyBeat(
                        0, 30, "curl -H 'Authorization: Bearer secret123' -H 'Cookie: session=cookiesecret88'; export api_key = supersecret && AUTHORIZATION=Basic \"" + fakeBasic + "\" && AUTHORIZATION=Bearer \"plainwordsecret\"",
                        "API_KEY=\"line1\nsecret_line2\"\nAPI_KEY=\\\"escsecret77\\\"\nAPI_KEY=\u001b[32m\"ansisecret66\"\u001b[0m\n\u001b[32mCOOKIE\u001b[0m=sessval99\n"
                                + fakeGhToken + "\n" + fakeJwt + "\n" + fakeApiKey
                ),
                new RemotionTerminalSceneExporter.PtyBeat(
                        15, 30, "echo ok", "done"
                )
        );
        var dark = exporter.export(beats, 30, 24, 2, true);
        Assert.assertEquals(dark.theme().canvasBg(), "#0F172A");
        Assert.assertEquals(dark.theme().accentColor(), "#C4162A");
        Assert.assertNotEquals(dark.theme().accentColor(), "#005596");
        Assert.assertTrue(dark.frames().get(0).cursorVisible());
        Assert.assertFalse(dark.frames().get(1).cursorVisible());
        String firstText = dark.frames().get(0).text();
        Assert.assertFalse(firstText.contains("secret123"));
        Assert.assertFalse(firstText.contains("cookiesecret88"));
        Assert.assertFalse(firstText.contains("supersecret"));
        Assert.assertFalse(firstText.contains(fakeBasic));
        Assert.assertFalse(firstText.contains("plainwordsecret"));
        Assert.assertFalse(firstText.contains("secret_line2"));
        Assert.assertFalse(firstText.contains("escsecret77"));
        Assert.assertFalse(firstText.contains("ansisecret66"));
        Assert.assertFalse(firstText.contains("sessval99"));
        Assert.assertFalse(firstText.contains(fakeGhToken));
        Assert.assertFalse(firstText.contains(fakeJwt));
        Assert.assertFalse(firstText.contains(fakeApiKey));
        Assert.assertTrue(dark.frames().get(1).translateY() < 0);

        var light = exporter.export(beats, 30, 24, 2, false);
        Assert.assertEquals(light.theme().canvasBg(), "#F2F7FC");
        Assert.assertEquals(light.theme().accentColor(), "#00335C");
        Assert.assertNotEquals(light.theme().accentColor(), "#005596");
    }

    @Test
    public void truncatesUtf8WithoutSplittingCodepointsOrGrowingUnbounded() {
        String repeated = "A".repeat(48 * 1024 - 2) + "\uD83D\uDE80TAIL";
        String capped = RemotionTerminalSceneExporter.truncateUtf8Safe(
                repeated, RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES
        );
        Assert.assertEquals(capped.length(), 48 * 1024 - 2);
        Assert.assertTrue(capped.getBytes(StandardCharsets.UTF_8).length
                <= RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES);
        Assert.assertFalse(capped.endsWith("\uD83D"));

        var exporter = new RemotionTerminalSceneExporter();
        String bigOut = "B".repeat(40_000);
        var res = exporter.export(List.of(
                new RemotionTerminalSceneExporter.PtyBeat(0, 30, "step1", bigOut),
                new RemotionTerminalSceneExporter.PtyBeat(30, 30, "step2", bigOut),
                new RemotionTerminalSceneExporter.PtyBeat(60, 30, "step3", bigOut)
        ), 30, 20, 2, true);
        Assert.assertTrue(res.frames().get(0).utf8Bytes() <= RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES);
        Assert.assertEquals(res.frames().get(1).utf8Bytes(), RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES);
        Assert.assertEquals(res.frames().get(2).text(), res.frames().get(1).text());
        Assert.assertTrue(res.frames().get(2).translateY() < res.frames().get(1).translateY());

        var loneSurrogate = exporter.export(List.of(
                new RemotionTerminalSceneExporter.PtyBeat(0, 30, "hi\uD800world", ""),
                new RemotionTerminalSceneExporter.PtyBeat(30, 30, "after", "ok")
        ), 30, Integer.MAX_VALUE, 1, true);
        Assert.assertTrue(loneSurrogate.frames().get(1).text().contains("after"));
        Assert.assertEquals(loneSurrogate.frames().get(1).translateY(), Integer.MIN_VALUE);
    }
}
