package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(dark.theme().canvasBg()).isEqualTo("#0F172A");
        Assertions.assertThat(dark.theme().accentColor()).isEqualTo("#C4162A");
        Assertions.assertThat(dark.theme().accentColor()).isNotEqualTo("#005596");
        Assertions.assertThat(dark.frames().get(0).cursorVisible()).isTrue();
        Assertions.assertThat(dark.frames().get(1).cursorVisible()).isFalse();
        String firstText = dark.frames().get(0).text();
        Assertions.assertThat(firstText.contains("secret123")).isFalse();
        Assertions.assertThat(firstText.contains("cookiesecret88")).isFalse();
        Assertions.assertThat(firstText.contains("supersecret")).isFalse();
        Assertions.assertThat(firstText.contains(fakeBasic)).isFalse();
        Assertions.assertThat(firstText.contains("plainwordsecret")).isFalse();
        Assertions.assertThat(firstText.contains("secret_line2")).isFalse();
        Assertions.assertThat(firstText.contains("escsecret77")).isFalse();
        Assertions.assertThat(firstText.contains("ansisecret66")).isFalse();
        Assertions.assertThat(firstText.contains("sessval99")).isFalse();
        Assertions.assertThat(firstText.contains(fakeGhToken)).isFalse();
        Assertions.assertThat(firstText.contains(fakeJwt)).isFalse();
        Assertions.assertThat(firstText.contains(fakeApiKey)).isFalse();
        Assertions.assertThat(dark.frames().get(1).translateY() < 0).isTrue();

        var light = exporter.export(beats, 30, 24, 2, false);
        Assertions.assertThat(light.theme().canvasBg()).isEqualTo("#F2F7FC");
        Assertions.assertThat(light.theme().accentColor()).isEqualTo("#00335C");
        Assertions.assertThat(light.theme().accentColor()).isNotEqualTo("#005596");
    }

    @Test
    public void truncatesUtf8WithoutSplittingCodepointsOrGrowingUnbounded() {
        String repeated = "A".repeat(48 * 1024 - 2) + "\uD83D\uDE80TAIL";
        String capped = RemotionTerminalSceneExporter.truncateUtf8Safe(
                repeated, RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES
        );
        Assertions.assertThat(capped.length()).isEqualTo(48 * 1024 - 2);
        Assertions.assertThat(capped.getBytes(StandardCharsets.UTF_8).length
                <= RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES).isTrue();
        Assertions.assertThat(capped.endsWith("\uD83D")).isFalse();

        var exporter = new RemotionTerminalSceneExporter();
        String bigOut = "B".repeat(40_000);
        var res = exporter.export(List.of(
                new RemotionTerminalSceneExporter.PtyBeat(0, 30, "step1", bigOut),
                new RemotionTerminalSceneExporter.PtyBeat(30, 30, "step2", bigOut),
                new RemotionTerminalSceneExporter.PtyBeat(60, 30, "step3", bigOut)
        ), 30, 20, 2, true);
        Assertions.assertThat(res.frames().get(0).utf8Bytes() <= RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES).isTrue();
        Assertions.assertThat(res.frames().get(1).utf8Bytes()).isEqualTo(RemotionTerminalSceneExporter.MAX_FRAME_UTF8_BYTES);
        Assertions.assertThat(res.frames().get(2).text()).isEqualTo(res.frames().get(1).text());
        Assertions.assertThat(res.frames().get(2).translateY() < res.frames().get(1).translateY()).isTrue();

        var loneSurrogate = exporter.export(List.of(
                new RemotionTerminalSceneExporter.PtyBeat(0, 30, "hi\uD800world", ""),
                new RemotionTerminalSceneExporter.PtyBeat(30, 30, "after", "ok")
        ), 30, Integer.MAX_VALUE, 1, true);
        Assertions.assertThat(loneSurrogate.frames().get(1).text().contains("after")).isTrue();
        Assertions.assertThat(loneSurrogate.frames().get(1).translateY()).isEqualTo(Integer.MIN_VALUE);
    }
}
