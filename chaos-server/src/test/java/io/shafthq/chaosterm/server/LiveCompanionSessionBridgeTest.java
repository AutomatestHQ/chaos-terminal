package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LiveCompanionConfig;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class LiveCompanionSessionBridgeTest {

    @Test
    public void mockLiveWsCoversCasingFlushCapZdrAndDisconnect() {
        MockTransport transport = new MockTransport();
        ModifierStateMachine mods = new ModifierStateMachine(() -> 1L);
        mods.onTap(ModifierStateMachine.Modifier.CTRL);
        LiveCompanionSessionBridge bridge =
                new LiveCompanionSessionBridge(
                        transport, mods, "LiveInteractions", "", "high", true);
        bridge.connect(LiveCompanionSessionBridge.DEFAULT_WS_URL, "auth_tokens/live-1");
        Assertions.assertThat(transport.texts.get(0).contains("\"thinking_level\":\"high\"")).as("%s", transport.texts.get(0)).isTrue();
        Assertions.assertThat(transport.texts.get(0).contains("\"speech_config\":[")).as("%s", transport.texts.get(0)).isTrue();
        Assertions.assertThat(transport.texts.get(0).contains("sessionResumption")).as("%s", transport.texts.get(0)).isFalse();
        Assertions.assertThat(transport.lastToken.startsWith("AIza")).isFalse();

        bridge.enqueuePlayback(new byte[] {0, 0, 9, 8, 7});
        Assertions.assertThat(bridge.playbackDepth()).isEqualTo(1);
        bridge.handleText("{\"serverContent\":{\"output.interrupted\":true}}");
        Assertions.assertThat(bridge.playbackDepth()).isEqualTo(0);

        byte[] huge = new byte[LiveCompanionConfig.MAX_FRAME_BYTES + 1];
        Assertions.assertThat(bridge.offerScreenshot(huge)).isFalse();
        Assertions.assertThat(bridge.offerScreenshot(new byte[] {1, 2, 3})).isTrue();
        String shot = transport.texts.get(transport.texts.size() - 1);
        Assertions.assertThat(shot.contains("\"realtimeInput\"")).as("%s", shot).isTrue();
        Assertions.assertThat(shot.contains("\"mimeType\":\"image/jpeg\"")).as("%s", shot).isTrue();
        Assertions.assertThat(transport.binaries.isEmpty()).isTrue();

        bridge.rememberResumption("resume-secret");
        Assertions.assertThat(bridge.resumptionHandle()).isEqualTo("");
        bridge.handleText("{\"interaction\":{\"requires_reconnection\":true}}");
        Assertions.assertThat(bridge.resumptionHandle()).isEqualTo("");
        Assertions.assertThat(transport.connectCount).isEqualTo(2);
        Assertions.assertThat(bridge.completed()).isFalse();
        String zdrSetup = transport.texts.get(transport.texts.size() - 1);
        Assertions.assertThat(zdrSetup.contains("\"setup\"")).as("%s", zdrSetup).isTrue();
        Assertions.assertThat(zdrSetup.contains("sessionResumption")).as("%s", zdrSetup).isFalse();
        Assertions.assertThat(zdrSetup.contains("resume-secret")).as("%s", zdrSetup).isFalse();

        bridge.onClientDisconnect();
        Assertions.assertThat(bridge.completed()).isTrue();
        Assertions.assertThat(bridge.mediaActive()).isFalse();
        Assertions.assertThat(mods.hasAnyActive()).isFalse();
        Assertions.assertThat(transport.closed).isTrue();
    }

    @Test
    public void bidiCasingKeepaliveFailureAndNonZdrResumption() {
        MockTransport transport = new MockTransport();
        LiveCompanionSessionBridge bridge =
                new LiveCompanionSessionBridge(
                        transport,
                        new ModifierStateMachine(() -> 2L),
                        "BidiGenerateContent",
                        "",
                        "low",
                        false);
        bridge.connect(LiveCompanionSessionBridge.DEFAULT_WS_URL, "auth_tokens/live-2");
        Assertions.assertThat(transport.texts.get(0).contains("\"thinking_level\":\"LOW\"")).as("%s", transport.texts.get(0)).isTrue();
        Assertions.assertThat(transport.texts.get(0).contains("\"sessionResumption\":{}")).as("%s", transport.texts.get(0)).isTrue();
        bridge.handleText("{\"sessionResumptionUpdate\":{\"newHandle\":\"keep-me\",\"resumable\":true}}");
        Assertions.assertThat(bridge.resumptionHandle()).isEqualTo("keep-me");
        bridge.enqueuePlayback(new byte[] {1, 2, 3, 4});
        transport.failNextSend = true;
        bridge.pumpKeepalive(1_000L);
        String keepalive = transport.texts.get(transport.texts.size() - 1);
        Assertions.assertThat(keepalive.contains("\"realtimeInput\"")).as("%s", keepalive).isTrue();
        Assertions.assertThat(keepalive.contains("\"mimeType\":\"audio/pcm;rate=16000\"")).as("%s", keepalive).isTrue();
        Assertions.assertThat(transport.binaries.isEmpty()).isTrue();
        Assertions.assertThat(bridge.lastSendError().isEmpty()).isFalse();
        bridge.handleText("{\"tool_call_cancellation\":{\"id\":\"call-9\"}}");
        Assertions.assertThat(transport.texts.get(transport.texts.size() - 1).contains("call-9")).isTrue();
        bridge.handleText("{\"goAway\":{\"timeLeft\":\"5s\"}}");
        Assertions.assertThat(transport.connectCount).isEqualTo(2);
        Assertions.assertThat(bridge.completed()).isFalse();
        String resumed = transport.texts.get(transport.texts.size() - 1);
        Assertions.assertThat(resumed.contains("\"setup\"")).as("%s", resumed).isTrue();
        Assertions.assertThat(resumed.contains("\"handle\":\"keep-me\"")).as("%s", resumed).isTrue();
        bridge.complete();
        Assertions.assertThat(bridge.completed()).isTrue();
    }

    @Test
    public void tokenSourceRejectsRawKeyAndReadsUnexpiredLedger() throws Exception {
        Assertions.assertThat(LiveEphemeralTokenSource.acceptToken("AIzaSyDeadBeef")).isNull();
        Assertions.assertThat(LiveEphemeralTokenSource.readToken(Map.of("LIVE_API_KEY", "AIzaSyDeadBeef"), 1_000L)).isNull();
        Path dir = Files.createTempDirectory("chaosterm-live-ledger");
        Path ledger = dir.resolve("ledger.json");
        Files.writeString(
                ledger,
                "{\"tokens\":{\"auth_tokens/ok\":{\"expires_at_ms\":5000,\"revoked\":false},"
                        + "\"AIzaSyNope\":{\"expires_at_ms\":9000,\"revoked\":false},"
                        + "\"auth_tokens/old\":{\"expires_at_ms\":10,\"revoked\":false}}}",
                StandardCharsets.UTF_8);
        String token =
                LiveEphemeralTokenSource.readToken(
                        Map.of(LiveEphemeralTokenSource.ENV_LEDGER, ledger.toString()), 1_000L);
        Assertions.assertThat(token).isEqualTo("auth_tokens/ok");
        Assertions.assertThat(LiveEphemeralTokenSource.readToken(
                        Map.of(LiveEphemeralTokenSource.ENV_TOKEN, "AIzaSyDeadBeef"), 1_000L)).isNull();
        Path link = dir.resolve("ledger.link");
        try {
            Files.createSymbolicLink(link, ledger);
        } catch (java.io.IOException | UnsupportedOperationException ignored) {
            if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
                Assertions.fail("symlink create must succeed on this host");
            }
            return;
        }
        Assertions.assertThat(LiveEphemeralTokenSource.readToken(
                        Map.of(LiveEphemeralTokenSource.ENV_LEDGER, link.toString()), 1_000L)).isNull();
    }

    static final class MockTransport implements LiveCompanionSessionBridge.Transport {
        final List<String> texts = new ArrayList<>();
        final List<byte[]> binaries = new ArrayList<>();
        String lastToken = "";
        boolean closed;
        boolean failNextSend;
        int connectCount;
        LiveCompanionSessionBridge.Listener listener;

        @Override
        public void connect(String url, String bearerToken, LiveCompanionSessionBridge.Listener listener) {
            this.lastToken = bearerToken;
            this.listener = listener;
            this.closed = false;
            this.connectCount++;
        }

        @Override
        public CompletableFuture<Void> sendText(String json) {
            texts.add(json);
            if (failNextSend) {
                failNextSend = false;
                return CompletableFuture.failedFuture(new IllegalStateException("socket drop"));
            }
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public CompletableFuture<Void> sendBinary(byte[] pcm) {
            binaries.add(pcm);
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public void close() {
            closed = true;
            if (listener != null) {
                listener.onClose();
            }
        }
    }
}
