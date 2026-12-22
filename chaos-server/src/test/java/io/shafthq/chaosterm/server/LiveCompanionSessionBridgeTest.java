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
import org.testng.Assert;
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
        Assert.assertTrue(transport.texts.get(0).contains("\"thinking_level\":\"high\""), transport.texts.get(0));
        Assert.assertTrue(transport.texts.get(0).contains("\"speech_config\":["), transport.texts.get(0));
        Assert.assertFalse(transport.texts.get(0).contains("sessionResumption"), transport.texts.get(0));
        Assert.assertFalse(transport.lastToken.startsWith("AIza"));

        bridge.enqueuePlayback(new byte[] {0, 0, 9, 8, 7});
        Assert.assertEquals(bridge.playbackDepth(), 1);
        bridge.handleText("{\"serverContent\":{\"output.interrupted\":true}}");
        Assert.assertEquals(bridge.playbackDepth(), 0);

        byte[] huge = new byte[LiveCompanionConfig.MAX_FRAME_BYTES + 1];
        Assert.assertFalse(bridge.offerScreenshot(huge));
        Assert.assertTrue(bridge.offerScreenshot(new byte[] {1, 2, 3}));
        String shot = transport.texts.get(transport.texts.size() - 1);
        Assert.assertTrue(shot.contains("\"realtimeInput\""), shot);
        Assert.assertTrue(shot.contains("\"mimeType\":\"image/jpeg\""), shot);
        Assert.assertTrue(transport.binaries.isEmpty());

        bridge.rememberResumption("resume-secret");
        Assert.assertEquals(bridge.resumptionHandle(), "");
        bridge.handleText("{\"interaction\":{\"requires_reconnection\":true}}");
        Assert.assertEquals(bridge.resumptionHandle(), "");
        Assert.assertEquals(transport.connectCount, 2);
        Assert.assertFalse(bridge.completed());
        String zdrSetup = transport.texts.get(transport.texts.size() - 1);
        Assert.assertTrue(zdrSetup.contains("\"setup\""), zdrSetup);
        Assert.assertFalse(zdrSetup.contains("sessionResumption"), zdrSetup);
        Assert.assertFalse(zdrSetup.contains("resume-secret"), zdrSetup);

        bridge.onClientDisconnect();
        Assert.assertTrue(bridge.completed());
        Assert.assertFalse(bridge.mediaActive());
        Assert.assertFalse(mods.hasAnyActive());
        Assert.assertTrue(transport.closed);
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
        Assert.assertTrue(transport.texts.get(0).contains("\"thinking_level\":\"LOW\""), transport.texts.get(0));
        Assert.assertTrue(transport.texts.get(0).contains("\"sessionResumption\":{}"), transport.texts.get(0));
        bridge.handleText("{\"sessionResumptionUpdate\":{\"newHandle\":\"keep-me\",\"resumable\":true}}");
        Assert.assertEquals(bridge.resumptionHandle(), "keep-me");
        bridge.enqueuePlayback(new byte[] {1, 2, 3, 4});
        transport.failNextSend = true;
        bridge.pumpKeepalive(1_000L);
        String keepalive = transport.texts.get(transport.texts.size() - 1);
        Assert.assertTrue(keepalive.contains("\"realtimeInput\""), keepalive);
        Assert.assertTrue(keepalive.contains("\"mimeType\":\"audio/pcm;rate=16000\""), keepalive);
        Assert.assertTrue(transport.binaries.isEmpty());
        Assert.assertFalse(bridge.lastSendError().isEmpty());
        bridge.handleText("{\"tool_call_cancellation\":{\"id\":\"call-9\"}}");
        Assert.assertTrue(transport.texts.get(transport.texts.size() - 1).contains("call-9"));
        bridge.handleText("{\"goAway\":{\"timeLeft\":\"5s\"}}");
        Assert.assertEquals(transport.connectCount, 2);
        Assert.assertFalse(bridge.completed());
        String resumed = transport.texts.get(transport.texts.size() - 1);
        Assert.assertTrue(resumed.contains("\"setup\""), resumed);
        Assert.assertTrue(resumed.contains("\"handle\":\"keep-me\""), resumed);
        bridge.complete();
        Assert.assertTrue(bridge.completed());
    }

    @Test
    public void tokenSourceRejectsRawKeyAndReadsUnexpiredLedger() throws Exception {
        Assert.assertNull(LiveEphemeralTokenSource.acceptToken("AIzaSyDeadBeef"));
        Assert.assertNull(
                LiveEphemeralTokenSource.readToken(Map.of("GEMINI_API_KEY", "AIzaSyDeadBeef"), 1_000L));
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
        Assert.assertEquals(token, "auth_tokens/ok");
        Assert.assertNull(
                LiveEphemeralTokenSource.readToken(
                        Map.of(LiveEphemeralTokenSource.ENV_TOKEN, "AIzaSyDeadBeef"), 1_000L));
        Path link = dir.resolve("ledger.link");
        try {
            Files.createSymbolicLink(link, ledger);
        } catch (java.io.IOException | UnsupportedOperationException ignored) {
            if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
                Assert.fail("symlink create must succeed on this host");
            }
            return;
        }
        Assert.assertNull(
                LiveEphemeralTokenSource.readToken(
                        Map.of(LiveEphemeralTokenSource.ENV_LEDGER, link.toString()), 1_000L));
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
