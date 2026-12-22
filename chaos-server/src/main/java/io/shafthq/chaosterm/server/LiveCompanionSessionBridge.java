package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LiveCompanionConfig;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Server-mediated Gemini Live WebSocket bridge. The Android APK stays zero-AAR.
 * Tests inject {@link Transport}; production uses JDK {@link HttpClient} WebSocket.
 */
public final class LiveCompanionSessionBridge implements AutoCloseable {

    public static final String DEFAULT_WS_URL =
            "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

    public interface Transport {
        void connect(String url, String bearerToken, Listener listener);

        CompletableFuture<Void> sendText(String json);

        CompletableFuture<Void> sendBinary(byte[] pcm);

        void close();
    }

    public interface Listener {
        void onText(String json);

        void onBinary(byte[] pcm);

        void onClose();
    }

    private final Transport transport;
    private final ModifierStateMachine modifiers;
    private final String surface;
    private final String model;
    private final String thinkingLevel;
    private final boolean zdrMode;
    private final ArrayDeque<byte[]> playbackRing = new ArrayDeque<>();
    private final AtomicBoolean completed = new AtomicBoolean(false);
    private final AtomicBoolean mediaActive = new AtomicBoolean(false);
    private final AtomicBoolean modelSpeaking = new AtomicBoolean(false);
    private final AtomicReference<String> resumptionHandle = new AtomicReference<>("");
    private final AtomicReference<String> lastSendError = new AtomicReference<>("");
    private final AtomicReference<String> lastScrubbedError = new AtomicReference<>("");
    private volatile String ephemeralToken = "";
    private volatile String wsUrl = DEFAULT_WS_URL;
    private volatile long lastKeepaliveMs;
    private volatile boolean connected;
    private final AtomicInteger socketGen = new AtomicInteger();
    private final AtomicBoolean reconnecting = new AtomicBoolean(false);

    public LiveCompanionSessionBridge(
            Transport transport,
            ModifierStateMachine modifiers,
            String surface,
            String model,
            String thinkingLevel,
            boolean zdrMode) {
        this.transport = Objects.requireNonNull(transport, "transport");
        this.modifiers = modifiers == null ? new ModifierStateMachine(null) : modifiers;
        this.surface = LiveCompanionConfig.normalizeSurface(surface);
        this.model = model;
        this.thinkingLevel = thinkingLevel;
        this.zdrMode = zdrMode;
    }

    public static LiveCompanionSessionBridge fromEnv(Map<String, String> env, long nowMs) {
        String token = LiveEphemeralTokenSource.readToken(env, nowMs);
        if (token == null) {
            return null;
        }
        Map<String, String> safeEnv = env == null ? Map.of() : env;
        LiveCompanionSessionBridge bridge =
                new LiveCompanionSessionBridge(
                        new JdkWebSocketTransport(),
                        new ModifierStateMachine(null),
                        safeEnv.get(LiveEphemeralTokenSource.ENV_SURFACE),
                        safeEnv.get(LiveEphemeralTokenSource.ENV_MODEL),
                        safeEnv.get(LiveEphemeralTokenSource.ENV_THINKING),
                        LiveEphemeralTokenSource.zdrMode(safeEnv));
        String url = trimToEmpty(safeEnv.get(LiveEphemeralTokenSource.ENV_WS_URL));
        bridge.connect(url.isEmpty() ? DEFAULT_WS_URL : url, token);
        return bridge;
    }

    public void connect(String url, String token) {
        String accepted = LiveEphemeralTokenSource.acceptToken(token);
        if (accepted == null) {
            throw new IllegalArgumentException("ephemeral token required");
        }
        this.ephemeralToken = accepted;
        this.wsUrl = url == null || url.trim().isEmpty() ? DEFAULT_WS_URL : url.trim();
        openSocket();
        sendSetup();
        connected = true;
        mediaActive.set(true);
    }

    public void sendSetup() {
        boolean enableResumption = LiveCompanionConfig.mayPersistResumption(zdrMode);
        String handle = enableResumption ? resumptionHandle.get() : "";
        String json =
                LiveCompanionConfig.setupJson(
                        surface, model, thinkingLevel, true, enableResumption, handle);
        captureSend(transport.sendText(json));
    }

    public boolean offerScreenshot(byte[] jpeg) {
        if (jpeg == null || LiveCompanionConfig.frameExceedsCap(jpeg.length)) {
            return false;
        }
        captureSend(transport.sendText(LiveCompanionConfig.realtimeVideoJson(jpeg)));
        return true;
    }

    public void enqueuePlayback(byte[] pcm) {
        byte[] cleaned = LiveCompanionConfig.stripLeadingZeroPcm(pcm);
        if (cleaned.length == 0) {
            return;
        }
        synchronized (playbackRing) {
            playbackRing.addLast(cleaned);
            modelSpeaking.set(true);
            trimRing();
        }
    }

    public void handleText(String json) {
        if (completed.get() || json == null) {
            return;
        }
        if (LiveCompanionConfig.isInterruptedEvent(json)) {
            synchronized (playbackRing) {
                playbackRing.clear();
            }
            modelSpeaking.set(false);
            return;
        }
        if (LiveCompanionConfig.isToolCallCancellation(json)) {
            captureSend(transport.sendText(LiveCompanionConfig.toolCancellationJson(extractId(json))));
            return;
        }
        if (LiveCompanionConfig.isRequiresReconnection(json)) {
            reconnect();
            return;
        }
        String handle = extractResumptionHandle(json);
        if (!handle.isEmpty()) {
            rememberResumption(handle);
        }
        if (json.contains("error") || json.contains("Error")) {
            lastScrubbedError.set(LiveCompanionConfig.scrubError(json, ephemeralToken));
        }
    }

    public void rememberResumption(String handle) {
        if (!LiveCompanionConfig.mayPersistResumption(zdrMode)) {
            resumptionHandle.set("");
            return;
        }
        resumptionHandle.set(handle == null ? "" : handle);
    }

    public void pumpKeepalive(long nowMs) {
        if (completed.get() || !connected || !modelSpeaking.get()) {
            return;
        }
        if (lastKeepaliveMs != 0L && nowMs - lastKeepaliveMs < LiveCompanionConfig.KEEPALIVE_INTERVAL_MS) {
            return;
        }
        lastKeepaliveMs = nowMs;
        captureSend(
                transport.sendText(
                        LiveCompanionConfig.realtimeAudioJson(LiveCompanionConfig.keepaliveZeroPcm())));
    }

    public void onClientDisconnect() {
        complete();
    }

    public void complete() {
        if (!completed.compareAndSet(false, true)) {
            modifiers.clearAll();
            return;
        }
        synchronized (playbackRing) {
            playbackRing.clear();
        }
        mediaActive.set(false);
        modelSpeaking.set(false);
        modifiers.clearAll();
        if (zdrMode) {
            resumptionHandle.set("");
        }
        try {
            transport.close();
        } catch (RuntimeException ignored) {
            // fail closed
        }
        connected = false;
        ephemeralToken = "";
    }

    public boolean completed() {
        return completed.get();
    }

    public boolean mediaActive() {
        return mediaActive.get();
    }

    public int playbackDepth() {
        synchronized (playbackRing) {
            return playbackRing.size();
        }
    }

    public String resumptionHandle() {
        return resumptionHandle.get();
    }

    public String lastSendError() {
        return lastSendError.get();
    }

    public String lastScrubbedError() {
        return lastScrubbedError.get();
    }

    public ModifierStateMachine modifiers() {
        return modifiers;
    }

    public boolean zdrMode() {
        return zdrMode;
    }

    @Override
    public void close() {
        complete();
    }

    private void reconnect() {
        if (completed.get() || !reconnecting.compareAndSet(false, true)) {
            return;
        }
        try {
            if (zdrMode) {
                resumptionHandle.set("");
            }
            connected = false;
            try {
                transport.close();
            } catch (RuntimeException ignored) {
                // fail closed into a fresh socket
            }
            if (completed.get()) {
                return;
            }
            openSocket();
            sendSetup();
            connected = true;
        } finally {
            reconnecting.set(false);
        }
    }

    private void openSocket() {
        final int gen = socketGen.incrementAndGet();
        transport.connect(
                wsUrl,
                ephemeralToken,
                new Listener() {
                    @Override
                    public void onText(String json) {
                        if (gen == socketGen.get()) {
                            handleText(json);
                        }
                    }

                    @Override
                    public void onBinary(byte[] pcm) {
                        if (gen == socketGen.get()) {
                            enqueuePlayback(pcm);
                        }
                    }

                    @Override
                    public void onClose() {
                        if (gen != socketGen.get() || reconnecting.get() || completed.get()) {
                            return;
                        }
                        complete();
                    }
                });
    }

    private void trimRing() {
        int bytes = 0;
        for (byte[] frame : playbackRing) {
            bytes += frame.length;
        }
        while (bytes > LiveCompanionConfig.KEEPALIVE_PCM_BYTES && !playbackRing.isEmpty()) {
            byte[] dropped = playbackRing.removeFirst();
            bytes -= dropped.length;
        }
    }

    private void captureSend(CompletableFuture<Void> future) {
        if (future == null) {
            lastSendError.set("send-null");
            return;
        }
        future.whenComplete(
                (ok, err) -> {
                    if (err != null) {
                        lastSendError.set(LiveCompanionConfig.scrubError(String.valueOf(err.getMessage()), ephemeralToken));
                    }
                });
        if (future.isCompletedExceptionally()) {
            try {
                future.join();
            } catch (RuntimeException ex) {
                lastSendError.set(LiveCompanionConfig.scrubError(ex.getMessage(), ephemeralToken));
            }
        }
    }

    private static String extractId(String json) {
        int idx = json.indexOf("\"id\"");
        if (idx < 0) {
            return "";
        }
        int colon = json.indexOf(':', idx);
        int firstQuote = json.indexOf('"', colon + 1);
        int secondQuote = firstQuote < 0 ? -1 : json.indexOf('"', firstQuote + 1);
        if (firstQuote < 0 || secondQuote < 0) {
            return "";
        }
        return json.substring(firstQuote + 1, secondQuote);
    }

    private static String extractResumptionHandle(String json) {
        String fromNew = quotedField(json, "newHandle");
        if (!fromNew.isEmpty()) {
            return fromNew;
        }
        int idx = json.indexOf("sessionResumption");
        if (idx < 0) {
            idx = json.indexOf("SessionResumption");
        }
        if (idx < 0) {
            return "";
        }
        return quotedField(json.substring(idx), "handle");
    }

    private static String quotedField(String json, String field) {
        if (json == null || field == null) {
            return "";
        }
        int idx = json.indexOf("\"" + field + "\"");
        if (idx < 0) {
            return "";
        }
        int colon = json.indexOf(':', idx);
        int firstQuote = colon < 0 ? -1 : json.indexOf('"', colon + 1);
        int secondQuote = firstQuote < 0 ? -1 : json.indexOf('"', firstQuote + 1);
        if (firstQuote < 0 || secondQuote < 0) {
            return "";
        }
        return json.substring(firstQuote + 1, secondQuote);
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }

    static final class JdkWebSocketTransport implements Transport {
        private final HttpClient client =
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        private volatile WebSocket socket;

        @Override
        public void connect(String url, String bearerToken, Listener listener) {
            socket =
                    client.newWebSocketBuilder()
                            .header("Authorization", "Bearer " + bearerToken)
                            .buildAsync(
                                    URI.create(url),
                                    new WebSocket.Listener() {
                                        @Override
                                        public CompletionStage<?> onText(
                                                WebSocket webSocket, CharSequence data, boolean last) {
                                            listener.onText(data == null ? "" : data.toString());
                                            webSocket.request(1);
                                            return null;
                                        }

                                        @Override
                                        public CompletionStage<?> onBinary(
                                                WebSocket webSocket, ByteBuffer data, boolean last) {
                                            byte[] pcm = new byte[data.remaining()];
                                            data.get(pcm);
                                            listener.onBinary(pcm);
                                            webSocket.request(1);
                                            return null;
                                        }

                                        @Override
                                        public CompletionStage<?> onClose(
                                                WebSocket webSocket, int statusCode, String reason) {
                                            listener.onClose();
                                            return null;
                                        }
                                    })
                            .join();
        }

        @Override
        public CompletableFuture<Void> sendText(String json) {
            WebSocket ws = socket;
            if (ws == null) {
                return CompletableFuture.failedFuture(new IllegalStateException("socket closed"));
            }
            return ws.sendText(json, true).thenApply(ignored -> null);
        }

        @Override
        public CompletableFuture<Void> sendBinary(byte[] pcm) {
            WebSocket ws = socket;
            if (ws == null) {
                return CompletableFuture.failedFuture(new IllegalStateException("socket closed"));
            }
            return ws.sendBinary(ByteBuffer.wrap(pcm == null ? new byte[0] : pcm), true)
                    .thenApply(ignored -> null);
        }

        @Override
        public void close() {
            WebSocket ws = socket;
            socket = null;
            if (ws != null) {
                ws.sendClose(WebSocket.NORMAL_CLOSURE, "complete");
            }
        }
    }
}
