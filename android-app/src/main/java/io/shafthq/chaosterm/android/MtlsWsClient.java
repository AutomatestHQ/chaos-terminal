package io.shafthq.chaosterm.android;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.EncryptedRendezvousBeacon;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Pure-Java RFC 6455 WebSocket client over SPKI-pinned TLS 1.3 mTLS ({@link PinnedMtlsFactory})
 * and zero-trust E2EE relay tunnels ({@link PinnedEcdhE2eeChannel}).
 *
 * <p>Implements dual LAN vs discovered {@code wss://} endpoint failover, cellular fast-path
 * LAN-probe bypass, {@link WsEnvelopeCodec} framing with {@code resumeWatermarks} +
 * {@code lastAlertSeq} delta catch-up, {@code SESSION_RENAME}, {@code SERVER_HEALTH_REQUEST},
 * generation-locked session reconciliation, chained close-frame socket teardown, and an 8 KiB
 * zero-allocation masked write buffer.
 */
public final class MtlsWsClient implements AutoCloseable {

    static {
        try {
            java.security.Security.setProperty("networkaddress.cache.negative.ttl", "0");
        } catch (Throwable ignored) {
            // Prevent caching transient NXDOMAIN on newly minted Quick Tunnel subdomains.
        }
    }

    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final String WS_PATH = MtlsWsClientCodec.WS_PATH;
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    static final int WSS_PRE_AUTH_HANDSHAKE_TIMEOUT_MS = 6_000;
    static final int WSS_CACHED_TUNNEL_PROBE_TIMEOUT_MS = 4_500;
    private static final long BEACON_POLL_MIN_INTERVAL_NANOS =
            TimeUnit.MILLISECONDS.toNanos(2_500L);
    public static final int FOREGROUND_PING_INTERVAL_SECONDS = 25;
    public static final int FOREGROUND_READ_TIMEOUT_MS = 45_000;
    public static final int QUIET_WATCH_PING_INTERVAL_SECONDS = 45;
    public static final int QUIET_WATCH_READ_TIMEOUT_MS = 95_000;
    private static final int SOCKET_READ_TIMEOUT_MS = FOREGROUND_READ_TIMEOUT_MS;
    private static final int MAX_FRAME_PAYLOAD_BYTES = MtlsWsClientCodec.MAX_FRAME_PAYLOAD_BYTES;
    public static final int MAX_SESSION_INPUT_CHUNK_UTF8_BYTES = 4_096;
    public static final long RECONNECT_INPUT_QUEUE_TTL_NANOS = TimeUnit.SECONDS.toNanos(5);
    public static final int MAX_RECONNECT_QUEUED_INPUT_BYTES = 64 * 1024;
    private static final long SESSION_INPUT_CHUNK_PACE_NANOS = 2_000_000L;
    private static final long FRAME_COALESCE_MS = 16L;
    private static final int MASK_SCRATCH_BUFFER_BYTES = 8_192;

    private static final int OPCODE_CONTINUATION = MtlsWsClientCodec.OPCODE_CONTINUATION;
    private static final int OPCODE_TEXT = MtlsWsClientCodec.OPCODE_TEXT;
    private static final int OPCODE_BINARY = MtlsWsClientCodec.OPCODE_BINARY;
    private static final int OPCODE_CLOSE = MtlsWsClientCodec.OPCODE_CLOSE;
    private static final int OPCODE_PING = MtlsWsClientCodec.OPCODE_PING;
    private static final int OPCODE_PONG = MtlsWsClientCodec.OPCODE_PONG;

    public interface Listener {
        void onHandshaking(String host, int port);

        void onConnected(String host, int port, List<TerminalSessionModel> sessions);

        void onSessionsUpdated(List<TerminalSessionModel> sessions, String newlyStartedSessionId);

        void onTerminalFrameBatch();

        void onOfflineReconnecting(int attempt, long nextDelayMs, String reason);

        void onProtocolError(String diagnosticMessage);

        void onSecurityAlert(String fatalSecurityMessage);

        default void onSessionAlert(SessionAlertEvent alert) {}

        default void onUserSentInput(String sessionId) {}

        default void onServerClockSample(long serverTimestampMs, long clientWallNowMs) {}

        default void onServerHealth(
                long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {}

        default void onServerCustomTitleSynced(
                String sessionId, String customTitle, boolean customTitleLocked) {}

        default void onSessionExited(String sessionId, String title, int exitCode) {}

        default void onHostSudoMetadataUpdated() {}

        default void onAguiInterrupt(String interruptJson) {}

        default void onInterruptResolved(String interruptId, String decision) {}

        default void onStreamingLease(long remainingTtlMs, String denialLayer) {}

        default void onCompanionHud(CompanionHudAlerts.Snapshot snapshot) {}

        default void onMobileOverlay(MobileOverlayInspectors.Snapshot snapshot) {}

        default void onOverlayOpResult(String resultJson) {}

        default void onEmergencyStopAck(String ackJson) {}

        default void onFilePasteResult(String sessionId, String controlJson) {}

        default void onFleetHostsSnapshot(List<FleetHostPeerContract.PeerHost> peers) {}

        default void onFleetWakeOnReconnect(FleetHostPeerContract.WakeOnReconnectNotice notice) {}
    }

    public record SessionAlertEvent(
            String sessionId,
            String title,
            String alertKind,
            String message,
            long timestampMs,
            long alertSeq,
            String activityState,
            String activeCommand,
            int exitCode,
            TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt) {
        public SessionAlertEvent(
                String sessionId,
                String title,
                String alertKind,
                String message,
                long timestampMs,
                long alertSeq,
                String activityState,
                String activeCommand,
                int exitCode) {
            this(
                    sessionId,
                    title,
                    alertKind,
                    message,
                    timestampMs,
                    alertSeq,
                    activityState,
                    activeCommand,
                    exitCode,
                    null);
        }
    }

    private final AndroidLockConfig config;
    private final PhoneDeviceGuard deviceGuard;
    private final OidcPkceAuthManager authManager;
    private final Listener listener;
    private volatile Context applicationContext;
    private volatile ServerProfileStore.HostProfile activeHostProfile;
    private final Handler mainHandler;
    private final Consumer<String> outboundFrameObserver;
    private final SecureRandom secureRandom = new SecureRandom();

    private final Map<String, TerminalSessionModel> sessionsById =
            Collections.synchronizedMap(new LinkedHashMap<>());
    private final Map<String, LocalDeviceShellSession> localSessionsById =
            Collections.synchronizedMap(new LinkedHashMap<>());
    private final Set<String> userStoppedLocalSessionIds =
            Collections.synchronizedSet(new HashSet<>());
    private final Set<String> pendingOfflineCatchupIds =
            Collections.synchronizedSet(new HashSet<>());

    private final AtomicBoolean desiredConnected = new AtomicBoolean(false);
    private final AtomicBoolean authenticated = new AtomicBoolean(false);
    private final AtomicBoolean uiFrameScheduled = new AtomicBoolean(false);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService writeExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService socketCloseExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-socket-close");
                        t.setDaemon(true);
                        return t;
                    });
    private final ExecutorService reflowExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-cold-reflow");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicReference<Runnable> latestColdReflowTask = new AtomicReference<>();
    private ExecutorService ioReaderExecutor;
    private ScheduledFuture<?> reconnectFuture;
    private ScheduledFuture<?> keepaliveFuture;

    private static final class ActiveTransport {
        final long generation;
        final Socket socket;
        final OutputStream out;
        final PinnedEcdhE2eeChannel e2ee;
        final boolean e2eeRelay;
        final String connectedEndpointLabel;

        ActiveTransport(
                long generation,
                Socket socket,
                OutputStream out,
                PinnedEcdhE2eeChannel e2ee,
                boolean e2eeRelay,
                String connectedEndpointLabel) {
            this.generation = generation;
            this.socket = socket;
            this.out = out;
            this.e2ee = e2ee;
            this.e2eeRelay = e2eeRelay;
            this.connectedEndpointLabel =
                    connectedEndpointLabel == null ? "" : connectedEndpointLabel;
        }
    }

    public enum TransportFailoverPath {
        LAN_DIRECT("lan"),
        INTERNET_TUNNEL("tunnel"),
        BEACON_FAILOVER("failover"),
        OFFLINE_BACKOFF("offline");

        private final String token;

        TransportFailoverPath(String token) {
            this.token = token;
        }

        public String token() {
            return token;
        }
    }

    record TransportStatusSnapshot(
            TransportFailoverPath failoverPath,
            String beaconPrefix,
            String lastRedactedErrorSimpleName) {}

    private final Object transportStatusLock = new Object();
    private volatile TransportStatusSnapshot transportStatusSnapshot =
            new TransportStatusSnapshot(TransportFailoverPath.OFFLINE_BACKOFF, "", "");
    private volatile String lastDiscoveredBeaconPrefix = "";

    private final Object socketWriteLock = new Object();
    private final byte[] maskScratchBuffer = new byte[MASK_SCRATCH_BUFFER_BYTES];
    private final byte[] maskKeyScratch = new byte[4];
    private final AtomicLong connectionGeneration = new AtomicLong(0L);
    private volatile ActiveTransport activeTransport;
    private volatile Socket activeSocket;
    private volatile long lastInboundFrameNanos = System.nanoTime();
    private volatile int reconnectAttempt = 0;
    private final TransportRetryPolicy transportRetry = new TransportRetryPolicy();
    private volatile long healthySinceWallMs = -1L;
    private final Object beaconPollLock = new Object();
    private volatile long lastBeaconPollAtNanos = 0L;
    private volatile String lastDiscoveredBeaconWss = null;
    private volatile int viewportCols = 80;
    private volatile int viewportRows = 24;
    private volatile long lastOutboundPingElapsedMs = -1L;
    private volatile long lastPingRttMs = -1L;
    private volatile int configuredForegroundPingSec = FOREGROUND_PING_INTERVAL_SECONDS;
    private volatile BooleanSupplier cellularOnlyNetworkProbe = () -> false;
    private volatile LongSupplier lastAlertSeqSupplier = () -> 0L;

    private static final Predicate<TerminalSessionModel> DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE =
            s -> !s.isDesktopSharedSession() || s.isMobilePtySynced();

    private boolean handshakeInFlight = false;
    private final AtomicBoolean transportNetworkAvailable = new AtomicBoolean(true);
    private volatile boolean quietWatchMode = false;
    private volatile boolean localDesiredAllowSudo = false;
    private volatile Boolean hostSudoSupported = null;
    private volatile Boolean hostAllowSudo = null;
    private volatile String hostOsFamily = null;
    private volatile Boolean hostDaemonRestartNeededForSudo = null;
    private volatile boolean alertsMuted = false;
    private volatile List<String> watchedSessionIds = Collections.emptyList();
    public record QueuedSessionInput(String sessionId, byte[] utf8Bytes, long enqueuedAtNanos) {}

    public static final class ReconnectInputBuffer {
        private final int maxTotalBytes;
        private final long ttlNanos;
        private final List<QueuedSessionInput> queue = new ArrayList<>();
        private int totalBytes = 0;

        public ReconnectInputBuffer(int maxTotalBytes, long ttlNanos) {
            this.maxTotalBytes = Math.max(256, maxTotalBytes);
            this.ttlNanos = Math.max(1L, ttlNanos);
        }

        public synchronized boolean enqueue(String sessionId, byte[] utf8, long nowNanos) {
            if (sessionId == null
                    || sessionId.isEmpty()
                    || LocalDeviceShellSession.isLocalSessionId(sessionId)
                    || utf8 == null
                    || utf8.length == 0) {
                return false;
            }
            evictExpiredLocked(nowNanos);
            byte[] payload =
                    utf8.length > maxTotalBytes
                            ? Arrays.copyOfRange(utf8, utf8.length - maxTotalBytes, utf8.length)
                            : utf8.clone();
            while (!queue.isEmpty() && (totalBytes + payload.length > maxTotalBytes || queue.size() >= 128)) {
                QueuedSessionInput dropped = queue.remove(0);
                totalBytes = Math.max(0, totalBytes - dropped.utf8Bytes().length);
            }
            queue.add(new QueuedSessionInput(sessionId, payload, nowNanos));
            totalBytes += payload.length;
            return true;
        }

        public synchronized List<QueuedSessionInput> drainValid(
                long nowNanos, Set<String> liveSessionIds, String fallbackSingleLiveSessionId) {
            evictExpiredLocked(nowNanos);
            if (queue.isEmpty()) {
                return Collections.emptyList();
            }
            List<QueuedSessionInput> out = new ArrayList<>(queue.size());
            for (QueuedSessionInput item : queue) {
                String sid = item.sessionId();
                if (LocalDeviceShellSession.isLocalSessionId(sid)) {
                    continue;
                }
                if (liveSessionIds == null || liveSessionIds.isEmpty() || liveSessionIds.contains(sid)) {
                    out.add(item);
                } else if (fallbackSingleLiveSessionId != null
                        && !fallbackSingleLiveSessionId.isEmpty()
                        && !LocalDeviceShellSession.isLocalSessionId(fallbackSingleLiveSessionId)) {
                    out.add(new QueuedSessionInput(fallbackSingleLiveSessionId, item.utf8Bytes(), item.enqueuedAtNanos()));
                }
            }
            queue.clear();
            totalBytes = 0;
            return out;
        }

        public synchronized int size() {
            return queue.size();
        }

        public synchronized void clear() {
            queue.clear();
            totalBytes = 0;
        }

        private void evictExpiredLocked(long nowNanos) {
            while (!queue.isEmpty()) {
                QueuedSessionInput head = queue.get(0);
                if ((nowNanos - head.enqueuedAtNanos()) > ttlNanos) {
                    queue.remove(0);
                    totalBytes = Math.max(0, totalBytes - head.utf8Bytes().length);
                } else {
                    break;
                }
            }
        }
    }

    private final ReconnectInputBuffer reconnectInputBuffer =
            new ReconnectInputBuffer(MAX_RECONNECT_QUEUED_INPUT_BYTES, RECONNECT_INPUT_QUEUE_TTL_NANOS);
    private final AtomicLong requestSeq = new AtomicLong(0L);
    private volatile Predicate<TerminalSessionModel> allowAutoViewportResize =
            DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;

    private final Runnable coalescedUiDispatch =
            new Runnable() {
                @Override
                public void run() {
                    uiFrameScheduled.set(false);
                    listener.onTerminalFrameBatch();
                }
            };

    public MtlsWsClient(
            AndroidLockConfig config,
            PhoneDeviceGuard deviceGuard,
            OidcPkceAuthManager authManager,
            Listener listener) {
        this.config = config;
        this.deviceGuard = deviceGuard;
        this.authManager = authManager;
        this.listener = listener;
        this.mainHandler = new Handler(Looper.getMainLooper());
        this.outboundFrameObserver = null;
    }

    MtlsWsClient(Listener listener, Consumer<String> outboundFrameObserver) {
        this.config = null;
        this.deviceGuard = null;
        this.authManager = null;
        this.listener = listener;
        this.mainHandler = null;
        this.outboundFrameObserver = outboundFrameObserver;
    }

    void setAuthenticatedForTest(boolean authed) {
        this.desiredConnected.set(authed);
        if (authed && connectionGeneration.get() == 0L) {
            connectionGeneration.set(1L);
        }
        this.authenticated.set(authed);
    }

    void registerSessionForTest(TerminalSessionModel model, LocalDeviceShellSession localShell) {
        if (model == null || model.sessionId() == null) {
            return;
        }
        synchronized (sessionsById) {
            sessionsById.put(model.sessionId(), model);
            if (localShell != null) {
                localSessionsById.put(model.sessionId(), localShell);
            }
        }
    }

    boolean enqueueReconnectInputForTest(String sessionId, byte[] utf8, long nowNanos) {
        return reconnectInputBuffer.enqueue(sessionId, utf8, nowNanos);
    }

    void flushQueuedReconnectInputsForTest() {
        flushQueuedReconnectInputsWithSink(
                connectionGeneration.get(),
                (sid, chunk) -> {
                    if (this.outboundFrameObserver != null) {
                        this.outboundFrameObserver.accept(buildSessionInputJson(sid, chunk));
                    }
                });
    }

    void handleTextMessageForTest(String jsonText) {
        handleApplicationJson(connectionGeneration.get(), jsonText);
    }

    public void setApplicationContext(Context context) {
        if (context == null) {
            this.applicationContext = null;
            return;
        }
        Context app = context.getApplicationContext();
        this.applicationContext = (app != null) ? app : context;
    }

    public void setActiveHostProfile(ServerProfileStore.HostProfile profile) {
        this.activeHostProfile = profile;
    }

    public ServerProfileStore.HostProfile activeHostProfile() {
        return activeHostProfile;
    }

    static boolean isSameActiveEndpointTuple(
            ServerProfileStore.HostProfile a, ServerProfileStore.HostProfile b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        return java.util.Objects.equals(a.profileId(), b.profileId())
                && java.util.Objects.equals(a.lanHost(), b.lanHost())
                && a.lanPort() == b.lanPort()
                && java.util.Objects.equals(a.internetEndpoint(), b.internetEndpoint())
                && java.util.Objects.equals(a.serverSpkiSha256Hex(), b.serverSpkiSha256Hex())
                && java.util.Objects.equals(a.nextServerSpkiSha256Hex(), b.nextServerSpkiSha256Hex());
    }

    public void setTransportNetworkAvailable(boolean available) {
        boolean prev = transportNetworkAvailable.getAndSet(available);
        if (!available && prev) {
            cancelScheduledReconnect();
        }
    }

    public boolean isTransportNetworkAvailable() {
        return transportNetworkAvailable.get();
    }

    public void switchTargetHostProfile(ServerProfileStore.HostProfile profile) {
        if (profile != null && profile.ephemeralFleetPeer()) {
            // Ephemeral Android peer sessions route over the active workstation mTLS tunnel;
            // keep activeHostProfile pinned to the paired workstation and its SPKI hash.
            return;
        }
        if (profile != null
                && ServerProfileStore.OS_ANDROID.equals(profile.osFamily())
                && profile.lanHost().isEmpty()
                && profile.internetEndpoint().isEmpty()) {
            return;
        }
        ServerProfileStore.HostProfile previous = this.activeHostProfile;
        boolean sameTuple = isSameActiveEndpointTuple(previous, profile);
        this.activeHostProfile = profile;
        if (profile != null) {
            if (!profile.lanHost().isEmpty()) {
                deviceGuard.saveLanEndpoint(profile.lanHost(), profile.lanPort());
            }
            deviceGuard.saveInternetWssEndpoint(profile.internetEndpoint());
        }
        if (sameTuple && (authenticated.get() || isHandshakeInFlight())) {
            return;
        }
        if (desiredConnected.get()) {
            reconnectNow();
        }
    }

    private String effectiveServerSpkiSha256Hex() {
        ServerProfileStore.HostProfile prof = this.activeHostProfile;
        if (prof != null && !prof.serverSpkiSha256Hex().isEmpty()) {
            return prof.serverSpkiSha256Hex();
        }
        return config.pinnedServerSpkiSha256Hex();
    }

    public void setCellularOnlyNetworkProbe(BooleanSupplier probe) {
        this.cellularOnlyNetworkProbe = (probe != null) ? probe : () -> false;
    }

    public void setLastAlertSeqSupplier(LongSupplier supplier) {
        this.lastAlertSeqSupplier = (supplier != null) ? supplier : () -> 0L;
    }

    public void setForegroundPingIntervalSeconds(int seconds) {
        int clamped = Math.max(15, Math.min(60, seconds));
        boolean changed = (this.configuredForegroundPingSec != clamped);
        this.configuredForegroundPingSec = clamped;
        if (changed && authenticated.get() && !quietWatchMode) {
            synchronized (this) {
                if (authenticated.get() && !quietWatchMode) {
                    startKeepalivePing(connectionGeneration.get(), clamped);
                }
            }
        }
    }

    public int foregroundPingIntervalSeconds() {
        return configuredForegroundPingSec;
    }

    public Boolean hostSudoSupported() {
        return hostSudoSupported;
    }

    public Boolean hostAllowSudo() {
        return hostAllowSudo;
    }

    public String hostOsFamily() {
        return hostOsFamily;
    }

    public Boolean hostDaemonRestartNeededForSudo() {
        return hostDaemonRestartNeededForSudo;
    }

    public boolean localDesiredAllowSudo() {
        return localDesiredAllowSudo;
    }

    public void setLocalDesiredAllowSudo(boolean allowSudo) {
        synchronized (this) {
            this.localDesiredAllowSudo = allowSudo;
        }
    }

    public void sendEmergencyStop(String stopJson) {
        enqueueEnvelopeIfConnected(
                WsEnvelope.builder(WsEnvelope.TYPE_CC_EMERGENCY_STOP).data(stopJson).build());
    }

    public boolean sendOverlayOp(String requestJson) {
        if (!authenticated.get() || this.activeTransport == null) {
            return false;
        }
        enqueueEnvelopeIfConnected(WsEnvelope.overlayOp(null, requestJson));
        return true;
    }

    public boolean sendFilePasteFrame(
            String requestId, String sessionId, String controlJson, String chunkBase64) {
        if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
            return false;
        }
        if (this.outboundFrameObserver != null) {
            if (!authenticated.get()) {
                return false;
            }
            this.outboundFrameObserver.accept(
                    WsEnvelopeCodec.encode(
                            WsEnvelope.filePaste(requestId, sessionId, controlJson, chunkBase64)));
            return true;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return false;
        }
        return dispatchPlainJsonToTransport(
                tp,
                WsEnvelopeCodec.encode(
                        WsEnvelope.filePaste(requestId, sessionId, controlJson, chunkBase64)));
    }

    public boolean sendFilePasteFrameSync(
            String requestId, String sessionId, String controlJson, String chunkBase64) {
        if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
            return false;
        }
        if (this.outboundFrameObserver != null) {
            if (!authenticated.get()) {
                return false;
            }
            this.outboundFrameObserver.accept(
                    WsEnvelopeCodec.encode(
                            WsEnvelope.filePaste(requestId, sessionId, controlJson, chunkBase64)));
            return true;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return false;
        }
        final String plainJson =
                WsEnvelopeCodec.encode(
                        WsEnvelope.filePaste(requestId, sessionId, controlJson, chunkBase64));
        final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        final java.util.concurrent.atomic.AtomicBoolean ok =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        boolean submitted =
                safeExecute(
                        writeExecutor,
                        () -> {
                            try {
                                if (tp.generation != connectionGeneration.get()) {
                                    return;
                                }
                                writePlainJsonSync(tp, plainJson);
                                ok.set(true);
                            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                                if (tp.generation == connectionGeneration.get()) {
                                    closeActiveSocketQuietly();
                                }
                            } finally {
                                done.countDown();
                            }
                        });
        if (!submitted) {
            return false;
        }
        try {
            if (!done.await(30L, java.util.concurrent.TimeUnit.SECONDS)) {
                return false;
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        }
        return ok.get();
    }

    public void sendVoicePttFrame(String voiceJson) {
        if (voiceJson == null || voiceJson.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> parsed = StrictJson.parseObject(voiceJson);
            String sid = StrictJson.optString(parsed, "sessionId");
            if (LocalDeviceShellSession.isLocalSessionId(sid)) {
                return;
            }
        } catch (RuntimeException ignored) {
            return;
        }
        enqueueEnvelopeIfConnected(WsEnvelope.builder(WsEnvelope.TYPE_VOICE_PTT).data(voiceJson).build());
    }

    public void sendAguiResume(String resumeJson) {
        enqueueEnvelopeIfConnected(WsEnvelope.builder(WsEnvelope.TYPE_AGUI_RESUME).data(resumeJson).build());
    }

    public void sendReviewConfirm(String reviewJson) {
        enqueueEnvelopeIfConnected(
                WsEnvelope.builder(WsEnvelope.TYPE_REVIEW_CONFIRM).data(reviewJson).build());
    }

    private void sendAguiApprovalKey(ActiveTransport transport) throws IOException {
        try {
            String spki = Base64.encodeToString(PhysicalApprovalCrypto.publicSpki(), Base64.NO_WRAP);
            String keyJson = WsEnvelopeCodec.encode(
                    WsEnvelope.builder(WsEnvelope.TYPE_AGUI_APPROVAL_KEY).data(spki).build());
            if (!dispatchPlainJsonToTransport(transport, keyJson)) {
                throw new IOException("Write executor rejected AG-UI approval key");
            }
        } catch (IOException ex) {
            throw ex;
        } catch (Exception ignored) {
            // Resume stays fail-closed until the daemon has a pinned approval key.
        }
    }

    public void sendSudoPolicyUpdate(boolean allowSudo) {
        synchronized (this) {
            this.localDesiredAllowSudo = allowSudo;
            if (!authenticated.get() || Boolean.FALSE.equals(this.hostSudoSupported)) {
                return;
            }
            enqueueEnvelopeIfConnected(
                    WsEnvelope.updateHostSettings(
                            "sudo-" + requestSeq.incrementAndGet(), allowSudo));
        }
    }

    void updateHostSudoMetadataFromFrame(
            Boolean supported,
            Boolean allow,
            String osFamily,
            Boolean restartNeeded,
            boolean notifyUi) {
        boolean changed = false;
        synchronized (this) {
            if (supported != null && !supported.equals(this.hostSudoSupported)) {
                this.hostSudoSupported = supported;
                changed = true;
            }
            if (allow != null && !allow.equals(this.hostAllowSudo)) {
                this.hostAllowSudo = allow;
                changed = true;
            }
            if (osFamily != null && !osFamily.trim().isEmpty()) {
                String cleanOs = osFamily.trim();
                if (!cleanOs.equals(this.hostOsFamily)) {
                    this.hostOsFamily = cleanOs;
                    changed = true;
                }
            }
            if (restartNeeded != null
                    && !restartNeeded.equals(this.hostDaemonRestartNeededForSudo)) {
                this.hostDaemonRestartNeededForSudo = restartNeeded;
                changed = true;
            }
        }
        if (changed && notifyUi) {
            mainHandler.post(listener::onHostSudoMetadataUpdated);
        }
    }

    static String normalizeBeaconPrefix(String rawPrefix) {
        if (EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1.equals(rawPrefix)) {
            return EncryptedRendezvousBeacon.BEACON_PREFIX_CTB1;
        }
        if (EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1.equals(rawPrefix)) {
            return EncryptedRendezvousBeacon.BEACON_PREFIX_RTB1;
        }
        return "";
    }

    void recordTransportOutcome(
            TransportFailoverPath path, String beaconPrefix, Throwable err) {
        TransportFailoverPath nextPath =
                (path != null) ? path : TransportFailoverPath.OFFLINE_BACKOFF;
        synchronized (transportStatusLock) {
            TransportStatusSnapshot prev = this.transportStatusSnapshot;
            String nextPrefix =
                    (nextPath == TransportFailoverPath.BEACON_FAILOVER)
                            ? normalizeBeaconPrefix(beaconPrefix)
                            : "";
            String nextErr;
            if (err == null) {
                nextErr =
                        (nextPath != TransportFailoverPath.OFFLINE_BACKOFF)
                                ? ""
                                : prev.lastRedactedErrorSimpleName();
            } else {
                String simple = err.getClass().getSimpleName();
                nextErr =
                        (simple == null || simple.trim().isEmpty())
                                ? "IOException"
                                : simple.trim();
            }
            this.transportStatusSnapshot =
                    new TransportStatusSnapshot(nextPath, nextPrefix, nextErr);
        }
    }

    TransportStatusSnapshot transportStatusSnapshot() {
        return transportStatusSnapshot;
    }

    public TransportFailoverPath activeFailoverPath() {
        return transportStatusSnapshot.failoverPath();
    }

    public String activeBeaconPrefix() {
        return transportStatusSnapshot.beaconPrefix();
    }

    public String lastRedactedErrorSimpleName() {
        return transportStatusSnapshot.lastRedactedErrorSimpleName();
    }

    public String activeRedactedTransportChip() {
        TransportStatusSnapshot snap = this.transportStatusSnapshot;
        TransportFailoverPath path = snap.failoverPath();
        if (authenticated.get()
                && (this.activeTransport != null || this.outboundFrameObserver != null)) {
            if (path == TransportFailoverPath.LAN_DIRECT) {
                return "LAN";
            }
            if (path == TransportFailoverPath.INTERNET_TUNNEL) {
                return "Tunnel";
            }
            if (path == TransportFailoverPath.BEACON_FAILOVER) {
                String prefix = snap.beaconPrefix();
                return prefix.isEmpty() ? "Failover" : "Failover " + prefix;
            }
        }
        String baseMode = handshakeInFlight ? "Connecting" : "Offline";
        String errName = snap.lastRedactedErrorSimpleName();
        if (errName == null || errName.isEmpty()) {
            return baseMode;
        }
        return baseMode + " [" + errName + "]";
    }

    public String activeTransportSummary() {
        ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return handshakeInFlight ? "Handshaking TLS 1.3…" : "Offline";
        }
        String mode = tp.e2eeRelay ? "Internet E2EE Relay" : "Direct LAN mTLS 1.3";
        return tp.connectedEndpointLabel.isEmpty()
                ? mode
                : (mode + " (" + tp.connectedEndpointLabel + ")");
    }

    public synchronized void connect() {
        desiredConnected.set(true);
        cancelScheduledReconnect();
        ActiveTransport cur = this.activeTransport;
        if (this.handshakeInFlight) {
            return;
        }
        if (authenticated.get() && cur != null && cur.socket != null && !cur.socket.isClosed()) {
            long idleNanos = System.nanoTime() - lastInboundFrameNanos;
            long staleThresholdNanos = TimeUnit.MILLISECONDS.toNanos(effectiveReadTimeoutMs());
            if (idleNanos <= staleThresholdNanos) {
                return;
            }
        }
        startConnectionAttempt();
    }

    private volatile boolean manualReconnectRequested = false;

    public synchronized void reconnectNow() {
        desiredConnected.set(true);
        manualReconnectRequested = true;
        reconnectAttempt = 0;
        transportRetry.reset();
        healthySinceWallMs = -1L;
        cancelScheduledReconnect();
        startConnectionAttempt();
    }

    public synchronized void disconnect() {
        connectionGeneration.incrementAndGet();
        manualReconnectRequested = false;
        pendingOfflineCatchupIds.clear();
        reconnectInputBuffer.clear();
        handshakeInFlight = false;
        desiredConnected.set(false);
        authenticated.set(false);
        cancelScheduledReconnect();
        cancelKeepalive();
        markAllSessionsDisconnected();
        synchronized (transportStatusLock) {
            this.transportStatusSnapshot =
                    new TransportStatusSnapshot(TransportFailoverPath.OFFLINE_BACKOFF, "", "");
        }
        sendCloseFrameAndCloseSocketChained();
    }

    private void markAllSessionsDisconnected() {
        synchronized (sessionsById) {
            for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
                if (LocalDeviceShellSession.isLocalSessionId(entry.getKey())) {
                    continue;
                }
                TerminalSessionModel model = entry.getValue();
                if (model != null) {
                    model.onTransportDisconnected();
                }
            }
        }
    }

    synchronized boolean isHandshakeInFlight() {
        return handshakeInFlight;
    }

    long currentConnectionGeneration() {
        return connectionGeneration.get();
    }

    public synchronized void shutdown() {
        shuttingDown.set(true);
        disconnect();
        java.util.List<LocalDeviceShellSession> localsToClose = new java.util.ArrayList<>();
        synchronized (sessionsById) {
            localsToClose.addAll(localSessionsById.values());
            for (String localId : localSessionsById.keySet()) {
                sessionsById.remove(localId);
            }
            localSessionsById.clear();
            userStoppedLocalSessionIds.clear();
        }
        for (int i = 0; i < localsToClose.size(); i++) {
            LocalDeviceShellSession local = localsToClose.get(i);
            if (local != null) {
                local.close();
            }
        }
        latestColdReflowTask.set(null);
        if (mainHandler != null) {
            mainHandler.removeCallbacks(coalescedUiDispatch);
        }
        scheduler.shutdownNow();
        writeExecutor.shutdownNow();
        socketCloseExecutor.shutdownNow();
        reflowExecutor.shutdownNow();
        if (ioReaderExecutor != null) {
            ioReaderExecutor.shutdownNow();
        }
    }

    @Override
    public synchronized void close() {
        shutdown();
    }

    public boolean isAuthenticated() {
        return authenticated.get();
    }

    public long lastPingRttMs() {
        return lastPingRttMs;
    }

    public boolean isQuietWatchMode() {
        return quietWatchMode;
    }

    public boolean isAlertsMuted() {
        return alertsMuted;
    }

    public void setAlertsMuted(boolean muted) {
        synchronized (this) {
            this.alertsMuted = muted;
            if (muted) {
                this.watchedSessionIds = Collections.emptyList();
            }
        }
    }

    public List<String> watchedSessionIds() {
        return watchedSessionIds;
    }

    public int effectiveReadTimeoutMs() {
        if (quietWatchMode) {
            return QUIET_WATCH_READ_TIMEOUT_MS;
        }
        return Math.max(FOREGROUND_READ_TIMEOUT_MS, (configuredForegroundPingSec * 2 + 10) * 1000);
    }

    public long effectivePingIntervalSeconds() {
        return quietWatchMode ? QUIET_WATCH_PING_INTERVAL_SECONDS : configuredForegroundPingSec;
    }

    public void setQuietWatchMode(boolean quiet, List<String> requestedWatchedSessionIds) {
        final boolean effectiveQuiet;
        synchronized (this) {
            effectiveQuiet = quiet && !this.alertsMuted;
            List<String> cleanIds =
                    this.alertsMuted
                            ? Collections.emptyList()
                            : sanitizeWatchedSessionIds(effectiveQuiet, requestedWatchedSessionIds);
            boolean modeChanged = (this.quietWatchMode != effectiveQuiet);
            this.quietWatchMode = effectiveQuiet;
            this.watchedSessionIds = cleanIds;
            boolean isAuth = this.authenticated.get();
            final Socket sock = this.activeSocket;
            final int nextTimeoutMs = effectiveReadTimeoutMs();
            if (isAuth && sock != null && !sock.isClosed()) {
                safeExecute(
                        socketCloseExecutor,
                        () -> {
                            try {
                                if (!sock.isClosed()) {
                                    sock.setSoTimeout(nextTimeoutMs);
                                }
                            } catch (IOException | RuntimeException ignored) {
                            }
                        });
                if (modeChanged) {
                    long initialDelaySec = effectiveQuiet ? effectivePingIntervalSeconds() : 1L;
                    startKeepalivePing(this.connectionGeneration.get(), initialDelaySec);
                }
            }
            if (isAuth) {
                sendWatchModeSetAsync(effectiveQuiet, cleanIds);
            }
        }
        if (effectiveQuiet) {
            synchronized (sessionsById) {
                for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
                    if (LocalDeviceShellSession.isLocalSessionId(entry.getKey())) {
                        continue;
                    }
                    TerminalSessionModel model = entry.getValue();
                    if (model != null) {
                        model.onQuietWatchArmed();
                    }
                }
            }
        }
    }

    static List<String> sanitizeWatchedSessionIds(boolean quiet, List<String> rawIds) {
        if (rawIds == null || rawIds.isEmpty()) {
            return quiet ? Collections.singletonList("*") : Collections.emptyList();
        }
        List<String> out = new ArrayList<>(rawIds.size());
        for (String id : rawIds) {
            if (id != null) {
                String trimmed = id.trim();
                if (!trimmed.isEmpty()
                        && !LocalDeviceShellSession.isLocalSessionId(trimmed)
                        && !out.contains(trimmed)) {
                    out.add(trimmed);
                }
            }
        }
        if (out.isEmpty() && quiet) {
            return Collections.singletonList("*");
        }
        return Collections.unmodifiableList(out);
    }

    private WsEnvelope buildWatchModeSetEnvelope(boolean quiet, List<String> watchedIds) {
        List<String> remoteOnly = sanitizeWatchedSessionIds(quiet, watchedIds);
        return WsEnvelope.watchModeSet(
                "watch-" + requestSeq.incrementAndGet(),
                quiet,
                remoteOnly);
    }

    private void sendWatchModeSetAsync(boolean quiet, List<String> watchedIds) {
        if (!authenticated.get()) {
            return;
        }
        if (this.activeTransport == null && this.outboundFrameObserver == null) {
            return;
        }
        enqueueEnvelopeIfConnected(buildWatchModeSetEnvelope(quiet, watchedIds));
    }

    public void setAllowAutoViewportResize(Predicate<TerminalSessionModel> allowResizePredicate) {
        this.allowAutoViewportResize =
                (allowResizePredicate != null)
                        ? allowResizePredicate
                        : DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;
    }

    public void clearAllowAutoViewportResize(Predicate<TerminalSessionModel> expectedGuard) {
        if (expectedGuard == null || this.allowAutoViewportResize == expectedGuard) {
            this.allowAutoViewportResize = DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;
        }
    }

    Predicate<TerminalSessionModel> currentAllowAutoViewportResizePredicate() {
        return this.allowAutoViewportResize;
    }

    static final long OPTIMISTIC_STOP_SUPPRESS_NS = 5_000_000_000L;
    private final Map<String, Long> recentlyStoppedExpiryNanosById = new java.util.HashMap<>();

    static List<SessionSummary> filterOptimisticallyStoppedSummaries(
            List<SessionSummary> summaries,
            Map<String, Long> stoppedExpiryById,
            String listRequestId,
            boolean isInitialAuthOk,
            long nowNanos) {
        if (summaries == null) {
            return null;
        }
        if (stoppedExpiryById == null || stoppedExpiryById.isEmpty()) {
            return summaries;
        }
        if (isInitialAuthOk) {
            stoppedExpiryById.clear();
            return summaries;
        }
        boolean authoritativeResponse =
                listRequestId != null && !listRequestId.trim().isEmpty();
        if (authoritativeResponse) {
            Set<String> serverPresent = new HashSet<>(summaries.size() * 2 + 1);
            for (int i = 0; i < summaries.size(); i++) {
                SessionSummary s = summaries.get(i);
                if (s != null && s.sessionId() != null) {
                    serverPresent.add(s.sessionId());
                }
            }
            java.util.Iterator<Map.Entry<String, Long>> it = stoppedExpiryById.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Long> entry = it.next();
                if (!serverPresent.contains(entry.getKey())
                        || (nowNanos - entry.getValue().longValue() >= 0L)
                        || listRequestId.startsWith("stop-")) {
                    it.remove();
                }
            }
            if (stoppedExpiryById.isEmpty()) {
                return summaries;
            }
        }
        List<SessionSummary> filtered = new ArrayList<>(summaries.size());
        for (int i = 0; i < summaries.size(); i++) {
            SessionSummary s = summaries.get(i);
            if (s == null || s.sessionId() == null) {
                continue;
            }
            Long exp = stoppedExpiryById.get(s.sessionId());
            if (exp != null) {
                if (nowNanos - exp.longValue() < 0L) {
                    continue;
                }
                stoppedExpiryById.remove(s.sessionId());
            }
            filtered.add(s);
        }
        return filtered;
    }

    public void clearSessions() {
        synchronized (sessionsById) {
            sessionsById
                    .entrySet()
                    .removeIf(e -> !LocalDeviceShellSession.isLocalSessionId(e.getKey()));
            recentlyStoppedExpiryNanosById.clear();
        }
    }

    public void restoreCachedSessions(List<TerminalSessionDiskCache.CachedSessionEntry> entries) {
        if (entries == null || entries.isEmpty() || authenticated.get()) {
            return;
        }
        boolean restoredAny = false;
        synchronized (sessionsById) {
            if (authenticated.get()) {
                return;
            }
            Map<String, TerminalSessionModel> preservedLocals = new LinkedHashMap<>();
            for (Map.Entry<String, TerminalSessionModel> existing : sessionsById.entrySet()) {
                if (LocalDeviceShellSession.isLocalSessionId(existing.getKey())
                        && existing.getValue() != null) {
                    preservedLocals.put(existing.getKey(), existing.getValue());
                }
            }
            sessionsById.clear();
            for (TerminalSessionDiskCache.CachedSessionEntry entry : entries) {
                if (entry == null
                        || entry.sessionId() == null
                        || entry.sessionId().isEmpty()
                        || LocalDeviceShellSession.isLocalSessionId(entry.sessionId())) {
                    continue;
                }
                int cols = TerminalSessionDiskCache.sanitizeCols(entry.serverCols());
                int rows = TerminalSessionDiskCache.sanitizeRows(entry.serverRows());
                byte[] tail = entry.rawAnsiTail();
                boolean partialDiskRestore =
                        isPartialDiskSnapshot(entry.outputWatermark(), tail);
                TerminalSessionModel model =
                        new TerminalSessionModel(
                                entry.sessionId(),
                                entry.title(),
                                entry.backend(),
                                entry.cwd(),
                                entry.shell(),
                                entry.running(),
                                entry.exitCode(),
                                partialDiskRestore,
                                cols,
                                rows);
                model.setCachedOfflineSnapshot(true);
                model.setMobilePtySynced(false);
                model.updateOutputWatermark(entry.outputWatermark());
                if (tail != null && tail.length > 0) {
                    model.seedCachedRawAnsiTail(tail);
                }
                sessionsById.put(entry.sessionId(), model);
                restoredAny = true;
            }
            sessionsById.putAll(preservedLocals);
        }
        if (restoredAny && listener != null) {
            notifySessionsUpdated(null);
            scheduleCoalescedTerminalFrame();
        }
    }

    public List<TerminalSessionModel> snapshotSessions() {
        synchronized (sessionsById) {
            return new ArrayList<>(sessionsById.values());
        }
    }

    public List<TerminalSessionModel> snapshotRemoteSessions() {
        synchronized (sessionsById) {
            List<TerminalSessionModel> out = new ArrayList<>(sessionsById.size());
            for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
                if (!LocalDeviceShellSession.isLocalSessionId(entry.getKey())
                        && entry.getValue() != null) {
                    out.add(entry.getValue());
                }
            }
            return out;
        }
    }

    public TerminalSessionModel getSession(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        return sessionsById.get(sessionId);
    }

    public void removeExitedSessionLocal(String sessionId) {
        if (sessionId == null) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (cleanSid.isEmpty()) {
            return;
        }
        LocalDeviceShellSession closedLocal = null;
        boolean removed = false;
        synchronized (sessionsById) {
            TerminalSessionModel existing = sessionsById.get(cleanSid);
            if (existing != null && !existing.running()) {
                sessionsById.remove(cleanSid);
                closedLocal = localSessionsById.remove(cleanSid);
                removed = true;
            }
        }
        if (closedLocal != null) {
            closedLocal.close();
        }
        if (removed) {
            notifySessionsUpdated(null);
        }
    }

    public void requestSessionList() {
        enqueueEnvelope(
                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_LIST)
                        .requestId("list-" + requestSeq.incrementAndGet())
                        .build());
    }

    public void requestServerHealth() {
        enqueueEnvelopeIfConnected(
                WsEnvelope.serverHealthRequest("health-" + requestSeq.incrementAndGet()));
    }

    public void requestFleetHosts() {
        enqueueEnvelopeIfConnected(
                WsEnvelope.fleetHostsRequest("fleet-" + requestSeq.incrementAndGet()));
    }

    public void startRemoteAndroidSession(
            ServerProfileStore.HostProfile peer, String title, int cols, int rows) {
        if (peer == null) {
            return;
        }
        String backend =
                (peer.hostKind() == FleetHostPeerContract.HostKind.ANDROID_ADB)
                        ? FleetHostPeerContract.BACKEND_ANDROID_ADB
                        : FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER;
        String targetJson =
                FleetHostPeerContract.encodeTargetHostJson(
                        new FleetHostPeerContract.TargetHostSpec(
                                peer.profileId(), peer.hostKind()));
        WsEnvelope env =
                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-" + requestSeq.incrementAndGet())
                        .title(title == null ? "" : title)
                        .backend(backend)
                        .cols(ViewportMetricsCalculator.clampCols(cols))
                        .rows(ViewportMetricsCalculator.clampRows(rows))
                        .data(targetJson)
                        .build();
        enqueueEnvelope(env);
    }

    public void sendSessionWatchState(String sessionId, boolean watched) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            return;
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionWatchState(cleanSid, watched, System.currentTimeMillis()));
    }

    public void sendSessionRename(String sessionId, String customTitle) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        String safeTitle = customTitle == null ? "" : customTitle.trim();
        TerminalSessionModel local = sessionsById.get(cleanSid);
        if (local != null) {
            local.setCustomTitleLocal(safeTitle);
        }
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            if (local != null) {
                notifySessionsUpdated(null);
            }
            return;
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionRename(
                        "rename-" + requestSeq.incrementAndGet(), cleanSid, safeTitle));
    }

    public void startSession(
            String title, String cwd, String shell, String backend, int cols, int rows) {
        startSession(title, cwd, shell, backend, false, cols, rows);
    }

    static int countLiveRunningSessions(
            List<TerminalSessionModel> sessions, Set<String> pendingCatchupIds) {
        if (sessions == null || sessions.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s != null
                    && s.running()
                    && (pendingCatchupIds == null
                            || !pendingCatchupIds.contains(s.sessionId()))) {
                count++;
            }
        }
        return count;
    }

    public int countLiveRunningSessions() {
        synchronized (sessionsById) {
            int count = 0;
            for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
                TerminalSessionModel s = entry.getValue();
                if (s != null
                        && s.running()
                        && !pendingOfflineCatchupIds.contains(entry.getKey())) {
                    count++;
                }
            }
            return count;
        }
    }

    public int countPendingOfflineCatchupSessions() {
        synchronized (sessionsById) {
            return pendingOfflineCatchupIds.size();
        }
    }

    public void startSession(
            String title,
            String cwd,
            String shell,
            String backend,
            boolean headed,
            int cols,
            int rows) {
        WsEnvelope env =
                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-" + requestSeq.incrementAndGet())
                        .title(title == null ? "" : title)
                        .cwd(cwd == null ? "" : cwd)
                        .shell(shell == null ? "" : shell)
                        .backend(backend == null ? (headed ? "tmux" : "PTY") : backend)
                        .headed(headed)
                        .cols(ViewportMetricsCalculator.clampCols(cols))
                        .rows(ViewportMetricsCalculator.clampRows(rows))
                        .build();
        enqueueEnvelope(env);
    }

    static LocalDeviceShellSession createLocalSessionWithShizukuBridge(
            String title,
            String cwd,
            int cols,
            int rows,
            LocalDeviceShellSession.OutputListener outputListener,
            boolean shizukuReady,
            BooleanSupplier shizukuAvailable,
            java.util.function.Supplier<List<String>> shizukuCommandSupplier,
            LocalDeviceShellSession.ProcessLauncher privilegedLauncher) {
        if (shizukuReady
                && shizukuAvailable != null
                && shizukuCommandSupplier != null
                && privilegedLauncher != null) {
            LocalDeviceShellSession.ShizukuProbe probe =
                    new LocalDeviceShellSession.ShizukuProbe() {
                        @Override
                        public boolean isShizukuShellAvailable() {
                            return shizukuAvailable.getAsBoolean();
                        }

                        @Override
                        public List<String> shizukuShellCommand() {
                            return shizukuCommandSupplier.get();
                        }
                    };
            return new LocalDeviceShellSession(
                    title, cwd, cols, rows, outputListener, probe, privilegedLauncher);
        }
        return new LocalDeviceShellSession(title, cwd, cols, rows, outputListener);
    }

    public LocalDeviceShellSession startLocalDeviceSession(
            String title, String cwd, int cols, int rows) throws IOException {
        LocalDeviceShellSession.OutputListener outputListener =
                new LocalDeviceShellSession.OutputListener() {
                    @Override
                    public void onOutput(String sid) {
                        scheduleCoalescedTerminalFrame();
                    }

                    @Override
                    public void onExited(String sid, int exitCode) {
                        boolean wasTracked = localSessionsById.containsKey(sid);
                        if (!wasTracked
                                || shuttingDown.get()
                                || userStoppedLocalSessionIds.remove(sid)) {
                            return;
                        }
                        TerminalSessionModel model = sessionsById.get(sid);
                        final String exitTitle = (model != null) ? model.displayTitle() : sid;
                        notifySessionsUpdated(null);
                        scheduleCoalescedTerminalFrame();
                        postToUi(
                                () -> {
                                    if (listener != null
                                            && !shuttingDown.get()
                                            && !userStoppedLocalSessionIds.remove(sid)) {
                                        listener.onSessionExited(sid, exitTitle, exitCode);
                                    }
                                });
                    }
                };
        LocalDeviceShellSession local;
        Context appCtx = this.applicationContext;
        if (appCtx != null) {
            ShizukuPtyShellBridge bridge = new ShizukuPtyShellBridge(appCtx);
            final ShizukuPtyShellBridge.ProbeResult cachedProbe = bridge.probe();
            final boolean ready = cachedProbe.isReady();
            local =
                    createLocalSessionWithShizukuBridge(
                            title,
                            cwd,
                            cols,
                            rows,
                            outputListener,
                            ready,
                            () -> ready,
                            () ->
                                    ShizukuPtyShellBridge.buildShellLaunchPlan(
                                                    cols,
                                                    rows,
                                                    ShizukuPtyShellBridge.DEFAULT_SHELL_PATH,
                                                    ShizukuPtyShellBridge.isScriptAppletAvailable())
                                            .argv(),
                            (argv, procCwd, procCols, procRows) ->
                                    bridge.startPrivilegedProcess(
                                            cachedProbe, argv, procCwd, procCols, procRows));
        } else {
            local = new LocalDeviceShellSession(title, cwd, cols, rows, outputListener);
        }
        synchronized (sessionsById) {
            localSessionsById.put(local.sessionId(), local);
            sessionsById.put(local.sessionId(), local.model());
        }
        try {
            local.start();
        } catch (IOException ex) {
            synchronized (sessionsById) {
                localSessionsById.remove(local.sessionId());
                sessionsById.remove(local.sessionId());
            }
            throw ex;
        }
        notifySessionsUpdated(local.sessionId());
        scheduleCoalescedTerminalFrame();
        return local;
    }

    public boolean isLocalSessionRunning(String sessionId) {
        if (!LocalDeviceShellSession.isLocalSessionId(sessionId)) {
            return false;
        }
        LocalDeviceShellSession local = localSessionsById.get(sessionId.trim());
        return local != null && local.isRunning();
    }

    public void stopSession(String sessionId, boolean forceKill) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            userStoppedLocalSessionIds.add(cleanSid);
            LocalDeviceShellSession local = localSessionsById.remove(cleanSid);
            if (local != null) {
                local.close();
            }
            boolean removed;
            synchronized (sessionsById) {
                removed = sessionsById.remove(cleanSid) != null;
            }
            if (local != null || removed) {
                notifySessionsUpdated(null);
                scheduleCoalescedTerminalFrame();
            }
            return;
        }
        boolean removedOptimistically = false;
        if (authenticated.get()) {
            synchronized (sessionsById) {
                recentlyStoppedExpiryNanosById.put(
                        cleanSid, Long.valueOf(System.nanoTime() + OPTIMISTIC_STOP_SUPPRESS_NS));
                pendingOfflineCatchupIds.remove(cleanSid);
                if (sessionsById.remove(cleanSid) != null) {
                    removedOptimistically = true;
                }
            }
        }
        enqueueEnvelope(
                WsEnvelope.sessionStop(
                        "stop-" + requestSeq.incrementAndGet(), cleanSid, forceKill));
        if (removedOptimistically) {
            notifySessionsUpdated(null);
            scheduleCoalescedTerminalFrame();
        }
    }

    /**
     * ADV2-AND-04: Splits UTF-8 input into {@code <= maxChunkBytes} slices without ever splitting
     * multi-byte UTF-8 codepoints (Arabic, Emoji, box-drawing) across chunk boundaries.
     */
    public static List<byte[]> splitUtf8Chunks(String data, int maxChunkBytes) {
        if (data == null || data.isEmpty()) {
            return Collections.emptyList();
        }
        return splitUtf8CodepointSafeChunks(data.getBytes(StandardCharsets.UTF_8), maxChunkBytes);
    }

    public static List<byte[]> splitUtf8Chunks(byte[] utf8, int maxChunkBytes) {
        return splitUtf8CodepointSafeChunks(utf8, maxChunkBytes);
    }

    public static List<byte[]> splitUtf8CodepointSafeChunks(byte[] utf8, int maxChunkBytes) {
        return MtlsWsClientCodec.splitUtf8CodepointSafeChunks(utf8, maxChunkBytes);
    }

    private String buildSessionInputJson(String sessionId, byte[] utf8Chunk) {
        return WsEnvelopeCodec.encode(
                WsEnvelope.sessionInput(
                        "in-" + requestSeq.incrementAndGet(), sessionId, utf8Chunk));
    }

    static Set<String> collectRemoteLiveSessionIds(
            Map<String, TerminalSessionModel> sourceSessions) {
        Set<String> ids = new HashSet<>();
        if (sourceSessions == null) {
            return ids;
        }
        for (String id : sourceSessions.keySet()) {
            if (id != null && !id.isEmpty() && !LocalDeviceShellSession.isLocalSessionId(id)) {
                ids.add(id);
            }
        }
        return ids;
    }

    @FunctionalInterface
    private interface QueuedInputChunkSink {
        void send(String sessionId, byte[] utf8Chunk);
    }

    private void flushQueuedReconnectInputsWithSink(
            long expectedGen, QueuedInputChunkSink chunkSink) {
        if (chunkSink == null) {
            return;
        }
        final List<QueuedSessionInput> pending;
        synchronized (this) {
            if (!authenticated.get() || !isCurrentGeneration(expectedGen)) {
                return;
            }
            Set<String> liveIds;
            String singleFallback = null;
            synchronized (sessionsById) {
                liveIds = collectRemoteLiveSessionIds(sessionsById);
                if (liveIds.size() == 1) {
                    singleFallback = liveIds.iterator().next();
                }
            }
            pending = reconnectInputBuffer.drainValid(System.nanoTime(), liveIds, singleFallback);
        }
        if (pending.isEmpty()) {
            return;
        }
        for (QueuedSessionInput item : pending) {
            if (LocalDeviceShellSession.isLocalSessionId(item.sessionId())) {
                continue;
            }
            List<byte[]> chunks =
                    splitUtf8CodepointSafeChunks(
                            item.utf8Bytes(), MAX_SESSION_INPUT_CHUNK_UTF8_BYTES);
            for (byte[] chunk : chunks) {
                chunkSink.send(item.sessionId(), chunk);
            }
        }
    }

    private void flushQueuedReconnectInputs(ActiveTransport tp) {
        if (tp == null) {
            return;
        }
        flushQueuedReconnectInputsWithSink(
                tp.generation,
                (sid, chunk) -> {
                    final String plainJson = buildSessionInputJson(sid, chunk);
                    safeExecute(
                            writeExecutor,
                            () -> {
                                if (tp.generation != connectionGeneration.get()) {
                                    if (desiredConnected.get()) {
                                        reconnectInputBuffer.enqueue(
                                                sid, chunk, System.nanoTime());
                                    }
                                    return;
                                }
                                try {
                                    writePlainJsonSync(tp, plainJson);
                                } catch (IOException
                                        | GeneralSecurityException
                                        | RuntimeException e) {
                                    if (desiredConnected.get()) {
                                        reconnectInputBuffer.enqueue(
                                                sid, chunk, System.nanoTime());
                                    }
                                    if (tp.generation == connectionGeneration.get()) {
                                        closeActiveSocketQuietly();
                                    }
                                }
                            });
                });
    }

    public boolean canSendOrBufferInput() {
        return (authenticated.get() && activeTransport != null)
                || desiredConnected.get()
                || handshakeInFlight;
    }

    public void sendInput(String sessionId, String data) {
        if (sessionId == null || sessionId.trim().isEmpty() || data == null || data.isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            LocalDeviceShellSession local = localSessionsById.get(cleanSid);
            if (local != null) {
                boolean wasRunning = local.isRunning();
                try {
                    local.sendInput(data);
                    if (!wasRunning && local.isRunning()) {
                        notifySessionsUpdated(cleanSid);
                        scheduleCoalescedTerminalFrame();
                    }
                } catch (IOException ex) {
                    postProtocolError("Local shell write failed: " + ex.getMessage());
                }
            }
            return;
        }
        if (this.quietWatchMode) {
            setQuietWatchMode(false, Collections.emptyList());
        }
        final byte[] utf8 = data.getBytes(StandardCharsets.UTF_8);
        if (utf8.length == 0) {
            return;
        }
        if (this.outboundFrameObserver != null) {
            if (!authenticated.get()) {
                postProtocolError("Not connected to workstation mTLS endpoint");
                return;
            }
            notifyUserSentInput(cleanSid);
            for (byte[] chunk :
                    splitUtf8CodepointSafeChunks(utf8, MAX_SESSION_INPUT_CHUNK_UTF8_BYTES)) {
                this.outboundFrameObserver.accept(buildSessionInputJson(cleanSid, chunk));
            }
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            if (desiredConnected.get() || handshakeInFlight) {
                reconnectInputBuffer.enqueue(cleanSid, utf8, System.nanoTime());
                notifyUserSentInput(cleanSid);
                connect();
                return;
            }
            postProtocolError("Not connected to workstation mTLS endpoint");
            return;
        }
        notifyUserSentInput(cleanSid);
        if (utf8.length <= MAX_SESSION_INPUT_CHUNK_UTF8_BYTES) {
            final String plainJson = buildSessionInputJson(cleanSid, utf8);
            safeExecute(
                    writeExecutor,
                    () -> {
                        if (tp.generation != connectionGeneration.get()) {
                            reconnectInputBuffer.enqueue(cleanSid, utf8, System.nanoTime());
                            return;
                        }
                        try {
                            writePlainJsonSync(tp, plainJson);
                        } catch (IOException | GeneralSecurityException | RuntimeException e) {
                            if (desiredConnected.get()) {
                                reconnectInputBuffer.enqueue(cleanSid, utf8, System.nanoTime());
                            }
                            if (tp.generation == connectionGeneration.get()) {
                                closeActiveSocketQuietly();
                            }
                        }
                    });
            return;
        }

        final List<byte[]> chunks =
                splitUtf8CodepointSafeChunks(utf8, MAX_SESSION_INPUT_CHUNK_UTF8_BYTES);
        final List<String> jsonFrames = new ArrayList<>(chunks.size());
        for (int i = 0, n = chunks.size(); i < n; i++) {
            jsonFrames.add(buildSessionInputJson(cleanSid, chunks.get(i)));
        }

        safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        postProtocolError(
                                "Paste interrupted before send - please retry once reconnected");
                        return;
                    }
                    try {
                        for (int i = 0, n = jsonFrames.size(); i < n; i++) {
                            if (tp.generation != connectionGeneration.get()) {
                                postProtocolError(
                                        "Paste interrupted by connection drop - reconnecting…");
                                return;
                            }
                            if (i > 0) {
                                LockSupport.parkNanos(SESSION_INPUT_CHUNK_PACE_NANOS);
                                if (Thread.interrupted()) {
                                    Thread.currentThread().interrupt();
                                    return;
                                }
                            }
                            writePlainJsonSync(tp, jsonFrames.get(i));
                        }
                    } catch (IOException | GeneralSecurityException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            postProtocolError(
                                    "Paste interrupted by connection drop - reconnecting…");
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    public void updateViewportDimensions(int cols, int rows) {
        if (cols > 0) {
            this.viewportCols = ViewportMetricsCalculator.clampCols(cols);
        }
        if (rows > 0) {
            this.viewportRows = ViewportMetricsCalculator.clampRows(rows);
        }
    }

    public void requestFullSessionAttach(String sessionId) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid) || !authenticated.get()) {
            return;
        }
        TerminalSessionModel local = sessionsById.get(cleanSid);
        Long resumeWatermark = null;
        if (local != null) {
            if (local.hasRequestedFullHistory()) {
                return;
            }
            if (!local.partialReplay() && local.outputWatermark() > 0L) {
                resumeWatermark = local.outputWatermark();
            } else {
                local.armExplicitAttachReplay();
            }
        }
        enqueueEnvelope(
                WsEnvelope.sessionAttachWithWatermark(
                        "attach-" + requestSeq.incrementAndGet(), cleanSid, resumeWatermark));
    }

    public void releaseSessionSizeConstraint(String sessionId) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        final TerminalSessionModel local = sessionsById.get(cleanSid);
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            if (local != null) {
                local.setMobilePtySynced(false);
                scheduleCoalescedTerminalFrame();
            }
            return;
        }
        if (local != null) {
            local.setMobilePtySynced(false);
            local.restoreServerGeometryToDesktopBaseline();
            scheduleCoalescedTerminalFrame();
        }
        if (!authenticated.get()) {
            return;
        }
        if (cleanSid.equals(this.lastWireResizeSessionId)) {
            this.lastWireResizeSessionId = null;
            this.lastWireResizeCols = -1;
            this.lastWireResizeRows = -1;
            this.lastWireResizeGen = -1L;
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionDetach("detach-" + requestSeq.incrementAndGet(), cleanSid));
    }

    private volatile String lastWireResizeSessionId = null;
    private volatile int lastWireResizeCols = -1;
    private volatile int lastWireResizeRows = -1;
    private volatile long lastWireResizeGen = -1L;
    private final AtomicBoolean redrawFreezeCheckScheduled = new AtomicBoolean(false);
    private final Runnable redrawFreezeSettleDispatch =
            new Runnable() {
                @Override
                public void run() {
                    redrawFreezeCheckScheduled.set(false);
                    boolean anyReleased = false;
                    boolean anyStillHolding = false;
                    synchronized (sessionsById) {
                        for (TerminalSessionModel model : sessionsById.values()) {
                            if (model == null) {
                                continue;
                            }
                            if (model.pollAndReleaseRedrawFreezeIfReady()) {
                                anyReleased = true;
                            } else if (model.isHoldingRedrawFreeze()) {
                                anyStillHolding = true;
                            }
                        }
                    }
                    if (anyReleased) {
                        scheduleCoalescedTerminalFrame();
                    }
                    if (anyStillHolding) {
                        scheduleRedrawFreezeSettleCheck();
                    }
                }
            };

    private void scheduleRedrawFreezeSettleCheck() {
        if (redrawFreezeCheckScheduled.compareAndSet(false, true)) {
            mainHandler.postDelayed(
                    redrawFreezeSettleDispatch,
                    TerminalSessionModel.REDRAW_FREEZE_QUIET_SETTLE_MS + 4L);
        }
    }

    public void resizeSessionAsync(final String sessionId, final int cols, final int rows, final boolean sendToServer) { resizeSessionAsync(sessionId, cols, rows, sendToServer, false); }
    public void resizeSessionAsync(final String sessionId, final int cols, final int rows, final boolean sendToServer, final boolean forceRedraw) {
        updateViewportDimensions(cols, rows);
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        final String cleanSid = sessionId.trim();
        final int safeC = ViewportMetricsCalculator.clampCols(cols);
        final int safeR = ViewportMetricsCalculator.clampRows(rows);
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            LocalDeviceShellSession localShell = localSessionsById.get(cleanSid);
            if (localShell != null) {
                localShell.resize(safeC, safeR);
                scheduleCoalescedTerminalFrame();
            } else {
                final TerminalSessionModel local = sessionsById.get(cleanSid);
                if (local != null && !local.isReplayInProgress()) {
                    if (local.resizeBufferImmediateAndScheduleCold(
                            safeC,
                            safeR,
                            this::scheduleLatestColdReflow,
                            this::notifyColdReflowCommitted)) {
                        scheduleCoalescedTerminalFrame();
                    }
                }
            }
            return;
        }
        final TerminalSessionModel local = sessionsById.get(cleanSid);
        if (local != null && !local.isReplayInProgress()) {
            if (local.resizeBufferImmediateAndScheduleCold(
                    safeC,
                    safeR,
                    this::scheduleLatestColdReflow,
                    this::notifyColdReflowCommitted)) {
                scheduleCoalescedTerminalFrame();
            }
        }
        if (!sendToServer || !authenticated.get()) {
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        final long curGen = (tp != null) ? tp.generation : -1L;
        if (!forceRedraw && curGen > 0L
                && curGen == this.lastWireResizeGen
                && cleanSid.equals(this.lastWireResizeSessionId)
                && safeC == this.lastWireResizeCols
                && safeR == this.lastWireResizeRows) {
            return;
        }
        this.lastWireResizeGen = curGen;
        this.lastWireResizeSessionId = cleanSid;
        this.lastWireResizeCols = safeC;
        this.lastWireResizeRows = safeR;
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionResize("resize-" + requestSeq.incrementAndGet(), cleanSid, safeC, safeR, forceRedraw));
    }

    public void resizeSession(String sessionId, int cols, int rows) {
        if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
            resizeSessionAsync(sessionId, cols, rows, false, false);
            return;
        }
        resizeSessionAsync(sessionId, cols, rows, true);
    }

    private void scheduleLatestColdReflow(Runnable coldTask) {
        if (coldTask == null || reflowExecutor.isShutdown()) {
            return;
        }
        if (latestColdReflowTask.getAndSet(coldTask) == null) {
            try {
                reflowExecutor.execute(this::drainLatestColdReflowLoop);
            } catch (RejectedExecutionException ignored) {
                latestColdReflowTask.set(null);
            }
        }
    }

    private static boolean safeExecute(ExecutorService executor, Runnable task) {
        if (executor == null || task == null || executor.isShutdown()) {
            return false;
        }
        try {
            executor.execute(
                    () -> {
                        try {
                            task.run();
                        } catch (Throwable ignored) {
                        }
                    });
            return true;
        } catch (RejectedExecutionException ignored) {
            return false;
        }
    }

    private void drainLatestColdReflowLoop() {
        while (!reflowExecutor.isShutdown()) {
            Runnable next = latestColdReflowTask.getAndSet(null);
            if (next == null) {
                return;
            }
            try {
                next.run();
            } catch (Throwable ignored) {
            }
        }
    }

    private void notifyColdReflowCommitted() {
        if (listener != null) {
            mainHandler.post(listener::onTerminalFrameBatch);
        }
    }

    public void sendSignal(String sessionId, String signalName) {
        if (sessionId == null || sessionId.trim().isEmpty() || signalName == null) {
            return;
        }
        String cleanSid = sessionId.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanSid)) {
            LocalDeviceShellSession local = localSessionsById.get(cleanSid);
            if (local != null) {
                local.sendSignal(signalName);
            }
            return;
        }
        enqueueEnvelope(
                WsEnvelope.sessionSignal(
                        "sig-" + requestSeq.incrementAndGet(), cleanSid, signalName));
    }

    private synchronized void startConnectionAttempt() {
        if (!desiredConnected.get()) {
            return;
        }
        final long gen = connectionGeneration.incrementAndGet();
        this.handshakeInFlight = true;
        authenticated.set(false);
        cancelKeepalive();
        markAllSessionsDisconnected();
        closeActiveSocketQuietly();
        if (ioReaderExecutor != null) {
            ioReaderExecutor.shutdownNow();
        }
        ioReaderExecutor =
                Executors.newSingleThreadExecutor(
                        r -> {
                            Thread t = new Thread(r, "chaosterm-ws-reader");
                            t.setDaemon(true);
                            return t;
                        });
        if (!safeExecute(ioReaderExecutor, () -> runConnectionLifecycle(gen))) {
            this.handshakeInFlight = false;
        }
    }

    private boolean assignActiveSocketIfCurrent(long gen, Socket socket) {
        final boolean accepted;
        synchronized (this) {
            accepted = isCurrentGeneration(gen) && desiredConnected.get();
            if (accepted) {
                this.activeSocket = socket;
            }
        }
        if (!accepted) {
            closeSocketQuietlyLocal(socket);
        }
        return accepted;
    }

    static int computePreAuthHandshakeSoTimeoutMs(int connectTimeoutMs) {
        return Math.min(
                CONNECT_TIMEOUT_MS,
                Math.max(connectTimeoutMs, WSS_PRE_AUTH_HANDSHAKE_TIMEOUT_MS));
    }

    static boolean isEphemeralQuickTunnelHost(String host) {
        return MtlsWsClientCodec.isEphemeralQuickTunnelHost(host);
    }

    private static SSLSocket openSniTlsSocket(String host, int port, int timeoutMs)
            throws IOException {
        Socket plainTcp = new Socket();
        try {
            plainTcp.setTcpNoDelay(true);
            plainTcp.setKeepAlive(true);
            plainTcp.connect(new InetSocketAddress(host, port), timeoutMs);
            SSLSocket tlsSock =
                    (SSLSocket)
                            ((SSLSocketFactory) SSLSocketFactory.getDefault())
                                    .createSocket(plainTcp, host, port, true);
            javax.net.ssl.SSLParameters sslParams = tlsSock.getSSLParameters();
            sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            tlsSock.setSSLParameters(sslParams);
            tlsSock.setKeepAlive(true);
            tlsSock.setTcpNoDelay(true);
            int handshakeReadTimeoutMs = computePreAuthHandshakeSoTimeoutMs(timeoutMs);
            tlsSock.setSoTimeout(handshakeReadTimeoutMs);
            tlsSock.startHandshake();
            tlsSock.setSoTimeout(handshakeReadTimeoutMs);
            return tlsSock;
        } catch (Throwable t) {
            closeSocketQuietlyLocal(plainTcp);
            if (t instanceof IOException io) {
                throw io;
            }
            throw new IOException("SNI TLS handshake failed", t);
        }
    }

    private String tryDiscoverLatestWssBeacon(boolean bypassCooldown) {
        String srvSpki = effectiveServerSpkiSha256Hex();
        String cliSpki = config.clientSpkiSha256Hex();
        String salt = config.installationSaltHex();
        if (srvSpki == null || srvSpki.isEmpty() || cliSpki == null || cliSpki.isEmpty()) {
            return null;
        }
        synchronized (beaconPollLock) {
            long nowNanos = System.nanoTime();
            if (!bypassCooldown
                    && lastBeaconPollAtNanos != 0L
                    && (nowNanos - lastBeaconPollAtNanos) < BEACON_POLL_MIN_INTERVAL_NANOS) {
                return lastDiscoveredBeaconWss;
            }
            lastBeaconPollAtNanos = nowNanos;
            try {
                EncryptedRendezvousBeacon.VerifiedBeacon beacon =
                        EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconWithFailoverHttps(
                                Collections.singletonList(
                                        EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL),
                                salt,
                                srvSpki,
                                cliSpki,
                                System.currentTimeMillis(),
                                8_000);
                String url = (beacon != null) ? beacon.wssUrl() : null;
                if (url != null && EncryptedRendezvousBeacon.isValidTunnelWssEndpoint(url)) {
                    lastDiscoveredBeaconWss = url;
                    this.lastDiscoveredBeaconPrefix = normalizeBeaconPrefix(beacon.prefix());
                    return url;
                }
                return null;
            } catch (Exception ignored) {
                return null;
            }
        }
    }

    private boolean isCellularOnlyNetwork() {
        try {
            return cellularOnlyNetworkProbe != null && cellularOnlyNetworkProbe.getAsBoolean();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean isFastLanReachable(String lanHost, int lanPort) {
        if (lanHost == null
                || lanHost.isEmpty()
                || lanHost.startsWith("ws://")
                || lanHost.startsWith("wss://")
                || "auto".equalsIgnoreCase(lanHost)) {
            return false;
        }
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(lanHost, lanPort), 1_100);
            return true;
        } catch (IOException ignored) {
            return false;
        }
    }

    private static MtlsWsClientCodec.ParsedWssTarget parseWssTarget(String rawEndpoint) {
        return MtlsWsClientCodec.parseWssTarget(rawEndpoint);
    }

    private boolean isCurrentGeneration(long gen) {
        return gen == connectionGeneration.get() && desiredConnected.get();
    }

    private static void closeSocketQuietlyLocal(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void runConnectionLifecycle(final long gen) {
        if (!isCurrentGeneration(gen)) {
            synchronized (this) {
                if (gen == connectionGeneration.get()) {
                    this.handshakeInFlight = false;
                }
            }
            return;
        }

        // RETRO-CARBON-14: Dual saved LAN vs Internet WSS endpoints + cellular fast-path bypass.
        final ServerProfileStore.HostProfile hostProf = this.activeHostProfile;
        final String savedLanHost =
                (hostProf != null && !hostProf.lanHost().isEmpty())
                        ? hostProf.lanHost()
                        : deviceGuard.loadLanHost().trim();
        final int savedLanPort =
                (hostProf != null && hostProf.lanPort() > 0)
                        ? hostProf.lanPort()
                        : deviceGuard.loadLanPort();
        String savedWssEndpoint =
                (hostProf != null)
                        ? hostProf.internetEndpoint().trim()
                        : deviceGuard.loadInternetWssEndpoint().trim();
        final boolean cellularOnly = isCellularOnlyNetwork();

        boolean lanReachable = !cellularOnly && isFastLanReachable(savedLanHost, savedLanPort);
        MtlsWsClientCodec.ParsedWssTarget wssTarget = parseWssTarget(savedWssEndpoint);

        final boolean forceManualBeaconRefresh;
        synchronized (this) {
            forceManualBeaconRefresh = this.manualReconnectRequested;
            this.manualReconnectRequested = false;
        }
        boolean allowPrimaryBeacon =
                hostProf == null
                        || hostProf.serverSpkiSha256Hex().isEmpty()
                        || hostProf.serverSpkiSha256Hex()
                                .equalsIgnoreCase(config.pinnedServerSpkiSha256Hex());
        boolean ephemeralReconnect =
                wssTarget != null
                        && (forceManualBeaconRefresh || this.reconnectAttempt >= 1)
                        && isEphemeralQuickTunnelHost(wssTarget.host);
        boolean usedBeaconDiscovery = false;
        boolean proactiveBeaconCheck =
                allowPrimaryBeacon && !lanReachable && (wssTarget == null || ephemeralReconnect);
        if (proactiveBeaconCheck) {
            String discoveredWss = tryDiscoverLatestWssBeacon(ephemeralReconnect);
            MtlsWsClientCodec.ParsedWssTarget discoveredTarget = parseWssTarget(discoveredWss);
            if (discoveredTarget != null) {
                // Save discovered beacon strictly into Internet WSS slot; NEVER overwrite saved LAN IP!
                deviceGuard.saveInternetWssEndpoint(discoveredWss);
                savedWssEndpoint = discoveredWss;
                wssTarget = discoveredTarget;
                usedBeaconDiscovery = true;
            }
        }

        boolean useWssRelay = !lanReachable && (wssTarget != null);
        boolean canFallbackToWss = lanReachable && (wssTarget != null);

        String effectiveHost =
                useWssRelay
                        ? wssTarget.host
                        : (savedLanHost.isEmpty() ? config.defaultServerHost() : savedLanHost);
        int effectivePort = useWssRelay ? wssTarget.port : savedLanPort;
        String wsPath = useWssRelay ? wssTarget.path : WS_PATH;

        final String initialDisplayHost =
                useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
        final int initialDisplayPort = effectivePort;
        mainHandler.post(() -> listener.onHandshaking(initialDisplayHost, initialDisplayPort));

        Socket socket = null;
        PinnedEcdhE2eeChannel localE2ee = null;
        try {
            OidcPkceAuthManager.AuthSession authSession = authManager.ensureFreshSession();
            if (!isCurrentGeneration(gen)) {
                return;
            }

            KeyStore clientKs = null;
            char[] pkcs12Chars = deviceGuard.loadClientPkcs12Password();
            try (InputStream p12In = deviceGuard.openClientPkcs12Stream()) {
                if (config.lockedProductionBuild() && p12In == null) {
                    abortWithSecurityAlert(
                            gen, "Missing client PKCS#12 identity in locked production build.");
                    return;
                }
                if (p12In != null) {
                    clientKs = KeyStore.getInstance("PKCS12");
                    clientKs.load(p12In, pkcs12Chars);
                }
            }

            String directLanServerSpki = null;
            if (!useWssRelay) {
                try {
                    if (cellularOnly && wssTarget == null) {
                        throw new IOException(
                                "Cellular network active and no Internet WSS tunnel configured");
                    }
                    String targetServerSpki = effectiveServerSpkiSha256Hex();
                    directLanServerSpki = targetServerSpki;
                    SSLContext sslContext =
                            (clientKs != null)
                                    ? PinnedMtlsFactory.createPinnedSslContext(
                                            clientKs,
                                            pkcs12Chars,
                                            targetServerSpki)
                                    : PinnedMtlsFactory.createPinnedSslContext(
                                            (InputStream) null,
                                            pkcs12Chars,
                                            targetServerSpki);
                    int lanTimeout = canFallbackToWss ? 2_500 : CONNECT_TIMEOUT_MS;
                    socket =
                            PinnedMtlsFactory.connectPinnedTls13Socket(
                                    sslContext,
                                    effectiveHost,
                                    effectivePort,
                                    lanTimeout,
                                    SOCKET_READ_TIMEOUT_MS);
                } catch (IOException | GeneralSecurityException lanEx) {
                    if (wssTarget == null) {
                        String discoveredWss = tryDiscoverLatestWssBeacon(false);
                        if (discoveredWss != null && !discoveredWss.isEmpty()) {
                            deviceGuard.saveInternetWssEndpoint(discoveredWss);
                            wssTarget = parseWssTarget(discoveredWss);
                            usedBeaconDiscovery = true;
                        }
                    }
                    if (wssTarget == null) {
                        throw lanEx;
                    }
                    useWssRelay = true;
                    effectiveHost = wssTarget.host;
                    effectivePort = wssTarget.port;
                    wsPath = wssTarget.path;
                    final String fallbackDisplay = effectiveHost + " [Internet E2EE]";
                    final int fallbackPort = effectivePort;
                    if (isCurrentGeneration(gen)) {
                        mainHandler.post(
                                () -> listener.onHandshaking(fallbackDisplay, fallbackPort));
                    }
                }
            }

            InputStream in;
            OutputStream out;
            if (useWssRelay) {
                if (clientKs == null) {
                    abortWithSecurityAlert(
                            gen,
                            "Client PKCS#12 identity required for Internet E2EE connection.");
                    return;
                }
                PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(clientKs, pkcs12Chars);
                String hkdfContext =
                        config.installationSaltHex() + "|" + config.expectedHostMacProofHash();
                try {
                    socket =
                            openSniTlsSocket(
                                    effectiveHost,
                                    effectivePort,
                                    WSS_CACHED_TUNNEL_PROBE_TIMEOUT_MS);
                    if (!assignActiveSocketIfCurrent(gen, socket)) {
                        return;
                    }
                    in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                    out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                    performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
                    localE2ee = completeRelayE2eeHandshake(clientId, hkdfContext, in, out);
                    performMutualAuthHandshake(gen, authSession, in, out, localE2ee);
                } catch (SecurityAlertException sec) {
                    throw sec;
                } catch (IOException staleTunnelEx) {
                    closeSocketQuietlyLocal(socket);
                    socket = null;
                    localE2ee = null;
                    // Poll fresh beacon BEFORE generation bailout so any concurrent reconnectNow()
                    // immediately inherits the rotated Quick Tunnel URL instead of retrying the dead host!
                    String refreshedWss = tryDiscoverLatestWssBeacon(true);
                    MtlsWsClientCodec.ParsedWssTarget freshTarget = parseWssTarget(refreshedWss);
                    if (freshTarget != null && !freshTarget.host.equalsIgnoreCase(effectiveHost)) {
                        deviceGuard.saveInternetWssEndpoint(refreshedWss);
                    }
                    if (!isCurrentGeneration(gen)) {
                        return;
                    }
                    if (freshTarget == null) {
                        throw staleTunnelEx;
                    }
                    usedBeaconDiscovery = true;
                    if (freshTarget.host.equalsIgnoreCase(effectiveHost)) {
                        // Zero-drop in-place daemon upgrade: cloudflared kept the same Quick Tunnel
                        // URL alive while 127.0.0.1:9444 swaps JVMs (~0.7s). Settle briefly and retry.
                        try {
                            Thread.sleep(900L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            throw staleTunnelEx;
                        }
                        if (!isCurrentGeneration(gen)) {
                            return;
                        }
                    } else {
                        effectiveHost = freshTarget.host;
                        effectivePort = freshTarget.port;
                        wsPath = freshTarget.path;
                        final String refreshedDisplay = effectiveHost + " [Auto-Discovered E2EE]";
                        final int refreshedDispPort = effectivePort;
                        if (isCurrentGeneration(gen)) {
                            mainHandler.post(
                                    () ->
                                            listener.onHandshaking(
                                                    refreshedDisplay, refreshedDispPort));
                        }
                    }

                    socket = openSniTlsSocket(effectiveHost, effectivePort, CONNECT_TIMEOUT_MS);
                    if (!assignActiveSocketIfCurrent(gen, socket)) {
                        return;
                    }
                    in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                    out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                    performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
                    localE2ee = completeRelayE2eeHandshake(clientId, hkdfContext, in, out);
                    performMutualAuthHandshake(gen, authSession, in, out, localE2ee);
                }
            } else {
                // Direct LAN mTLS uses PinnedMtlsFactory (zero-CA X509ExtendedTrustManager leaf SPKI
                // SHA-256 pinning + leaf.checkValidity() + hostMacProofHmacHex; HTTPS endpoint ID
                // parameter is configured as a JSSE/CodeQL socket invariant without SAN matching so
                // DHCP LAN IP changes remain resilient). Verify post-handshake TLSv1.3 + leaf SPKI pin.
                verifyPostHandshakeServerSessionPin(socket, directLanServerSpki);
                if (!assignActiveSocketIfCurrent(gen, socket)) {
                    return;
                }
                in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
                performMutualAuthHandshake(gen, authSession, in, out, null);
            }

            final String displayHost =
                    useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
            final int displayPort = effectivePort;
            socket.setSoTimeout(effectiveReadTimeoutMs());
            socket.setKeepAlive(true);
            this.lastInboundFrameNanos = System.nanoTime();

            final boolean autoSendQuietWatch;
            final boolean autoAlertsMuted;
            final List<String> autoWatchedIds;
            final ActiveTransport establishedTransport;
            synchronized (this) {
                if (!isCurrentGeneration(gen)) {
                    closeSocketQuietlyLocal(socket);
                    return;
                }
                socket.setSoTimeout(effectiveReadTimeoutMs());
                establishedTransport =
                        new ActiveTransport(
                                gen,
                                socket,
                                out,
                                localE2ee,
                                useWssRelay,
                                effectiveHost + ":" + effectivePort);
                this.activeTransport = establishedTransport;
                this.activeSocket = socket;
                this.handshakeInFlight = false;
                authenticated.set(true);
                transportNetworkAvailable.set(true);
                TransportFailoverPath establishedPath =
                        useWssRelay
                                ? (usedBeaconDiscovery
                                        ? TransportFailoverPath.BEACON_FAILOVER
                                        : TransportFailoverPath.INTERNET_TUNNEL)
                                : TransportFailoverPath.LAN_DIRECT;
                recordTransportOutcome(
                        establishedPath,
                        usedBeaconDiscovery ? this.lastDiscoveredBeaconPrefix : "",
                        null);
                sendAguiApprovalKey(establishedTransport);
                reconnectAttempt = 0;
                transportRetry.reset();
                healthySinceWallMs = System.currentTimeMillis();
                transportRetry.onHealthy(healthySinceWallMs);
                autoAlertsMuted = this.alertsMuted;
                autoSendQuietWatch = this.quietWatchMode && !autoAlertsMuted;
                autoWatchedIds =
                        autoAlertsMuted ? Collections.emptyList() : this.watchedSessionIds;
                // Enqueue initial post-auth control frames onto single-threaded FIFO writeExecutor
                // while holding `this`, preventing concurrent watch/sudo updates from overtaking them.
                if (autoSendQuietWatch) {
                    String quietJson =
                            WsEnvelopeCodec.encode(buildWatchModeSetEnvelope(true, autoWatchedIds));
                    if (!dispatchPlainJsonToTransport(establishedTransport, quietJson)) {
                        throw new IOException("Write executor rejected post-auth watch-mode frame");
                    }
                } else if (autoAlertsMuted) {
                    String muteJson =
                            WsEnvelopeCodec.encode(
                                    buildWatchModeSetEnvelope(false, Collections.emptyList()));
                    if (!dispatchPlainJsonToTransport(establishedTransport, muteJson)) {
                        throw new IOException("Write executor rejected post-auth mute frame");
                    }
                }
                if (Boolean.TRUE.equals(this.hostSudoSupported)
                        && !Boolean.valueOf(this.localDesiredAllowSudo).equals(this.hostAllowSudo)) {
                    String sudoSyncJson =
                            WsEnvelopeCodec.encode(
                                    WsEnvelope.updateHostSettings(
                                            "sudo-sync-" + requestSeq.incrementAndGet(),
                                            this.localDesiredAllowSudo));
                    if (!dispatchPlainJsonToTransport(establishedTransport, sudoSyncJson)) {
                        throw new IOException("Write executor rejected post-auth sudo-sync frame");
                    }
                }
                startKeepalivePing(gen, autoSendQuietWatch ? effectivePingIntervalSeconds() : 1L);
            }

            flushQueuedReconnectInputs(establishedTransport);
            List<TerminalSessionModel> current = snapshotSessions();
            mainHandler.post(() -> listener.onConnected(displayHost, displayPort, current));

            readLoop(gen, in, out, localE2ee);
        } catch (OidcPkceAuthManager.OAuthPermanentException oauthRevoked) {
            abortWithSecurityAlert(gen, oauthRevoked.getMessage());
            return;
        } catch (SecurityAlertException sec) {
            abortWithSecurityAlert(gen, sec.getMessage());
            return;
        } catch (GeneralSecurityException secEx) {
            String msg =
                    secEx.getMessage() != null
                            ? secEx.getMessage()
                            : secEx.getClass().getSimpleName();
            boolean fatalPinMismatch =
                    msg.contains("SPKI") || msg.contains("signature verification failed");
            if (fatalPinMismatch) {
                abortWithSecurityAlert(gen, "mTLS 1.3 / SPKI pin rejected peer: " + msg);
            } else if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                recordTransportOutcome(TransportFailoverPath.OFFLINE_BACKOFF, "", secEx);
                closeActiveSocketQuietly();
                scheduleExponentialReconnect("E2EE handshake interrupted (" + msg + ")");
            }
            return;
        } catch (IOException ioEx) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                recordTransportOutcome(TransportFailoverPath.OFFLINE_BACKOFF, "", ioEx);
                closeActiveSocketQuietly();
                scheduleExponentialReconnect(
                        ioEx.getMessage() != null
                                ? ioEx.getMessage()
                                : ioEx.getClass().getSimpleName());
            }
            return;
        } catch (Throwable unexpected) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                recordTransportOutcome(TransportFailoverPath.OFFLINE_BACKOFF, "", unexpected);
                closeActiveSocketQuietly();
                String msg =
                        unexpected.getMessage() != null
                                ? unexpected.getMessage()
                                : unexpected.getClass().getSimpleName();
                scheduleExponentialReconnect("Connection interrupted (" + msg + ")");
            }
            return;
        } finally {
            closeSocketQuietlyLocal(socket);
            synchronized (this) {
                if (gen == connectionGeneration.get()) {
                    this.handshakeInFlight = false;
                    authenticated.set(false);
                    cancelKeepalive();
                    markAllSessionsDisconnected();
                }
            }
        }

        if (isCurrentGeneration(gen)) {
            scheduleExponentialReconnect("Workstation WebSocket closed by remote peer");
        }
    }

    private PinnedEcdhE2eeChannel completeRelayE2eeHandshake(
            PinnedEcdhE2eeChannel.IdentityMaterial clientId,
            String hkdfContext,
            InputStream in,
            OutputStream out)
            throws IOException, GeneralSecurityException {
        PinnedEcdhE2eeChannel.ClientHandshakeState hsState =
                PinnedEcdhE2eeChannel.initiateClientHandshake(
                        clientId, effectiveServerSpkiSha256Hex(), hkdfContext);
        writeMaskedFrameSync(
                out,
                OPCODE_TEXT,
                hsState.initFrameJson().getBytes(StandardCharsets.UTF_8));
        MtlsWsClientCodec.WsFrame e2eeReply = readNextCompleteMessage(in, out);
        if (e2eeReply == null || e2eeReply.opcode != OPCODE_TEXT) {
            throw new IOException("Internet tunnel closed before E2EE_REPLY");
        }
        return hsState.completeWithServerReply(
                new String(e2eeReply.payload, StandardCharsets.UTF_8));
    }

    private void performWebSocketUpgrade(
            String host, int port, String path, InputStream in, OutputStream out)
            throws IOException {
        byte[] keyBytes = new byte[16];
        secureRandom.nextBytes(keyBytes);
        String wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP);

        String request = MtlsWsClientCodec.buildUpgradeRequest(host, port, path, wsKey);

        synchronized (socketWriteLock) {
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        String acceptHeader = MtlsWsClientCodec.readUpgradeAcceptHeader(in);

        String expectedAccept = computeExpectedWsAccept(wsKey);
        if (acceptHeader == null
                || !MessageDigest.isEqual(
                        acceptHeader.getBytes(StandardCharsets.US_ASCII),
                        expectedAccept.getBytes(StandardCharsets.US_ASCII))) {
            throw new SecurityAlertException(
                    "Invalid Sec-WebSocket-Accept header during handshake");
        }
    }

    static Map<String, Long> collectLiveResumeWatermarks(
            Map<String, TerminalSessionModel> sourceSessions) {
        Map<String, Long> watermarks = new LinkedHashMap<>();
        if (sourceSessions == null) {
            return watermarks;
        }
        for (Map.Entry<String, TerminalSessionModel> entry : sourceSessions.entrySet()) {
            TerminalSessionModel model = entry.getValue();
            String key = entry.getKey();
            // P1-AND-06: Exclude already-exited (!model.running()) cached tabs so dead tabs never
            // inflate pendingOfflineCatchupIds or trigger phantom '(2 tabs)' counts on reconnect.
            if (model != null
                    && model.running()
                    && key != null
                    && !key.isEmpty()
                    && !LocalDeviceShellSession.isLocalSessionId(key)) {
                long wm = model.outputWatermark();
                if (wm > 0L) {
                    watermarks.put(key, wm);
                }
            }
        }
        return watermarks;
    }

    private Map<String, Long> snapshotResumeWatermarks() {
        synchronized (sessionsById) {
            return collectLiveResumeWatermarks(sessionsById);
        }
    }

    private void performMutualAuthHandshake(
            long gen,
            OidcPkceAuthManager.AuthSession authSession,
            InputStream in,
            OutputStream out,
            PinnedEcdhE2eeChannel localE2ee)
            throws IOException {
        byte[] nonceBytes = new byte[16];
        secureRandom.nextBytes(nonceBytes);
        String clientNonceHex = LockHashEngine.encodeHex(nonceBytes);
        long timestampMs = System.currentTimeMillis();
        String clientAndroidIdHash = deviceGuard.computeClientAndroidIdHash();
        String clientDeviceSealHash = deviceGuard.computeClientDeviceSealHash();

        String transcript =
                "AUTH_HELLO|"
                        + authSession.idToken()
                        + "|"
                        + clientAndroidIdHash
                        + "|"
                        + clientDeviceSealHash
                        + "|"
                        + timestampMs
                        + "|"
                        + clientNonceHex
                        + "|"
                        + effectiveServerSpkiSha256Hex();
        String transcriptHmacHex =
                LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(config.installationSaltHex()), transcript);

        Map<String, Long> resumeWatermarks = snapshotResumeWatermarks();
        long highestSeq =
                lastAlertSeqSupplier != null ? lastAlertSeqSupplier.getAsLong() : 0L;
        Long lastAlertSeq = highestSeq > 0L ? highestSeq : null;

        try {
            WsEnvelope hello =
                    WsEnvelope.authHelloWithResume(
                            "auth-" + requestSeq.incrementAndGet(),
                            authSession.idToken(),
                            clientAndroidIdHash,
                            clientDeviceSealHash,
                            timestampMs,
                            clientNonceHex,
                            transcriptHmacHex,
                            resumeWatermarks,
                            lastAlertSeq);
            String outHello = WsEnvelopeCodec.encode(hello);
            if (localE2ee != null) {
                outHello = localE2ee.sealUtf8Frame(outHello);
            }
            writeMaskedFrameSync(out, OPCODE_TEXT, outHello.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IOException("Failed to build/seal AUTH_HELLO payload", e);
        }

        MtlsWsClientCodec.WsFrame responseFrame = readNextCompleteMessage(in, out);
        if (responseFrame == null || responseFrame.opcode != OPCODE_TEXT) {
            throw new IOException("Connection closed before AUTH_OK");
        }

        try {
            String rawRespText = new String(responseFrame.payload, StandardCharsets.UTF_8);
            if (localE2ee != null) {
                rawRespText = localE2ee.openUtf8Frame(rawRespText);
            }
            long clientNowWallMs = System.currentTimeMillis();
            WsEnvelope resp = WsEnvelopeCodec.decode(rawRespText);
            String type = resp.type();
            if (WsEnvelope.TYPE_AUTH_ERR.equals(type)
                    || WsEnvelope.TYPE_AUTH_ERROR.equals(type)
                    || WsEnvelope.TYPE_ERROR.equals(type)) {
                String code = resp.code() != null ? resp.code() : "";
                String msg = resp.message() != null ? resp.message() : "unauthorized";
                if ("AUTH_BUSY".equalsIgnoreCase(code) || "AUTH_REPLAY".equalsIgnoreCase(code)) {
                    throw new IOException("Transient handshake busy/skew (" + code + "): " + msg);
                }
                throw new SecurityAlertException("Workstation rejected AUTH_HELLO: " + msg);
            }
            if (!WsEnvelope.TYPE_AUTH_OK.equals(type)) {
                throw new SecurityAlertException("Expected AUTH_OK frame, received: " + type);
            }

            String serverNonceHex =
                    resp.serverNonceHex() != null ? resp.serverNonceHex() : "";
            String hostMacProofHmacHex =
                    resp.hostMacProofHmacHex() != null ? resp.hostMacProofHmacHex() : "";
            String rawExpectedHostMacKeyHex = config.expectedHostMacProofHash();
            String expectedHostMacKeyHex =
                    rawExpectedHostMacKeyHex == null ? "" : rawExpectedHostMacKeyHex.trim();

            if (!expectedHostMacKeyHex.isEmpty()) {
                if (serverNonceHex.isEmpty() || hostMacProofHmacHex.isEmpty()) {
                    throw new SecurityAlertException(
                            "Missing workstation MAC proof HMAC in AUTH_OK");
                }
                String macProofTranscript =
                        "AUTH_OK|"
                                + clientNonceHex
                                + "|"
                                + serverNonceHex
                                + "|"
                                + effectiveServerSpkiSha256Hex();
                String expectedProof =
                        LockHashEngine.hmacSha256Hex(
                                LockHashEngine.decodeHex(expectedHostMacKeyHex), macProofTranscript);
                if (!LockHashEngine.constantTimeEqualsHex(expectedProof, hostMacProofHmacHex)) {
                    throw new SecurityAlertException(
                            "Workstation MAC proof verification failed! Terminating mTLS tunnel.");
                }
            } else if (config.lockedProductionBuild()) {
                throw new SecurityAlertException(
                        "Locked build missing expected workstation MAC proof key.");
            }

            Long srvTs =
                    resp.serverTimestampMs() != null
                            ? resp.serverTimestampMs()
                            : resp.timestampMs();
            if (srvTs != null && srvTs > 0L) {
                final long sampleSrvTs = srvTs;
                mainHandler.post(
                        () -> listener.onServerClockSample(sampleSrvTs, clientNowWallMs));
            }

            updateHostSudoMetadataFromFrame(
                    resp.sudoSupported(),
                    resp.allowSudo(),
                    resp.hostOsFamily(),
                    resp.daemonRestartNeededForSudo(),
                    true);
            reconcileSessionList(resp.sessions(), gen, true, null, resumeWatermarks);
        } catch (SecurityAlertException sec) {
            throw sec;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IOException("AUTH_OK E2EE/JSON stream interrupted: " + e.getMessage(), e);
        }
    }

    private void readLoop(
            final long gen,
            final InputStream in,
            final OutputStream out,
            final PinnedEcdhE2eeChannel localE2ee)
            throws IOException {
        while (isCurrentGeneration(gen)) {
            MtlsWsClientCodec.WsFrame message = readNextCompleteMessage(in, out);
            if (message == null || !isCurrentGeneration(gen)) {
                break;
            }
            if (message.opcode == OPCODE_TEXT || message.opcode == OPCODE_BINARY) {
                String text = new String(message.payload, StandardCharsets.UTF_8);
                if (localE2ee != null) {
                    try {
                        text = localE2ee.openUtf8Frame(text);
                    } catch (GeneralSecurityException secEx) {
                        throw new IOException(
                                "E2EE tunnel stream reset - renegotiating session", secEx);
                    }
                }
                handleApplicationJson(gen, text);
            }
        }
    }

    private void handleApplicationJson(long gen, String jsonText) {
        if (!isCurrentGeneration(gen)) {
            return;
        }
        try {
            WsEnvelope msg = WsEnvelopeCodec.decode(jsonText);
            String type = msg.type();
            switch (type) {
                case WsEnvelope.TYPE_SESSION_LIST: {
                    updateHostSudoMetadataFromFrame(
                            msg.sudoSupported(),
                            msg.allowSudo(),
                            msg.hostOsFamily(),
                            msg.daemonRestartNeededForSudo(),
                            true);
                    String createdId =
                            msg.createdSessionId() != null ? msg.createdSessionId() : "";
                    reconcileSessionList(
                            msg.sessions(), gen, false, msg.requestId(), Collections.emptyMap());
                    notifySessionsUpdated(createdId.isEmpty() ? null : createdId);
                    scheduleCoalescedTerminalFrame();
                    break;
                }
                case WsEnvelope.TYPE_SESSION_STARTED:
                case WsEnvelope.TYPE_SESSION_UPDATED: {
                    TerminalSessionModel model = upsertSessionFromEnvelopeOrRaw(msg, jsonText);
                    String createdId =
                            WsEnvelope.TYPE_SESSION_STARTED.equals(type) && model != null
                                    ? model.sessionId()
                                    : null;
                    if (model != null) {
                        notifySessionsUpdated(createdId);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_OUTPUT: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    boolean isReplay = Boolean.TRUE.equals(msg.isReplay());
                    boolean partialReplay = msg.isPartialReplay();
                    boolean replayComplete = Boolean.TRUE.equals(msg.replayComplete());
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        byte[] rawChunk =
                                (msg.dataBase64() != null && !msg.dataBase64().isEmpty())
                                        ? msg.decodeDataBytes()
                                        : null;
                        String data = msg.data() != null ? msg.data() : "";
                        Predicate<TerminalSessionModel> resizePred = this.allowAutoViewportResize;
                        boolean allowResize = (resizePred != null) && resizePred.test(session);
                        session.applySessionOutputFrame(
                                gen,
                                rawChunk,
                                data,
                                isReplay,
                                partialReplay,
                                replayComplete,
                                viewportCols,
                                viewportRows,
                                allowResize,
                                msg.startOffset(),
                                msg.endOffset());
                        if (!isReplay) {
                            java.util.List<String> hostReplies = session.buffer().drainHostReplies();
                            for (int i = 0; i < hostReplies.size(); i++) {
                                sendInput(sessionId, hostReplies.get(i));
                            }
                        }
                        if (session.isHoldingRedrawFreeze()) {
                            scheduleRedrawFreezeSettleCheck();
                        }
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        Predicate<TerminalSessionModel> resizePred = this.allowAutoViewportResize;
                        boolean allowResize = (resizePred != null) && resizePred.test(session);
                        session.onWatermarkedReplayComplete(
                                gen,
                                msg.isPartialReplay(),
                                msg.endOffset(),
                                viewportCols,
                                viewportRows,
                                allowResize);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_ACTIVITY_STATE: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        if (msg.activityState() != null) {
                            session.setActivityState(msg.activityState());
                        }
                        if (msg.activeCommand() != null) {
                            session.setActiveCommand(msg.activeCommand());
                        }
                        if (msg.agentKind() != null) {
                            session.setServerAgentKind(msg.agentKind());
                        } else if (TerminalSessionModel.STATE_IDLE.equalsIgnoreCase(
                                        msg.activityState())
                                && isPlainShellActiveCommand(msg.activeCommand())) {
                            session.setServerAgentKind("");
                        }
                        session.updateSubagentRoster(
                                msg.activeSubagentCount(),
                                msg.hiddenSubagentCount(),
                                msg.subagents());
                        if (msg.questionPrompt() != null) {
                            session.setLatestQuestionPrompt(msg.questionPrompt());
                        } else {
                            session.clearQuestionPrompt();
                        }
                        notifySessionsUpdated(null);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_RENAME: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    String newTitle = msg.title() != null ? msg.title().trim() : "";
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        session.setCustomTitleLocal(newTitle);
                        postToUi(
                                () -> {
                                    if (listener != null) {
                                        listener.onServerCustomTitleSynced(
                                                sessionId, newTitle, !newTitle.isEmpty());
                                    }
                                });
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_ALERT: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (sessionId.isEmpty() || LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    String fallbackTitle =
                            (session != null) ? session.displayTitle() : sessionId;
                    String rawTitle = msg.title();
                    String cleanTitle =
                            (rawTitle == null || rawTitle.trim().isEmpty())
                                    ? fallbackTitle
                                    : TerminalAgentStateDetector.sanitizeAndRedact(
                                            rawTitle.trim(), 200);
                    String alertKind =
                            msg.alertKind() != null && !msg.alertKind().trim().isEmpty()
                                    ? msg.alertKind().trim()
                                    : WsEnvelope.ALERT_TASK_FINISHED;
                    String alertMsg =
                            msg.message() != null
                                    ? TerminalAgentStateDetector.redactSecretsIfPresent(msg.message())
                                    : "";
                    long timestampMs =
                            msg.timestampMs() != null
                                    ? msg.timestampMs()
                                    : System.currentTimeMillis();
                    long alertSeq = msg.alertSeq() != null ? msg.alertSeq() : 0L;
                    String defaultState =
                            WsEnvelope.ALERT_NEEDS_INPUT.equals(alertKind)
                                    ? TerminalSessionModel.STATE_NEEDS_INPUT
                                    : (WsEnvelope.ALERT_SESSION_EXITED.equals(alertKind)
                                            ? TerminalSessionModel.STATE_IDLE
                                            : TerminalSessionModel.STATE_TASK_FINISHED);
                    String activityState =
                            msg.activityState() != null ? msg.activityState() : defaultState;
                    String activeCommand =
                            msg.activeCommand() != null
                                    ? TerminalAgentStateDetector.sanitizeAndRedact(
                                            msg.activeCommand(), 200)
                                    : (session != null ? session.activeCommand() : "");
                    int exitCode =
                            msg.exitCode() != null
                                    ? msg.exitCode()
                                    : (session != null ? session.exitCode() : 0);
                    TerminalAgentStateDetector.AgentQuestionPrompt resolvedPrompt =
                            msg.questionPrompt();
                    if (resolvedPrompt == null
                            && WsEnvelope.ALERT_NEEDS_INPUT.equals(alertKind)
                            && !alertMsg.trim().isEmpty()) {
                        resolvedPrompt =
                                new TerminalAgentStateDetector.AgentQuestionPrompt(
                                        alertMsg.trim(),
                                        TerminalAgentStateDetector.PROMPT_KIND_FREE_TEXT,
                                        Collections.emptyList());
                    }
                    if (session != null) {
                        if (WsEnvelope.ALERT_SESSION_EXITED.equals(alertKind)) {
                            session.markExited(exitCode);
                        } else {
                            session.setActivityState(activityState);
                            session.setActiveCommand(activeCommand);
                            if (msg.agentKind() != null) {
                                session.setServerAgentKind(msg.agentKind());
                            } else if (TerminalSessionModel.STATE_IDLE.equalsIgnoreCase(
                                            activityState)
                                    && isPlainShellActiveCommand(activeCommand)) {
                                session.setServerAgentKind("");
                            }
                            if (msg.activeSubagentCount() > 0
                                    || msg.hiddenSubagentCount() > 0
                                    || !msg.subagents().isEmpty()
                                    || WsEnvelope.ALERT_TASK_FINISHED.equals(alertKind)
                                    || WsEnvelope.ALERT_NEEDS_INPUT.equals(alertKind)) {
                                session.updateSubagentRoster(
                                        msg.activeSubagentCount(),
                                        msg.hiddenSubagentCount(),
                                        msg.subagents());
                            }
                            if (WsEnvelope.ALERT_NEEDS_INPUT.equals(alertKind)) {
                                if (resolvedPrompt != null) {
                                    session.setLatestQuestionPrompt(resolvedPrompt);
                                } else {
                                    session.clearQuestionPrompt();
                                }
                            } else {
                                session.clearQuestionPrompt();
                            }
                        }
                    }
                    final SessionAlertEvent alertEvent =
                            new SessionAlertEvent(
                                    sessionId,
                                    cleanTitle,
                                    alertKind,
                                    alertMsg,
                                    timestampMs,
                                    alertSeq,
                                    activityState,
                                    activeCommand,
                                    exitCode,
                                    resolvedPrompt);
                    mainHandler.post(() -> listener.onSessionAlert(alertEvent));
                    if (session != null) {
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_EXITED: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
                        break;
                    }
                    int exitCode = msg.exitCode() != null ? msg.exitCode() : 0;
                    pendingOfflineCatchupIds.remove(sessionId);
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    final String exitTitle =
                            (session != null) ? session.displayTitle() : sessionId;
                    if (session != null) {
                        session.markExited(exitCode);
                        session.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[90m[Process exited with code "
                                                + exitCode
                                                + "]\u001B[0m\r\n");
                        notifySessionsUpdated(null);
                        scheduleCoalescedTerminalFrame();
                    }
                    if (!sessionId.isEmpty()) {
                        mainHandler.post(
                                () -> listener.onSessionExited(sessionId, exitTitle, exitCode));
                    }
                    break;
                }
                case WsEnvelope.TYPE_PING: {
                    enqueueEnvelopeIfConnected(WsEnvelope.pong(msg.requestId()));
                    break;
                }
                case WsEnvelope.TYPE_PONG: {
                    long clientNowWallMs = System.currentTimeMillis();
                    long sentElapsed = this.lastOutboundPingElapsedMs;
                    if (sentElapsed > 0L) {
                        this.lastPingRttMs =
                                Math.max(0L, SystemClock.elapsedRealtime() - sentElapsed);
                        scheduleCoalescedTerminalFrame();
                    }
                    Long srvTs =
                            msg.serverTimestampMs() != null
                                    ? msg.serverTimestampMs()
                                    : msg.timestampMs();
                    if (srvTs != null && srvTs > 0L) {
                        final long sampleSrvTs = srvTs;
                        mainHandler.post(
                                () ->
                                        listener.onServerClockSample(
                                                sampleSrvTs, clientNowWallMs));
                    }
                    break;
                }
                case WsEnvelope.TYPE_SERVER_HEALTH: {
                    WsEnvelope.ServerHealthSnapshot health = msg.serverHealth();
                    if (health != null) {
                        updateHostSudoMetadataFromFrame(
                                health.sudoSupported(),
                                health.allowSudo(),
                                health.hostOsFamily(),
                                health.daemonRestartNeededForSudo(),
                                true);
                    }
                    long srvTs =
                            msg.serverTimestampMs() != null
                                    ? msg.serverTimestampMs()
                                    : System.currentTimeMillis();
                    if (health != null) {
                        mainHandler.post(() -> listener.onServerHealth(srvTs, health));
                    }
                    break;
                }
                case WsEnvelope.TYPE_ERROR: {
                    String errMsg =
                            msg.message() != null
                                    ? msg.message()
                                    : "Workstation protocol error";
                    postProtocolError(errMsg);
                    break;
                }
                case WsEnvelope.TYPE_AGUI_INTERRUPT: {
                    final String interruptJson = msg.data() != null ? msg.data() : "";
                    if (!interruptJson.isEmpty()
                            && interruptJson.length() <= io.shafthq.chaosterm.core.AguiInterruptEnvelope.MAX_PAYLOAD_CHARS) {
                        try {
                            io.shafthq.chaosterm.core.AguiInterruptEnvelope.parseSseOrNdjson(interruptJson);
                            mainHandler.post(() -> listener.onAguiInterrupt(interruptJson));
                        } catch (IllegalArgumentException ignored) {
                            postProtocolError("Malformed AG-UI interrupt");
                        }
                    }
                    break;
                }
                case WsEnvelope.TYPE_STOP_ACK: {
                    final String ackJson = msg.data() != null ? msg.data() : "";
                    mainHandler.post(() -> listener.onEmergencyStopAck(ackJson));
                    break;
                }
                case WsEnvelope.TYPE_INTERRUPT_RESOLVED: {
                    final String interruptId = msg.data() != null ? msg.data() : "";
                    final String decision = msg.message() != null ? msg.message() : "";
                    mainHandler.post(() -> listener.onInterruptResolved(interruptId, decision));
                    break;
                }
                case WsEnvelope.TYPE_STREAMING_LEASE: {
                    long ttl = 0L;
                    try {
                        ttl = Long.parseLong(msg.data() == null ? "0" : msg.data().trim());
                    } catch (NumberFormatException ignored) {
                        ttl = 0L;
                    }
                    final long remainingTtlMs = ttl;
                    final String denialLayer = msg.message() != null ? msg.message() : "";
                    mainHandler.post(() -> listener.onStreamingLease(remainingTtlMs, denialLayer));
                    break;
                }
                case WsEnvelope.TYPE_OVERLAY_OP: {
                    final String resultJson = msg.data() != null ? msg.data() : "";
                    mainHandler.post(() -> listener.onOverlayOpResult(resultJson));
                    break;
                }
                case WsEnvelope.TYPE_FILE_PASTE: {
                    final String pasteSid = msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (LocalDeviceShellSession.isLocalSessionId(pasteSid)) {
                        break;
                    }
                    final String ctrlJson = msg.data() != null ? msg.data() : "";
                    postToUi(
                            () -> {
                                if (listener != null) {
                                    listener.onFilePasteResult(pasteSid, ctrlJson);
                                }
                            });
                    break;
                }
                case WsEnvelope.TYPE_COMPANION_HUD: {
                    final String hudJson = msg.data() != null ? msg.data() : "";
                    final CompanionHudAlerts.Snapshot snapshot =
                            CompanionHudAlerts.parseStatusJson(hudJson);
                    final MobileOverlayInspectors.Snapshot overlay =
                            MobileOverlayInspectors.parseStatusJson(hudJson);
                    mainHandler.post(() -> {
                        listener.onCompanionHud(snapshot);
                        listener.onMobileOverlay(overlay);
                    });
                    break;
                }
                case WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT: {
                    final String snapJson = msg.data() != null ? msg.data() : "";
                    if (!snapJson.isEmpty()) {
                        try {
                            final List<FleetHostPeerContract.PeerHost> peers =
                                    FleetHostPeerContract.decodeSnapshot(snapJson);
                            postToUi(
                                    () -> {
                                        if (listener != null) {
                                            listener.onFleetHostsSnapshot(peers);
                                        }
                                    });
                        } catch (IllegalArgumentException ignored) {
                            postProtocolError("Malformed fleet hosts snapshot");
                        }
                    }
                    break;
                }
                case WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT: {
                    final String wakeJson = msg.data() != null ? msg.data() : "";
                    if (!wakeJson.isEmpty()) {
                        try {
                            final FleetHostPeerContract.WakeOnReconnectNotice notice =
                                    FleetHostPeerContract.decodeWakeNoticeJson(wakeJson);
                            postToUi(
                                    () -> {
                                        if (listener != null) {
                                            listener.onFleetWakeOnReconnect(notice);
                                        }
                                    });
                        } catch (IllegalArgumentException ignored) {
                            postProtocolError("Malformed fleet wake-on-reconnect notice");
                        }
                    }
                    break;
                }
                default:
                    break;
            }
        } catch (IllegalArgumentException e) {
            postProtocolError("Malformed frame from workstation server");
        }
    }

    static boolean isPartialDiskSnapshot(long outputWatermark, byte[] rawAnsiTail) {
        int tailLen = (rawAnsiTail != null) ? rawAnsiTail.length : 0;
        return outputWatermark <= 0L || outputWatermark > tailLen;
    }

    private void reconcileSessionList(
            List<SessionSummary> summaries,
            long gen,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks) {
        if (summaries == null) {
            return;
        }
        synchronized (sessionsById) {
            if (gen > 0L && gen != connectionGeneration.get()) {
                return;
            }
            List<SessionSummary> effectiveSummaries =
                    filterOptimisticallyStoppedSummaries(
                            summaries,
                            recentlyStoppedExpiryNanosById,
                            listRequestId,
                            isInitialAuthOk,
                            System.nanoTime());
            reconcileSessionMapWithPendingCatchup(
                    sessionsById,
                    pendingOfflineCatchupIds,
                    effectiveSummaries,
                    gen,
                    this.quietWatchMode,
                    isInitialAuthOk,
                    listRequestId,
                    sentResumeWatermarks,
                    (id, syncedTitle, locked) ->
                            postToUi(
                                    () -> {
                                        if (listener != null) {
                                            listener.onServerCustomTitleSynced(
                                                    id, syncedTitle, locked);
                                        }
                                    }));
        }
    }

    @FunctionalInterface
    interface CustomTitleSyncHook {
        void onCustomTitleSynced(String sessionId, String syncedTitle, boolean locked);
    }

    static void reconcileSessionMapWithPendingCatchup(
            Map<String, TerminalSessionModel> sessionsById,
            Set<String> pendingOfflineCatchupIds,
            List<SessionSummary> summaries,
            long gen,
            boolean quietWatchMode,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks) {
        reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingOfflineCatchupIds,
                summaries,
                gen,
                quietWatchMode,
                isInitialAuthOk,
                listRequestId,
                sentResumeWatermarks,
                null);
    }

    static void reconcileSessionMapWithPendingCatchup(
            Map<String, TerminalSessionModel> sessionsById,
            Set<String> pendingOfflineCatchupIds,
            List<SessionSummary> summaries,
            long gen,
            boolean quietWatchMode,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks,
            CustomTitleSyncHook titleSyncHook) {
        if (summaries == null) {
            return;
        }
        if (isInitialAuthOk) {
            pendingOfflineCatchupIds.clear();
        } else if (listRequestId != null && !listRequestId.trim().isEmpty()) {
            // Barriered post-catch-up initial SESSION_LIST (or explicit refresh) arrived; any ID
            // still pending was already expired on the server and will not emit SESSION_EXITED.
            pendingOfflineCatchupIds.clear();
        }
        Map<String, TerminalSessionModel> nextMap = new LinkedHashMap<>();
        for (int i = 0; i < summaries.size(); i++) {
            SessionSummary s = summaries.get(i);
            if (s == null
                    || s.sessionId() == null
                    || s.sessionId().isEmpty()
                    || LocalDeviceShellSession.isLocalSessionId(s.sessionId())) {
                continue;
            }
            String id = s.sessionId();
            pendingOfflineCatchupIds.remove(id);
            TerminalSessionModel existing = sessionsById.get(id);
            boolean hadResumeWatermark =
                    sentResumeWatermarks != null && sentResumeWatermarks.containsKey(id);
            TerminalSessionModel updated = applySummaryToModelStatic(existing, s, titleSyncHook);
            if (isInitialAuthOk
                    && gen > 0L
                    && !quietWatchMode
                    && !hadResumeWatermark
                    && updated.lastReplayGeneration() != gen) {
                updated.prepareForReplayGeneration(gen);
            }
            nextMap.put(id, updated);
        }
        if (isInitialAuthOk && sentResumeWatermarks != null) {
            for (String resumedId : sentResumeWatermarks.keySet()) {
                if (!nextMap.containsKey(resumedId)) {
                    TerminalSessionModel prev = sessionsById.get(resumedId);
                    if (prev != null && prev.running()) {
                        prev.setCachedOfflineSnapshot(false);
                        nextMap.put(resumedId, prev);
                        pendingOfflineCatchupIds.add(resumedId);
                    }
                }
            }
        } else if (!pendingOfflineCatchupIds.isEmpty()) {
            for (String pendingId : new ArrayList<>(pendingOfflineCatchupIds)) {
                if (!nextMap.containsKey(pendingId)) {
                    TerminalSessionModel prev = sessionsById.get(pendingId);
                    if (prev != null && prev.running()) {
                        nextMap.put(pendingId, prev);
                    } else {
                        pendingOfflineCatchupIds.remove(pendingId);
                    }
                }
            }
        }
        for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
            String id = entry.getKey();
            TerminalSessionModel localModel = entry.getValue();
            if (LocalDeviceShellSession.isLocalSessionId(id) && localModel != null) {
                pendingOfflineCatchupIds.remove(id);
                nextMap.put(id, localModel);
            }
        }
        sessionsById.clear();
        sessionsById.putAll(nextMap);
    }

    private TerminalSessionModel upsertSessionFromEnvelopeOrRaw(
            WsEnvelope env, String rawJsonText) {
        Map<String, Object> root = StrictJson.parseObject(rawJsonText);
        Map<?, ?> nested = StrictJson.optMap(root, "session");
        Map<?, ?> targetMap = (nested != null) ? nested : root;
        String id = StrictJson.optString(targetMap, "sessionId");
        if (id == null || id.trim().isEmpty()) {
            id = env.sessionId();
        }
        if (id == null || id.trim().isEmpty()) {
            return null;
        }
        String cleanId = id.trim();
        if (LocalDeviceShellSession.isLocalSessionId(cleanId)) {
            return null;
        }
        String rawTitle = StrictJson.optString(targetMap, "title");
        String title =
                rawTitle == null
                        ? null
                        : TerminalAgentStateDetector.sanitizeAndRedact(rawTitle, 200);
        String backend = StrictJson.optString(targetMap, "backend");
        String cwd = StrictJson.optString(targetMap, "cwd");
        String shell = StrictJson.optString(targetMap, "shell");
        Boolean runningBox = StrictJson.optBool(targetMap, "running");
        if (runningBox == null) {
            runningBox = StrictJson.optBool(targetMap, "alive");
        }
        boolean running = (runningBox == null) || runningBox;
        int exitCode = StrictJson.optIntOrDefault(targetMap, "exitCode", 0);
        boolean partial = Boolean.TRUE.equals(StrictJson.optBool(targetMap, "partialReplay"));
        String replay = StrictJson.optString(targetMap, "replay");
        boolean customLocked =
                Boolean.TRUE.equals(StrictJson.optBool(targetMap, "customTitleLocked"));

        synchronized (sessionsById) {
            TerminalSessionModel existing = sessionsById.get(cleanId);
            int fallbackCols = (existing != null) ? existing.serverCols() : 80;
            int fallbackRows = (existing != null) ? existing.serverRows() : 24;
            int cols = StrictJson.optIntOrDefault(targetMap, "cols", fallbackCols);
            int rows = StrictJson.optIntOrDefault(targetMap, "rows", fallbackRows);

            TerminalSessionModel target = existing;
            if (target == null) {
                target =
                        new TerminalSessionModel(
                                cleanId,
                                title != null ? title : "chaos-shell",
                                backend != null ? backend : "PTY",
                                cwd != null ? cwd : "~",
                                shell != null ? shell : "/bin/bash",
                                running,
                                exitCode,
                                partial,
                                cols,
                                rows);
            } else {
                target.setCachedOfflineSnapshot(false);
                target.updateMetadata(title, backend, cwd, shell, running, exitCode, partial);
                if (WsEnvelope.TYPE_SESSION_STARTED.equals(env.type())) {
                    target.setMobileOriginSession(true);
                }
                target.updateServerGeometry(cols, rows);
            }
            boolean wasCustomLocked = target.isCustomTitleLocked();
            target.setCustomTitleLocked(customLocked);
            if (customLocked && title != null && !title.trim().isEmpty()) {
                final String syncedTitle = title.trim();
                mainHandler.post(
                        () -> listener.onServerCustomTitleSynced(cleanId, syncedTitle, true));
            } else if (wasCustomLocked && !customLocked) {
                mainHandler.post(
                        () -> listener.onServerCustomTitleSynced(cleanId, "", false));
            }
            String actState = StrictJson.optString(targetMap, "activityState");
            if (actState != null) {
                target.setActivityState(running ? actState : TerminalSessionModel.STATE_IDLE);
            } else if (!running) {
                target.setActivityState(TerminalSessionModel.STATE_IDLE);
            }
            String actCmd = StrictJson.optString(targetMap, "activeCommand");
            if (actCmd != null) {
                target.setActiveCommand(
                        running ? TerminalAgentStateDetector.sanitizeAndRedact(actCmd, 200) : "");
            } else if (!running) {
                target.setActiveCommand("");
            }
            String rawAgentKind = StrictJson.optString(targetMap, "agentKind");
            if (!running) {
                target.clearAgentKinds();
            } else if (rawAgentKind != null) {
                target.setServerAgentKind(rawAgentKind);
            } else if (TerminalSessionModel.STATE_IDLE.equalsIgnoreCase(actState)
                    && isPlainShellActiveCommand(actCmd)) {
                target.setServerAgentKind("");
            }
            if (!running) {
                target.updateSubagentRoster(0, 0, Collections.emptyList());
                target.clearQuestionPrompt();
            }
            if (replay != null && !replay.isEmpty()) {
                // Only seed inline summary replay if no streaming replay is active (prevents double-reset!).
                if (!target.isReplayInProgress() && target.outputWatermark() == 0L) {
                    target.buffer().resetForReplay(cols, rows);
                    target.buffer().appendAnsi(replay);
                }
            }
            sessionsById.put(cleanId, target);
            return target;
        }
    }

    private TerminalSessionModel applySummaryToModel(
            TerminalSessionModel existing, SessionSummary s) {
        return applySummaryToModelStatic(
                existing,
                s,
                (id, syncedTitle, locked) ->
                        mainHandler.post(
                                () -> listener.onServerCustomTitleSynced(id, syncedTitle, locked)));
    }

    private static TerminalSessionModel applySummaryToModelStatic(
            TerminalSessionModel existing, SessionSummary s, CustomTitleSyncHook titleSyncHook) {
        String id = s.sessionId();
        String title =
                (s.title() == null || s.title().trim().isEmpty()) ? "chaos-shell" : s.title();
        String backend =
                (s.backend() == null || s.backend().trim().isEmpty()) ? "PTY" : s.backend();
        String cwd = (s.cwd() == null || s.cwd().trim().isEmpty()) ? "~" : s.cwd();
        String shell = (existing != null) ? existing.shell() : "/bin/bash";
        boolean running = s.alive();
        int exitCode = s.exitCode();
        int cols = s.cols() > 0 ? s.cols() : ((existing != null) ? existing.serverCols() : 80);
        int rows = s.rows() > 0 ? s.rows() : ((existing != null) ? existing.serverRows() : 24);

        TerminalSessionModel target = existing;
        if (target == null) {
            target =
                    new TerminalSessionModel(
                            id, title, backend, cwd, shell, running, exitCode, false, cols, rows);
            target.setCachedOfflineSnapshot(false);
        } else {
            target.setCachedOfflineSnapshot(false);
            target.updateMetadata(
                    title, backend, cwd, shell, running, exitCode, target.partialReplay());
            target.updateServerGeometry(cols, rows);
        }
        boolean wasCustomLocked = target.isCustomTitleLocked();
        target.setCustomTitleLocked(s.customTitleLocked());
        if (titleSyncHook != null) {
            if (s.customTitleLocked() && !title.trim().isEmpty()) {
                titleSyncHook.onCustomTitleSynced(id, title.trim(), true);
            } else if (wasCustomLocked && !s.customTitleLocked()) {
                titleSyncHook.onCustomTitleSynced(id, "", false);
            }
        }
        target.setActivityState(running ? s.activityState() : TerminalSessionModel.STATE_IDLE);
        target.setActiveCommand(running ? s.activeCommand() : "");
        target.setServerAgentKind(running ? s.agentKind() : "");
        target.updateSubagentRoster(
                running ? s.activeSubagentCount() : 0,
                running ? s.hiddenSubagentCount() : 0,
                running ? s.subagents() : Collections.emptyList());
        if (running && s.questionPrompt() != null) {
            target.setLatestQuestionPrompt(s.questionPrompt());
        } else {
            target.clearQuestionPrompt();
        }
        return target;
    }

    private static boolean isPlainShellActiveCommand(String cmd) {
        if (cmd == null) {
            return false;
        }
        String norm = cmd.trim().toLowerCase(Locale.ROOT);
        if (norm.isEmpty()) {
            return true;
        }
        int lastSlash = Math.max(norm.lastIndexOf('/'), norm.lastIndexOf('\\'));
        if (lastSlash >= 0 && lastSlash + 1 < norm.length()) {
            norm = norm.substring(lastSlash + 1);
        }
        return switch (norm) {
            case "sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "csh", "tcsh", "ash", "nu",
                    "pwsh", "powershell", "cmd", "vim", "nvim", "vi", "less", "more", "htop",
                    "btop", "top", "man", "nano" -> true;
            default -> false;
        };
    }

    private void postToUi(Runnable action) {
        if (action == null) {
            return;
        }
        if (mainHandler != null) {
            mainHandler.post(action);
        } else {
            action.run();
        }
    }

    private void scheduleCoalescedTerminalFrame() {
        if (uiFrameScheduled.compareAndSet(false, true)) {
            if (mainHandler != null) {
                mainHandler.postDelayed(coalescedUiDispatch, FRAME_COALESCE_MS);
            } else {
                uiFrameScheduled.set(false);
                if (listener != null) {
                    listener.onTerminalFrameBatch();
                }
            }
        }
    }

    private void notifyUserSentInput(String sessionId) {
        if (listener == null || sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        if (mainHandler == null || Looper.myLooper() == Looper.getMainLooper()) {
            listener.onUserSentInput(sessionId);
        } else {
            mainHandler.post(() -> listener.onUserSentInput(sessionId));
        }
    }

    private void notifySessionsUpdated(String newlyStartedSessionId) {
        List<TerminalSessionModel> copy = snapshotSessions();
        postToUi(
                () -> {
                    if (listener != null) {
                        listener.onSessionsUpdated(copy, newlyStartedSessionId);
                    }
                });
    }

    private void postProtocolError(String message) {
        postToUi(
                () -> {
                    if (listener != null) {
                        listener.onProtocolError(message);
                    }
                });
    }

    private void abortWithSecurityAlert(long expectedGen, String fatalMessage) {
        synchronized (this) {
            if (!isCurrentGeneration(expectedGen)) {
                return;
            }
            connectionGeneration.incrementAndGet();
            desiredConnected.set(false);
            authenticated.set(false);
            this.handshakeInFlight = false;
            cancelScheduledReconnect();
            cancelKeepalive();
        }
        markAllSessionsDisconnected();
        closeActiveSocketQuietly();
        mainHandler.post(() -> listener.onSecurityAlert(fatalMessage));
    }

    private synchronized void scheduleExponentialReconnect(String reason) {
        if (!desiredConnected.get()) {
            return;
        }
        cancelScheduledReconnect();
        if (!transportNetworkAvailable.get()) {
            mainHandler.post(
                    () ->
                            listener.onOfflineReconnecting(
                                    1, 0L, reason + " (awaiting validated network)"));
            return;
        }
        transportRetry.onDrop();
        reconnectAttempt = Math.max(1, transportRetry.attempts());
        int shift = Math.min(reconnectAttempt - 1, 3);
        long baseDelayMs = Math.min(8_000L, 1_000L * (1L << shift));
        long jitterMs = secureRandom.nextInt(400);
        final long totalDelayMs = baseDelayMs + jitterMs;
        final int attemptNum = reconnectAttempt;

        mainHandler.post(() -> listener.onOfflineReconnecting(attemptNum, totalDelayMs, reason));
        if (!scheduler.isShutdown()) {
            try {
                reconnectFuture =
                        scheduler.schedule(
                                () -> {
                                    try {
                                        startConnectionAttempt();
                                    } catch (Throwable ignored) {
                                    }
                                },
                                totalDelayMs,
                                TimeUnit.MILLISECONDS);
            } catch (RejectedExecutionException ignored) {
                reconnectFuture = null;
            }
        }
    }

    private synchronized void cancelScheduledReconnect() {
        if (reconnectFuture != null) {
            reconnectFuture.cancel(false);
            reconnectFuture = null;
        }
    }

    private synchronized void startKeepalivePing(final long gen, long initialDelaySeconds) {
        cancelKeepalive();
        if (scheduler.isShutdown()) {
            return;
        }
        long intervalSeconds = effectivePingIntervalSeconds();
        long safeInitialDelay = Math.max(1L, initialDelaySeconds);
        try {
            keepaliveFuture =
                    scheduler.scheduleAtFixedRate(
                            () -> {
                                try {
                                    if (!authenticated.get() || gen != connectionGeneration.get()) {
                                        return;
                                    }
                                    long idleNanos = System.nanoTime() - lastInboundFrameNanos;
                                    long watchdogLimitMs = effectiveReadTimeoutMs() + 5_000L;
                                    if (idleNanos
                                            > TimeUnit.MILLISECONDS.toNanos(watchdogLimitMs)) {
                                        closeActiveSocketQuietly();
                                        return;
                                    }
                                    enqueueControlFrame(
                                            OPCODE_PING,
                                            "keepalive".getBytes(StandardCharsets.US_ASCII));
                                    if (!quietWatchMode) {
                                        enqueueEnvelopeIfConnected(
                                                WsEnvelope.ping(
                                                        "ping-" + requestSeq.incrementAndGet()));
                                    }
                                } catch (Throwable ignored) {
                                }
                            },
                            safeInitialDelay,
                            intervalSeconds,
                            TimeUnit.SECONDS);
        } catch (RejectedExecutionException ignored) {
            keepaliveFuture = null;
        }
    }

    private synchronized void cancelKeepalive() {
        if (keepaliveFuture != null) {
            keepaliveFuture.cancel(false);
            keepaliveFuture = null;
        }
    }

    private void enqueueEnvelope(WsEnvelope env) {
        if (this.outboundFrameObserver != null) {
            if (!authenticated.get()) {
                postProtocolError("Not connected to workstation mTLS endpoint");
                return;
            }
            this.outboundFrameObserver.accept(WsEnvelopeCodec.encode(env));
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            postProtocolError("Not connected to workstation mTLS endpoint");
            return;
        }
        dispatchPlainJsonToTransport(tp, WsEnvelopeCodec.encode(env));
    }

    private void enqueueEnvelopeIfConnected(WsEnvelope env) {
        if (this.outboundFrameObserver != null) {
            if (!authenticated.get()) {
                return;
            }
            this.outboundFrameObserver.accept(WsEnvelopeCodec.encode(env));
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return;
        }
        dispatchPlainJsonToTransport(tp, WsEnvelopeCodec.encode(env));
    }

    private void writePlainJsonSync(final ActiveTransport tp, final String plainJson)
            throws IOException, GeneralSecurityException {
        synchronized (socketWriteLock) {
            if (tp.generation != connectionGeneration.get()) {
                throw new IOException("Transport generation superseded");
            }
            String wireText = plainJson;
            if (tp.e2ee != null) {
                wireText = tp.e2ee.sealUtf8Frame(wireText);
            }
            writeMaskedFrameSync(tp.out, OPCODE_TEXT, wireText.getBytes(StandardCharsets.UTF_8));
        }
    }

    private boolean dispatchPlainJsonToTransport(final ActiveTransport tp, final String plainJson) {
        return safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        return;
                    }
                    try {
                        writePlainJsonSync(tp, plainJson);
                    } catch (IOException | GeneralSecurityException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    private void enqueueControlFrame(int opcode, byte[] payload) {
        final ActiveTransport tp = this.activeTransport;
        if (tp == null) {
            return;
        }
        safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        return;
                    }
                    try {
                        if (opcode == OPCODE_PING) {
                            lastOutboundPingElapsedMs = SystemClock.elapsedRealtime();
                        }
                        writeMaskedFrameSync(tp.out, opcode, payload);
                    } catch (IOException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    /**
     * Flushes RFC 6455 {@code OPCODE_CLOSE} (1000 Normal Closure) BEFORE closing the underlying
     * TLS socket in {@code finally}, eliminating close-frame vs {@code Socket.close()} races.
     */
    private void sendCloseFrameAndCloseSocketChained() {
        final ActiveTransport tp = this.activeTransport;
        final Socket sock = this.activeSocket;
        this.activeTransport = null;
        this.activeSocket = null;
        final Socket tpSock = (tp != null) ? tp.socket : null;
        if (tp == null && sock == null) {
            return;
        }
        Runnable closeTask =
                () -> {
                    try {
                        if (tp != null && tp.out != null && tpSock != null && !tpSock.isClosed()) {
                            byte[] normalClose = new byte[] {0x03, (byte) 0xE8};
                            writeMaskedFrameSync(tp.out, OPCODE_CLOSE, normalClose);
                        }
                    } catch (IOException | RuntimeException ignored) {
                    } finally {
                        if (tpSock != null) {
                            closeSocketQuietlyLocal(tpSock);
                        }
                        if (sock != null && sock != tpSock) {
                            closeSocketQuietlyLocal(sock);
                        }
                    }
                };
        if (!safeExecute(writeExecutor, closeTask)) {
            if (!safeExecute(socketCloseExecutor, closeTask)) {
                Thread fallback = new Thread(closeTask, "chaosterm-socket-close-fallback");
                fallback.setDaemon(true);
                fallback.start();
            }
        }
    }

    static void offloadBlockingSocketClose(
            ExecutorService closeExecutor, Socket primary, Socket secondary) {
        if (primary == null && secondary == null) {
            return;
        }
        Runnable closeTask =
                () -> {
                    if (primary != null) {
                        closeSocketQuietlyLocal(primary);
                    }
                    if (secondary != null && secondary != primary) {
                        closeSocketQuietlyLocal(secondary);
                    }
                };
        if (closeExecutor != null && !closeExecutor.isShutdown()) {
            try {
                closeExecutor.execute(closeTask);
                return;
            } catch (RejectedExecutionException ignored) {
                // Fall through to daemon close thread below.
            }
        }
        Thread fallback = new Thread(closeTask, "chaosterm-socket-close-fallback");
        fallback.setDaemon(true);
        fallback.start();
    }

    private void closeActiveSocketQuietly() {
        final ActiveTransport tp;
        final Socket sock;
        synchronized (this) {
            tp = this.activeTransport;
            sock = this.activeSocket;
            this.activeTransport = null;
            this.activeSocket = null;
        }
        final Socket tpSock = (tp != null) ? tp.socket : null;
        // CT-CRASH-03: Always offload SSLSocket.close() off the caller thread (even when invoked
        // from scheduler or synchronized startConnectionAttempt) so TLS close_notify stalls on
        // half-open mobile/tunnel sockets can never block MtlsWsClient.this monitor and ANR UI.
        offloadBlockingSocketClose(socketCloseExecutor, tpSock, sock);
    }

    private void writeMaskedFrameSync(OutputStream out, int opcode, byte[] payload)
            throws IOException {
        synchronized (socketWriteLock) {
            MtlsWsClientCodec.writeMaskedFrame(
                    out, opcode, payload, secureRandom, maskKeyScratch, maskScratchBuffer);
        }
    }

    private MtlsWsClientCodec.WsFrame readNextCompleteMessage(InputStream in, OutputStream out)
            throws IOException {
        return MtlsWsClientCodec.readNextCompleteMessage(
                in,
                new MtlsWsClientCodec.FrameControlListener() {
                    @Override
                    public void onInboundActivity() {
                        lastInboundFrameNanos = System.nanoTime();
                        if (healthySinceWallMs > 0L) {
                            transportRetry.onHealthy(System.currentTimeMillis());
                            if (transportRetry.attempts() == 0) {
                                reconnectAttempt = 0;
                            }
                        }
                    }

                    @Override
                    public void onPing(byte[] payload) {
                        enqueueControlFrame(OPCODE_PONG, payload);
                    }

                    @Override
                    public void onPong() {
                        long sentElapsed = MtlsWsClient.this.lastOutboundPingElapsedMs;
                        if (sentElapsed > 0L) {
                            MtlsWsClient.this.lastPingRttMs =
                                    Math.max(0L, SystemClock.elapsedRealtime() - sentElapsed);
                            scheduleCoalescedTerminalFrame();
                        }
                    }
                });
    }

    static void verifyPostHandshakeServerSessionPin(
            Socket sock, String expectedServerSpkiSha256Hex) throws SecurityAlertException {
        if (!(sock instanceof SSLSocket sslSock)) {
            throw new SecurityAlertException("Direct LAN mTLS requires an active SSLSocket");
        }
        SSLParameters sslParams = sslSock.getSSLParameters();
        if (sslParams == null
                || !"HTTPS".equalsIgnoreCase(sslParams.getEndpointIdentificationAlgorithm())) {
            throw new SecurityAlertException(
                    "Direct LAN mTLS SSLSocket missing HTTPS endpoint identification algorithm");
        }
        SSLSession session = sslSock.getSession();
        if (session == null
                || !session.isValid()
                || !PinnedMtlsFactory.TLS_PROTOCOL.equals(session.getProtocol())) {
            throw new SecurityAlertException(
                    "Rejected invalid or non-TLSv1.3 server session: "
                            + (session == null ? "null" : session.getProtocol()));
        }
        final Certificate[] peerCerts;
        try {
            peerCerts = session.getPeerCertificates();
        } catch (SSLPeerUnverifiedException ex) {
            throw new SecurityAlertException("Server peer certificate unverified after mTLS handshake");
        }
        if (peerCerts == null
                || peerCerts.length != 1
                || !(peerCerts[0] instanceof X509Certificate leaf)) {
            throw new SecurityAlertException(
                    "Server leaf certificate missing or non-singleton after mTLS handshake");
        }
        try {
            leaf.checkValidity();
        } catch (CertificateException ex) {
            throw new SecurityAlertException("Server leaf certificate expired or not yet valid");
        }
        if (leaf.getBasicConstraints() != -1) {
            throw new SecurityAlertException(
                    "Server leaf certificate must not assert CA BasicConstraints");
        }
        boolean[] keyUsage = leaf.getKeyUsage();
        if (keyUsage != null && keyUsage.length > 5 && keyUsage[5]) {
            throw new SecurityAlertException(
                    "Server leaf certificate must not assert KeyUsage keyCertSign");
        }
        if (!PinnedMtlsFactory.verifySpkiPinConstantTime(leaf, expectedServerSpkiSha256Hex)) {
            throw new SecurityAlertException("Server SPKI SHA-256 pin check failed post-handshake");
        }
    }

    private static String computeExpectedWsAccept(String wsKey) throws IOException {
        try {
            // Mandatory per RFC 6455 Section 1.3 / 4.2.2 (Sec-WebSocket-Accept over TLS 1.3 mTLS/E2EE).
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((wsKey + WS_GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.encodeToString(digest, Base64.NO_WRAP);
        } catch (GeneralSecurityException e) {
            throw new IOException("SHA-1 unavailable for RFC 6455 handshake", e);
        }
    }

    static final class SecurityAlertException extends IOException {
        SecurityAlertException(String message) {
            super(message);
        }
    }
}
