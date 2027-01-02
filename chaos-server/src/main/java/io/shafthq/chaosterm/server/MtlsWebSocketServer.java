package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.ClockSkewValidator;
import io.shafthq.chaosterm.core.EmergencyStopFrames;
import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.WsEnvelope;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import io.shafthq.chaosterm.server.fleet.AndroidFleetHostBridge;
import io.shafthq.chaosterm.server.fleet.FleetMeshPeerHandoffFrame;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Pure-Java 17 RFC 6455 WebSocket server running directly over TLS 1.3 SPKI-pinned mutual-TLS
 * ({@link SSLServerSocket}) and optional loopback mandatory-E2EE relay ({@link PinnedEcdhE2eeChannel}),
 * enforcing locked-build {@code transcriptHmacHex} + {@code >=32-hex} anti-replay nonces (RETRO-CARBON-07),
 * causal per-session output-before-exit frame ordering while preserving {@code ADV1-09} priority
 * {@code PONG} responses (RETRO-CARBON-08), sequence-watermarked reconnect delta catch-up, and proactive
 * server heartbeat eviction.
 */
public final class MtlsWebSocketServer implements AutoCloseable {

    public static final String RFC6455_ACCEPT_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    public static final int MAX_FRAME_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB DoS cap
    public static final int MAX_HTTP_HEADER_BYTES = 32 * 1024;
    public static final int MAX_HTTP_HEADER_LINE_BYTES = 8 * 1024;
    public static final long AUTH_HELLO_DEADLINE_MS = 5_000L;
    public static final int POST_AUTH_READ_TIMEOUT_MS = 120_000;
    public static final int DEFAULT_MAX_CONCURRENT_HANDSHAKES = 64;
    public static final long DEFAULT_PONG_TIMEOUT_MS = 15_000L;

    private static final int WS_OP_CONTINUATION = MtlsWebSocketWireCodec.WS_OP_CONTINUATION;
    private static final int WS_OP_TEXT = MtlsWebSocketWireCodec.WS_OP_TEXT;
    private static final int WS_OP_BINARY = MtlsWebSocketWireCodec.WS_OP_BINARY;
    private static final int WS_OP_CLOSE = MtlsWebSocketWireCodec.WS_OP_CLOSE;
    private static final int WS_OP_PING = MtlsWebSocketWireCodec.WS_OP_PING;
    private static final int WS_OP_PONG = MtlsWebSocketWireCodec.WS_OP_PONG;

    private static final int WS_CLOSE_NORMAL = MtlsWebSocketWireCodec.WS_CLOSE_NORMAL;
    private static final int WS_CLOSE_PROTOCOL_ERROR = MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR;
    private static final int WS_CLOSE_POLICY_VIOLATION = MtlsWebSocketWireCodec.WS_CLOSE_POLICY_VIOLATION;
    private static final int WS_CLOSE_MESSAGE_TOO_BIG = MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG;

    private static final long NONCE_REPLAY_WINDOW_MS = 120_000L;
    private static final long AUTH_TIMESTAMP_SKEW_WINDOW_MS = 60_000L;
    private static final int MAX_TRACKED_AUTH_NONCES = 4096;
    private static final int MIN_AUTH_NONCE_HEX_CHARS = 32;

    public record ExternalTunnelHealth(
            boolean cloudflaredAlive,
            long lastBeaconPublishAtMs,
            String lastBeaconStatus) {
        public static ExternalTunnelHealth idle() {
            return new ExternalTunnelHealth(false, 0L, "IDLE");
        }
    }

    private static final int MAX_WAKE_TRIGGERS_PER_WINDOW = 4;
    private static final long WAKE_RATE_LIMIT_WINDOW_MS = 10_000L;

    private final BuildLockConfig config;
    private final SSLServerSocket serverSocket;
    private final KernelArpMacGate arpMacGate;
    private final OidcTokenVerifier oidcVerifier;
    private final PtySessionManager ptyManager;
    private final ConcurrentHashMap<String, FleetMeshPeerHandoffFrame> fleetMeshPeers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, FleetHostPeerContract.NormalizedFleetHostDescriptor>
            normalizedFleetDescriptors = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, long[]> wakeRateWindowBySpki = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> remoteSessionWatermarks = new ConcurrentHashMap<>();
    private final ThreadLocal<Boolean> remoteExitHandledOnThread = new ThreadLocal<>();
    private volatile AndroidFleetHostBridge androidFleetHostBridge = new AndroidFleetHostBridge();
    private volatile boolean wakeOnReconnectEnabled = true;
    private volatile Consumer<FleetHostPeerContract.WakeOnReconnectNotice> wakeOnReconnectListener = null;
    private volatile String localServerSpkiHex = "";
    private volatile String wakeSigningKeyHex = "";
    private final ServerRetrospectiveStore retroStore;
    private final EmergencyStopLane emergencyStopLane = new EmergencyStopLane();
    private final VoiceIpcForwarder voiceIpcForwarder;
    private final AguiResumeGate aguiResumeGate = new AguiResumeGate();
    private final AguiIpcStore aguiIpcStore;
    private final RemoteFilePasteStore filePasteStore;
    private final java.util.concurrent.atomic.AtomicLong pasteConnectionSeq = new java.util.concurrent.atomic.AtomicLong(0L);
    private final Supplier<ExternalTunnelHealth> tunnelHealthSupplier;

    private final long authDeadlineMs;
    private final int postAuthIdleTimeoutMs;
    private volatile long pingIntervalMs;
    private volatile long pongTimeoutMs;
    private final long serverStartedAtMs = System.currentTimeMillis();

    private final Semaphore handshakePermits;
    private final ExecutorService connectionPool;
    private final ScheduledExecutorService heartbeatScheduler;
    private final Set<ClientConnection> authenticatedClients = ConcurrentHashMap.newKeySet();
    private final Set<Socket> openSockets = ConcurrentHashMap.newKeySet();
    private final ClockSkewValidator.NonceReplayCache authNonceCache =
            new ClockSkewValidator.NonceReplayCache(MAX_TRACKED_AUTH_NONCES, NONCE_REPLAY_WINDOW_MS);
    private final ClockSkewValidator.NonceReplayCache e2eeNonceCache =
            new ClockSkewValidator.NonceReplayCache(MAX_TRACKED_AUTH_NONCES, NONCE_REPLAY_WINDOW_MS);
    private final ClockSkewValidator.NonceReplayCache wakeNonceCache =
            new ClockSkewValidator.NonceReplayCache(
                    MAX_TRACKED_AUTH_NONCES,
                    FleetHostPeerContract.MAX_WAKE_AGE_MS
                            + FleetHostPeerContract.MAX_WAKE_FUTURE_SKEW_MS
                            + 1L);
    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicLong totalDroppedOutputBytes = new AtomicLong(0L);
    private final AtomicLong totalEvictedChunkCount = new AtomicLong(0L);
    private final ThreadLocal<ClientConnection> suppressListBroadcastForCaller = new ThreadLocal<>();

    private final PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity;
    private ServerSocket loopbackRelaySocket;
    private Thread relayAcceptThread;
    private final Consumer<List<SessionSummary>> sessionListBroadcastHook;
    private final Consumer<String> newSessionAutoAttachHook;
    private final BiConsumer<String, Integer> sessionExitBroadcastHook;
    private final PtySessionManager.SessionAlertListener sessionAlertBroadcastHook;
    private final PtySessionManager.SessionActivityStateListener sessionActivityStateBroadcastHook;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile boolean pauseOutputDrainForTesting = false;
    private volatile boolean pauseAfterFirstReplayChunkForTesting = false;
    private Thread acceptThread;

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            OidcTokenVerifier oidcVerifier,
            PtySessionManager ptyManager) throws IOException {
        this(config, sslContext, port, bindAddress, arpMacGate, oidcVerifier, ptyManager, null);
    }

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            OidcTokenVerifier oidcVerifier,
            PtySessionManager ptyManager,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity) throws IOException {
        this(
                config,
                sslContext,
                port,
                bindAddress,
                arpMacGate,
                oidcVerifier,
                ptyManager,
                serverIdentity,
                null,
                ServerRetrospectiveStore.inMemory(),
                ExternalTunnelHealth::idle);
    }

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            OidcTokenVerifier oidcVerifier,
            PtySessionManager ptyManager,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            RuntimeDaemonConfig runtimeConfig,
            ServerRetrospectiveStore retroStore,
            Supplier<ExternalTunnelHealth> tunnelHealthSupplier) throws IOException {
        this.serverIdentity = serverIdentity;
        this.config = Objects.requireNonNull(config, "config must not be null");
        Objects.requireNonNull(sslContext, "sslContext must not be null");
        this.arpMacGate = Objects.requireNonNull(arpMacGate, "arpMacGate must not be null");
        this.oidcVerifier = Objects.requireNonNull(oidcVerifier, "oidcVerifier must not be null");
        this.ptyManager = Objects.requireNonNull(ptyManager, "ptyManager must not be null");
        this.retroStore = (retroStore == null) ? ServerRetrospectiveStore.inMemory() : retroStore;
        this.tunnelHealthSupplier = (tunnelHealthSupplier == null)
                ? ExternalTunnelHealth::idle
                : tunnelHealthSupplier;
        this.voiceIpcForwarder = createVoiceIpcForwarder();
        this.aguiIpcStore = createAguiIpcStore();
        this.filePasteStore = new RemoteFilePasteStore(
                RemoteFilePasteStore.resolveDefaultStagingRoot(System.getenv()),
                RemoteFilePasteStore.resolveMaxBytes(System.getenv()),
                new RemoteFilePasteStore.SessionGateway() {
                    @Override
                    public boolean sessionExists(String sessionId) {
                        if (androidFleetHostBridge.hasActiveSession(sessionId)) {
                            return true;
                        }
                        return ptyManager.listSessions().stream()
                                .anyMatch(x -> x != null && sessionId.equals(x.sessionId()));
                    }

                    @Override
                    public java.nio.file.Path resolveActiveCwd(String sessionId) {
                        if (androidFleetHostBridge.hasActiveSession(sessionId)) {
                            return null;
                        }
                        return ptyManager.resolveActiveSessionCwd(sessionId);
                    }

                    @Override
                    public boolean isBracketedPasteActive(String sessionId) {
                        if (androidFleetHostBridge.hasActiveSession(sessionId)) {
                            return false;
                        }
                        return ptyManager.isSessionBracketedPasteActive(sessionId);
                    }

                    @Override
                    public boolean isWindowsShell(String sessionId) {
                        if (androidFleetHostBridge.hasActiveSession(sessionId)) {
                            return false;
                        }
                        return ptyManager.isSessionWindowsFallback(sessionId);
                    }

                    @Override
                    public void injectInput(String sessionId, byte[] utf8Bytes) throws IOException {
                        if (androidFleetHostBridge.hasActiveSession(sessionId)) {
                            throw new IOException(
                                    "Host-local file path injection is unsupported on remote Android sessions");
                        }
                        ptyManager.sendInput(sessionId, utf8Bytes);
                    }
                });
        this.androidFleetHostBridge.setOnAdbRefreshComplete(this::broadcastFleetHostsSnapshot);

        this.authDeadlineMs = (runtimeConfig != null)
                ? runtimeConfig.authDeadlineMs()
                : AUTH_HELLO_DEADLINE_MS;
        this.postAuthIdleTimeoutMs = (runtimeConfig != null)
                ? runtimeConfig.idleTimeoutMs()
                : POST_AUTH_READ_TIMEOUT_MS;
        this.pingIntervalMs = (runtimeConfig != null)
                ? runtimeConfig.pingIntervalMs()
                : RuntimeDaemonConfig.DEFAULT_PING_INTERVAL_MS;
        this.pongTimeoutMs = DEFAULT_PONG_TIMEOUT_MS;
        this.handshakePermits = new Semaphore(DEFAULT_MAX_CONCURRENT_HANDSHAKES);

        this.serverSocket = PinnedMtlsFactory.createPinnedServerSocket(sslContext, port, 32, bindAddress);
        this.connectionPool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "chaosterm-ws-conn");
            t.setDaemon(true);
            return t;
        });
        this.heartbeatScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "chaosterm-ws-heartbeat");
            t.setDaemon(true);
            return t;
        });
        this.heartbeatScheduler.scheduleWithFixedDelay(
                this::sweepClientHeartbeatsSafe,
                250L,
                250L,
                TimeUnit.MILLISECONDS);
        this.heartbeatScheduler.scheduleWithFixedDelay(
                this::pollAguiInboxSafe,
                250L,
                250L,
                TimeUnit.MILLISECONDS);

        this.sessionListBroadcastHook = summaries -> {
            ClientConnection excluded = suppressListBroadcastForCaller.get();
            WsEnvelope listFrame = attachHostSudoMetadata(
                    WsEnvelope.sessionList(null, mergedSessionsList(summaries)));
            for (ClientConnection client : authenticatedClients) {
                if (client != excluded) {
                    client.enqueueFrame(listFrame);
                }
            }
        };
        this.newSessionAutoAttachHook = sessionId -> {
            for (ClientConnection client : authenticatedClients) {
                if (client.attachNewSessionQuietlyIfArmed(sessionId)) {
                    continue;
                }
                ptyManager.subscribeIfAbsentWithTailReplayOutcome(
                        sessionId,
                        ptyManager.initialTailReplayBytes(),
                        client.outputListener,
                        completed -> client.enqueueReplayCompleteMarker(
                                sessionId, completed.truncated(), completed.endOffset()));
            }
        };
        this.sessionExitBroadcastHook = (sessionId, exitCode) -> {
            long finalWatermark = ptyManager.currentOutputWatermark(sessionId);
            for (ClientConnection client : authenticatedClients) {
                client.onSessionExited(sessionId);
                client.enqueueCausalSessionControlFrame(
                        WsEnvelope.sessionExited(sessionId, exitCode),
                        sessionId,
                        finalWatermark);
            }
            filePasteStore.purgeSessionStaging(sessionId);
        };
        this.sessionAlertBroadcastHook = alert -> {
            if (WsEnvelope.ALERT_SESSION_EXITED.equals(alert.alertKind()) && alert.sessionId() != null) {
                long finalWatermark = ptyManager.currentOutputWatermark(alert.sessionId());
                for (ClientConnection client : authenticatedClients) {
                    client.enqueueCausalSessionControlFrame(alert, alert.sessionId(), finalWatermark);
                }
            } else {
                broadcastToAuthenticated(alert);
            }
        };
        this.ptyManager.addSessionListListener(this.sessionListBroadcastHook);
        this.ptyManager.addNewSessionListener(this.newSessionAutoAttachHook);
        this.ptyManager.addSessionExitListener(this.sessionExitBroadcastHook);
        this.sessionActivityStateBroadcastHook = stateFrame -> {
            for (ClientConnection client : authenticatedClients) {
                client.enqueueActivityStateIfForeground(stateFrame);
            }
        };
        this.ptyManager.addSessionAlertListener(this.sessionAlertBroadcastHook);
        this.ptyManager.addSessionActivityStateListener(this.sessionActivityStateBroadcastHook);
    }

    public int boundPort() {
        return serverSocket.getLocalPort();
    }

    public int activeClientCount() {
        return authenticatedClients.size();
    }

    void setHeartbeatIntervalsForTesting(long pingIntervalMillis, long pongTimeoutMillis) {
        this.pingIntervalMs = Math.max(50L, pingIntervalMillis);
        this.pongTimeoutMs = Math.max(50L, pongTimeoutMillis);
    }

    void setPauseOutputWriterForTesting(boolean paused) {
        this.pauseOutputDrainForTesting = paused;
        if (!paused) {
            for (ClientConnection client : authenticatedClients) {
                client.wakeWriterForTesting();
            }
        }
    }

    void setPauseAfterFirstReplayChunkForTesting(boolean enabled) {
        this.pauseAfterFirstReplayChunkForTesting = enabled;
    }

    public int boundRelayPort() {
        return loopbackRelaySocket != null ? loopbackRelaySocket.getLocalPort() : -1;
    }

    public int startLoopbackInternetRelay(int relayPort) throws IOException {
        if (serverIdentity == null) {
            throw new IllegalStateException("serverIdentity is required to run mandatory-E2EE Internet relay");
        }
        this.loopbackRelaySocket = new ServerSocket(relayPort, 32, InetAddress.getLoopbackAddress());
        this.relayAcceptThread = new Thread(
                this::relayAcceptLoop,
                "chaosterm-e2ee-relay-" + loopbackRelaySocket.getLocalPort());
        this.relayAcceptThread.setDaemon(true);
        this.relayAcceptThread.start();
        return loopbackRelaySocket.getLocalPort();
    }

    private void pollAguiInboxSafe() {
        if (closed.get() || aguiIpcStore == null) {
            return;
        }
        try {
            for (String interruptJson : aguiIpcStore.drainInbox()) {
                String remembered = aguiResumeGate.rememberInterrupt(interruptJson);
                WsEnvelope interruptFrame = WsEnvelope.builder(WsEnvelope.TYPE_AGUI_INTERRUPT)
                        .data(remembered)
                        .build();
                for (ClientConnection peer : authenticatedClients) {
                    peer.enqueueFrame(interruptFrame);
                }
            }
        } catch (Exception ignored) {
            // Fail closed: a bad inbox file never takes down the daemon.
        }
    }

    private void sweepClientHeartbeatsSafe() {
        if (closed.get()) {
            return;
        }
        try {
            filePasteStore.sweepIdleTransfers();
        } catch (Exception ignored) {
            // Fail closed: never allow idle paste sweep to terminate the heartbeat scheduler.
        }
        long nowNanos = System.nanoTime();
        long pingIntervalNanos = TimeUnit.MILLISECONDS.toNanos(this.pingIntervalMs);
        long pongWaitNanos = TimeUnit.MILLISECONDS.toNanos(this.pongTimeoutMs);

        for (ClientConnection client : authenticatedClients) {
            if (client.writerClosed.get()) {
                continue;
            }
            long deadline = client.awaitingPongDeadlineNanos;
            if (deadline != 0L) {
                if ((nowNanos - deadline) >= 0L) {
                    retroStore.recordWarn("WS", "HEARTBEAT_EVICT", "Evicted unresponsive WebSocket peer");
                    client.releaseActiveMobileSizeIfNeeded();
                    client.shutdownWriter();
                    closeQuietly(client.socket);
                }
            } else if ((nowNanos - client.lastInboundFrameAtNanos) >= pingIntervalNanos) {
                client.awaitingPongDeadlineNanos = nowNanos + pongWaitNanos;
                client.sendProactivePingSafe();
            }
        }
    }

    private void relayAcceptLoop() {
        while (!closed.get() && loopbackRelaySocket != null && !loopbackRelaySocket.isClosed()) {
            final Socket rawSock;
            try {
                rawSock = loopbackRelaySocket.accept();
            } catch (IOException e) {
                if (closed.get()) break;
                continue;
            }
            if (!rawSock.getInetAddress().isLoopbackAddress()) {
                closeQuietly(rawSock);
                continue;
            }
            if (!handshakePermits.tryAcquire()) {
                retroStore.recordWarn("WS", "HANDSHAKE_SHED", "Relay handshake concurrency cap reached");
                closeQuietly(rawSock);
                continue;
            }
            openSockets.add(rawSock);
            connectionPool.submit(() -> handleLoopbackE2eeSocket(rawSock));
        }
    }

    private void handleLoopbackE2eeSocket(Socket rawSocket) {
        ClientConnection clientConn = null;
        boolean permitReleased = false;
        try (Socket sock = rawSocket) {
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            configureBoundedSendBuffer(sock, ClientConnection.RELAY_SOCKET_SNDBUF_BYTES);
            long authDeadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(authDeadlineMs);
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            performHttpWebSocketUpgrade(in, out);
            clientConn = new ClientConnection(sock, in, out);

            // Mandatory Step 1 on Internet WSS Relay: SPKI-Pinned ECDH P-256 + AES-256-GCM E2EE Handshake!
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            String initJson = clientConn.readNextRawTextFrame(authDeadlineNanos);
            if (initJson == null) {
                return;
            }
            String hkdfContext = config.installationSaltHex() + "|" + config.hostHardwareLockHash();
            PinnedEcdhE2eeChannel.ServerHandshakeResult hs = PinnedEcdhE2eeChannel.acceptClientHandshake(
                    initJson,
                    serverIdentity,
                    config.allAllowedClientSpkiSha256Hex(),
                    hkdfContext,
                    System.currentTimeMillis(),
                    e2eeNonceCache);
            clientConn.writeRawTextDirect(hs.replyFrameJson());
            clientConn.enableE2eeChannel(hs.channel(), serverIdentity.spkiSha256Hex());
            clientConn.setAuthenticatedPeerSpkiHex(hs.channel().peerSpkiSha256Hex());

            // Mandatory Step 2 (inside AES-256-GCM E2EE): OIDC + Phone Hardware Seal AUTH_HELLO
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            WsEnvelope firstFrame = clientConn.readNextDataWsEnvelope(authDeadlineNanos);
            if (firstFrame == null) return;
            if (!WsEnvelope.TYPE_AUTH_HELLO.equals(firstFrame.type())) {
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        firstFrame.requestId(), "AUTH_REQUIRED", "AUTH_HELLO required inside E2EE channel"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO required");
                return;
            }
            if (!authenticateHello(clientConn, firstFrame, serverIdentity.spkiSha256Hex())) {
                return;
            }

            handshakePermits.release();
            permitReleased = true;

            sock.setSoTimeout(postAuthIdleTimeoutMs);
            completePostAuthHandshakeAndSubscribe(
                    clientConn,
                    firstFrame,
                    serverIdentity.spkiSha256Hex(),
                    "chaos-server authenticated (Internet E2EE)");
            clientConn.runPostAuthDispatchLoop();
        } catch (Exception | StackOverflowError ignored) {
            // Drop immediately on any E2EE SPKI / GCM / OIDC / timeout / malformed pre-auth violation
        } finally {
            if (!permitReleased) {
                handshakePermits.release();
            }
            openSockets.remove(rawSocket);
            if (clientConn != null) {
                boolean wasAuthenticated = authenticatedClients.remove(clientConn);
                clientConn.releaseActiveMobileSizeIfNeeded();
                filePasteStore.abortClientTransfers(clientConn.pasteConnectionOwnerId());
                ptyManager.unsubscribeAll(clientConn.outputListener);
                clientConn.shutdownWriter();
                if (wasAuthenticated && !clientConn.authenticatedPairedDeviceId().isEmpty()) {
                    broadcastFleetHostsSnapshotExcluding(clientConn);
                }
            }
            closeQuietly(rawSocket);
        }
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        acceptThread = new Thread(this::acceptLoop, "chaosterm-mtls-accept-" + boundPort());
        acceptThread.setDaemon(false);
        acceptThread.start();
    }

    public void awaitTermination() throws InterruptedException {
        Thread t = this.acceptThread;
        if (t != null) {
            t.join();
        }
    }

    private void acceptLoop() {
        while (!closed.get()) {
            final SSLSocket sslSocket;
            try {
                sslSocket = (SSLSocket) serverSocket.accept();
            } catch (SocketException e) {
                if (closed.get()) {
                    break;
                }
                continue;
            } catch (IOException e) {
                if (closed.get()) {
                    break;
                }
                continue;
            }

            if (!handshakePermits.tryAcquire()) {
                retroStore.recordWarn("WS", "HANDSHAKE_SHED", "Direct mTLS handshake concurrency cap reached");
                closeQuietly(sslSocket);
                continue;
            }

            openSockets.add(sslSocket);
            connectionPool.submit(() -> handleAcceptedSocket(sslSocket));
        }
    }

    private void handleAcceptedSocket(SSLSocket sslSocket) {
        ClientConnection clientConn = null;
        boolean permitReleased = false;
        try (SSLSocket sock = sslSocket) {
            // Gate 1 (off accept thread so slow PBKDF2 / ip neigh never stalls acceptLoop!):
            KernelArpMacGate.GateDecision arpDecision = arpMacGate.evaluate(sock.getInetAddress());
            if (arpDecision instanceof KernelArpMacGate.GateDecision.Rejected rejected) {
                retroStore.recordSecurity("ARP_GATE_1", "PEER_REJECTED", rejected.reason());
                return;
            }

            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            configureBoundedSendBuffer(sock, ClientConnection.DIRECT_SOCKET_SNDBUF_BYTES);
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setNeedClientAuth(true);

            long authDeadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(authDeadlineMs);
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);

            // Gate 2: Mutual TLS 1.3 handshake + defense-in-depth SPKI pin check
            sock.startHandshake();
            String peerLeafSpkiHex = verifyPostHandshakeSessionPin(sock);
            if (arpDecision instanceof KernelArpMacGate.GateDecision.Allowed allowed
                    && !config.matchesPhoneMacForPeerConstantTime(peerLeafSpkiHex, allowed.normalizedMac())) {
                retroStore.recordSecurity(
                        "ARP_GATE_1",
                        "PEER_MAC_MISMATCH",
                        "Layer-2 MAC does not match the authenticated mTLS peer record");
                return;
            }

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();
            String serverSpkiHex = extractLocalServerSpkiHex(sock);
            if ((serverSpkiHex == null || serverSpkiHex.isBlank()) && serverIdentity != null) {
                serverSpkiHex = serverIdentity.spkiSha256Hex();
            }
            if (serverSpkiHex != null && !serverSpkiHex.isBlank()) {
                this.localServerSpkiHex = serverSpkiHex.trim().toLowerCase(java.util.Locale.ROOT);
            }
            final String healthSpkiHex = serverSpkiHex == null ? "" : serverSpkiHex;

            // Gate 3: Authenticated mTLS 1.3 GET /health OR RFC 6455 HTTP/1.1 WebSocket Upgrade within deadline
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            MtlsWebSocketWireCodec.HttpHandshakeOutcome handshakeOutcome =
                    MtlsWebSocketWireCodec.performHttpUpgradeOrHealth(
                            in,
                            out,
                            MAX_HTTP_HEADER_BYTES,
                            MAX_HTTP_HEADER_LINE_BYTES,
                            MtlsWebSocketServer::computeSecWebSocketAccept,
                            () -> formatMtlsHealthJson(healthSpkiHex));
            if (handshakeOutcome == MtlsWebSocketWireCodec.HttpHandshakeOutcome.HEALTH_RESPONDED) {
                return;
            }

            clientConn = new ClientConnection(sock, in, out);
            clientConn.setAuthenticatedPeerSpkiHex(peerLeafSpkiHex);

            // Gate 4: Mandatory AUTH_HELLO frame within remaining deadline (zero PTY access before!)
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            WsEnvelope firstFrame = clientConn.readNextDataWsEnvelope(authDeadlineNanos);
            if (firstFrame == null) {
                return;
            }
            if (!WsEnvelope.TYPE_AUTH_HELLO.equals(firstFrame.type())) {
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        firstFrame.requestId(), "AUTH_REQUIRED", "AUTH_HELLO required before PTY access"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO required");
                return;
            }

            if (!authenticateHello(clientConn, firstFrame, serverSpkiHex)) {
                return;
            }

            handshakePermits.release();
            permitReleased = true;

            sock.setSoTimeout(postAuthIdleTimeoutMs);
            completePostAuthHandshakeAndSubscribe(
                    clientConn,
                    firstFrame,
                    serverSpkiHex,
                    "chaos-server authenticated");
            clientConn.runPostAuthDispatchLoop();
        } catch (SocketTimeoutException e) {
            if (clientConn != null && !clientConn.isAuthenticated()) {
                clientConn.trySendPolicyTimeoutClose();
            }
        } catch (MtlsWebSocketWireCodec.WireProtocolException e) {
            if (clientConn != null) {
                clientConn.sendCloseSafe(e.closeCode, e.getMessage());
            }
        } catch (IOException | RuntimeException | StackOverflowError ignored) {
            // Connection dropped immediately on TLS/SPKI/upgrade/security/malformed-frame failure.
        } finally {
            if (!permitReleased) {
                handshakePermits.release();
            }
            openSockets.remove(sslSocket);
            if (clientConn != null) {
                boolean wasAuthenticated = authenticatedClients.remove(clientConn);
                clientConn.releaseActiveMobileSizeIfNeeded();
                filePasteStore.abortClientTransfers(clientConn.pasteConnectionOwnerId());
                ptyManager.unsubscribeAll(clientConn.outputListener);
                clientConn.shutdownWriter();
                if (wasAuthenticated && !clientConn.authenticatedPairedDeviceId().isEmpty()) {
                    broadcastFleetHostsSnapshotExcluding(clientConn);
                }
            }
            closeQuietly(sslSocket);
        }
    }

    private void completePostAuthHandshakeAndSubscribe(
            ClientConnection clientConn,
            WsEnvelope firstFrame,
            String serverSpkiHex,
            String welcomeMessage) {
        List<SessionSummary> initialSessions = ptyManager.listSessions(true);
        List<SessionSummary> mergedInitialSessions = mergedSessionsList(initialSessions);
        byte[] srvNonceBytes = new byte[16];
        secureRandom.nextBytes(srvNonceBytes);
        String serverNonceHex = LockHashEngine.encodeHex(srvNonceBytes);
        String clientNonceHex = firstFrame.nonceHex() != null ? firstFrame.nonceHex() : "";
        String macProofTranscript =
                "AUTH_OK|" + clientNonceHex + "|" + serverNonceHex + "|" + serverSpkiHex;
        String hostMacProofHmacHex = LockHashEngine.hmacSha256Hex(
                LockHashEngine.decodeHex(config.hostHardwareLockHash()), macProofTranscript);
        long nowMs = System.currentTimeMillis();

        clientConn.enqueueFrame(attachHostSudoMetadata(WsEnvelope.authOkWithServerTime(
                firstFrame.requestId(),
                mergedInitialSessions,
                welcomeMessage,
                serverNonceHex,
                hostMacProofHmacHex,
                nowMs)));

        Map<String, Long> resumeWatermarks = firstFrame.resumeWatermarks();
        int tailCap = clientConn.effectiveInitialTailReplayBytes(ptyManager.initialTailReplayBytes());
        Set<String> subscribedIds = new HashSet<>(initialSessions.size() + 4);

        for (SessionSummary summary : initialSessions) {
            String sid = summary.sessionId();
            subscribedIds.add(sid);
            Long wm = (resumeWatermarks != null) ? resumeWatermarks.get(sid) : null;
            if (wm != null && wm >= 0L) {
                ptyManager.subscribeFromResumeWatermark(
                        sid,
                        wm,
                        tailCap,
                        clientConn.outputListener,
                        completed -> clientConn.enqueueReplayCompleteMarker(
                                sid, completed.truncated(), completed.endOffset()));
            } else {
                ptyManager.subscribeWithTailReplayOutcome(
                        sid,
                        tailCap,
                        clientConn.outputListener,
                        completed -> clientConn.enqueueReplayCompleteMarker(
                                sid, completed.truncated(), completed.endOffset()));
            }
        }

        // RETRO-CARBON-08 & Stage5-A01: Catch up any session in resumeWatermarks that exited while client was offline
        // BEFORE enqueuing the initial SESSION_LIST, and barrier SESSION_LIST behind all queued SESSION_EXITED frames.
        boolean caughtUpAnyOfflineExited = false;
        if (resumeWatermarks != null && !resumeWatermarks.isEmpty()) {
            for (Map.Entry<String, Long> entry : resumeWatermarks.entrySet()) {
                String resumeSid = entry.getKey();
                Long wm = entry.getValue();
                if (resumeSid == null || resumeSid.isBlank() || wm == null || wm < 0L || subscribedIds.contains(resumeSid)) {
                    continue;
                }
                ClientConnection connRef = clientConn;
                Optional<PtySessionManager.ExitedScrollbackSnapshot> exitedOpt =
                        ptyManager.catchUpOfflineExitedSession(
                                resumeSid,
                                wm,
                                tailCap,
                                new PtySessionManager.QuietResumeConsumer() {
                                    @Override
                                    public void onCatchup(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete) {
                                        onCatchupWatermarked(
                                                chunk,
                                                isReplay,
                                                partialReplay,
                                                replayComplete,
                                                ClientConnection.UNWATERMARKED_OFFSET,
                                                ClientConnection.UNWATERMARKED_OFFSET);
                                    }

                                    @Override
                                    public void onCatchupWatermarked(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete,
                                            long startOffset,
                                            long endOffset) {
                                        if (replayComplete) {
                                            connRef.enqueueReplayCompleteMarker(resumeSid, partialReplay, endOffset);
                                        } else {
                                            connRef.enqueueSessionOutputWatermarked(
                                                    resumeSid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                        }
                                    }
                                });
                if (exitedOpt.isPresent()) {
                    caughtUpAnyOfflineExited = true;
                    PtySessionManager.ExitedScrollbackSnapshot exited = exitedOpt.get();
                    clientConn.enqueueCausalSessionControlFrame(
                            WsEnvelope.sessionExited(resumeSid, exited.exitCode()),
                            resumeSid,
                            exited.totalBytesWritten());
                }
            }
        }

        clientConn.enqueueCausalSessionControlFrame(
                attachHostSudoMetadata(WsEnvelope.sessionList(firstFrame.requestId(), mergedInitialSessions)),
                caughtUpAnyOfflineExited ? ClientConnection.CAUSAL_BARRIER_ALL_PRECEDING : null,
                0L);

        // Replay any missed recent alerts after lastAlertSeq
        if (firstFrame.lastAlertSeq() != null && firstFrame.lastAlertSeq() >= 0L) {
            for (WsEnvelope missedAlert : ptyManager.recentAlertsAfterSeq(firstFrame.lastAlertSeq(), nowMs)) {
                clientConn.enqueueFrame(missedAlert);
            }
        }
        clientConn.startWriterThread();

        authenticatedClients.add(clientConn);
        if (!clientConn.authenticatedPairedDeviceId().isEmpty()) {
            broadcastFleetHostsSnapshotExcluding(clientConn);
        }
        List<SessionSummary> postAddSessions = ptyManager.listSessions(false);
        boolean anyMissed = false;
        for (SessionSummary summary : postAddSessions) {
            String sid = summary.sessionId();
            if (subscribedIds.add(sid)) {
                anyMissed = true;
                ptyManager.subscribeIfAbsentWithTailReplayOutcome(
                        sid,
                        tailCap,
                        clientConn.outputListener,
                        completed -> clientConn.enqueueReplayCompleteMarker(
                                sid, completed.truncated(), completed.endOffset()));
            }
        }
        if (anyMissed) {
            clientConn.enqueueFrame(attachHostSudoMetadata(
                    WsEnvelope.sessionList(null, mergedSessionsList(postAddSessions))));
        }
        retroStore.recordInfo(
                "AUTH",
                "CLIENT_AUTHENTICATED",
                clientConn.e2eeChannel != null ? "Internet E2EE session established" : "Direct mTLS 1.3 session established");
    }

    private static String extractLocalServerSpkiHex(SSLSocket sock) {
        Certificate[] localCerts = sock.getSession().getLocalCertificates();
        if (localCerts != null && localCerts.length > 0 && localCerts[0] instanceof X509Certificate x509) {
            return PinnedMtlsFactory.computeSpkiSha256Hex(x509);
        }
        return "";
    }

    /**
     * Enforces mandatory locked-build transcript HMAC + {@code >=32-hex} nonce anti-replay
     * (RETRO-CARBON-07), overflow-safe clock skew via {@link ClockSkewValidator}, device seal hash,
     * and OIDC JWT verification.
     */
    private boolean authenticateHello(ClientConnection clientConn, WsEnvelope hello, String serverSpkiHex)
            throws IOException {
        boolean hasTranscriptHmac = hello.transcriptHmacHex() != null && !hello.transcriptHmacHex().isBlank();
        if (config.lockedBuild()) {
            if (!hasTranscriptHmac) {
                retroStore.recordSecurity("AUTH", "MISSING_TRANSCRIPT_HMAC", "Locked build rejected unsigned AUTH_HELLO");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "MISSING_TRANSCRIPT_HMAC",
                        "Locked build requires AUTH_HELLO transcriptHmacHex"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Missing transcript HMAC");
                return false;
            }
            if (hello.timestampMs() == null) {
                retroStore.recordSecurity("AUTH", "MISSING_TIMESTAMP", "Locked build rejected timeless AUTH_HELLO");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "CLOCK_SKEW",
                        "Locked build requires AUTH_HELLO timestampMs"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Missing timestampMs");
                return false;
            }
            if (hello.nonceHex() == null || !isValidHexAtLeast(hello.nonceHex(), MIN_AUTH_NONCE_HEX_CHARS)) {
                retroStore.recordSecurity("AUTH", "INVALID_NONCE", "Locked build rejected short/non-hex AUTH_HELLO nonce");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "INVALID_NONCE",
                        "Locked build requires >= 32-hex AUTH_HELLO nonceHex"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Invalid nonce");
                return false;
            }
        }

        if (hasTranscriptHmac) {
            long nowMs = System.currentTimeMillis();
            Long tsObj = hello.timestampMs();
            if (tsObj == null
                    || !ClockSkewValidator.isWithinSymmetricWindow(nowMs, tsObj, AUTH_TIMESTAMP_SKEW_WINDOW_MS)) {
                retroStore.recordSecurity("AUTH", "CLOCK_SKEW", "AUTH_HELLO timestamp outside 60s window");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(), "CLOCK_SKEW", "AUTH_HELLO timestamp outside 60s replay window"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Clock skew");
                return false;
            }
            long ts = tsObj;
            String expectedTranscript = "AUTH_HELLO|"
                    + (hello.idToken() == null ? "" : hello.idToken()) + "|"
                    + (hello.clientAndroidIdHash() == null ? "" : hello.clientAndroidIdHash()) + "|"
                    + (hello.clientDeviceSealHash() == null ? "" : hello.clientDeviceSealHash()) + "|"
                    + ts + "|"
                    + (hello.nonceHex() == null ? "" : hello.nonceHex()) + "|"
                    + serverSpkiHex;
            boolean validHmac = LockHashEngine.verifyHmacConstantTime(
                    LockHashEngine.decodeHex(config.installationSaltHex()),
                    expectedTranscript,
                    hello.transcriptHmacHex().trim());
            if (!validHmac) {
                retroStore.recordSecurity("AUTH", "BAD_TRANSCRIPT_HMAC", "AUTH_HELLO transcript HMAC mismatch");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(), "BAD_TRANSCRIPT_HMAC", "AUTH_HELLO transcript HMAC mismatch"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Bad transcript HMAC");
                return false;
            }
            if (config.lockedBuild() || (hello.nonceHex() != null && !hello.nonceHex().isBlank())) {
                String rawNonce = hello.nonceHex() == null ? "" : hello.nonceHex().trim();
                ClockSkewValidator.NonceReplayCache.Verdict nonceVerdict =
                        authNonceCache.recordIfFresh(rawNonce, nowMs, MIN_AUTH_NONCE_HEX_CHARS);
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.REPLAYED) {
                    retroStore.recordSecurity("AUTH", "NONCE_REPLAY", "AUTH_HELLO nonce replay blocked");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "NONCE_REPLAY", "AUTH_HELLO nonce replay detected"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Nonce replay");
                    return false;
                }
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.CACHE_FULL) {
                    retroStore.recordWarn("AUTH", "AUTH_BUSY", "AUTH_HELLO nonce replay cache saturated");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "AUTH_BUSY", "Authentication replay cache saturated; retry shortly"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Auth busy");
                    return false;
                }
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.INVALID_NONCE) {
                    retroStore.recordSecurity("AUTH", "INVALID_NONCE", "AUTH_HELLO nonce format rejected");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "INVALID_NONCE", "AUTH_HELLO nonceHex must be >= 32 hex chars"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Invalid nonce");
                    return false;
                }
            }
        }

        String peerSpkiHex = clientConn.authenticatedPeerSpkiHex();
        boolean deviceMatched;
        boolean hasDeviceSealHash = hello.clientDeviceSealHash() != null && !hello.clientDeviceSealHash().isEmpty();
        boolean hasAndroidIdHash = hello.clientAndroidIdHash() != null && !hello.clientAndroidIdHash().isEmpty();
        MultiDeviceAllowlistStore allowlistForAuth = config.deviceAllowlist();
        Optional<MultiDeviceAllowlistStore.PairedDevice> matchedPaired = Optional.empty();
        if (hasDeviceSealHash || hasAndroidIdHash) {
            deviceMatched = (hasDeviceSealHash
                    && config.matchesDeviceSealHashForPeerConstantTime(peerSpkiHex, hello.clientDeviceSealHash()))
                    || (hasAndroidIdHash
                    && config.matchesDeviceSealHashForPeerConstantTime(peerSpkiHex, hello.clientAndroidIdHash()));
            if (deviceMatched && allowlistForAuth != null) {
                if (hasDeviceSealHash) {
                    matchedPaired = allowlistForAuth.findActiveBySpkiAndSealHashConstantTime(
                            peerSpkiHex, hello.clientDeviceSealHash());
                }
                if (matchedPaired.isEmpty() && hasAndroidIdHash) {
                    matchedPaired = allowlistForAuth.findActiveBySpkiAndSealHashConstantTime(
                            peerSpkiHex, hello.clientAndroidIdHash());
                }
            }
        } else if (!config.lockedBuild()) {
            deviceMatched = config.matchesDeviceSealRawForPeerConstantTime(peerSpkiHex, hello.deviceSeal());
            if (deviceMatched && allowlistForAuth != null) {
                matchedPaired = allowlistForAuth.findActiveBySpkiAndRawSealConstantTime(
                        peerSpkiHex, config.installationSaltHex(), hello.deviceSeal(), config.pbkdf2Iterations());
            }
        } else {
            deviceMatched = false;
        }
        OidcTokenVerifier.VerificationResult oidcResult = oidcVerifier.verify(hello.idToken());

        if (!deviceMatched) {
            retroStore.recordSecurity("AUTH", "DEVICE_LOCK_REJECTED", "Phone hardware seal rejected");
            clientConn.writeFrameDirect(WsEnvelope.authError(
                    hello.requestId(), "DEVICE_LOCK_REJECTED", "Phone hardware seal rejected"));
            clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Device lock mismatch");
            return false;
        }
        if (oidcResult instanceof OidcTokenVerifier.VerificationResult.Rejected rejected) {
            retroStore.recordSecurity("AUTH", "OIDC_REJECTED", rejected.reason());
            clientConn.writeFrameDirect(WsEnvelope.authError(
                    hello.requestId(), "OIDC_REJECTED", rejected.reason()));
            clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "OIDC verification failed");
            return false;
        }
        matchedPaired.ifPresent(d -> clientConn.setAuthenticatedPairedDeviceId(d.deviceId()));
        clientConn.markAuthenticated();
        return true;
    }

    /**
     * Validates and ingests a live {@code CTFM} ({@link FleetMeshPeerHandoffFrame}) control frame
     * bound in constant time to the authenticated peer session's leaf SPKI.
     */
    public FleetMeshPeerHandoffFrame ingestFleetMeshPeerHandoff(
            byte[] wireBytes, String authenticatedPeerSpkiHex) {
        if (authenticatedPeerSpkiHex == null || authenticatedPeerSpkiHex.isBlank()) {
            throw new SecurityException("CTFM handoff requires an authenticated peer leaf SPKI");
        }
        FleetMeshPeerHandoffFrame frame = FleetMeshPeerHandoffFrame.decode(wireBytes);
        if (!LockHashEngine.constantTimeEqualsHex(frame.leafSpkiSha256(), authenticatedPeerSpkiHex)) {
            throw new SecurityException("CTFM peer SPKI does not match authenticated session leaf SPKI");
        }
        if (!config.matchesAllowedClientSpkiConstantTime(authenticatedPeerSpkiHex)) {
            throw new SecurityException("CTFM peer SPKI is not present in active allowlist");
        }
        synchronized (fleetMeshPeers) {
            while (!fleetMeshPeers.containsKey(frame.deviceId())
                    && fleetMeshPeers.size() >= FleetHostPeerContract.MAX_PEERS) {
                String oldestKey = null;
                long oldestEpoch = Long.MAX_VALUE;
                for (Map.Entry<String, FleetMeshPeerHandoffFrame> entry : fleetMeshPeers.entrySet()) {
                    long epoch = entry.getValue() != null ? entry.getValue().generationEpoch() : Long.MIN_VALUE;
                    if (oldestKey == null || epoch < oldestEpoch) {
                        oldestEpoch = epoch;
                        oldestKey = entry.getKey();
                    }
                }
                if (oldestKey == null) {
                    break;
                }
                fleetMeshPeers.remove(oldestKey);
            }
            fleetMeshPeers.put(frame.deviceId(), frame);
        }
        retroStore.recordInfo(
                "FLEET",
                "CTFM_HANDOFF",
                "Ingested CTFM peer handoff deviceId=" + frame.deviceId()
                        + " transport=" + frame.transport().name());
        broadcastFleetHostsSnapshot();
        return frame;
    }

    public void setAndroidFleetHostBridge(AndroidFleetHostBridge bridge) {
        this.androidFleetHostBridge.setOnAdbRefreshComplete(null);
        AndroidFleetHostBridge next = (bridge == null) ? new AndroidFleetHostBridge() : bridge;
        this.androidFleetHostBridge = next;
        if (!closed.get()) {
            next.setOnAdbRefreshComplete(this::broadcastFleetHostsSnapshot);
            if (closed.get()) {
                next.setOnAdbRefreshComplete(null);
            }
        }
    }

    public void setWakeOnReconnectEnabled(boolean enabled) {
        this.wakeOnReconnectEnabled = enabled;
    }

    public boolean isWakeOnReconnectEnabled() {
        return wakeOnReconnectEnabled;
    }

    public void setWakeOnReconnectListener(
            Consumer<FleetHostPeerContract.WakeOnReconnectNotice> listener) {
        this.wakeOnReconnectListener = listener;
    }

    public void setLocalServerSpkiHex(String spkiSha256Hex) {
        this.localServerSpkiHex = (spkiSha256Hex == null || spkiSha256Hex.isBlank())
                ? ""
                : FleetHostPeerContract.validateSpkiSha256(spkiSha256Hex);
    }

    /**
     * Optional dedicated HMAC signing key (64-hex) for wake-on-reconnect triggers, isolating
     * control-plane wakeup verification from the shared installation salt when configured.
     */
    public void setWakeSigningKeyHex(String signingKeyHex) {
        this.wakeSigningKeyHex = (signingKeyHex == null || signingKeyHex.isBlank())
                ? ""
                : FleetHostPeerContract.validateSpkiSha256(signingKeyHex);
    }

    /**
     * Registers or updates this daemon's own local workstation descriptor (bound in constant time
     * to {@code localServerSpkiHex}). Not callable with remote peer credentials.
     */
    public FleetHostPeerContract.NormalizedFleetHostDescriptor registerLocalWorkstationDescriptor(
            FleetHostPeerContract.NormalizedFleetHostDescriptor descriptor) {
        Objects.requireNonNull(descriptor, "descriptor must not be null");
        String srvSpki = resolvedLocalServerSpkiHex();
        if (srvSpki.isEmpty() || !LockHashEngine.constantTimeEqualsHex(srvSpki, descriptor.spkiSha256())) {
            throw new SecurityException("Local workstation descriptor SPKI does not match daemon leaf SPKI");
        }
        upsertNormalizedFleetDescriptorLocked(descriptor, System.currentTimeMillis());
        broadcastFleetHostsSnapshot();
        return descriptor;
    }

    /**
     * Registers or updates a normalized Chaos Fleet peer descriptor aligned with Chaos Control
     * {@code named_devices} ({@code device_nickname}, {@code os_family}, {@code spki_sha256},
     * {@code calver_version}), strictly bound in constant time to the authenticated peer session's
     * leaf SPKI (fail-closed on null/blank caller SPKI or cross-device impersonation).
     */
    public FleetHostPeerContract.NormalizedFleetHostDescriptor registerNormalizedFleetHostDescriptor(
            FleetHostPeerContract.NormalizedFleetHostDescriptor descriptor,
            String authenticatedPeerSpkiHex) {
        Objects.requireNonNull(descriptor, "descriptor must not be null");
        if (authenticatedPeerSpkiHex == null || authenticatedPeerSpkiHex.isBlank()) {
            throw new SecurityException("Normalized fleet descriptor requires an authenticated peer leaf SPKI");
        }
        if (!config.matchesAllowedClientSpkiConstantTime(authenticatedPeerSpkiHex)) {
            throw new SecurityException("Authenticated peer SPKI is not present in active allowlist");
        }
        if (!LockHashEngine.constantTimeEqualsHex(descriptor.spkiSha256(), authenticatedPeerSpkiHex)) {
            throw new SecurityException("Descriptor SPKI does not match authenticated session leaf SPKI");
        }
        upsertNormalizedFleetDescriptorLocked(descriptor, System.currentTimeMillis());
        broadcastFleetHostsSnapshot();
        return descriptor;
    }

    /**
     * Dispatches an authenticated local workstation wake-on-reconnect beacon (bound in constant
     * time to this daemon's own {@code localServerSpkiHex}) to all connected mobile clients.
     */
    public FleetHostPeerContract.WakeOnReconnectNotice dispatchLocalWorkstationWakeOnReconnect(
            String triggerJson, long nowMs) {
        String srvSpki = resolvedLocalServerSpkiHex();
        if (srvSpki.isEmpty()) {
            throw new SecurityException("Local server leaf SPKI is not initialized");
        }
        return verifyAndDispatchWakeOnReconnect(triggerJson, srvSpki, true, nowMs, null);
    }

    /**
     * Optional authenticated wake-on-reconnect trigger handler for paired peers over live pinned
     * mTLS 1.3 sockets. Fails closed on null/blank caller SPKI, cross-device SPKI impersonation,
     * bad HMAC, expired/future-skewed timestamp, replayed nonce, or per-SPKI rate-limit abuse.
     */
    public FleetHostPeerContract.WakeOnReconnectNotice handleWakeOnReconnectTrigger(
            String triggerJson, String authenticatedPeerSpkiHex, long nowMs) {
        return handleWakeOnReconnectTriggerInternal(
                triggerJson, authenticatedPeerSpkiHex, nowMs, null);
    }

    private FleetHostPeerContract.WakeOnReconnectNotice handleWakeOnReconnectTriggerInternal(
            String triggerJson,
            String authenticatedPeerSpkiHex,
            long nowMs,
            ClientConnection excludedBroadcastClient) {
        if (authenticatedPeerSpkiHex == null || authenticatedPeerSpkiHex.isBlank()) {
            throw new SecurityException("Wake-on-reconnect requires an authenticated peer leaf SPKI");
        }
        if (!config.matchesAllowedClientSpkiConstantTime(authenticatedPeerSpkiHex)) {
            throw new SecurityException("Wake-on-reconnect caller SPKI is not in active allowlist");
        }
        return verifyAndDispatchWakeOnReconnect(
                triggerJson, authenticatedPeerSpkiHex, false, nowMs, excludedBroadcastClient);
    }

    private FleetHostPeerContract.WakeOnReconnectNotice verifyAndDispatchWakeOnReconnect(
            String triggerJson,
            String expectedSubjectSpkiHex,
            boolean isLocalWorkstation,
            long nowMs,
            ClientConnection excludedBroadcastClient) {
        if (!wakeOnReconnectEnabled) {
            throw new SecurityException("Wake-on-reconnect trigger handler is disabled");
        }
        FleetHostPeerContract.WakeOnReconnectTrigger trigger =
                FleetHostPeerContract.decodeWakeTriggerJson(triggerJson);
        if (!ClockSkewValidator.isWithinWindow(
                nowMs,
                trigger.timestampMs(),
                FleetHostPeerContract.MAX_WAKE_AGE_MS,
                FleetHostPeerContract.MAX_WAKE_FUTURE_SKEW_MS)) {
            throw new SecurityException("Wake-on-reconnect timestamp is expired or future-skewed");
        }
        if (!LockHashEngine.constantTimeEqualsHex(trigger.spkiSha256(), expectedSubjectSpkiHex)) {
            throw new SecurityException("Wake-on-reconnect SPKI does not match authenticated subject leaf SPKI");
        }
        String effectiveSigningKey = !this.wakeSigningKeyHex.isEmpty()
                ? this.wakeSigningKeyHex
                : config.installationSaltHex();
        if (!trigger.verifySignatureConstantTime(effectiveSigningKey)) {
            throw new SecurityException("Wake-on-reconnect HMAC signature verification failed");
        }
        if (!isLocalWorkstation && !tryAcquireWakeRateLimitSlot(trigger.spkiSha256(), nowMs)) {
            throw new SecurityException("Wake-on-reconnect rate limit exceeded for peer SPKI");
        }
        ClockSkewValidator.NonceReplayCache.Verdict wakeNonceVerdict =
                wakeNonceCache.recordIfFresh(trigger.nonceHex(), nowMs, MIN_AUTH_NONCE_HEX_CHARS);
        if (wakeNonceVerdict != ClockSkewValidator.NonceReplayCache.Verdict.ACCEPTED) {
            throw new SecurityException("Rejected wake-on-reconnect nonce: " + wakeNonceVerdict.name());
        }
        FleetHostPeerContract.HostKind kind = FleetHostPeerContract.OS_ANDROID.equals(trigger.osFamily())
                ? FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER
                : FleetHostPeerContract.HostKind.WORKSTATION;
        FleetHostPeerContract.TransportState transport =
                (excludedBroadcastClient != null && excludedBroadcastClient.e2eeChannel != null)
                        ? FleetHostPeerContract.TransportState.E2EE_BLIND_RELAY
                        : FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT;
        if (excludedBroadcastClient == null) {
            FleetHostPeerContract.NormalizedFleetHostDescriptor prev =
                    normalizedFleetDescriptors.get(trigger.spkiSha256());
            if (prev != null && prev.transport() != FleetHostPeerContract.TransportState.OFFLINE) {
                transport = prev.transport();
            }
        }
        long clampedLastSeenMs = Math.min(trigger.timestampMs(), nowMs);
        FleetHostPeerContract.NormalizedFleetHostDescriptor updated =
                new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                        trigger.deviceNickname(),
                        trigger.osFamily(),
                        trigger.spkiSha256(),
                        trigger.calverVersion(),
                        kind,
                        transport,
                        true,
                        clampedLastSeenMs);
        upsertNormalizedFleetDescriptorLocked(updated, nowMs);
        FleetHostPeerContract.WakeOnReconnectNotice notice = trigger.toZeroPiiNotice();
        String noticeJson = FleetHostPeerContract.encodeWakeNoticeJson(notice);
        retroStore.recordInfo(
                "FLEET",
                "WAKE_ON_RECONNECT",
                "Accepted authenticated wake-on-reconnect trigger nickname=" + notice.deviceNickname()
                        + " os=" + notice.osFamily());
        Consumer<FleetHostPeerContract.WakeOnReconnectNotice> listener = this.wakeOnReconnectListener;
        if (listener != null) {
            listener.accept(notice);
        }
        WsEnvelope wakeFrame = WsEnvelope.fleetWakeOnReconnect(null, noticeJson);
        for (ClientConnection client : authenticatedClients) {
            if (client != excludedBroadcastClient) {
                client.enqueueFrame(wakeFrame);
            }
        }
        broadcastFleetHostsSnapshot();
        return notice;
    }

    private String resolvedLocalServerSpkiHex() {
        String srvSpki = this.localServerSpkiHex;
        if ((srvSpki == null || srvSpki.isBlank()) && serverIdentity != null) {
            srvSpki = serverIdentity.spkiSha256Hex();
        }
        return (srvSpki == null) ? "" : srvSpki.trim().toLowerCase(java.util.Locale.ROOT);
    }

    private boolean tryAcquireWakeRateLimitSlot(String spkiHex, long nowMs) {
        synchronized (wakeRateWindowBySpki) {
            if (wakeRateWindowBySpki.size() >= FleetHostPeerContract.MAX_PEERS * 4
                    && !wakeRateWindowBySpki.containsKey(spkiHex)) {
                wakeRateWindowBySpki.entrySet().removeIf(
                        e -> (nowMs - e.getValue()[0]) >= WAKE_RATE_LIMIT_WINDOW_MS || nowMs < e.getValue()[0]);
                if (wakeRateWindowBySpki.size() >= FleetHostPeerContract.MAX_PEERS * 4) {
                    return false;
                }
            }
            long[] bucket = wakeRateWindowBySpki.get(spkiHex);
            if (bucket == null || (nowMs - bucket[0]) >= WAKE_RATE_LIMIT_WINDOW_MS || nowMs < bucket[0]) {
                wakeRateWindowBySpki.put(spkiHex, new long[] {nowMs, 1L});
                return true;
            }
            if (bucket[1] >= MAX_WAKE_TRIGGERS_PER_WINDOW) {
                return false;
            }
            bucket[1]++;
            return true;
        }
    }

    private void upsertNormalizedFleetDescriptorLocked(
            FleetHostPeerContract.NormalizedFleetHostDescriptor descriptor, long nowMs) {
        // Key by spki_sha256 so each attested leaf SPKI owns at most one descriptor slot
        // and cannot flood multiple nicknames to evict other fleet peers.
        String key = descriptor.spkiSha256();
        long clampedTs = descriptor.lastSeenEpochMs() > 0L
                ? Math.min(descriptor.lastSeenEpochMs(), nowMs)
                : nowMs;
        FleetHostPeerContract.NormalizedFleetHostDescriptor clamped =
                (clampedTs == descriptor.lastSeenEpochMs())
                        ? descriptor
                        : new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                                descriptor.deviceNickname(),
                                descriptor.osFamily(),
                                descriptor.spkiSha256(),
                                descriptor.calverVersion(),
                                descriptor.hostKind(),
                                descriptor.transport(),
                                descriptor.online(),
                                clampedTs);
        synchronized (normalizedFleetDescriptors) {
            while (!normalizedFleetDescriptors.containsKey(key)
                    && normalizedFleetDescriptors.size() >= FleetHostPeerContract.MAX_PEERS) {
                String oldestKey = null;
                long oldestTs = Long.MAX_VALUE;
                for (Map.Entry<String, FleetHostPeerContract.NormalizedFleetHostDescriptor> entry :
                        normalizedFleetDescriptors.entrySet()) {
                    long ts = entry.getValue() != null ? entry.getValue().lastSeenEpochMs() : Long.MIN_VALUE;
                    if (oldestKey == null || ts < oldestTs) {
                        oldestTs = ts;
                        oldestKey = entry.getKey();
                    }
                }
                if (oldestKey == null) {
                    break;
                }
                normalizedFleetDescriptors.remove(oldestKey);
            }
            normalizedFleetDescriptors.put(key, clamped);
        }
    }

    public java.util.Map<String, FleetHostPeerContract.NormalizedFleetHostDescriptor>
            normalizedFleetDescriptorsSnapshot() {
        return java.util.Collections.unmodifiableMap(
                new java.util.LinkedHashMap<>(normalizedFleetDescriptors));
    }

    public List<FleetHostPeerContract.PeerHost> currentFleetHostPeersSnapshot() {
        MultiDeviceAllowlistStore allowlist = config.deviceAllowlist();
        List<MultiDeviceAllowlistStore.PairedDevice> pairedDevices =
                (allowlist == null) ? List.of() : allowlist.listActive();
        Set<String> livePairedIds = new HashSet<>();
        for (ClientConnection c : authenticatedClients) {
            String did = c.authenticatedPairedDeviceId();
            if (did != null && !did.isEmpty()) {
                livePairedIds.add(did);
            }
        }
        return androidFleetHostBridge.buildFleetHostPeers(
                fleetMeshPeers, pairedDevices, normalizedFleetDescriptors, livePairedIds);
    }

    public void broadcastFleetHostsSnapshot() {
        broadcastFleetHostsSnapshotExcluding(null);
    }

    private void broadcastFleetHostsSnapshotExcluding(ClientConnection excluded) {
        if (closed.get()) {
            return;
        }
        boolean hasRecipient = false;
        for (ClientConnection client : authenticatedClients) {
            if (client != excluded) {
                hasRecipient = true;
                break;
            }
        }
        if (!hasRecipient) {
            return;
        }
        String snapshotJson = FleetHostPeerContract.encodeSnapshot(currentFleetHostPeersSnapshot());
        WsEnvelope frame = WsEnvelope.fleetHostsSnapshot(null, snapshotJson);
        for (ClientConnection client : authenticatedClients) {
            if (client != excluded) {
                client.enqueueFrame(frame);
            }
        }
    }

    private List<SessionSummary> mergedSessionsList(List<SessionSummary> localSessions) {
        List<SessionSummary> remoteSessions = androidFleetHostBridge.listActiveSessionSummaries();
        if (remoteSessions.isEmpty()) {
            return localSessions;
        }
        List<SessionSummary> merged = new ArrayList<>(
                (localSessions == null ? 0 : localSessions.size()) + remoteSessions.size());
        if (localSessions != null) {
            merged.addAll(localSessions);
        }
        merged.addAll(remoteSessions);
        return merged;
    }

    private void broadcastSessionList(List<SessionSummary> mergedNow) {
        ClientConnection excluded = suppressListBroadcastForCaller.get();
        broadcastSessionListExcluding(excluded, mergedNow);
    }

    private void broadcastSessionListExcluding(
            ClientConnection excluded, List<SessionSummary> mergedNow) {
        WsEnvelope listFrame = attachHostSudoMetadata(WsEnvelope.sessionList(null, mergedNow));
        for (ClientConnection client : authenticatedClients) {
            if (client != excluded) {
                client.enqueueFrame(listFrame);
            }
        }
    }

    private void emitRemoteSessionOutput(String sid, byte[] bytes) {
        if (bytes == null || bytes.length == 0 || sid == null || sid.isEmpty()) {
            return;
        }
        AtomicLong wm = remoteSessionWatermarks.computeIfAbsent(sid, k -> new AtomicLong(0L));
        synchronized (wm) {
            long startOffset = wm.get();
            long endOffset = startOffset + bytes.length;
            wm.set(endOffset);
            broadcastToAuthenticated(
                    WsEnvelope.sessionOutputWatermarked(sid, bytes, false, false, startOffset, endOffset));
        }
    }

    private void emitRemoteSessionExit(String sid, int exitCode) {
        if (Boolean.FALSE.equals(remoteExitHandledOnThread.get())) {
            remoteExitHandledOnThread.set(Boolean.TRUE);
        }
        AtomicLong wm = remoteSessionWatermarks.remove(sid);
        long finalWatermark = (wm != null) ? wm.get() : 0L;
        WsEnvelope exitFrame = WsEnvelope.sessionExited(sid, exitCode);
        for (ClientConnection client : authenticatedClients) {
            client.enqueueCausalSessionControlFrame(exitFrame, sid, finalWatermark);
        }
        broadcastSessionList(mergedSessionsList(ptyManager.listSessions()));
        filePasteStore.purgeSessionStaging(sid);
    }

    /**
     * Forwards a {@code CTFM} peer handoff frame over the optional DPoP-signed control relay hop.
     */
    public io.shafthq.chaosterm.core.RelayDpopHttp.Response forwardFleetMeshHandoffViaRelay(
            String relayUrl, String accessToken, FleetMeshPeerHandoffFrame frame) throws Exception {
        Objects.requireNonNull(frame, "frame must not be null");
        if (serverIdentity == null) {
            throw new IllegalStateException("Server identity material is required for relay DPoP hop");
        }
        return ServerControlRelayHop.hop("POST", relayUrl, accessToken, frame.encode(), serverIdentity);
    }

    public java.util.Map<String, FleetMeshPeerHandoffFrame> fleetMeshPeersSnapshot() {
        return java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(fleetMeshPeers));
    }

    private static boolean isValidHexAtLeast(String raw, int minChars) {
        return MtlsWebSocketWireCodec.isValidHexAtLeast(raw, minChars);
    }

    private WsEnvelope attachHostSudoMetadata(WsEnvelope frame) {
        HostSudoSupport.Snapshot snap = ptyManager.hostSudoSnapshot();
        return frame.toBuilder()
                .sudoSupported(Boolean.valueOf(snap.sudoSupported()))
                .allowSudo(Boolean.valueOf(snap.allowSudo()))
                .hostOsFamily(snap.hostOsFamily())
                .daemonRestartNeededForSudo(Boolean.valueOf(snap.daemonRestartNeededForSudo()))
                .build();
    }

    private WsEnvelope.ServerHealthSnapshot buildServerHealthSnapshot(ClientConnection conn) {
        Runtime rt = Runtime.getRuntime();
        long heapUsed = Math.max(0L, rt.totalMemory() - rt.freeMemory());
        long heapMax = rt.maxMemory();
        ExternalTunnelHealth ext = tunnelHealthSupplier.get();
        if (ext == null) {
            ext = ExternalTunnelHealth.idle();
        }
        HostSudoSupport.Snapshot sudoSnap = ptyManager.hostSudoSnapshot();
        String mode = (conn != null && conn.e2eeChannel != null) ? "INTERNET_E2EE" : "DIRECT_MTLS_1_3";
        return new WsEnvelope.ServerHealthSnapshot(
                ChaosDaemonMain.runtimeVersion(),
                Math.max(0L, System.currentTimeMillis() - serverStartedAtMs),
                mode,
                authenticatedClients.size(),
                heapUsed,
                heapMax,
                ptyManager.activeSessionsCount(),
                ptyManager.retainedExitedSessionsCount(),
                totalDroppedOutputBytes.get(),
                totalEvictedChunkCount.get(),
                ext.cloudflaredAlive(),
                ext.lastBeaconPublishAtMs(),
                ext.lastBeaconStatus(),
                oidcVerifier.jwksCacheAgeSeconds(),
                retroStore.recentEventSummaries(20),
                Boolean.valueOf(sudoSnap.sudoSupported()),
                Boolean.valueOf(sudoSnap.allowSudo()),
                sudoSnap.hostOsFamily(),
                Boolean.valueOf(sudoSnap.daemonRestartNeededForSudo()));
    }

    private String verifyPostHandshakeSessionPin(SSLSocket sock) throws IOException {
        SSLSession session = sock.getSession();
        if (!PinnedMtlsFactory.TLS_PROTOCOL.equals(session.getProtocol())) {
            throw new SecurityException("Rejected non-TLSv1.3 session: " + session.getProtocol());
        }
        Certificate[] peerCerts = session.getPeerCertificates();
        if (peerCerts == null || peerCerts.length == 0 || !(peerCerts[0] instanceof X509Certificate leaf)) {
            throw new SecurityException("Peer certificate missing after mTLS handshake");
        }
        if (!PinnedMtlsFactory.verifySpkiPinConstantTime(leaf, config.allAllowedClientSpkiSha256Hex())) {
            throw new SecurityException("Client SPKI SHA-256 pin check failed post-handshake");
        }
        return PinnedMtlsFactory.computeSpkiSha256Hex(leaf);
    }

    private static void applyRemainingDeadlineTimeout(Socket sock, long deadlineNanos) throws IOException {
        MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(sock, deadlineNanos);
    }

    static void performHttpWebSocketUpgrade(InputStream in, OutputStream out) throws IOException {
        MtlsWebSocketWireCodec.performHttpWebSocketUpgrade(
                in,
                out,
                MAX_HTTP_HEADER_BYTES,
                MAX_HTTP_HEADER_LINE_BYTES,
                MtlsWebSocketServer::computeSecWebSocketAccept);
    }

    public static String computeSecWebSocketAccept(String secWebSocketKey) {
        try {
            // Mandatory per RFC 6455 Section 1.3 / 4.2.2 (Sec-WebSocket-Accept over TLS 1.3 mTLS/E2EE).
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest(
                    (secWebSocketKey + RFC6455_ACCEPT_GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }

    static String formatMtlsHealthJson(String serverSpkiHex) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"status\":\"ok\",\"healthy\":true,\"version\":");
        StrictJson.appendEscapedString(sb, ChaosDaemonMain.runtimeVersion());
        sb.append(",\"spkiSha256Hex\":");
        StrictJson.appendEscapedString(sb, serverSpkiHex == null ? "" : serverSpkiHex);
        sb.append(",\"protocol\":");
        StrictJson.appendEscapedString(sb, PinnedMtlsFactory.TLS_PROTOCOL);
        sb.append('}');
        return sb.toString();
    }

    static byte[] readHttpHeadersBounded(InputStream in, int maxTotalBytes, int maxLineBytes) throws IOException {
        return MtlsWebSocketWireCodec.readHttpHeadersBounded(in, maxTotalBytes, maxLineBytes);
    }

    private void broadcastToAuthenticated(WsEnvelope frame) {
        for (ClientConnection client : authenticatedClients) {
            client.enqueueFrame(frame);
        }
    }

    public void broadcastStreamingLease(long remainingTtlMs, String denialLayer) {
        broadcastToAuthenticated(WsEnvelope.streamingLease(remainingTtlMs, denialLayer));
    }

    public void broadcastCompanionHud(String statusJson) {
        broadcastToAuthenticated(WsEnvelope.companionHud(statusJson));
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        heartbeatScheduler.shutdownNow();
        filePasteStore.abortAllTransfers();
        androidFleetHostBridge.setOnAdbRefreshComplete(null);
        androidFleetHostBridge.closeAllSessions();
        ptyManager.removeSessionListListener(sessionListBroadcastHook);
        ptyManager.removeNewSessionListener(newSessionAutoAttachHook);
        ptyManager.removeSessionExitListener(sessionExitBroadcastHook);
        ptyManager.removeSessionAlertListener(sessionAlertBroadcastHook);
        ptyManager.removeSessionActivityStateListener(sessionActivityStateBroadcastHook);
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        for (ClientConnection client : authenticatedClients) {
            client.sendCloseSafe(WS_CLOSE_NORMAL, "Server shutting down");
            client.shutdownWriter();
        }
        authenticatedClients.clear();
        if (loopbackRelaySocket != null) {
            try {
                loopbackRelaySocket.close();
            } catch (IOException ignored) {
            }
        }
        for (Socket sock : openSockets) {
            closeQuietly(sock);
        }
        openSockets.clear();
        connectionPool.shutdownNow();
    }

    private static void configureBoundedSendBuffer(Socket socket, int targetBytes) {
        if (socket != null && targetBytes > 0) {
            try {
                socket.setSendBufferSize(targetBytes);
            } catch (SocketException ignored) {
            }
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private record RawControlFrame(int opcode, byte[] payload) {
    }

    private record PendingControlFrame(
            WsEnvelope envelope,
            String requiredSessionId,
            long requiredOutputWatermark) {
    }

    static final class PendingOutputChunk {
        final String sessionId;
        byte[] data;
        final boolean isReplay;
        final boolean partialReplay;
        final boolean replayComplete;
        final long startOffset;
        long endOffset;

        PendingOutputChunk(
                String sessionId,
                byte[] data,
                boolean isReplay,
                boolean partialReplay,
                boolean replayComplete,
                long startOffset,
                long endOffset) {
            this.sessionId = sessionId;
            this.data = data;
            this.isReplay = isReplay;
            this.partialReplay = partialReplay;
            this.replayComplete = replayComplete;
            this.startOffset = startOffset;
            this.endOffset = endOffset;
        }
    }

    static PendingOutputChunk pollOldestEvictable(ArrayDeque<PendingOutputChunk> queue) {
        Iterator<PendingOutputChunk> it = queue.iterator();
        while (it.hasNext()) {
            PendingOutputChunk cand = it.next();
            if (!cand.replayComplete) {
                it.remove();
                return cand;
            }
        }
        return null;
    }

    private static VoiceIpcForwarder createVoiceIpcForwarder() throws IOException {
        return new VoiceIpcForwarder(VoiceIpcForwarder.createPrivateIpcDirectory());
    }

    private static AguiIpcStore createAguiIpcStore() throws IOException {
        return AguiIpcStore.createPrivateStore();
    }

    private final class ClientConnection {
        static final long UNWATERMARKED_OFFSET = -1L;
        static final String CAUSAL_BARRIER_ALL_PRECEDING = "*";
        private static final int MAX_RAW_CONTROL_FRAMES = 16;
        private static final int MAX_CONTROL_QUEUE_FRAMES = 1024;
        static final int RELAY_SOCKET_SNDBUF_BYTES = 64 * 1024;
        static final int DIRECT_SOCKET_SNDBUF_BYTES = 128 * 1024;
        static final int MAX_QUEUED_OUTPUT_BYTES = 4 * 1024 * 1024;
        static final int MAX_QUEUED_OUTPUT_BYTES_RELAY = 256 * 1024;
        static final int COALESCE_CHUNK_TARGET_BYTES = 64 * 1024;
        static final int COALESCE_CHUNK_TARGET_BYTES_RELAY = 16 * 1024;
        static final int RELAY_INITIAL_TAIL_REPLAY_MAX_BYTES = 64 * 1024;
        static final int RELAY_EXPLICIT_ATTACH_REPLAY_MAX_BYTES = 256 * 1024;
        private static final byte[] PARSER_SELF_HEAL_SYNC =
                "\u001B\\\u001B[0m".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] PROACTIVE_PING_PAYLOAD =
                "chaosterm-hb".getBytes(StandardCharsets.US_ASCII);

        private final long connectionId = pasteConnectionSeq.incrementAndGet();
        private final Socket socket;
        private volatile PinnedEcdhE2eeChannel e2eeChannel;
        private volatile String authenticatedPeerSpkiHex = "";
        private volatile String activeMobileSizedSessionId;
        private volatile long lastInboundFrameAtNanos = System.nanoTime();
        private volatile long awaitingPongDeadlineNanos = 0L;
        private final InputStream in;
        private final OutputStream out;
        private final Object writeMonitor = new Object();

        private final Object queueLock = new Object();
        private final ArrayDeque<RawControlFrame> rawControlQueue = new ArrayDeque<>(MAX_RAW_CONTROL_FRAMES);
        private final ArrayDeque<PendingControlFrame> controlQueue = new ArrayDeque<>(64);
        private final ArrayDeque<PendingOutputChunk> outputQueue = new ArrayDeque<>(256);
        private final Map<String, Integer> perSessionQueuedBytes = new HashMap<>();
        private static final long AUTH_HEAL_COOLDOWN_NS = 250_000_000L;
        private static final long FORCE_REDRAW_COOLDOWN_NS = 150_000_000L;
        private final Set<String> sessionsNeedingSelfHeal = new HashSet<>();
        private final Set<String> sessionsNeedingAuthHeal = new java.util.LinkedHashSet<>();
        private final Set<String> inFlightReplaySessions = new HashSet<>();
        private final Map<String, Long> lastAuthHealNs = new HashMap<>();
        private int queuedOutputBytes = 0;

        private volatile boolean quietWatchMode = false;
        private final Set<String> quietGatedSessions = new HashSet<>();
        private Set<String> watchedSessionIds = Set.of("*");
        private final Map<String, Long> quietWatermarksBySession = new HashMap<>();
        private final Map<String, String> lastQuietDeliveredStateSignature = new HashMap<>();

        private final AtomicBoolean authenticated = new AtomicBoolean(false);
        private final AtomicBoolean writerClosed = new AtomicBoolean(false);
        private Thread writerThread;

        private ClientConnection(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        void enableE2eeChannel(PinnedEcdhE2eeChannel ch, String srvSpki) {
            Objects.requireNonNull(srvSpki);
            this.e2eeChannel = ch;
        }

        void setAuthenticatedPeerSpkiHex(String spkiHex) {
            this.authenticatedPeerSpkiHex =
                    (spkiHex == null) ? "" : spkiHex.trim().toLowerCase(java.util.Locale.ROOT);
        }

        private volatile String authenticatedPairedDeviceId = "";

        void setAuthenticatedPairedDeviceId(String deviceId) {
            this.authenticatedPairedDeviceId = (deviceId == null) ? "" : deviceId.trim();
        }

        String authenticatedPairedDeviceId() {
            return this.authenticatedPairedDeviceId;
        }

        String authenticatedPeerSpkiHex() {
            return this.authenticatedPeerSpkiHex;
        }

        boolean isInternetRelay() {
            return this.e2eeChannel != null;
        }

        int maxQueuedOutputBytes() {
            return isInternetRelay() ? MAX_QUEUED_OUTPUT_BYTES_RELAY : MAX_QUEUED_OUTPUT_BYTES;
        }

        int coalesceChunkTargetBytes() {
            return isInternetRelay() ? COALESCE_CHUNK_TARGET_BYTES_RELAY : COALESCE_CHUNK_TARGET_BYTES;
        }

        int effectiveInitialTailReplayBytes(int configuredBytes) {
            int safe = Math.max(4096, configuredBytes);
            return isInternetRelay() ? Math.min(safe, RELAY_INITIAL_TAIL_REPLAY_MAX_BYTES) : safe;
        }

        int effectiveExplicitAttachReplayBytes(int configuredBytes) {
            int safe = Math.max(4096, configuredBytes);
            return isInternetRelay() ? Math.min(safe, RELAY_EXPLICIT_ATTACH_REPLAY_MAX_BYTES) : safe;
        }

        void enqueueOrWriteRawControlFrame(int opcode, byte[] payload) throws IOException {
            if (writerClosed.get()) {
                return;
            }
            byte[] copy = (payload == null || payload.length == 0)
                    ? new byte[0]
                    : Arrays.copyOf(payload, payload.length);
            boolean writeDirectly = false;
            synchronized (queueLock) {
                if (writerClosed.get()) {
                    return;
                }
                if (writerThread == null) {
                    writeDirectly = true;
                } else {
                    if (opcode == WS_OP_PING) {
                        for (RawControlFrame existing : rawControlQueue) {
                            if (existing.opcode() == WS_OP_PING) {
                                return;
                            }
                        }
                    }
                    if (rawControlQueue.size() >= MAX_RAW_CONTROL_FRAMES) {
                        rawControlQueue.pollFirst();
                    }
                    rawControlQueue.addLast(new RawControlFrame(opcode, copy));
                    queueLock.notifyAll();
                }
            }
            if (writeDirectly) {
                writeRawServerFrame(opcode, copy);
            }
        }

        void sendProactivePingSafe() {
            if (writerClosed.get()) {
                return;
            }
            try {
                enqueueOrWriteRawControlFrame(WS_OP_PING, PROACTIVE_PING_PAYLOAD);
            } catch (IOException e) {
                releaseActiveMobileSizeIfNeeded();
                shutdownWriter();
                closeQuietly(socket);
            }
        }

        void writeRawTextDirect(String rawJson) throws IOException {
            writeRawServerFrame(WS_OP_TEXT, rawJson.getBytes(StandardCharsets.UTF_8));
        }

        String readNextRawTextFrame(long deadlineNanos) throws IOException {
            byte[] payload = MtlsWebSocketWireCodec.readNextPayload(
                    in,
                    socket,
                    deadlineNanos,
                    MAX_FRAME_PAYLOAD_BYTES,
                    new MtlsWebSocketWireCodec.FrameCallbacks() {
                        @Override
                        public void onFrameActivity() {
                            lastInboundFrameAtNanos = System.nanoTime();
                            awaitingPongDeadlineNanos = 0L;
                        }

                        @Override
                        public void onPing(byte[] pingPayload) throws IOException {
                            enqueueOrWriteRawControlFrame(WS_OP_PONG, pingPayload);
                        }

                        @Override
                        public void onPong() {
                            // Heartbeat acknowledged.
                        }

                        @Override
                        public void onClose(byte[] closePayload) {
                            // Pre-auth E2EE handshake closes without echoing close code.
                        }
                    });
            return (payload == null) ? null : new String(payload, StandardCharsets.UTF_8);
        }

        boolean isAuthenticated() {
            return authenticated.get();
        }

        void markAuthenticated() {
            authenticated.set(true);
        }

        String pasteConnectionOwnerId() {
            return clientIdentity() + "#conn-" + connectionId;
        }

        String clientIdentity() {
            PinnedEcdhE2eeChannel e2ee = this.e2eeChannel;
            if (e2ee != null && !e2ee.peerSpkiSha256Hex().isEmpty()) {
                return e2ee.peerSpkiSha256Hex();
            }
            if (socket instanceof javax.net.ssl.SSLSocket ssl) {
                try {
                    java.security.cert.Certificate[] peers = ssl.getSession().getPeerCertificates();
                    if (peers != null && peers.length > 0 && peers[0] instanceof X509Certificate leaf) {
                        byte[] spki =
                                leaf.getPublicKey() != null
                                        ? leaf.getPublicKey().getEncoded()
                                        : null;
                        if (spki != null && spki.length > 0) {
                            return LockHashEngine.sha256Hex(spki);
                        }
                        return java.util.HexFormat.of().formatHex(
                                MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
                    }
                } catch (Exception ignored) {
                    // Fall through to the connection identity.
                }
            }
            return Integer.toHexString(System.identityHashCode(this));
        }

        void startWriterThread() {
            writerThread = new Thread(this::writerLoop, "chaosterm-ws-writer");
            writerThread.setDaemon(true);
            writerThread.start();
        }

        void releaseActiveMobileSizeIfNeeded() {
            String prev = this.activeMobileSizedSessionId;
            this.activeMobileSizedSessionId = null;
            if (prev != null) {
                ptyManager.releaseMobileSizeConstraint(prev);
            }
        }

        void switchActiveMobileSizedSession(String nextSessionId) {
            String prev = this.activeMobileSizedSessionId;
            if (prev != null && !prev.equals(nextSessionId)) {
                ptyManager.releaseMobileSizeConstraint(prev);
            }
            this.activeMobileSizedSessionId = nextSessionId;
        }

        void wakeWriterForTesting() {
            synchronized (queueLock) {
                queueLock.notifyAll();
            }
        }

        void enqueueActivityStateIfForeground(WsEnvelope stateFrame) {
            if (stateFrame == null) {
                return;
            }
            synchronized (queueLock) {
                if (this.quietWatchMode) {
                    return;
                }
            }
            enqueueFrame(stateFrame);
        }

        void onSessionExited(String sessionId) {
            if (sessionId == null || sessionId.isEmpty()) {
                return;
            }
            if (sessionId.equals(this.activeMobileSizedSessionId)) {
                this.activeMobileSizedSessionId = null;
            }
            synchronized (queueLock) {
                sessionsNeedingSelfHeal.remove(sessionId);
                sessionsNeedingAuthHeal.remove(sessionId);
                inFlightReplaySessions.remove(sessionId);
                lastAuthHealNs.remove(sessionId);
                lastQuietDeliveredStateSignature.remove(sessionId);
                if (perSessionQueuedBytes.getOrDefault(sessionId, 0) <= 0) {
                    perSessionQueuedBytes.remove(sessionId);
                }
                if (!quietWatchMode && !quietGatedSessions.contains(sessionId)) {
                    quietWatermarksBySession.remove(sessionId);
                } else {
                    quietWatermarksBySession.keySet().removeIf(
                            sid -> !ptyManager.isSessionAliveOrRetained(sid));
                    quietGatedSessions.removeIf(
                            sid -> !ptyManager.isSessionAliveOrRetained(sid));
                }
            }
        }

        boolean attachNewSessionQuietlyIfArmed(String sessionId) {
            synchronized (queueLock) {
                if (!quietWatchMode) {
                    return false;
                }
                quietGatedSessions.add(sessionId);
                quietWatermarksBySession.putIfAbsent(sessionId, 0L);
            }
            ptyManager.subscribeQuietWithoutReplay(sessionId, this.outputListener);
            return true;
        }

        private int removeQueuedOutputForSessionLocked(String sid) {
            int removedBytes = 0;
            Iterator<PendingOutputChunk> it = outputQueue.iterator();
            while (it.hasNext()) {
                PendingOutputChunk c = it.next();
                if (Objects.equals(c.sessionId, sid)) {
                    it.remove();
                    removedBytes += c.data.length;
                }
            }
            if (removedBytes > 0) {
                queuedOutputBytes = Math.max(0, queuedOutputBytes - removedBytes);
            }
            perSessionQueuedBytes.remove(sid);
            sessionsNeedingSelfHeal.remove(sid);
            sessionsNeedingAuthHeal.remove(sid);
            return removedBytes;
        }

        private Set<String> normalizeWatchedIds(List<String> requested) {
            if (requested == null) {
                return Set.of("*");
            }
            if (requested.isEmpty()) {
                return Set.of();
            }
            Set<String> clean = new HashSet<>(requested.size());
            for (String s : requested) {
                if (s == null || s.isBlank()) {
                    continue;
                }
                String trimmed = s.trim();
                if ("*".equals(trimmed)) {
                    return Set.of("*");
                }
                clean.add(trimmed);
            }
            return clean.isEmpty() ? Set.of() : Set.copyOf(clean);
        }

        private static void appendSigField(StringBuilder sb, String tag, String value) {
            String safe = value == null ? "" : value;
            sb.append(tag).append(':').append(safe.length()).append(':').append(safe).append(';');
        }

        private Map<String, String> computeQuietStateSignature(List<SessionSummary> summaries) {
            Map<String, String> sig = new HashMap<>();
            if (summaries != null) {
                for (SessionSummary s : summaries) {
                    StringBuilder extra = new StringBuilder(128);
                    appendSigField(extra, "al", s.alive() ? "1" : "0");
                    appendSigField(extra, "st", s.activityState());
                    appendSigField(extra, "cm", s.activeCommand());
                    appendSigField(extra, "ac", Integer.toString(s.activeSubagentCount()));
                    appendSigField(extra, "hc", Integer.toString(s.hiddenSubagentCount()));
                    List<TerminalAgentStateDetector.SubagentInfo> subs = s.subagents();
                    if (subs != null) {
                        for (int i = 0; i < subs.size(); i++) {
                            TerminalAgentStateDetector.SubagentInfo sa = subs.get(i);
                            if (sa != null) {
                                appendSigField(extra, "sa", sa.active() ? "1" : "0");
                                appendSigField(extra, "sn", sa.name());
                                appendSigField(extra, "sm", sa.model());
                                appendSigField(extra, "ss", sa.status());
                                appendSigField(extra, "se", sa.elapsed());
                            }
                        }
                    }
                    TerminalAgentStateDetector.AgentQuestionPrompt qp = s.questionPrompt();
                    if (qp != null) {
                        appendSigField(extra, "qk", qp.promptKind());
                        appendSigField(extra, "qf", qp.fullQuestion());
                        List<TerminalAgentStateDetector.PromptOption> opts = qp.options();
                        if (opts != null) {
                            for (int i = 0; i < opts.size(); i++) {
                                TerminalAgentStateDetector.PromptOption opt = opts.get(i);
                                if (opt != null) {
                                    appendSigField(extra, "on", Integer.toString(opt.number()));
                                    appendSigField(extra, "of", opt.focused() ? "1" : "0");
                                    appendSigField(extra, "om", opt.dispatchMode());
                                    appendSigField(extra, "ol", opt.label());
                                    appendSigField(extra, "od", opt.description());
                                    appendSigField(extra, "ow", opt.wireValue());
                                }
                            }
                        }
                    }
                    sig.put(s.sessionId(), extra.toString());
                }
            }
            return sig;
        }

        private void captureWatermarkForSessionIfMissing(String sid, boolean overwriteExisting) {
            if (sid == null || sid.isEmpty()) {
                return;
            }
            if (!overwriteExisting) {
                synchronized (queueLock) {
                    if (quietWatermarksBySession.containsKey(sid)) {
                        quietGatedSessions.add(sid);
                        return;
                    }
                }
            }
            // Strict global lock order: ManagedSession.outputLock -> ClientConnection.queueLock
            ptyManager.captureQuietWatermarkAtomically(sid, totalWritten -> {
                synchronized (queueLock) {
                    if (!overwriteExisting && quietWatermarksBySession.containsKey(sid)) {
                        quietGatedSessions.add(sid);
                        return;
                    }
                    int unsent = removeQueuedOutputForSessionLocked(sid);
                    long adjusted = Math.max(0L, totalWritten - unsent);
                    quietWatermarksBySession.put(sid, adjusted);
                    quietGatedSessions.add(sid);
                    queueLock.notifyAll();
                }
            });
        }

        private void handleSessionWatchState(WsEnvelope frame) {
            String sessionId = frame.sessionId();
            if (sessionId == null || sessionId.trim().isEmpty()) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing sessionId"));
                return;
            }
            boolean watched = "true".equalsIgnoreCase(frame.data() == null ? "" : frame.data().trim());
            long updatedAtMs = frame.timestampMs() == null ? System.currentTimeMillis() : frame.timestampMs().longValue();
            try {
                ptyManager.writeSessionWatchState(sessionId, watched, updatedAtMs);
            } catch (IllegalArgumentException | java.util.NoSuchElementException staleSessionEx) {
                // Ignore stale/exited session watch heartbeats after reconnect/resume.
            } catch (Exception ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "WATCH_STATE", "Unable to persist watch state"));
            }
        }

        private void handleWatchModeSet(WsEnvelope frame) {
            boolean targetQuiet = frame.isQuiet();
            boolean updateWatched = frame.hasExplicitWatchedSessionIds();
            Set<String> nextWatched = updateWatched
                    ? normalizeWatchedIds(frame.watchedSessionIds())
                    : null;

            if (targetQuiet) {
                boolean alreadyQuiet;
                synchronized (queueLock) {
                    alreadyQuiet = this.quietWatchMode;
                    if (updateWatched) {
                        this.watchedSessionIds = nextWatched;
                    }
                }
                if (alreadyQuiet) {
                    List<SessionSummary> currentSummaries = ptyManager.listSessions(false);
                    for (SessionSummary s : currentSummaries) {
                        captureWatermarkForSessionIfMissing(s.sessionId(), false);
                    }
                    synchronized (queueLock) {
                        lastQuietDeliveredStateSignature.clear();
                        lastQuietDeliveredStateSignature.putAll(computeQuietStateSignature(currentSummaries));
                    }
                    enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                            frame.requestId(), mergedSessionsList(currentSummaries))));
                    return;
                }

                List<String> liveIds = ptyManager.listSessionIds();
                for (String sid : liveIds) {
                    captureWatermarkForSessionIfMissing(sid, true);
                }
                synchronized (queueLock) {
                    this.quietWatchMode = true;
                    if (updateWatched) {
                        this.watchedSessionIds = nextWatched;
                    }
                }
                List<SessionSummary> currentSummaries = ptyManager.listSessions(false);
                for (SessionSummary s : currentSummaries) {
                    captureWatermarkForSessionIfMissing(s.sessionId(), false);
                }
                for (String sid : ptyManager.listSessionIds()) {
                    captureWatermarkForSessionIfMissing(sid, false);
                }
                synchronized (queueLock) {
                    lastQuietDeliveredStateSignature.clear();
                    lastQuietDeliveredStateSignature.putAll(computeQuietStateSignature(currentSummaries));
                }
                enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                        frame.requestId(), mergedSessionsList(currentSummaries))));
                return;
            }

            List<String> liveIds = ptyManager.listSessionIds();
            Map<String, Long> savedWatermarks;
            boolean wasQuietOrGated;
            synchronized (queueLock) {
                if (updateWatched) {
                    this.watchedSessionIds = nextWatched;
                }
                wasQuietOrGated = this.quietWatchMode
                        || !quietGatedSessions.isEmpty()
                        || !quietWatermarksBySession.isEmpty();
                if (!wasQuietOrGated) {
                    lastQuietDeliveredStateSignature.clear();
                    savedWatermarks = Map.of();
                } else {
                    savedWatermarks = new HashMap<>(quietWatermarksBySession);
                    quietGatedSessions.addAll(liveIds);
                    quietGatedSessions.addAll(savedWatermarks.keySet());
                    this.quietWatchMode = false;
                    quietWatermarksBySession.clear();
                    lastQuietDeliveredStateSignature.clear();
                }
            }
            if (!wasQuietOrGated) {
                List<SessionSummary> freshSummaries = ptyManager.listSessions(false);
                enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                        frame.requestId(), mergedSessionsList(freshSummaries))));
                return;
            }

            int tailCap = effectiveInitialTailReplayBytes(ptyManager.initialTailReplayBytes());
            Set<String> attemptedIds = new HashSet<>(liveIds);
            attemptedIds.addAll(savedWatermarks.keySet());
            for (String sid : attemptedIds) {
                long wm = savedWatermarks.getOrDefault(sid, -1L);
                boolean existed = ptyManager.resumeClientFromQuietWatermark(
                        sid,
                        wm,
                        tailCap,
                        this.outputListener,
                        new PtySessionManager.QuietResumeConsumer() {
                            @Override
                            public void onCatchup(
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    boolean replayComplete) {
                                onCatchupWatermarked(chunk, isReplay, partialReplay, replayComplete, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                            }

                            @Override
                            public void onCatchupWatermarked(
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    boolean replayComplete,
                                    long startOffset,
                                    long endOffset) {
                                synchronized (queueLock) {
                                    if (replayComplete) {
                                        outputQueue.addLast(new PendingOutputChunk(
                                                sid, new byte[0], false, partialReplay, true, startOffset, endOffset));
                                        quietGatedSessions.remove(sid);
                                        queueLock.notifyAll();
                                    } else {
                                        enqueueSlicedLocked(
                                                sid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                    }
                                }
                            }
                        });
                if (!existed) {
                    synchronized (queueLock) {
                        quietGatedSessions.remove(sid);
                    }
                }
            }

            List<SessionSummary> freshSummaries = ptyManager.listSessions(false);
            enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                    frame.requestId(), mergedSessionsList(freshSummaries))));
        }

        void shutdownWriter() {
            if (writerClosed.compareAndSet(false, true)) {
                synchronized (queueLock) {
                    rawControlQueue.clear();
                    controlQueue.clear();
                    outputQueue.clear();
                    perSessionQueuedBytes.clear();
                    sessionsNeedingSelfHeal.clear(); sessionsNeedingAuthHeal.clear(); inFlightReplaySessions.clear(); lastAuthHealNs.clear();
                    queuedOutputBytes = 0;
                    queueLock.notifyAll();
                }
                if (writerThread != null) {
                    writerThread.interrupt();
                }
            }
        }

        private void addPerSessionBytesLocked(String sid, int delta) {
            if (delta == 0) {
                return;
            }
            int updated = perSessionQueuedBytes.getOrDefault(sid, 0) + delta;
            if (updated <= 0) {
                perSessionQueuedBytes.remove(sid);
            } else {
                perSessionQueuedBytes.put(sid, updated);
            }
        }

        private void evictFairlyForIncomingLocked(String incomingSid, int requiredFreeBytes) {
            final int queueCap = maxQueuedOutputBytes();
            final int chunkTarget = coalesceChunkTargetBytes();
            while (!outputQueue.isEmpty() && queuedOutputBytes + requiredFreeBytes > queueCap) {
                int activeCount = perSessionQueuedBytes.containsKey(incomingSid)
                        ? perSessionQueuedBytes.size()
                        : (perSessionQueuedBytes.size() + 1);
                int fairQuota = Math.max(
                        chunkTarget,
                        queueCap / Math.max(1, activeCount));

                String targetVictimSid = null;
                int maxBytes = -1;
                for (Map.Entry<String, Integer> entry : perSessionQueuedBytes.entrySet()) {
                    int b = entry.getValue();
                    if (b > fairQuota && b > maxBytes) {
                        maxBytes = b;
                        targetVictimSid = entry.getKey();
                    }
                }
                if (targetVictimSid == null
                        && perSessionQueuedBytes.getOrDefault(incomingSid, 0) + requiredFreeBytes > fairQuota) {
                    if (perSessionQueuedBytes.getOrDefault(incomingSid, 0) > 0) {
                        targetVictimSid = incomingSid;
                    }
                }
                if (targetVictimSid == null) {
                    for (Map.Entry<String, Integer> entry : perSessionQueuedBytes.entrySet()) {
                        if (entry.getValue() > maxBytes) {
                            maxBytes = entry.getValue();
                            targetVictimSid = entry.getKey();
                        }
                    }
                }

                boolean removed = false;
                if (targetVictimSid != null) {
                    Iterator<PendingOutputChunk> it = outputQueue.iterator();
                    while (it.hasNext()) {
                        PendingOutputChunk cand = it.next();
                        if (Objects.equals(cand.sessionId, targetVictimSid) && !cand.replayComplete) {
                            it.remove();
                            queuedOutputBytes = Math.max(0, queuedOutputBytes - cand.data.length);
                            addPerSessionBytesLocked(cand.sessionId, -cand.data.length);
                            if (cand.data.length > 0) {
                                sessionsNeedingSelfHeal.add(cand.sessionId); sessionsNeedingAuthHeal.add(cand.sessionId);
                                totalDroppedOutputBytes.addAndGet(cand.data.length);
                                totalEvictedChunkCount.incrementAndGet();
                            }
                            removed = true;
                            break;
                        }
                    }
                }
                if (!removed) {
                    PendingOutputChunk oldest = pollOldestEvictable(outputQueue);
                    if (oldest == null) {
                        break;
                    }
                    queuedOutputBytes = Math.max(0, queuedOutputBytes - oldest.data.length);
                    addPerSessionBytesLocked(oldest.sessionId, -oldest.data.length);
                    if (oldest.data.length > 0) {
                        sessionsNeedingSelfHeal.add(oldest.sessionId); sessionsNeedingAuthHeal.add(oldest.sessionId);
                        totalDroppedOutputBytes.addAndGet(oldest.data.length);
                        totalEvictedChunkCount.incrementAndGet();
                    }
                }
            }
        }

        final PtySessionManager.SessionOutputListener outputListener =
                new PtySessionManager.SessionOutputListener() {
                    @Override
                    public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, false, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                    }

                    @Override
                    public void onOutput(
                            String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, partialReplay, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                    }

                    @Override
                    public void onOutputWatermarked(
                            String sessionId,
                            byte[] chunk,
                            boolean isReplay,
                            boolean partialReplay,
                            long startOffset,
                            long endOffset) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, partialReplay, startOffset, endOffset);
                    }
                };

        void enqueueReplayCompleteMarker(String sessionId, boolean partialReplay, long endOffset) {
            if (writerClosed.get() || sessionId == null) {
                return;
            }
            long normalizedOffset = endOffset >= 0L ? endOffset : UNWATERMARKED_OFFSET;
            synchronized (queueLock) {
                if (writerClosed.get()) {
                    return;
                }
                outputQueue.addLast(new PendingOutputChunk(
                        sessionId, new byte[0], false, partialReplay, true, normalizedOffset, normalizedOffset));
                queueLock.notifyAll();
            }
        }

        void enqueueSessionOutput(String sessionId, byte[] chunk, boolean isReplay) {
            enqueueSessionOutputWatermarked(
                    sessionId, chunk, isReplay, false, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
        }

        void enqueueSessionOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
            enqueueSessionOutputWatermarked(
                    sessionId, chunk, isReplay, partialReplay, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
        }

        void enqueueSessionOutputWatermarked(
                String sessionId,
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            if (writerClosed.get() || chunk == null || chunk.length == 0) {
                return;
            }
            String sid = sessionId == null ? "" : sessionId;
            byte[] slice = chunk;
            long adjStart = startOffset;
            boolean truncatedOversizedSingleChunk = false;
            final int queueCap = maxQueuedOutputBytes();
            final int chunkTarget = coalesceChunkTargetBytes();
            int maxSingle = queueCap - PARSER_SELF_HEAL_SYNC.length;
            if (slice.length > maxSingle) {
                int dropped = slice.length - maxSingle;
                slice = Arrays.copyOfRange(slice, dropped, slice.length);
                if (endOffset >= 0L) {
                    adjStart = Math.max(0L, endOffset - slice.length);
                }
                totalDroppedOutputBytes.addAndGet(dropped);
                truncatedOversizedSingleChunk = true;
            }
            synchronized (queueLock) {
                if (writerClosed.get() || quietWatchMode || quietGatedSessions.contains(sid)) {
                    return;
                }
                if (truncatedOversizedSingleChunk) {
                    sessionsNeedingSelfHeal.add(sid); sessionsNeedingAuthHeal.add(sid);
                }
                if (isInternetRelay() && slice.length > chunkTarget) {
                    boolean hasValidOffsets =
                            endOffset >= 0L
                                    && adjStart >= 0L
                                    && (endOffset - adjStart) == slice.length;
                    int pos = 0;
                    while (pos < slice.length) {
                        int subLen = Math.min(chunkTarget, slice.length - pos);
                        byte[] subSlice = Arrays.copyOfRange(slice, pos, pos + subLen);
                        long subStart = hasValidOffsets ? (adjStart + pos) : UNWATERMARKED_OFFSET;
                        long subEnd = hasValidOffsets ? (subStart + subLen) : (pos + subLen == slice.length ? endOffset : UNWATERMARKED_OFFSET);
                        enqueueSessionOutputBypassingQuietGateLocked(
                                sid, subSlice, isReplay, partialReplay, subStart, subEnd);
                        pos += subLen;
                    }
                } else {
                    enqueueSessionOutputBypassingQuietGateLocked(
                            sid, slice, isReplay, partialReplay, adjStart, endOffset);
                }
            }
        }
        private void enqueueSlicedLocked(String sid, byte[] sl, boolean rep, boolean part, long sOff, long eOff) {
            int tgt = coalesceChunkTargetBytes();
            if (writerClosed.get() || sl == null || sl.length == 0) {
                return;
            }
            if (!isInternetRelay() || sl.length <= tgt) {
                enqueueSessionOutputBypassingQuietGateLocked(sid, sl, rep, part, sOff, eOff);
                return;
            }
            boolean ok = eOff >= 0L && sOff >= 0L && (eOff - sOff) == sl.length;
            for (int i = 0; i < sl.length; i += tgt) {
                int n = Math.min(tgt, sl.length - i);
                long ns = ok ? sOff + i : UNWATERMARKED_OFFSET;
                enqueueSessionOutputBypassingQuietGateLocked(
                        sid,
                        Arrays.copyOfRange(sl, i, i + n),
                        rep,
                        part,
                        ns,
                        ok ? ns + n : (i + n == sl.length ? eOff : UNWATERMARKED_OFFSET));
            }
        }
        private String pollReadyAuthHealLocked(long nowNs) {
            if (quietWatchMode || sessionsNeedingAuthHeal.isEmpty()) {
                return null;
            }
            Iterator<String> it = sessionsNeedingAuthHeal.iterator();
            while (it.hasNext()) {
                String sid = it.next();
                if (quietGatedSessions.contains(sid)) {
                    continue;
                }
                Long prev = lastAuthHealNs.get(sid);
                if (prev == null || (nowNs - prev) >= AUTH_HEAL_COOLDOWN_NS) {
                    it.remove();
                    return sid;
                }
            }
            return null;
        }
        private long nextAuthHealWaitMsLocked(long nowNs) {
            if (quietWatchMode || sessionsNeedingAuthHeal.isEmpty()) {
                return 0L;
            }
            long minRemNs = Long.MAX_VALUE;
            for (String sid : sessionsNeedingAuthHeal) {
                if (quietGatedSessions.contains(sid)) {
                    continue;
                }
                Long prev = lastAuthHealNs.get(sid);
                if (prev == null) {
                    return 1L;
                }
                long rem = AUTH_HEAL_COOLDOWN_NS - (nowNs - prev);
                if (rem <= 0L) {
                    return 1L;
                }
                if (rem < minRemNs) {
                    minRemNs = rem;
                }
            }
            return minRemNs == Long.MAX_VALUE ? 0L : Math.max(1L, (minRemNs + 999_999L) / 1_000_000L);
        }
        private void enqueueAuthSnapshot(String sid, long minIntervalNs, boolean retryOnCooldown) {
            if (writerClosed.get() || sid == null || sid.isEmpty()) {
                return;
            }
            long now = System.nanoTime();
            synchronized (queueLock) {
                if (writerClosed.get() || quietWatchMode || quietGatedSessions.contains(sid)) {
                    return;
                }
                Long prev = lastAuthHealNs.get(sid);
                if (minIntervalNs > 0L && prev != null && (now - prev) < minIntervalNs) {
                    if (retryOnCooldown) {
                        sessionsNeedingAuthHeal.add(sid);
                        queueLock.notifyAll();
                    }
                    return;
                }
            }
            int cap = effectiveInitialTailReplayBytes(ptyManager.initialTailReplayBytes());
            ptyManager.exportAuthoritativeSnapshotAtomically(sid, cap, sn -> {
                byte[] d = (sn != null) ? sn.bytes() : null;
                if (d == null || d.length == 0) {
                    return;
                }
                synchronized (queueLock) {
                    if (writerClosed.get() || quietWatchMode || quietGatedSessions.contains(sid)) {
                        return;
                    }
                    long commitNow = System.nanoTime();
                    Long prev = lastAuthHealNs.get(sid);
                    if (minIntervalNs > 0L && prev != null && (commitNow - prev) < minIntervalNs) {
                        if (retryOnCooldown) {
                            sessionsNeedingAuthHeal.add(sid);
                            queueLock.notifyAll();
                        }
                        return;
                    }
                    // Purge obsolete queued chunks of sid and reserve full snapshot headroom
                    // while still holding ManagedSession.outputLock -> queueLock atomically.
                    removeQueuedOutputForSessionLocked(sid);
                    int reserveTotal = d.length + PARSER_SELF_HEAL_SYNC.length;
                    if (queuedOutputBytes + reserveTotal > maxQueuedOutputBytes()) {
                        evictFairlyForIncomingLocked(sid, reserveTotal);
                    }
                    sessionsNeedingSelfHeal.remove(sid);
                    sessionsNeedingAuthHeal.remove(sid);
                    lastAuthHealNs.put(sid, commitNow);
                    // Do not emit a premature SESSION_REPLAY_COMPLETE before the replacement snapshot;
                    // the single authoritative completion marker below closes the stream cleanly.
                    int tgt = coalesceChunkTargetBytes();
                    for (int i = 0; i < d.length; i += tgt) {
                        int e = Math.min(d.length, i + tgt);
                        enqueueSessionOutputBypassingQuietGateLocked(
                                sid,
                                Arrays.copyOfRange(d, i, e),
                                true,
                                true,
                                UNWATERMARKED_OFFSET,
                                e >= d.length ? sn.watermark() : UNWATERMARKED_OFFSET);
                    }
                    outputQueue.addLast(new PendingOutputChunk(
                            sid, new byte[0], false, true, true, sn.watermark(), sn.watermark()));
                    queueLock.notifyAll();
                }
            });
        }


        private void enqueueSessionOutputBypassingQuietGateLocked(
                String sid,
                byte[] slice,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            if (writerClosed.get() || slice == null || slice.length == 0) {
                return;
            }
            final int queueCap = maxQueuedOutputBytes();
            final int chunkTarget = coalesceChunkTargetBytes();
            int reserveExtra = slice.length + PARSER_SELF_HEAL_SYNC.length;
            if (queuedOutputBytes + reserveExtra > queueCap) {
                evictFairlyForIncomingLocked(sid, reserveExtra);
            }

            boolean needHeal = sessionsNeedingSelfHeal.remove(sid);

            PendingOutputChunk tail = outputQueue.peekLast();
            boolean offsetsContiguous = (tail != null)
                    && ((tail.endOffset < 0L && startOffset < 0L)
                            || (tail.endOffset >= 0L && tail.endOffset == startOffset));
            if (!needHeal
                    && tail != null
                    && !tail.replayComplete
                    && Objects.equals(tail.sessionId, sid)
                    && tail.isReplay == isReplay
                    && tail.partialReplay == partialReplay
                    && offsetsContiguous
                    && tail.data.length + slice.length <= chunkTarget
                    && queuedOutputBytes + slice.length <= queueCap) {
                byte[] merged = Arrays.copyOf(tail.data, tail.data.length + slice.length);
                System.arraycopy(slice, 0, merged, tail.data.length, slice.length);
                tail.data = merged;
                if (endOffset >= 0L) {
                    tail.endOffset = endOffset;
                }
                queuedOutputBytes += slice.length;
                addPerSessionBytesLocked(sid, slice.length);
                queueLock.notifyAll();
                return;
            }

            byte[] toStore;
            if (needHeal) {
                toStore = new byte[PARSER_SELF_HEAL_SYNC.length + slice.length];
                System.arraycopy(PARSER_SELF_HEAL_SYNC, 0, toStore, 0, PARSER_SELF_HEAL_SYNC.length);
                System.arraycopy(slice, 0, toStore, PARSER_SELF_HEAL_SYNC.length, slice.length);
            } else {
                toStore = Arrays.copyOf(slice, slice.length);
            }
            outputQueue.addLast(new PendingOutputChunk(
                    sid, toStore, isReplay, partialReplay, false, startOffset, endOffset));
            queuedOutputBytes += toStore.length;
            addPerSessionBytesLocked(sid, toStore.length);
            queueLock.notifyAll();
        }

        void enqueueFrame(WsEnvelope frame) {
            enqueueCausalSessionControlFrame(frame, null, 0L);
        }

        void enqueueCausalSessionControlFrame(
                WsEnvelope frame,
                String requiredSessionId,
                long requiredOutputWatermark) {
            if (writerClosed.get() || frame == null) {
                return;
            }
            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(frame.type())) {
                long sOff = frame.startOffset() != null ? frame.startOffset() : UNWATERMARKED_OFFSET;
                long eOff = frame.endOffset() != null ? frame.endOffset() : UNWATERMARKED_OFFSET;
                enqueueSessionOutputWatermarked(
                        frame.sessionId(),
                        frame.decodeDataBytes(),
                        Boolean.TRUE.equals(frame.isReplay()),
                        frame.isPartialReplay(),
                        sOff,
                        eOff);
                return;
            }
            synchronized (queueLock) {
                if (writerClosed.get()) {
                    return;
                }
                if (WsEnvelope.TYPE_SESSION_ALERT.equals(frame.type())) {
                    if (!watchedSessionIds.contains("*")
                            && (frame.sessionId() == null || !watchedSessionIds.contains(frame.sessionId()))) {
                        return;
                    }
                } else if (WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                        && frame.requestId() == null
                        && quietWatchMode) {
                    Map<String, String> nextSig = computeQuietStateSignature(frame.sessions());
                    if (nextSig.equals(lastQuietDeliveredStateSignature)) {
                        return;
                    }
                    lastQuietDeliveredStateSignature.clear();
                    lastQuietDeliveredStateSignature.putAll(nextSig);
                }

                String effReqSid = requiredSessionId;
                long effReqWm = requiredOutputWatermark;
                // Keep post-exit unrequested SESSION_LIST ordered behind all queued SESSION_EXITED barriers
                if (effReqSid == null
                        && WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                        && frame.requestId() == null
                        && !controlQueue.isEmpty()) {
                    for (PendingControlFrame pending : controlQueue) {
                        if (pending.requiredSessionId() != null
                                && WsEnvelope.TYPE_SESSION_EXITED.equals(pending.envelope().type())) {
                            effReqSid = CAUSAL_BARRIER_ALL_PRECEDING;
                            effReqWm = 0L;
                            break;
                        }
                    }
                }

                if (controlQueue.size() >= MAX_CONTROL_QUEUE_FRAMES) {
                    Iterator<PendingControlFrame> it = controlQueue.iterator();
                    boolean freed = false;
                    while (it.hasNext()) {
                        PendingControlFrame c = it.next();
                        if (WsEnvelope.TYPE_SESSION_LIST.equals(c.envelope().type())
                                && c.envelope().requestId() == null) {
                            it.remove();
                            freed = true;
                            break;
                        }
                    }
                    if (!freed) {
                        PendingControlFrame oldest = controlQueue.peekFirst();
                        if (oldest != null
                                && (WsEnvelope.TYPE_STOP_ACK.equals(oldest.envelope().type())
                                        || WsEnvelope.TYPE_CC_EMERGENCY_STOP.equals(oldest.envelope().type())
                                        || EmergencyStopFrames.isPriorityControlType(oldest.envelope().type()))) {
                            controlQueue.pollLast();
                        } else {
                            controlQueue.pollFirst();
                        }
                    }
                }
                if (EmergencyStopFrames.isPriorityControlType(frame.type())
                        || WsEnvelope.TYPE_CC_EMERGENCY_STOP.equals(frame.type())
                        || WsEnvelope.TYPE_STOP_ACK.equals(frame.type())) {
                    controlQueue.addFirst(new PendingControlFrame(frame, effReqSid, effReqWm));
                } else {
                    controlQueue.addLast(new PendingControlFrame(frame, effReqSid, effReqWm));
                }
                queueLock.notifyAll();
            }
        }

        private boolean hasBlockingOutputForWatermarkLocked(String sid, long watermark) {
            if (sid == null || sid.isEmpty() || outputQueue.isEmpty() || this.quietWatchMode) {
                return false;
            }
            for (PendingOutputChunk chunk : outputQueue) {
                if (!Objects.equals(chunk.sessionId, sid)) {
                    continue;
                }
                if (chunk.endOffset < 0L
                        || watermark <= 0L
                        || chunk.startOffset <= watermark
                        || chunk.endOffset <= watermark) {
                    return true;
                }
            }
            return false;
        }

        private boolean hasReadyControlFrameLocked() {
            if (controlQueue.isEmpty()) {
                return false;
            }
            Set<String> blockedSessions = null;
            for (PendingControlFrame ctrl : controlQueue) {
                String reqSid = ctrl.requiredSessionId();
                if (reqSid == null) {
                    return true;
                }
                if (CAUSAL_BARRIER_ALL_PRECEDING.equals(reqSid)) {
                    if (blockedSessions == null || blockedSessions.isEmpty()) {
                        return true;
                    }
                    continue;
                }
                if (blockedSessions != null && blockedSessions.contains(reqSid)) {
                    continue;
                }
                if (!hasBlockingOutputForWatermarkLocked(reqSid, ctrl.requiredOutputWatermark())) {
                    return true;
                }
                if (blockedSessions == null) {
                    blockedSessions = new HashSet<>(4);
                }
                blockedSessions.add(reqSid);
            }
            return false;
        }

        private WsEnvelope pollNextReadyControlFrameLocked() {
            if (controlQueue.isEmpty()) {
                return null;
            }
            Set<String> blockedSessions = null;
            Iterator<PendingControlFrame> it = controlQueue.iterator();
            while (it.hasNext()) {
                PendingControlFrame ctrl = it.next();
                String reqSid = ctrl.requiredSessionId();
                if (reqSid == null) {
                    it.remove();
                    return ctrl.envelope();
                }
                if (CAUSAL_BARRIER_ALL_PRECEDING.equals(reqSid)) {
                    if (blockedSessions == null || blockedSessions.isEmpty()) {
                        it.remove();
                        return ctrl.envelope();
                    }
                    continue;
                }
                if (blockedSessions != null && blockedSessions.contains(reqSid)) {
                    continue;
                }
                if (!hasBlockingOutputForWatermarkLocked(reqSid, ctrl.requiredOutputWatermark())) {
                    it.remove();
                    return ctrl.envelope();
                }
                if (blockedSessions == null) {
                    blockedSessions = new HashSet<>(4);
                }
                blockedSessions.add(reqSid);
            }
            return null;
        }

        private void writerLoop() {
            try {
                while (!writerClosed.get() && !Thread.currentThread().isInterrupted()) {
                    RawControlFrame nextRawControl = null;
                    WsEnvelope nextFrame = null;
                    String nextAuthHealSid = null;
                    synchronized (queueLock) {
                        while (!writerClosed.get()) {
                            nextRawControl = rawControlQueue.pollFirst();
                            if (nextRawControl != null) {
                                break;
                            }
                            nextFrame = pollNextReadyControlFrameLocked();
                            if (nextFrame != null) {
                                break;
                            }
                            if (!pauseOutputDrainForTesting) {
                                long nowNs = System.nanoTime();
                                int healHeadroom = effectiveInitialTailReplayBytes(ptyManager.initialTailReplayBytes())
                                        + PARSER_SELF_HEAL_SYNC.length;
                                if (outputQueue.isEmpty() || queuedOutputBytes + healHeadroom <= maxQueuedOutputBytes()) {
                                    nextAuthHealSid = pollReadyAuthHealLocked(nowNs);
                                    if (nextAuthHealSid != null) {
                                        break;
                                    }
                                }
                                if (!outputQueue.isEmpty()) {
                                    PendingOutputChunk chunk = outputQueue.pollFirst();
                                    queuedOutputBytes = Math.max(0, queuedOutputBytes - chunk.data.length);
                                    addPerSessionBytesLocked(chunk.sessionId, -chunk.data.length);
                                    if (chunk.replayComplete) {
                                        if (chunk.sessionId != null) {
                                            inFlightReplaySessions.remove(chunk.sessionId);
                                        }
                                        nextFrame = (chunk.endOffset >= 0L)
                                                ? WsEnvelope.sessionReplayCompleteWatermarked(
                                                        chunk.sessionId, chunk.partialReplay, chunk.endOffset)
                                                : WsEnvelope.sessionReplayComplete(chunk.sessionId, chunk.partialReplay);
                                    } else {
                                        if (chunk.sessionId != null) {
                                            if (chunk.isReplay) {
                                                inFlightReplaySessions.add(chunk.sessionId);
                                                if (pauseAfterFirstReplayChunkForTesting) {
                                                    pauseAfterFirstReplayChunkForTesting = false;
                                                    pauseOutputDrainForTesting = true;
                                                }
                                            } else {
                                                inFlightReplaySessions.remove(chunk.sessionId);
                                            }
                                        }
                                        nextFrame = (chunk.endOffset >= 0L)
                                                ? WsEnvelope.sessionOutputWatermarked(
                                                        chunk.sessionId,
                                                        chunk.data,
                                                        chunk.isReplay,
                                                        chunk.partialReplay,
                                                        chunk.startOffset,
                                                        chunk.endOffset)
                                                : WsEnvelope.sessionOutput(
                                                        chunk.sessionId,
                                                        chunk.data,
                                                        chunk.isReplay,
                                                        chunk.partialReplay);
                                    }
                                    break;
                                }
                                long waitMs = nextAuthHealWaitMsLocked(nowNs);
                                if (waitMs > 0L) {
                                    queueLock.wait(waitMs);
                                    continue;
                                }
                            }
                            queueLock.wait();
                        }
                        if (writerClosed.get()) {
                            return;
                        }
                    }
                    if (nextAuthHealSid != null) {
                        enqueueAuthSnapshot(nextAuthHealSid, AUTH_HEAL_COOLDOWN_NS, true);
                    } else if (nextRawControl != null) {
                        writeRawServerFrame(nextRawControl.opcode(), nextRawControl.payload());
                    } else if (nextFrame != null) {
                        writeFrameDirect(nextFrame);
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException e) {
                closeQuietly(socket);
            }
        }

        void runPostAuthDispatchLoop() throws IOException {
            while (!closed.get() && !writerClosed.get()) {
                WsEnvelope frame = readNextDataWsEnvelope(0L);
                if (frame == null) {
                    return;
                }
                dispatchAuthenticatedFrame(frame);
            }
        }

        private void dispatchAuthenticatedFrame(WsEnvelope frame) {
            if (!isAuthenticated()) {
                sendCloseSafe(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO required");
                return;
            }
            try {
                switch (frame.type()) {
                    case WsEnvelope.TYPE_SESSION_LIST -> enqueueFrame(
                            attachHostSudoMetadata(WsEnvelope.sessionList(
                                    frame.requestId(), mergedSessionsList(ptyManager.listSessions()))));
                    case WsEnvelope.TYPE_FLEET_HOSTS_REQUEST -> enqueueFrame(
                            WsEnvelope.fleetHostsSnapshot(
                                    frame.requestId(),
                                    FleetHostPeerContract.encodeSnapshot(currentFleetHostPeersSnapshot())));
                    case WsEnvelope.TYPE_FLEET_WAKE_ON_RECONNECT -> {
                        try {
                            FleetHostPeerContract.WakeOnReconnectNotice notice =
                                    handleWakeOnReconnectTriggerInternal(
                                            frame.data(),
                                            this.authenticatedPeerSpkiHex,
                                            System.currentTimeMillis(),
                                            this);
                            enqueueFrame(WsEnvelope.fleetWakeOnReconnect(
                                    frame.requestId(),
                                    FleetHostPeerContract.encodeWakeNoticeJson(notice)));
                        } catch (SecurityException secEx) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "FORBIDDEN", secEx.getMessage()));
                        } catch (IllegalArgumentException badEx) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "BAD_REQUEST", badEx.getMessage()));
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_START -> {
                        if (FleetHostPeerContract.BACKEND_ANDROID_ADB.equals(frame.backend())
                                || FleetHostPeerContract.BACKEND_ANDROID_FLEET_PEER.equals(frame.backend())) {
                            handleAndroidRemoteSessionStart(frame);
                            break;
                        }
                        int cols = (frame.cols() != null) ? frame.cols() : 80;
                        int rows = (frame.rows() != null) ? frame.rows() : 24;
                        Boolean effectiveHeaded = (frame.headed() != null) ? frame.headed() : Boolean.TRUE;
                        SessionSummary started;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            started = ptyManager.startSession(
                                    frame.title(),
                                    frame.cwd(),
                                    cols,
                                    rows,
                                    frame.shell(),
                                    frame.backend(),
                                    effectiveHeaded);
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                                frame.requestId(), mergedSessionsList(ptyManager.listSessions()), started.sessionId())));
                    }
                    case WsEnvelope.TYPE_SESSION_ATTACH -> handleSessionAttach(frame);
                    case WsEnvelope.TYPE_SESSION_RENAME -> {
                        String targetSid = frame.sessionId();
                        boolean renamed;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            renamed = ptyManager.renameSession(targetSid, frame.title());
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        if (!renamed) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "NOT_FOUND", "Unknown session: " + targetSid));
                        } else {
                            enqueueFrame(attachHostSudoMetadata(
                                    WsEnvelope.sessionList(
                                            frame.requestId(), mergedSessionsList(ptyManager.listSessions()))));
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_DETACH -> {
                        if (frame.sessionId() != null) {
                            ptyManager.releaseMobileSizeConstraint(frame.sessionId());
                            if (frame.sessionId().equals(this.activeMobileSizedSessionId)) {
                                this.activeMobileSizedSessionId = null;
                            }
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_INPUT -> {
                        if (frame.sessionId() == null || frame.sessionId().isBlank()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing sessionId"));
                            break;
                        }
                        byte[] inputBytes = frame.decodeDataBytes();
                        if (androidFleetHostBridge.hasActiveSession(frame.sessionId())) {
                            androidFleetHostBridge.sendInput(frame.sessionId(), inputBytes);
                            break;
                        }
                        ptyManager.ensureLiveOutputSubscription(frame.sessionId(), this.outputListener);
                        ptyManager.sendInput(frame.sessionId(), inputBytes);
                    }
                    case WsEnvelope.TYPE_SESSION_RESIZE -> {
                        if (frame.sessionId() == null || frame.sessionId().isBlank()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing sessionId"));
                            break;
                        }
                        int cols = (frame.cols() != null) ? frame.cols() : 80;
                        int rows = (frame.rows() != null) ? frame.rows() : 24;
                        if (androidFleetHostBridge.hasActiveSession(frame.sessionId())) {
                            androidFleetHostBridge.resizeSession(frame.sessionId(), cols, rows);
                            break;
                        }
                        switchActiveMobileSizedSession(frame.sessionId());
                        if (ptyManager.resizeSessionFromClient(frame.sessionId(), cols, rows, Boolean.TRUE.equals(frame.forceRedraw()))) {
                            enqueueAuthSnapshot(frame.sessionId(), FORCE_REDRAW_COOLDOWN_NS, false);
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_SIGNAL -> {
                        if (frame.sessionId() == null || frame.sessionId().isBlank()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing sessionId"));
                            break;
                        }
                        if (androidFleetHostBridge.hasActiveSession(frame.sessionId())) {
                            androidFleetHostBridge.sendSignal(frame.sessionId(), frame.signal());
                            break;
                        }
                        ptyManager.sendSignal(frame.sessionId(), frame.signal());
                    }
                    case WsEnvelope.TYPE_SESSION_STOP -> {
                        if (frame.sessionId() == null || frame.sessionId().isBlank()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing sessionId"));
                            break;
                        }
                        boolean force = Boolean.TRUE.equals(frame.force());
                        if (androidFleetHostBridge.hasActiveSession(frame.sessionId())) {
                            suppressListBroadcastForCaller.set(this);
                            remoteExitHandledOnThread.set(Boolean.FALSE);
                            boolean exitedSync = false;
                            try {
                                androidFleetHostBridge.stopSession(frame.sessionId(), force);
                                exitedSync = Boolean.TRUE.equals(remoteExitHandledOnThread.get());
                            } finally {
                                remoteExitHandledOnThread.remove();
                                suppressListBroadcastForCaller.remove();
                                if (!exitedSync) {
                                    filePasteStore.purgeSessionStaging(frame.sessionId());
                                }
                            }
                            List<SessionSummary> mergedNow = mergedSessionsList(ptyManager.listSessions());
                            enqueueFrame(attachHostSudoMetadata(
                                    WsEnvelope.sessionList(frame.requestId(), mergedNow)));
                            if (!exitedSync) {
                                broadcastSessionListExcluding(this, mergedNow);
                            }
                            break;
                        }
                        boolean stopped;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            stopped = ptyManager.stopSession(frame.sessionId(), force);
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        if (!stopped) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "NOT_FOUND", "Unknown session: " + frame.sessionId()));
                        } else {
                            enqueueFrame(attachHostSudoMetadata(
                                    WsEnvelope.sessionList(
                                            frame.requestId(), mergedSessionsList(ptyManager.listSessions()))));
                        }
                    }
                    case WsEnvelope.TYPE_WATCH_MODE_SET -> handleWatchModeSet(frame);
                    case WsEnvelope.TYPE_SESSION_WATCH_STATE -> handleSessionWatchState(frame);
                    case WsEnvelope.TYPE_UPDATE_HOST_SETTINGS, WsEnvelope.TYPE_SET_SUDO_POLICY -> {
                        if (frame.allowSudo() == null) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "BAD_REQUEST", "Missing allowSudo boolean"));
                        } else {
                            HostSudoSupport.Snapshot snap =
                                    ptyManager.updateAllowSudoPolicy(frame.allowSudo().booleanValue());
                            retroStore.recordInfo(
                                    "SECURITY",
                                    "SUDO_POLICY_UPDATED",
                                    "allowSudo=" + snap.allowSudo()
                                            + " supported=" + snap.sudoSupported()
                                            + " hostOs=" + snap.hostOsFamily());
                            List<SessionSummary> sessionsNow = mergedSessionsList(ptyManager.listSessions());
                            enqueueFrame(attachHostSudoMetadata(
                                    WsEnvelope.sessionList(frame.requestId(), sessionsNow)));
                            broadcastSessionListExcluding(this, sessionsNow);
                        }
                    }
                    case WsEnvelope.TYPE_SERVER_HEALTH_REQUEST -> enqueueFrame(
                            WsEnvelope.serverHealth(
                                    frame.requestId(),
                                    System.currentTimeMillis(),
                                    buildServerHealthSnapshot(this)));
                    case WsEnvelope.TYPE_CC_EMERGENCY_STOP -> {
                        long startedNs = System.nanoTime();
                        String payload = frame.data() != null ? frame.data() : EmergencyStopFrames.encodeStop(
                                new EmergencyStopFrames.Stop(
                                        frame.requestId() == null ? "stop" : frame.requestId(),
                                        frame.nonceHex() == null ? "nonce-stop-fallback" : frame.nonceHex(),
                                        0L));
                        EmergencyStopFrames.Stop stop = EmergencyStopFrames.decodeStop(payload);
                        EmergencyStopFrames.Ack ack =
                                emergencyStopLane.accept(stop, startedNs, System.nanoTime());
                        enqueueFrame(WsEnvelope.builder(WsEnvelope.TYPE_STOP_ACK)
                                .requestId(stop.requestId())
                                .data(EmergencyStopFrames.encodeAck(ack))
                                .build());
                        voiceIpcForwarder.clear();
                        List<SessionSummary> activeRemoteBeforeStop = androidFleetHostBridge.listActiveSessionSummaries();
                        androidFleetHostBridge.closeAllSessions();
                        for (SessionSummary remoteSession : activeRemoteBeforeStop) {
                            if (remoteSession != null && remoteSession.sessionId() != null) {
                                filePasteStore.purgeSessionStaging(remoteSession.sessionId());
                            }
                        }
                        for (SessionSummary session : ptyManager.listSessions()) {
                            if (session != null && session.sessionId() != null) {
                                ptyManager.stopSession(session.sessionId(), true);
                            }
                        }
                        broadcastSessionListExcluding(null, mergedSessionsList(ptyManager.listSessions()));
                    }
                    case WsEnvelope.TYPE_VOICE_PTT -> {
                        if (frame.data() != null) {
                            voiceIpcForwarder.offer(frame.data());
                        }
                    }
                    case WsEnvelope.TYPE_AGUI_APPROVAL_KEY -> {
                        try {
                            aguiResumeGate.pinApprovalKey(frame.data(), clientIdentity());
                        } catch (IllegalArgumentException ex) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", ex.getMessage()));
                        }
                    }
                    case WsEnvelope.TYPE_AGUI_INTERRUPT -> enqueueFrame(
                            WsEnvelope.error(
                                    frame.requestId(),
                                    "FORBIDDEN",
                                    "AG-UI interrupts are accepted only from the daemon inbox"));
                    case WsEnvelope.TYPE_AGUI_RESUME -> {
                        if (frame.data() == null || frame.data().trim().isEmpty()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing AG-UI resume"));
                        } else if (frame.data().length() > AguiInterruptEnvelope.MAX_PAYLOAD_CHARS) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "AG-UI resume exceeds cap"));
                        } else {
                            try {
                                String owner = aguiResumeGate.pinnedClientId();
                                if (!owner.isEmpty()
                                        && !"unbound".equals(owner)
                                        && !owner.equals(clientIdentity())) {
                                    throw new IllegalArgumentException("AG-UI resume client mismatch");
                                }
                                AguiInterruptEnvelope.Resume resume =
                                        aguiResumeGate.acceptResume(frame.data(), System.currentTimeMillis());
                                String wire = AguiInterruptEnvelope.wireResumeJson(resume);
                                if (aguiIpcStore != null) {
                                    aguiIpcStore.writeResume(wire);
                                }
                                enqueueFrame(WsEnvelope.builder(WsEnvelope.TYPE_AGUI_RESUME)
                                        .requestId(frame.requestId())
                                        .data(wire)
                                        .build());
                                broadcastToAuthenticated(
                                        WsEnvelope.interruptResolved(
                                                resume.interruptId(), resume.decision()));
                            } catch (IllegalArgumentException ex) {
                                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", ex.getMessage()));
                            } catch (IOException ex) {
                                enqueueFrame(WsEnvelope.error(frame.requestId(), "IO_ERROR", "AG-UI resume outbox failed"));
                            }
                        }
                    }
                    case WsEnvelope.TYPE_REVIEW_CONFIRM -> {
                        if (frame.data() == null || frame.data().trim().isEmpty()) {
                            enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", "Missing review confirm"));
                        } else {
                            try {
                                String wire =
                                        aguiResumeGate.acceptReviewConfirm(
                                                frame.data(), clientIdentity(), System.currentTimeMillis());
                                if (aguiIpcStore != null) {
                                    aguiIpcStore.writeReviewConfirm(wire);
                                }
                                enqueueFrame(WsEnvelope.builder(WsEnvelope.TYPE_REVIEW_CONFIRM)
                                        .requestId(frame.requestId())
                                        .data(wire)
                                        .build());
                            } catch (IllegalArgumentException ex) {
                                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", ex.getMessage()));
                            } catch (IOException ex) {
                                enqueueFrame(WsEnvelope.error(frame.requestId(), "IO_ERROR", "review confirm outbox failed"));
                            }
                        }
                    }
                    case WsEnvelope.TYPE_OVERLAY_OP -> {
                        String result =
                                OverlayOpLiveHandler.handle(
                                        frame.data(), System.getenv());
                        enqueueFrame(WsEnvelope.overlayOp(frame.requestId(), result));
                    }
                    case WsEnvelope.TYPE_FILE_PASTE -> {
                        String sid = frame.sessionId();
                        boolean isRemoteAndroid = sid != null
                                && !sid.trim().isEmpty()
                                && androidFleetHostBridge.hasActiveSession(sid);
                        if (isRemoteAndroid) {
                            Map<String, Object> ctrl;
                            try {
                                ctrl = FilePasteWireProtocol.decodeControl(frame.data());
                            } catch (IllegalArgumentException ex) {
                                enqueueFrame(WsEnvelope.filePaste(
                                        frame.requestId(),
                                        sid,
                                        FilePasteWireProtocol.encodeError("", "BAD_REQUEST", ex.getMessage()),
                                        null));
                                break;
                            }
                            if (FilePasteWireProtocol.OP_BEGIN.equals(FilePasteWireProtocol.str(ctrl, "op"))) {
                                String targetMode = FilePasteWireProtocol.str(ctrl, "targetMode");
                                boolean injectToPty = FilePasteWireProtocol.bool(ctrl, "injectToPty");
                                if (FilePasteWireProtocol.TARGET_CWD.equals(targetMode) || injectToPty) {
                                    String tid = FilePasteWireProtocol.str(ctrl, "transferId");
                                    enqueueFrame(WsEnvelope.filePaste(
                                            frame.requestId(),
                                            sid,
                                            FilePasteWireProtocol.encodeError(
                                                    tid,
                                                    "UNSUPPORTED_REMOTE_PASTE",
                                                    "Remote Android sessions only support host-local staging (TARGET_STAGE, inject=false)"),
                                            null));
                                    break;
                                }
                            }
                        } else if (sid != null && !sid.trim().isEmpty()) {
                            ptyManager.ensureLiveOutputSubscription(sid, this.outputListener);
                        }
                        WsEnvelope reply = filePasteStore.handleFrame(pasteConnectionOwnerId(), frame);
                        if (reply != null) enqueueFrame(reply);
                    }
                    case WsEnvelope.TYPE_PING -> enqueueFrame(
                            WsEnvelope.pongWithServerTime(frame.requestId(), System.currentTimeMillis()));
                    case WsEnvelope.TYPE_PONG -> {
                        // Heartbeat acknowledged.
                    }
                    default -> enqueueFrame(WsEnvelope.error(
                            frame.requestId(), "UNSUPPORTED_TYPE", "Unsupported frame type: " + frame.type()));
                }
            } catch (NoSuchElementException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", e.getMessage()));
            } catch (IllegalStateException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "MAX_SESSIONS_REACHED", e.getMessage()));
            } catch (IllegalArgumentException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", e.getMessage()));
            } catch (IOException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "IO_ERROR", e.getMessage()));
            }
        }

        private void handleAndroidRemoteSessionStart(WsEnvelope frame) {
            final FleetHostPeerContract.TargetHostSpec target;
            try {
                target = FleetHostPeerContract.decodeTargetHostJson(frame.data());
            } catch (IllegalArgumentException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", ex.getMessage()));
                return;
            }
            if (target == null) {
                enqueueFrame(WsEnvelope.error(
                        frame.requestId(), "BAD_REQUEST", "Missing target host spec for remote Android session"));
                return;
            }
            int cols = (frame.cols() != null) ? frame.cols() : 80;
            int rows = (frame.rows() != null) ? frame.rows() : 24;
            try {
                SessionSummary started;
                if (FleetHostPeerContract.BACKEND_ANDROID_ADB.equals(frame.backend())) {
                    if (target.hostKind() != FleetHostPeerContract.HostKind.ANDROID_ADB) {
                        enqueueFrame(WsEnvelope.error(
                                frame.requestId(), "BAD_REQUEST", "Target hostKind must be ANDROID_ADB"));
                        return;
                    }
                    started = androidFleetHostBridge.launchAdbSession(
                            target.targetHostId(),
                            cols,
                            rows,
                            frame.shell(),
                            MtlsWebSocketServer.this::emitRemoteSessionOutput,
                            (sid, exitCode) -> emitRemoteSessionExit(sid, exitCode.intValue()));
                } else {
                    if (target.hostKind() != FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER) {
                        enqueueFrame(WsEnvelope.error(
                                frame.requestId(), "BAD_REQUEST", "Target hostKind must be ANDROID_FLEET_PEER"));
                        return;
                    }
                    FleetMeshPeerHandoffFrame peerFrame =
                            androidFleetHostBridge.validateRelayTarget(target.targetHostId(), fleetMeshPeers);
                    if (!androidFleetHostBridge.hasRelaySessionLauncher()) {
                        enqueueFrame(WsEnvelope.error(
                                frame.requestId(),
                                "UNAVAILABLE",
                                "Android fleet peer relay hop not configured or offline"));
                        return;
                    }
                    started = androidFleetHostBridge.launchRelayPeerSession(
                            peerFrame,
                            cols,
                            rows,
                            MtlsWebSocketServer.this::emitRemoteSessionOutput,
                            (sid, exitCode) -> emitRemoteSessionExit(sid, exitCode.intValue()));
                }
                List<SessionSummary> mergedNow = mergedSessionsList(ptyManager.listSessions());
                enqueueFrame(attachHostSudoMetadata(WsEnvelope.sessionList(
                        frame.requestId(), mergedNow, started.sessionId())));
                broadcastSessionListExcluding(this, mergedNow);
            } catch (SecurityException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "FORBIDDEN", ex.getMessage()));
            } catch (UnsupportedOperationException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "UNAVAILABLE", ex.getMessage()));
            } catch (IllegalArgumentException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", ex.getMessage()));
            } catch (IllegalStateException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "MAX_SESSIONS_REACHED", ex.getMessage()));
            } catch (IOException ex) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "IO_ERROR", ex.getMessage()));
            }
        }

        private void handleSessionAttach(WsEnvelope frame) {
            String sid = frame.sessionId();
            if (sid == null || sid.isBlank()) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", "Unknown session: " + sid));
                return;
            }
            if (androidFleetHostBridge.hasActiveSession(sid)) {
                enqueueReplayCompleteMarker(sid, false, 0L);
                return;
            }
            Map<String, Long> wms = frame.resumeWatermarks();
            Long requestedWatermark = (wms != null) ? wms.get(sid) : null;
            if (requestedWatermark == null) {
                requestedWatermark = frame.resumeWatermark();
            }
            int maxBytes = (requestedWatermark != null)
                    ? effectiveInitialTailReplayBytes(ptyManager.initialTailReplayBytes())
                    : effectiveExplicitAttachReplayBytes(PtySessionManager.SCROLLBACK_BUFFER_BYTES);

            PtySessionManager.SubscribeReplayOutcome outcome = ptyManager.replayScrollbackOnlyOutcome(
                    sid,
                    requestedWatermark,
                    maxBytes,
                    this.outputListener,
                    completed -> enqueueReplayCompleteMarker(sid, completed.truncated(), completed.endOffset()));
            if (outcome.subscribed()) {
                return;
            }

            if (requestedWatermark != null && requestedWatermark >= 0L) {
                Optional<PtySessionManager.ExitedScrollbackSnapshot> exitedOpt =
                        ptyManager.catchUpOfflineExitedSession(
                                sid,
                                requestedWatermark,
                                ptyManager.initialTailReplayBytes(),
                                new PtySessionManager.QuietResumeConsumer() {
                                    @Override
                                    public void onCatchup(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete) {
                                        onCatchupWatermarked(chunk, isReplay, partialReplay, replayComplete, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                                    }

                                    @Override
                                    public void onCatchupWatermarked(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete,
                                            long startOffset,
                                            long endOffset) {
                                        if (replayComplete) {
                                            enqueueReplayCompleteMarker(sid, partialReplay, endOffset);
                                        } else {
                                            enqueueSessionOutputWatermarked(
                                                    sid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                        }
                                    }
                                });
                if (exitedOpt.isPresent()) {
                    PtySessionManager.ExitedScrollbackSnapshot exited = exitedOpt.get();
                    enqueueCausalSessionControlFrame(
                            WsEnvelope.sessionExited(sid, exited.exitCode()),
                            sid,
                            exited.totalBytesWritten());
                    return;
                }
            }
            enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", "Unknown session: " + sid));
        }

        WsEnvelope readNextDataWsEnvelope(long optionalDeadlineNanos) throws IOException {
            byte[] payload = MtlsWebSocketWireCodec.readNextPayload(
                    in,
                    socket,
                    optionalDeadlineNanos,
                    MAX_FRAME_PAYLOAD_BYTES,
                    new MtlsWebSocketWireCodec.FrameCallbacks() {
                        @Override
                        public void onFrameActivity() {
                            lastInboundFrameAtNanos = System.nanoTime();
                            awaitingPongDeadlineNanos = 0L;
                        }

                        @Override
                        public void onPing(byte[] pingPayload) throws IOException {
                            enqueueOrWriteRawControlFrame(WS_OP_PONG, pingPayload);
                        }

                        @Override
                        public void onPong() {
                            // Proactive server PING acknowledged; timestamp already updated in onFrameActivity.
                        }

                        @Override
                        public void onClose(byte[] closePayload) {
                            sendCloseSafe(MtlsWebSocketWireCodec.parseCloseCode(closePayload), "");
                        }
                    });
            return (payload == null) ? null : decodePayloadToWsEnvelope(payload);
        }

        private WsEnvelope decodePayloadToWsEnvelope(byte[] utf8Bytes)
                throws MtlsWebSocketWireCodec.WireProtocolException {
            try {
                String json = new String(utf8Bytes, StandardCharsets.UTF_8);
                PinnedEcdhE2eeChannel ch = this.e2eeChannel;
                if (ch != null) {
                    json = ch.openUtf8Frame(json);
                }
                return WsEnvelopeCodec.decode(json);
            } catch (GeneralSecurityException e) {
                throw new MtlsWebSocketWireCodec.WireProtocolException(
                        WS_CLOSE_POLICY_VIOLATION, "E2EE decryption/authentication failed: " + e.getMessage());
            } catch (RuntimeException | StackOverflowError e) {
                throw new MtlsWebSocketWireCodec.WireProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "Invalid WsEnvelope JSON: " + e.getMessage());
            }
        }

        void writeFrameDirect(WsEnvelope frame) throws IOException {
            String plainJson = WsEnvelopeCodec.encode(frame);
            synchronized (writeMonitor) {
                String encoded = plainJson;
                PinnedEcdhE2eeChannel ch = this.e2eeChannel;
                if (ch != null) {
                    try {
                        encoded = ch.sealUtf8Frame(encoded);
                    } catch (GeneralSecurityException e) {
                        throw new IOException("E2EE frame encryption failed", e);
                    }
                }
                writeRawServerFrame(WS_OP_TEXT, encoded.getBytes(StandardCharsets.UTF_8));
            }
        }

        void sendCloseDirect(int statusCode, String reason) throws IOException {
            writeRawServerFrame(WS_OP_CLOSE, MtlsWebSocketWireCodec.buildClosePayload(statusCode, reason));
        }

        void sendCloseSafe(int statusCode, String reason) {
            try {
                sendCloseDirect(statusCode, reason);
            } catch (IOException ignored) {
            }
        }

        void trySendPolicyTimeoutClose() {
            try {
                socket.setSoTimeout(500);
                writeFrameDirect(WsEnvelope.authError(
                        null, "AUTH_TIMEOUT", "AUTH_HELLO deadline exceeded"));
                sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO deadline exceeded");
            } catch (IOException ignored) {
            }
        }

        private void writeRawServerFrame(int opcode, byte[] payload) throws IOException {
            synchronized (writeMonitor) {
                MtlsWebSocketWireCodec.writeRawServerFrame(out, opcode, payload);
            }
        }
    }
}
