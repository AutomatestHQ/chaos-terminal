package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

/**
 * Real POSIX PTY terminal session multiplexer with extracted {@code 0500} SHA-256-verified Python 3
 * {@code pty.openpty()} bridges (RETRO-CARBON-12), configurable scrollback ring buffer, sequence-watermarked
 * reconnect delta catch-up (RETRO-CARBON-08), custom tab title locking, live {@code /proc/<pid>/cwd}
 * refresh, and size-neutral passive {@code tmux} session discovery/attach ({@code -f ignore-size}).
 */
public final class PtySessionManager implements AutoCloseable {

    public static final int SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024;
    public static final int INITIAL_TAIL_REPLAY_BYTES = 256 * 1024;
    public static final int REPLAY_CHUNK_BYTES = 32 * 1024;
    public static final int BOOTSTRAP_DRAIN_CHUNK_BYTES = 16 * 1024;
    public static final int BRIDGE_DATA_SUBFRAME_BYTES = 8 * 1024;
    public static final int MAX_RECENT_EXITED_SESSIONS = 16;
    public static final long RECENT_EXITED_SCROLLBACK_TTL_MS = TimeUnit.MINUTES.toMillis(10);
    public static final long PROC_WALK_MIN_INTERVAL_MS = 200L;
    public static final long TMUX_POLL_INTERVAL_MS = 1_200L;
    public static final long DETECTOR_TICK_INTERVAL_MS = 500L;
    static final long TMUX_BOOTSTRAP_WAIT_MS = 4_000L;

    public static final String POSIX_BRIDGE_RESOURCE = "/bridges/posix_pty_bridge.py";
    public static final String TMUX_BRIDGE_RESOURCE = "/bridges/tmux_raw_bridge.py";
    public static final String WINDOWS_CONPTY_BRIDGE_RESOURCE = "/bridges/windows_conpty_bridge.ps1";
    public static final String WINDOWS_DESKTOP_ATTACH_RESOURCE = "/bridges/windows_desktop_attach.ps1";
    public static final String POSIX_DESKTOP_ATTACH_RESOURCE = "/bridges/posix_desktop_attach.py";

    private static final byte BRIDGE_OP_DATA = 0x01;
    private static final byte BRIDGE_OP_RESIZE = 0x02;
    private static final byte BRIDGE_OP_SIGNAL = 0x03;
    private static final byte BRIDGE_OP_CLOSE = 0x04;
    private static final byte BRIDGE_OP_PASSIVE_SIZE = 0x05;
    private static final byte BRIDGE_OP_FORCE_REDRAW = 0x06;

    private static final int MAX_RETAINED_RECENT_ALERTS = 32;
    private static final long RECENT_ALERT_RETENTION_MS = 90_000L;
    private static final long DISCOVERY_MIN_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(350);

    private static final Set<PosixFilePermission> PERMS_0500 =
            PosixFilePermissions.fromString("r-x------");
    private static final Set<PosixFilePermission> PERMS_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private static final byte[] POSIX_BRIDGE_BYTES = loadRequiredBridgeResource(POSIX_BRIDGE_RESOURCE);
    private static final String POSIX_BRIDGE_SHA256 = sha256Hex(POSIX_BRIDGE_BYTES);
    private static final byte[] TMUX_BRIDGE_BYTES = loadRequiredBridgeResource(TMUX_BRIDGE_RESOURCE);
    private static final String TMUX_BRIDGE_SHA256 = sha256Hex(TMUX_BRIDGE_BYTES);
    private static final byte[] WINDOWS_CONPTY_BRIDGE_BYTES =
            loadRequiredBridgeResource(WINDOWS_CONPTY_BRIDGE_RESOURCE);
    private static final String WINDOWS_CONPTY_BRIDGE_SHA256 = sha256Hex(WINDOWS_CONPTY_BRIDGE_BYTES);
    private static final byte[] WINDOWS_DESKTOP_ATTACH_BYTES =
            loadRequiredBridgeResource(WINDOWS_DESKTOP_ATTACH_RESOURCE);
    private static final String WINDOWS_DESKTOP_ATTACH_SHA256 = sha256Hex(WINDOWS_DESKTOP_ATTACH_BYTES);
    private static final byte[] POSIX_DESKTOP_ATTACH_BYTES =
            loadRequiredBridgeResource(POSIX_DESKTOP_ATTACH_RESOURCE);
    private static final String POSIX_DESKTOP_ATTACH_SHA256 = sha256Hex(POSIX_DESKTOP_ATTACH_BYTES);

    private static final Object BRIDGE_MATERIALIZE_LOCK = new Object();
    private static Path sharedDefaultBridgeDir;

    private record MirrorOutputAdapter(BiConsumer<byte[], Boolean> delegate) implements SessionOutputListener {
        @Override
        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {
            if (chunk != null && chunk.length > 0) {
                delegate.accept(chunk, isReplay);
            }
        }
    }

    @FunctionalInterface
    public interface SessionOutputListener {
        void onOutput(String sessionId, byte[] chunk, boolean isReplay);

        default void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
            onOutput(sessionId, chunk, isReplay);
        }

        default void onOutputWatermarked(
                String sessionId,
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            onOutput(sessionId, chunk, isReplay, partialReplay);
        }
    }

    @FunctionalInterface
    public interface SessionAlertListener {
        void onAlert(WsEnvelope alertEnvelope);
    }

    @FunctionalInterface
    public interface SessionActivityStateListener {
        void onActivityStateChanged(WsEnvelope activityStateEnvelope);
    }

    @FunctionalInterface
    public interface QuietResumeConsumer {
        void onCatchup(byte[] chunk, boolean isReplay, boolean partialReplay, boolean replayComplete);

        default void onCatchupWatermarked(
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                boolean replayComplete,
                long startOffset,
                long endOffset) {
            onCatchup(chunk, isReplay, partialReplay, replayComplete);
        }
    }

    public static final class SubscribeReplayOutcome {
        private final boolean subscribed;
        private final boolean truncated;
        private final long endOffset;

        public SubscribeReplayOutcome(boolean subscribed, boolean truncated) {
            this(subscribed, truncated, 0L);
        }

        public SubscribeReplayOutcome(boolean subscribed, boolean truncated, long endOffset) {
            this.subscribed = subscribed;
            this.truncated = truncated;
            this.endOffset = endOffset;
        }

        public boolean subscribed() {
            return subscribed;
        }

        public boolean truncated() {
            return truncated;
        }

        public long endOffset() {
            return endOffset;
        }
    }

    record ExitedScrollbackSnapshot(
            String sessionId,
            int exitCode,
            String title,
            String cwd,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long exitedAtMillis) {}

    private final boolean windowsFallbackMode;
    private final String tmuxSocketName;
    private final boolean enableTmuxDiscovery;
    private final int maxSessions;
    private final int scrollbackBufferBytes;
    private final int initialTailReplayBytes;
    private final int maxRecentExitedSessions;
    private final long recentExitedTtlMs;
    private final Path bridgeRuntimeDirOverride;
    private final Path stateDirOverride;
    private final String configuredDesktopTerminal;
    private final ServerRetrospectiveStore retroStore;
    private final Path ownedEphemeralHomeDir;
    private final Thread shutdownCleanupHook;
    private final AtomicBoolean testCleanupDone = new AtomicBoolean(false);
    private final HostSudoSupport hostSudoSupport;

    static final String TEST_TMUX_SOCKET_PREFIX = "chaosterm-test-";
    static final String EPHEMERAL_HOME_PREFIX = "chaosterm-ephemeral-home-";
    private final Object mirrorServerLock = new Object();
    private final DesktopConsoleMirrorServer.MirrorSessionHost mirrorSessionHost;
    private volatile DesktopConsoleMirrorServer desktopMirrorServer;

    private final ConcurrentHashMap<String, ManagedSession> sessionsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ExitedScrollbackSnapshot> recentlyExitedScrollbacks =
            new ConcurrentHashMap<>();
    private final ArrayDeque<String> recentlyExitedOrder = new ArrayDeque<>();
    private final Object exitedSnapshotLock = new Object();
    private final ArrayDeque<WsEnvelope> recentAlerts = new ArrayDeque<>(MAX_RETAINED_RECENT_ALERTS);
    private final Object recentAlertsLock = new Object();
    private final ConcurrentHashMap<String, String> attachedTmuxSessionIds = new ConcurrentHashMap<>();
    private final Set<String> detachedTmuxNames = ConcurrentHashMap.newKeySet();
    private final Set<String> spawningTmuxNames = ConcurrentHashMap.newKeySet();
    private final CopyOnWriteArrayList<Consumer<List<SessionSummary>>> sessionListListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<String>> newSessionListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<BiConsumer<String, Integer>> sessionExitListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<SessionAlertListener> sessionAlertListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<SessionActivityStateListener> sessionActivityStateListeners =
            new CopyOnWriteArrayList<>();
    private final LinuxProcTreeInspector procInspector;
    private final HookSignalReader hookSignalReader;
    private final WatchStateWriter watchStateWriter;
    private final AtomicLong alertSequenceGenerator = new AtomicLong(0L);
    private final Object discoveryLock = new Object();
    private final Object spawnLock = new Object();
    private static final long RAPID_TMUX_BRIDGE_EXIT_WINDOW_MS = 2_500L;
    private static final int RAPID_TMUX_BRIDGE_EXIT_QUARANTINE_THRESHOLD = 3;
    private static final long RAPID_TMUX_BRIDGE_QUARANTINE_DURATION_MS = 30_000L;
    private static volatile String cachedTmuxBinaryPath;
    private static volatile String cachedPython3BinaryPath;

    private record RapidBridgeExitState(int consecutiveRapidExits, long quarantineUntilEpochMs) {}

    private final AtomicInteger deskOrdinalCounter = new AtomicInteger(0);
    private final ConcurrentHashMap<String, Integer> tmuxOrdinals = new ConcurrentHashMap<>();
    private final Set<String> reconciledDiscoveredTmuxNames =
            ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<String, RapidBridgeExitState> rapidTmuxBridgeExits =
            new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile Boolean tmuxBinaryAvailable;
    private volatile boolean initialDiscoveryCompleted = false;
    private volatile long lastDiscoveryFinishNanos = 0L;

    public PtySessionManager() {
        this(true, null, new LinuxProcTreeInspector());
    }

    public PtySessionManager(boolean enableTmuxDiscovery, String tmuxSocketName) {
        this(enableTmuxDiscovery, tmuxSocketName, new LinuxProcTreeInspector());
    }

    /**
     * Test/CI constructor that pins desktop GUI launch mode (for example {@code headless}) so
     * isolated tmux discovery never spawns host Terminal/osascript windows.
     */
    public PtySessionManager(
            boolean enableTmuxDiscovery, String tmuxSocketName, String configuredDesktopTerminal) {
        this(
                enableTmuxDiscovery,
                tmuxSocketName,
                TMUX_POLL_INTERVAL_MS,
                RuntimeDaemonConfig.DEFAULT_MAX_SESSIONS,
                SCROLLBACK_BUFFER_BYTES,
                INITIAL_TAIL_REPLAY_BYTES,
                MAX_RECENT_EXITED_SESSIONS,
                RECENT_EXITED_SCROLLBACK_TTL_MS,
                null,
                null,
                configuredDesktopTerminal,
                ServerRetrospectiveStore.inMemory(),
                new LinuxProcTreeInspector(),
                HookSignalReader.fromEnvironment());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector) {
        this(enableTmuxDiscovery, tmuxSocketName, procInspector, HookSignalReader.fromEnvironment());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector,
            String configuredDesktopTerminal) {
        this(
                enableTmuxDiscovery,
                tmuxSocketName,
                TMUX_POLL_INTERVAL_MS,
                RuntimeDaemonConfig.DEFAULT_MAX_SESSIONS,
                SCROLLBACK_BUFFER_BYTES,
                INITIAL_TAIL_REPLAY_BYTES,
                MAX_RECENT_EXITED_SESSIONS,
                RECENT_EXITED_SCROLLBACK_TTL_MS,
                null,
                null,
                configuredDesktopTerminal,
                ServerRetrospectiveStore.inMemory(),
                procInspector,
                HookSignalReader.fromEnvironment());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this(
                enableTmuxDiscovery,
                tmuxSocketName,
                TMUX_POLL_INTERVAL_MS,
                RuntimeDaemonConfig.DEFAULT_MAX_SESSIONS,
                SCROLLBACK_BUFFER_BYTES,
                INITIAL_TAIL_REPLAY_BYTES,
                MAX_RECENT_EXITED_SESSIONS,
                RECENT_EXITED_SCROLLBACK_TTL_MS,
                null,
                null,
                "",
                ServerRetrospectiveStore.inMemory(),
                procInspector,
                hookSignalReader);
    }

    public PtySessionManager(RuntimeDaemonConfig runtimeConfig) {
        this(
                runtimeConfig,
                new LinuxProcTreeInspector(),
                new HookSignalReader(Objects.requireNonNull(runtimeConfig, "runtimeConfig").hooksDir()));
    }

    public PtySessionManager(RuntimeDaemonConfig runtimeConfig, HostSudoSupport hostSudoSupport) {
        this(
                Objects.requireNonNull(runtimeConfig, "runtimeConfig").tmuxDiscovery(),
                runtimeConfig.tmuxSocket(),
                runtimeConfig.tmuxPollMs(),
                runtimeConfig.maxSessions(),
                runtimeConfig.scrollbackBytes(),
                runtimeConfig.initialReplayBytes(),
                runtimeConfig.maxExitedSessions(),
                TimeUnit.SECONDS.toMillis(runtimeConfig.exitedRetentionSec()),
                runtimeConfig.stateDir() != null ? runtimeConfig.stateDir().resolve("bridges") : null,
                runtimeConfig.stateDir(),
                runtimeConfig.desktopTerminal(),
                runtimeConfig.stateDir() != null
                        ? new ServerRetrospectiveStore(runtimeConfig.stateDir())
                        : ServerRetrospectiveStore.inMemory(),
                new LinuxProcTreeInspector(),
                new HookSignalReader(runtimeConfig.hooksDir()),
                hostSudoSupport);
    }

    public PtySessionManager(
            RuntimeDaemonConfig runtimeConfig,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this(
                runtimeConfig,
                procInspector,
                hookSignalReader,
                Objects.requireNonNull(runtimeConfig, "runtimeConfig").stateDir() != null
                        ? new ServerRetrospectiveStore(runtimeConfig.stateDir())
                        : ServerRetrospectiveStore.inMemory());
    }

    public PtySessionManager(
            RuntimeDaemonConfig runtimeConfig,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader,
            ServerRetrospectiveStore retroStore) {
        this(
                Objects.requireNonNull(runtimeConfig, "runtimeConfig").tmuxDiscovery(),
                runtimeConfig.tmuxSocket(),
                runtimeConfig.tmuxPollMs(),
                runtimeConfig.maxSessions(),
                runtimeConfig.scrollbackBytes(),
                runtimeConfig.initialReplayBytes(),
                runtimeConfig.maxExitedSessions(),
                TimeUnit.SECONDS.toMillis(runtimeConfig.exitedRetentionSec()),
                runtimeConfig.stateDir() != null ? runtimeConfig.stateDir().resolve("bridges") : null,
                runtimeConfig.stateDir(),
                runtimeConfig.desktopTerminal(),
                retroStore != null ? retroStore : ServerRetrospectiveStore.inMemory(),
                procInspector,
                hookSignalReader);
    }

    PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            long tmuxPollIntervalMs,
            int maxSessions,
            int scrollbackBufferBytes,
            int initialTailReplayBytes,
            int maxRecentExitedSessions,
            long recentExitedTtlMs,
            Path bridgeRuntimeDirOverride,
            Path stateDirOverride,
            String configuredDesktopTerminal,
            ServerRetrospectiveStore retroStore,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this(
                enableTmuxDiscovery,
                tmuxSocketName,
                tmuxPollIntervalMs,
                maxSessions,
                scrollbackBufferBytes,
                initialTailReplayBytes,
                maxRecentExitedSessions,
                recentExitedTtlMs,
                bridgeRuntimeDirOverride,
                stateDirOverride,
                configuredDesktopTerminal,
                retroStore,
                procInspector,
                hookSignalReader,
                null);
    }

    PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            long tmuxPollIntervalMs,
            int maxSessions,
            int scrollbackBufferBytes,
            int initialTailReplayBytes,
            int maxRecentExitedSessions,
            long recentExitedTtlMs,
            Path bridgeRuntimeDirOverride,
            Path stateDirOverride,
            String configuredDesktopTerminal,
            ServerRetrospectiveStore retroStore,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader,
            HostSudoSupport explicitHostSudoSupport) {
        this.windowsFallbackMode = isWindowsHost();
        this.enableTmuxDiscovery = enableTmuxDiscovery && !this.windowsFallbackMode;
        this.tmuxSocketName = (tmuxSocketName == null || tmuxSocketName.isBlank())
                ? null
                : tmuxSocketName.trim();
        this.maxSessions = Math.max(1, maxSessions);
        this.scrollbackBufferBytes = Math.max(16_384, scrollbackBufferBytes);
        this.initialTailReplayBytes = Math.min(this.scrollbackBufferBytes, Math.max(4_096, initialTailReplayBytes));
        this.maxRecentExitedSessions = Math.max(0, maxRecentExitedSessions);
        this.recentExitedTtlMs = Math.max(1_000L, recentExitedTtlMs);
        this.bridgeRuntimeDirOverride = bridgeRuntimeDirOverride;
        this.stateDirOverride = stateDirOverride;
        this.configuredDesktopTerminal = configuredDesktopTerminal == null ? "" : configuredDesktopTerminal.trim();
        this.retroStore = retroStore != null ? retroStore : ServerRetrospectiveStore.inMemory();
        this.procInspector = Objects.requireNonNull(procInspector, "procInspector must not be null");
        this.hookSignalReader = Objects.requireNonNull(hookSignalReader, "hookSignalReader must not be null");
        this.watchStateWriter = new WatchStateWriter(this.hookSignalReader.signalsDirectory());
        if (explicitHostSudoSupport != null) {
            this.ownedEphemeralHomeDir = null;
            this.hostSudoSupport = explicitHostSudoSupport;
        } else if (stateDirOverride != null) {
            this.ownedEphemeralHomeDir = null;
            this.hostSudoSupport = new HostSudoSupport(
                    stateDirOverride.toAbsolutePath().normalize().resolve("chaos-home"));
        } else {
            this.ownedEphemeralHomeDir = createPrivateEphemeralHomeDir();
            this.hostSudoSupport = new HostSudoSupport(this.ownedEphemeralHomeDir);
        }
        if (this.ownedEphemeralHomeDir != null
                || (!this.windowsFallbackMode && isTestTmuxSocket(this.tmuxSocketName))) {
            Thread hook = new Thread(this::reapTestResourcesQuietly, "chaosterm-test-cleanup");
            try {
                Runtime.getRuntime().addShutdownHook(hook);
            } catch (IllegalStateException | SecurityException ignored) {
                hook = null;
            }
            this.shutdownCleanupHook = hook;
        } else {
            this.shutdownCleanupHook = null;
        }
        this.mirrorSessionHost = createMirrorSessionHost();
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "chaosterm-tmux-poller");
            t.setDaemon(true);
            return t;
        });
        if (this.enableTmuxDiscovery) {
            long safePollMs = Math.max(500L, tmuxPollIntervalMs);
            this.scheduler.scheduleWithFixedDelay(
                    this::discoverAndAttachTmuxSessionsSafe,
                    0L,
                    safePollMs,
                    TimeUnit.MILLISECONDS);
        }
        this.scheduler.scheduleWithFixedDelay(
                this::evaluateAllSessionsDetectorsSafe,
                DETECTOR_TICK_INTERVAL_MS,
                DETECTOR_TICK_INTERVAL_MS,
                TimeUnit.MILLISECONDS);
    }

    public int initialTailReplayBytes() {
        return initialTailReplayBytes;
    }

    public int activeSessionsCount() {
        return sessionsById.size();
    }

    public HostSudoSupport hostSudoSupport() {
        return hostSudoSupport;
    }

    public HostSudoSupport.Snapshot hostSudoSnapshot() {
        return hostSudoSupport.snapshot();
    }

    public HostSudoSupport.Snapshot updateAllowSudoPolicy(boolean requestedAllowSudo) {
        HostSudoSupport.Snapshot snap = hostSudoSupport.updateAllowSudo(requestedAllowSudo);
        if (!windowsFallbackMode && isTmuxAvailable()) {
            String flag = snap.allowSudo() ? "1" : "0";
            BoundedProcessRunner.run(
                    buildTmuxCommand("set-environment", "-g", HostSudoSupport.ENV_SUDO_ENABLED, flag),
                    800L,
                    4_096);
            BoundedProcessRunner.run(
                    buildTmuxCommand("set-environment", "-g", HostSudoSupport.ENV_ALLOW_SUDO, flag),
                    800L,
                    4_096);
        }
        return snap;
    }

    String configuredTmuxSocketName() {
        return tmuxSocketName;
    }

    Path ownedEphemeralHomeDir() {
        return ownedEphemeralHomeDir;
    }

    static boolean isTestTmuxSocket(String socketName) {
        return socketName != null && socketName.startsWith(TEST_TMUX_SOCKET_PREFIX);
    }

    public static boolean probeTmuxAvailable() {
        if (isWindowsHost()) {
            return false;
        }
        return BoundedProcessRunner
                .run(List.of(resolveTmuxBinaryPath(), "-V"), 1_500L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
    }

    public static List<SessionSummary> probeReadOnlyTmuxSessions(String tmuxSocketName) {
        if (isWindowsHost()) {
            return List.of();
        }
        List<String> cmd = new ArrayList<>(6);
        cmd.add(resolveTmuxBinaryPath());
        if (tmuxSocketName != null && !tmuxSocketName.isBlank()) {
            cmd.add("-L");
            cmd.add(tmuxSocketName.trim());
        }
        cmd.add("list-sessions");
        cmd.add("-F");
        cmd.add("#{session_name}\t#{pane_current_path}\t#{pane_current_command}\t#{window_width}\t#{window_height}");
        Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(cmd, 1_500L, 65_536);
        if (res.isEmpty() || !res.get().isSuccess()) {
            return List.of();
        }
        List<SessionSummary> discovered = new ArrayList<>();
        for (String line : res.get().stdout().split("\\R")) {
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            String name = parts[0].trim();
            if (name.isEmpty() || !isSafeTmuxSessionName(name)) {
                continue;
            }
            String cwd = (parts.length >= 2 && !parts[1].trim().isEmpty()) ? parts[1].trim() : "~";
            String shell = (parts.length >= 3 && !parts[2].trim().isEmpty()) ? parts[2].trim() : "bash";
            int cols = (parts.length >= 4) ? parsePositiveIntOrDefault(parts[3].trim(), 100) : 100;
            int rows = (parts.length >= 5) ? parsePositiveIntOrDefault(parts[4].trim(), 36) : 36;
            discovered.add(new SessionSummary("tmux:" + name, name, cwd, cols, rows, "tmux", true, 0, "", System.currentTimeMillis(), SessionSummary.STATE_IDLE, shell));
        }
        return Collections.unmodifiableList(discovered);
    }

    static boolean shouldRetainExitedSessionScrollback(
            long lifetimeMs, int tailLength, long totalBytesWritten) {
        return !(lifetimeMs < RAPID_TMUX_BRIDGE_EXIT_WINDOW_MS
                && tailLength <= 0
                && totalBytesWritten <= 0L);
    }

    public int retainedExitedSessionsCount() {
        return retainedExitedSessionsCountAt(System.currentTimeMillis());
    }

    int retainedExitedSessionsCountAt(long nowMillis) {
        synchronized (exitedSnapshotLock) {
            pruneExpiredExitedScrollbacksLocked(nowMillis);
            return recentlyExitedScrollbacks.size();
        }
    }

    public static boolean isWindowsHost() {
        return System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT)
                .contains("win");
    }

    public static String posixBridgeResourceSha256() {
        return POSIX_BRIDGE_SHA256;
    }

    public static String tmuxBridgeResourceSha256() {
        return TMUX_BRIDGE_SHA256;
    }

    public static String windowsConptyBridgeResourceSha256() {
        return WINDOWS_CONPTY_BRIDGE_SHA256;
    }

    public static String windowsDesktopAttachResourceSha256() {
        return WINDOWS_DESKTOP_ATTACH_SHA256;
    }

    public static String posixDesktopAttachResourceSha256() {
        return POSIX_DESKTOP_ATTACH_SHA256;
    }

    public Path materializedPosixBridgePath() throws IOException {
        return ensureVerifiedBridgeFile("posix_pty_bridge.py", POSIX_BRIDGE_BYTES, POSIX_BRIDGE_SHA256);
    }

    public Path materializedTmuxBridgePath() throws IOException {
        return ensureVerifiedBridgeFile("tmux_raw_bridge.py", TMUX_BRIDGE_BYTES, TMUX_BRIDGE_SHA256);
    }

    public Path materializedWindowsConptyBridgePath() throws IOException {
        return ensureVerifiedBridgeFile(
                "windows_conpty_bridge.ps1", WINDOWS_CONPTY_BRIDGE_BYTES, WINDOWS_CONPTY_BRIDGE_SHA256);
    }

    public Path materializedWindowsDesktopAttachPath() throws IOException {
        return ensureVerifiedBridgeFile(
                "windows_desktop_attach.ps1", WINDOWS_DESKTOP_ATTACH_BYTES, WINDOWS_DESKTOP_ATTACH_SHA256);
    }

    public Path materializedPosixDesktopAttachPath() throws IOException {
        return ensureVerifiedBridgeFile(
                "posix_desktop_attach.py", POSIX_DESKTOP_ATTACH_BYTES, POSIX_DESKTOP_ATTACH_SHA256);
    }

    private Path ensureVerifiedBridgeFile(String filename, byte[] expectedBytes, String expectedSha256)
            throws IOException {
        synchronized (BRIDGE_MATERIALIZE_LOCK) {
            Path dir = resolveBridgeDirectoryLocked();
            ServerRetrospectiveStore.ensureSecureDirectory(dir);
            Path target = dir.resolve(filename);
            if (Files.isSymbolicLink(target)) {
                throw new SecurityException("Refusing symbolic link PTY bridge: " + filename);
            }
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    BuildLockConfig.verifyStrictOwnerOnlyFile(target);
                    try (InputStream in = Files.newInputStream(target, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                        byte[] diskBytes = in.readNBytes(expectedBytes.length + 1);
                        if (diskBytes.length == expectedBytes.length
                                && LockHashEngine.constantTimeEqualsHex(sha256Hex(diskBytes), expectedSha256)) {
                            enforcePosix0500Quietly(target);
                            return target;
                        }
                    }
                } catch (RuntimeException | IOException ignored) {
                    // Re-materialize verified bridge atomically below.
                }
            }

            FileAttribute<?>[] attrs = ServerRetrospectiveStore.supportsPosix(dir)
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PERMS_0700)}
                    : new FileAttribute<?>[0];
            Path tmp = Files.createTempFile(dir, "." + filename + "-", ".tmp", attrs);
            try {
                try (FileChannel ch = FileChannel.open(
                        tmp,
                        Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                    ByteBuffer buf = ByteBuffer.wrap(expectedBytes);
                    while (buf.hasRemaining()) {
                        ch.write(buf);
                    }
                    ch.force(true);
                }
                enforcePosix0500Quietly(tmp);
                try {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                }
                enforcePosix0500Quietly(target);
            } finally {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                }
            }
            return target;
        }
    }

    private Path resolveBridgeDirectoryLocked() throws IOException {
        if (bridgeRuntimeDirOverride != null) {
            return bridgeRuntimeDirOverride.toAbsolutePath().normalize();
        }
        if (sharedDefaultBridgeDir != null && Files.isDirectory(sharedDefaultBridgeDir, LinkOption.NOFOLLOW_LINKS)) {
            return sharedDefaultBridgeDir;
        }
        Path baseTmp = Path.of(System.getProperty("java.io.tmpdir", "/tmp"));
        FileAttribute<?>[] attrs = ServerRetrospectiveStore.supportsPosix(baseTmp)
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PERMS_0700)}
                : new FileAttribute<?>[0];
        Path created = Files.createTempDirectory("chaosterm-bridges-", attrs).toAbsolutePath().normalize();
        created.toFile().deleteOnExit();
        sharedDefaultBridgeDir = created;
        return created;
    }

    private static Path createPrivateEphemeralHomeDir() {
        try {
            boolean posixDefault = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
            FileAttribute<?>[] attrs = posixDefault
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PERMS_0700)}
                    : new FileAttribute<?>[0];
            Path created = Files.createTempDirectory("chaosterm-ephemeral-home-", attrs)
                    .toAbsolutePath()
                    .normalize();
            if (!ServerRetrospectiveStore.supportsPosix(created)) {
                DesktopConsoleMirrorServer.enforceOwnerOnlyPermissions(created, true);
            }
            created.toFile().deleteOnExit();
            return created;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to create private 0700 ephemeral HostSudoSupport home directory", e);
        }
    }

    private static void enforcePosix0500Quietly(Path p) {
        if (!ServerRetrospectiveStore.supportsPosix(p)) {
            try {
                DesktopConsoleMirrorServer.enforceOwnerOnlyPermissions(p, false);
            } catch (IOException | RuntimeException ignored) {
            }
            p.toFile().setExecutable(true, true);
            return;
        }
        try {
            if (!Files.isSymbolicLink(p)) {
                Files.setPosixFilePermissions(p, PERMS_0500);
            }
        } catch (IOException | UnsupportedOperationException ignored) {
        }
    }

    private static byte[] loadRequiredBridgeResource(String resourcePath) {
        try (InputStream in = PtySessionManager.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalStateException("Missing bundled PTY bridge resource: " + resourcePath);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("Failed reading bundled PTY bridge resource: " + resourcePath, e);
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            return LockHashEngine.encodeHexLower(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public void addSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.remove(listener);
    }

    public void addNewSessionListener(Consumer<String> listener) {
        newSessionListeners.add(Objects.requireNonNull(listener));
    }

    public void removeNewSessionListener(Consumer<String> listener) {
        newSessionListeners.remove(listener);
    }

    public void addSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.remove(listener);
    }

    public void addSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.remove(listener);
    }

    public void addSessionActivityStateListener(SessionActivityStateListener listener) {
        sessionActivityStateListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionActivityStateListener(SessionActivityStateListener listener) {
        sessionActivityStateListeners.remove(listener);
    }

    /**
     * Returns root shell PIDs and extra tmux pane PIDs for currently live ChaosTerminal sessions.
     */
    public Set<Long> activeSessionRootPids() {
        Set<Long> pids = new HashSet<>();
        for (ManagedSession session : sessionsById.values()) {
            if (!session.isAlive()) {
                continue;
            }
            long rootPid = session.resolveRootShellPid();
            if (rootPid > 0L) {
                pids.add(rootPid);
            }
            for (Long panePid : session.extraPanePids) {
                if (panePid != null && panePid > 0L) {
                    pids.add(panePid);
                }
            }
        }
        return pids;
    }

    /**
     * Assigns or clears a user-locked custom title for {@code sessionId} so periodic {@code tmux}
     * background discovery never overwrites user-renamed tabs (RETRO-CARBON-08).
     */
    public boolean renameSession(String sessionId, String customTitle) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null || !session.isAlive()) {
            return false;
        }
        session.applyCustomTitle(customTitle);
        broadcastSessionListChanged();
        return true;
    }

    public SessionSummary startSession(String title, String cwd, int cols, int rows, String shell)
            throws IOException {
        return startSession(title, cwd, cols, rows, shell, "pty", Boolean.FALSE);
    }

    public SessionSummary startSession(
            String title,
            String cwd,
            int cols,
            int rows,
            String shell,
            String requestedBackend,
            Boolean headed) throws IOException {
        ensureOpen();
        if (sessionsById.size() >= maxSessions) {
            throw new IllegalStateException("Maximum active sessions limit reached (" + maxSessions + ")");
        }
        int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, PtyHostSupport.clampDimension(cols, 80, 1000));
        int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, PtyHostSupport.clampDimension(rows, 24, 500));
        String resolvedCwd = resolveWorkingDirectory(cwd);
        List<String> commandArgv = resolveShellCommand(shell, windowsFallbackMode);
        String effectiveTitle = (title == null || title.isBlank())
                ? Path.of(commandArgv.get(0)).getFileName().toString()
                : title.trim();

        boolean wantHeaded = Boolean.TRUE.equals(headed);
        boolean wantTmux = wantHeaded
                || (requestedBackend != null && "tmux".equalsIgnoreCase(requestedBackend.trim()));

        if (!windowsFallbackMode && wantTmux && isTmuxAvailable()) {
            String shortId = UUID.randomUUID().toString().substring(0, 8);
            String cleanSlug = effectiveTitle.replaceAll("[^a-zA-Z0-9_-]", "");
            if (cleanSlug.isEmpty()) cleanSlug = "chaos";
            if (cleanSlug.length() > 14) cleanSlug = cleanSlug.substring(0, 14);
            String tmuxName = (wantHeaded ? "headed-" : "headless-") + cleanSlug + "-" + shortId;

            ManagedSession session = null;
            synchronized (spawnLock) {
                if (sessionsById.size() >= maxSessions) {
                    throw new IllegalStateException("Maximum active sessions limit reached (" + maxSessions + ")");
                }
                spawningTmuxNames.add(tmuxName);
                try {
                    List<String> createCmd = buildTmuxCommand(
                            "new-session", "-d",
                            "-s", tmuxName,
                            "-c", resolvedCwd,
                            "-x", Integer.toString(safeCols),
                            "-y", Integer.toString(safeRows),
                            "cat");
                    Map<String, String> createEnv = buildManagedPosixLaunchEnv(commandArgv.get(0), safeCols);
                    Optional<BoundedProcessRunner.ProcessResult> createRes =
                            BoundedProcessRunner.run(createCmd, Path.of(resolvedCwd), createEnv, 3_000L, 32_768);
                    boolean createdOk = createRes.isPresent() && createRes.get().isSuccess();

                    if (createdOk) {
                        String sudoFlag = hostSudoSupport.isAllowSudo() ? "1" : "0";
                        BoundedProcessRunner.run(
                                buildTmuxCommand("set-environment", "-t", tmuxName, "CHAOSTERM_MANAGED_PTY", "1"),
                                Path.of(resolvedCwd),
                                createEnv,
                                1_000L,
                                4_096);
                        BoundedProcessRunner.run(
                                buildTmuxCommand("set-environment", "-t", tmuxName, HostSudoSupport.ENV_SUDO_ENABLED, sudoFlag),
                                Path.of(resolvedCwd),
                                createEnv,
                                800L,
                                4_096);
                        BoundedProcessRunner.run(
                                buildTmuxCommand("set-environment", "-t", tmuxName, HostSudoSupport.ENV_ALLOW_SUDO, sudoFlag),
                                Path.of(resolvedCwd),
                                createEnv,
                                800L,
                                4_096);
                        BoundedProcessRunner.run(
                                buildTmuxCommand(
                                        "set-environment",
                                        "-t",
                                        tmuxName,
                                        HostSudoSupport.ENV_NOSUDO_BIN,
                                        hostSudoSupport.snapshot().noSudoBinDir().toString()),
                                Path.of(resolvedCwd),
                                createEnv,
                                800L,
                                4_096);
                        Optional<BoundedProcessRunner.ProcessResult> roeRes =
                                BoundedProcessRunner.run(
                                        buildTmuxCommand("set-option", "-p", "-t", tmuxName, "remain-on-exit", "on"),
                                        Path.of(resolvedCwd),
                                        createEnv,
                                        2_000L,
                                        8_192);
                        boolean preArmedRoe = roeRes.isPresent() && roeRes.get().isSuccess();
                        // Best-effort tmux >= 3.2 remain-on-exit-format + ergonomics (never abort spawn on older tmux)
                        BoundedProcessRunner.run(
                                buildTmuxCommand("set-option", "-p", "-t", tmuxName, "remain-on-exit-format", ""),
                                Path.of(resolvedCwd),
                                createEnv,
                                800L,
                                4_096);
                        configureTmuxSessionErgonomicsQuietly(tmuxName, !wantHeaded);

                        List<String> tmuxPaneCommand = hostSudoSupport.preparePosixShellCommand(
                                commandArgv,
                                resolvePython3BinaryPath(),
                                true);
                        List<String> respawnCmd = new ArrayList<>(
                                buildTmuxCommand("respawn-pane", "-k", "-t", tmuxName, "-c", resolvedCwd, "--"));
                        for (String arg : tmuxPaneCommand) {
                            respawnCmd.add(";".equals(arg) ? "\\;" : arg);
                        }
                        Optional<BoundedProcessRunner.ProcessResult> respawnRes =
                                BoundedProcessRunner.run(respawnCmd, Path.of(resolvedCwd), createEnv, 3_000L, 32_768);
                        if (respawnRes.isPresent() && respawnRes.get().isSuccess()) {
                            List<String> attachCmd = buildTmuxCommand("attach-session", "-t", tmuxName);
                            String badge = wantHeaded ? "headed" : "headless";
                            String kind = wantHeaded ? "headed" : "headless";
                            session = spawnManagedSession(
                                    effectiveTitle,
                                    effectiveTitle,
                                    resolvedCwd,
                                    safeCols,
                                    safeRows,
                                    badge,
                                    tmuxName,
                                    kind,
                                    preArmedRoe,
                                    attachCmd);
                            long panePid = queryTmuxPanePidQuietly(tmuxName);
                            if (panePid > 0L) {
                                session.updateRootShellPid(panePid);
                            }
                            attachedTmuxSessionIds.put(tmuxName, session.sessionId);
                            rapidTmuxBridgeExits.remove(tmuxName);
                        } else {
                            String errDetail = respawnRes.map(r -> "rc=" + r.exitCode()).orElse("timeout");
                            retroStore.recordWarn(
                                    "SESSION",
                                    "TMUX_RESPAWN_FALLBACK",
                                    "tmux respawn-pane failed (" + errDetail + ") for " + tmuxName + "; falling back to PTY");
                            killTmuxServerSession(tmuxName);
                        }
                    } else {
                        String errDetail = createRes.map(r -> "rc=" + r.exitCode()).orElse("timeout");
                        retroStore.recordWarn(
                                "SESSION",
                                "TMUX_CREATE_FALLBACK",
                                "tmux new-session failed (" + errDetail + ") for " + tmuxName + "; falling back to PTY");
                    }
                } finally {
                    spawningTmuxNames.remove(tmuxName);
                }
            }

            if (session != null) {
                retroStore.recordInfo(
                        "SESSION",
                        "SESSION_CREATED",
                        "Created tmux session id=" + session.sessionId
                                + " tmux=" + tmuxName
                                + " mode=" + (wantHeaded ? "headed" : "headless")
                                + " geom=" + safeCols + "x" + safeRows);
                notifyNewSessionAndListChanged(session.sessionId);
                if (wantHeaded) {
                    launchDesktopGuiTerminalAsync(effectiveTitle, resolvedCwd, tmuxName, session.sessionId);
                }
                return session.toSummary();
            }
        }

        String fallbackBadge = wantHeaded ? "headed" : "headless";
        String fallbackKind = wantHeaded ? "headed" : "pty";
        ManagedSession session = spawnManagedSession(
                effectiveTitle,
                effectiveTitle,
                resolvedCwd,
                safeCols,
                safeRows,
                fallbackBadge,
                null,
                fallbackKind,
                commandArgv);
        retroStore.recordInfo(
                "SESSION",
                "SESSION_CREATED",
                "Created PTY session id=" + session.sessionId
                        + " mode=" + fallbackBadge
                        + " geom=" + safeCols + "x" + safeRows);
        notifyNewSessionAndListChanged(session.sessionId);
        if (wantHeaded) {
            launchDesktopGuiTerminalAsync(effectiveTitle, resolvedCwd, null, session.sessionId);
        }
        return session.toSummary();
    }

    private void configureTmuxSessionErgonomicsQuietly(String tmuxName, boolean enableMouseForHeadless) {
        List<String[]> opts = new ArrayList<>(3);
        if (enableMouseForHeadless) {
            opts.add(new String[]{"set-option", "-t", tmuxName, "mouse", "on"});
        }
        opts.add(new String[]{"set-option", "-t", tmuxName, "window-size", "latest"});
        opts.add(new String[]{"set-option", "-t", tmuxName, "history-limit", "20000"});
        for (String[] opt : opts) {
            BoundedProcessRunner.run(buildTmuxCommand(opt), 600L, 8_192);
        }
        CaliberInstallerPtyEnvPolicy.pinTmuxColortermQuietly(resolveTmuxBinaryPath(), tmuxSocketName, tmuxName);
    }

    private void launchDesktopGuiTerminalAsync(
            String title, String cwd, String tmuxName, String sessionId) {
        try {
            String configuredTerm = resolveConfiguredDesktopTerminal();
            Path tempScriptDir = resolveDesktopTokenDirectory();
            if (tmuxName != null) {
                List<String> tmuxAttachArgv = buildTmuxCommand("attach-session", "-t", tmuxName);
                DesktopTerminalLauncher.launchForTmuxSessionAsync(
                        title,
                        cwd,
                        tmuxAttachArgv,
                        configuredTerm,
                        tempScriptDir,
                        retroStore);
            } else {
                DesktopConsoleMirrorServer mirror = ensureDesktopMirrorServer();
                DesktopConsoleMirrorServer.AttachGrant grant = mirror.createAttachGrant(sessionId, true);
                Path winAttachPs1 = windowsFallbackMode ? materializedWindowsDesktopAttachPath() : null;
                Path posixAttachPy = windowsFallbackMode ? null : materializedPosixDesktopAttachPath();
                DesktopTerminalLauncher.launchForMirrorSessionAsync(
                        title,
                        cwd,
                        grant,
                        winAttachPs1,
                        posixAttachPy,
                        configuredTerm,
                        tempScriptDir,
                        retroStore);
            }
        } catch (Exception e) {
            retroStore.recordWarn(
                    "DESKTOP_GUI",
                    "DESKTOP_LAUNCH_SETUP_FAILED",
                    "Skipped desktop terminal setup: " + e.getClass().getSimpleName());
        }
    }

    private DesktopConsoleMirrorServer ensureDesktopMirrorServer() throws IOException {
        DesktopConsoleMirrorServer existing = this.desktopMirrorServer;
        if (existing != null) {
            return existing;
        }
        synchronized (mirrorServerLock) {
            ensureOpen();
            if (this.desktopMirrorServer == null) {
                Path tokenDir = resolveDesktopTokenDirectory();
                this.desktopMirrorServer = new DesktopConsoleMirrorServer(
                        mirrorSessionHost,
                        tokenDir,
                        initialTailReplayBytes,
                        Math.max(4, maxSessions * 2),
                        retroStore);
            }
            return this.desktopMirrorServer;
        }
    }

    private Path resolveDesktopTokenDirectory() throws IOException {
        if (stateDirOverride != null) {
            return stateDirOverride.toAbsolutePath().normalize().resolve("desktop-tokens");
        }
        synchronized (BRIDGE_MATERIALIZE_LOCK) {
            return resolveBridgeDirectoryLocked().resolve("desktop-tokens");
        }
    }

    private String resolveConfiguredDesktopTerminal() {
        if (configuredDesktopTerminal != null && !configuredDesktopTerminal.isBlank()) {
            return configuredDesktopTerminal;
        }
        String envPrimary = System.getenv("CHAOS_DESKTOP_TERMINAL");
        if (envPrimary != null && !envPrimary.isBlank()) {
            try {
                return DesktopTerminalLauncher.validateConfiguredDesktopTerminal(envPrimary);
            } catch (RuntimeException ignored) {
                return "";
            }
        }
        String envAlt = System.getenv("CHAOSTERM_DESKTOP_TERMINAL");
        if (envAlt != null && !envAlt.isBlank()) {
            try {
                return DesktopTerminalLauncher.validateConfiguredDesktopTerminal(envAlt);
            } catch (RuntimeException ignored) {
                return "";
            }
        }
        return "";
    }

    private DesktopConsoleMirrorServer.MirrorSessionHost createMirrorSessionHost() {
        return new DesktopConsoleMirrorServer.MirrorSessionHost() {
            @Override
            public boolean subscribeMirror(
                    String sessionId, int maxReplayBytes, BiConsumer<byte[], Boolean> chunkConsumer) {
                if (sessionId == null || chunkConsumer == null || closed.get()) {
                    return false;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session == null || !session.isAlive()) {
                    return false;
                }
                int cap = maxReplayBytes > 0 ? maxReplayBytes : initialTailReplayBytes;
                boolean subscribed =
                        session.subscribeAndReplayOutcome(new MirrorOutputAdapter(chunkConsumer), cap)
                                .subscribed();
                if (subscribed) {
                    session.noteDesktopViewer(true);
                }
                return subscribed;
            }

            @Override
            public void unsubscribeMirror(String sessionId, BiConsumer<byte[], Boolean> chunkConsumer) {
                if (sessionId == null || chunkConsumer == null) {
                    return;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session != null
                        && session.unsubscribe(new MirrorOutputAdapter(chunkConsumer))) {
                    session.noteDesktopViewer(false);
                }
            }

            @Override
            public void sendInput(String sessionId, byte[] utf8Bytes) throws IOException {
                PtySessionManager.this.sendInput(sessionId, utf8Bytes);
            }

            @Override
            public void resizeSession(String sessionId, int cols, int rows) throws IOException {
                PtySessionManager.this.resizeSessionFromDesktopMirror(sessionId, cols, rows);
            }

            @Override
            public void onDesktopWindowClosed(String sessionId) {
                if (sessionId == null || closed.get()) {
                    return;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session == null) {
                    return;
                }
                if (session.tmuxSessionName != null) {
                    killTmuxServerSession(session.tmuxSessionName);
                }
                session.terminate(false);
            }
        };
    }

    static String parseUidFromProcSelfStatus(String statusText) {
        if (statusText == null || statusText.isBlank()) {
            return "";
        }
        for (String line : statusText.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Uid:")) {
                String[] parts = trimmed.substring("Uid:".length()).trim().split("\\s+");
                if (parts.length >= 1 && parts[0].chars().allMatch(Character::isDigit)) {
                    return parts[0];
                }
            }
        }
        return "";
    }

    public static final long WORKTREE_DISPOSE_GRACEFUL_WAIT_MS = 1_500L;

    public boolean tagSessionWorktree(String sessionId, Path worktreeRoot) {
        if (sessionId == null || sessionId.isBlank() || worktreeRoot == null) {
            return false;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return false;
        }
        Path canonical = canonicalizeWorktreePath(worktreeRoot);
        if (isUnsafeDisposalRoot(canonical)) {
            return false;
        }
        session.worktreeRoot = canonical;
        return true;
    }

    public Path sessionWorktreeRoot(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        ManagedSession session = sessionsById.get(sessionId);
        return session == null ? null : session.worktreeRoot;
    }

    /**
     * Disposes only active PTY/tmux sessions bound to {@code worktreeRoot} (canonical {@code realpath}
     * match or non-nested child directory), sending SIGTERM -> 1.5s graceful wait -> PID-reuse-safe
     * SIGKILL confined to each matched session's process group while leaving all sibling and
     * independent nested worktree sessions untouched.
     */
    public List<String> disposeWorktreeSessions(Path worktreeRoot) {
        return disposeWorktreeSessions(worktreeRoot, WORKTREE_DISPOSE_GRACEFUL_WAIT_MS);
    }

    List<String> disposeWorktreeSessions(Path worktreeRoot, long gracefulWaitMs) {
        Path canonicalTarget = canonicalizeWorktreePath(worktreeRoot);
        if (isUnsafeDisposalRoot(canonicalTarget)) {
            return Collections.emptyList();
        }
        long clampedWaitMs = Math.max(50L, Math.min(gracefulWaitMs, 5_000L));
        List<ManagedSession> matched = new ArrayList<>();
        for (ManagedSession session : sessionsById.values()) {
            if (sessionMatchesWorktree(session, canonicalTarget)) {
                matched.add(session);
            }
        }
        if (matched.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> disposedIds = new ArrayList<>(matched.size());
        for (ManagedSession session : matched) {
            if (!sessionsById.remove(session.sessionId, session)) {
                continue;
            }
            session.markStopRequested();
            DesktopConsoleMirrorServer mirror = this.desktopMirrorServer;
            if (mirror != null) {
                mirror.notifySessionStopped(session.sessionId);
            }
            // Capture PGIDs + startTimeTicks (primary + extra tmux panes) BEFORE killing tmux server
            Map<Long, Long> trackedPids = new LinkedHashMap<>();
            long rootPid = session.resolveRootShellPid();
            if (rootPid > 0L) {
                trackedPids.putAll(procInspector.collectProcessGroupStartTicks(rootPid));
            }
            List<Long> extras = session.extraPanePids;
            if (extras != null) {
                for (Long extraPid : extras) {
                    if (extraPid != null && extraPid > 0L) {
                        trackedPids.putAll(procInspector.collectProcessGroupStartTicks(extraPid));
                    }
                }
            }
            if (session.tmuxSessionName != null) {
                attachedTmuxSessionIds.remove(session.tmuxSessionName, session.sessionId);
                detachedTmuxNames.remove(session.tmuxSessionName);
                killTmuxServerSession(session.tmuxSessionName);
            }
            session.terminateWorktreeConfined(trackedPids, clampedWaitMs);
            procInspector.forgetSession(session.sessionId);
            disposedIds.add(session.sessionId);
        }
        if (!disposedIds.isEmpty()) {
            broadcastSessionListChanged();
        }
        return Collections.unmodifiableList(disposedIds);
    }

    static boolean isUnsafeDisposalRoot(Path canonicalTarget) {
        if (canonicalTarget == null || canonicalTarget.getParent() == null) {
            return true;
        }
        String norm = canonicalTarget.toString();
        if (norm.equals("/home")
                || norm.equals("/tmp")
                || norm.equals("/Users")
                || norm.equals("/var")
                || norm.equals("/private/tmp")
                || norm.equals("/private/var")
                || norm.equals("/etc")
                || norm.equals("/usr")
                || norm.equals("/opt")
                || norm.equals("/root")) {
            return true;
        }
        String userHome = System.getProperty("user.home", "");
        if (!userHome.isBlank()) {
            Path canonicalHome = canonicalizeWorktreePath(Path.of(userHome));
            if (canonicalHome != null) {
                if (canonicalTarget.equals(canonicalHome)) {
                    return true;
                }
                Path homeParent = canonicalHome.getParent();
                if (homeParent != null && canonicalTarget.equals(homeParent)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean sessionMatchesWorktree(ManagedSession session, Path canonicalTarget) {
        if (session == null || canonicalTarget == null) {
            return false;
        }
        Path tagged = session.worktreeRoot;
        if (tagged != null) {
            return pathBelongsToWorktree(tagged, canonicalTarget);
        }
        String rawCwd = session.cwd;
        if (rawCwd != null && !rawCwd.isBlank()) {
            Path cwdPath = canonicalizeWorktreePath(Path.of(rawCwd));
            return cwdPath != null && pathBelongsToWorktree(cwdPath, canonicalTarget);
        }
        return false;
    }

    private static boolean pathBelongsToWorktree(Path candidate, Path canonicalTarget) {
        if (candidate.equals(canonicalTarget)) {
            return true;
        }
        if (!candidate.startsWith(canonicalTarget)) {
            return false;
        }
        // Do not kill an independent nested git worktree located inside canonicalTarget
        Path cursor = candidate;
        for (int depth = 0; depth < 32 && cursor != null && !cursor.equals(canonicalTarget); depth++) {
            if (Files.exists(cursor.resolve(".git"), LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            cursor = cursor.getParent();
        }
        return true;
    }

    static Path resolveWorktreeRoot(String rawCwd) {
        if (rawCwd == null || rawCwd.isBlank()) {
            return null;
        }
        try {
            Path canonical = canonicalizeWorktreePath(Path.of(rawCwd));
            if (canonical == null) {
                return null;
            }
            Path cursor = canonical;
            for (int depth = 0; depth < 32 && cursor != null; depth++) {
                Path dotGit = cursor.resolve(".git");
                if (Files.exists(dotGit, LinkOption.NOFOLLOW_LINKS)) {
                    return cursor;
                }
                cursor = cursor.getParent();
            }
            return canonical;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    static Path canonicalizeWorktreePath(Path rawPath) {
        if (rawPath == null) {
            return null;
        }
        try {
            Path abs = rawPath.toAbsolutePath().normalize();
            if (Files.exists(abs)) {
                return abs.toRealPath();
            }
            // Deleted worktree: canonicalize nearest existing ancestor with toRealPath() and re-append tail
            ArrayDeque<Path> tail = new ArrayDeque<>();
            Path cursor = abs;
            while (cursor != null && !Files.exists(cursor)) {
                Path fileName = cursor.getFileName();
                if (fileName != null) {
                    tail.addFirst(fileName);
                }
                cursor = cursor.getParent();
            }
            if (cursor != null) {
                Path resolved = cursor.toRealPath();
                for (Path segment : tail) {
                    resolved = resolved.resolve(segment);
                }
                return resolved.normalize();
            }
            return abs;
        } catch (IOException | RuntimeException ignored) {
            try {
                return rawPath.toAbsolutePath().normalize();
            } catch (RuntimeException ex) {
                return null;
            }
        }
    }

    public boolean stopSession(String id, boolean force) {
        Objects.requireNonNull(id, "id must not be null");
        ManagedSession session = sessionsById.remove(id);
        if (session == null) {
            return false;
        }
        session.markStopRequested();
        DesktopConsoleMirrorServer mirror = this.desktopMirrorServer;
        if (mirror != null) {
            mirror.notifySessionStopped(id);
        }
        if (session.tmuxSessionName != null) {
            attachedTmuxSessionIds.remove(session.tmuxSessionName, id);
            if (force) {
                detachedTmuxNames.remove(session.tmuxSessionName);
                killTmuxServerSession(session.tmuxSessionName);
            } else {
                detachedTmuxNames.add(session.tmuxSessionName);
            }
        }
        session.terminate(force);
        broadcastSessionListChanged();
        return true;
    }

    public boolean ensureLiveOutputSubscription(String id, SessionOutputListener listener) {
        if (id == null || id.isBlank() || listener == null) {
            return false;
        }
        ManagedSession session = sessionsById.get(id);
        if (session == null || !session.isAlive()) {
            return false;
        }
        return session.ensureLiveSubscriber(listener);
    }

    static String selectActivePaneFromTmuxList(String listPanesOutput) {
        if (listPanesOutput == null || listPanesOutput.isBlank()) {
            return null;
        }
        String activeBoth = null;
        String activePaneOnly = null;
        String firstPane = null;
        for (String line : listPanesOutput.split("\\R")) {
            String[] parts = line.split("\t", -1);
            if (parts.length < 1) {
                continue;
            }
            String paneId = parts[0].trim();
            if (!paneId.startsWith("%") || paneId.length() < 2) {
                continue;
            }
            if (firstPane == null) {
                firstPane = paneId;
            }
            boolean winActive = parts.length >= 2 && "1".equals(parts[1].trim());
            boolean paneActive = parts.length >= 3 && "1".equals(parts[2].trim());
            if (winActive && paneActive) {
                activeBoth = paneId;
                break;
            }
            if (paneActive && activePaneOnly == null) {
                activePaneOnly = paneId;
            }
        }
        if (activeBoth != null) {
            return activeBoth;
        }
        return (activePaneOnly != null) ? activePaneOnly : firstPane;
    }

    static boolean isPaneInCopyModeFromTmuxList(String listPanesOutput, String targetPaneId) {
        if (listPanesOutput == null || listPanesOutput.isBlank() || targetPaneId == null) {
            return false;
        }
        for (String line : listPanesOutput.split("\\R")) {
            String[] parts = line.split("\t", -1);
            if (parts.length >= 5 && targetPaneId.equals(parts[0].trim())) {
                String inMode = parts[3].trim();
                String modeName = parts[4].trim().toLowerCase(Locale.ROOT);
                return "copy-mode".equals(modeName)
                        || "view-mode".equals(modeName)
                        || ("1".equals(inMode) && modeName.endsWith("-mode"));
            }
        }
        return false;
    }

    private static final ThreadLocal<Boolean> PRESERVE_TMUX_COPY_MODE_ON_INPUT =
            ThreadLocal.withInitial(() -> Boolean.FALSE);

    String resolveAndPrepareActiveTmuxPaneForInput(String tmuxName) {
        if (tmuxName == null || tmuxName.isBlank() || windowsFallbackMode || !isTmuxAvailable()) {
            return tmuxName;
        }
        Optional<String> out =
                BoundedProcessRunner.runForSuccessStdout(
                        buildTmuxCommand(
                                "list-panes",
                                "-s",
                                "-t",
                                tmuxName,
                                "-F",
                                "#{pane_id}\t#{window_active}\t#{pane_active}\t#{pane_in_mode}\t#{pane_mode}"),
                        1_000L,
                        16_384);
        if (out.isEmpty()) {
            return tmuxName;
        }
        String listing = out.get();
        String activePane = selectActivePaneFromTmuxList(listing);
        if (activePane == null || activePane.isEmpty()) {
            return tmuxName;
        }
        if (!Boolean.TRUE.equals(PRESERVE_TMUX_COPY_MODE_ON_INPUT.get())
                && isPaneInCopyModeFromTmuxList(listing, activePane)) {
            BoundedProcessRunner.run(
                    buildTmuxCommand("copy-mode", "-q", "-t", activePane), 800L, 4_096);
        }
        return activePane;
    }

    boolean injectDirectTmuxSendKeysFallback(String tmuxName, byte[] data, int offset, int length) {
        if (tmuxName == null
                || tmuxName.isBlank()
                || data == null
                || length <= 0
                || windowsFallbackMode
                || !isTmuxAvailable()) {
            return false;
        }
        Optional<BoundedProcessRunner.ProcessResult> hasSess =
                BoundedProcessRunner.run(
                        buildTmuxCommand("has-session", "-t", tmuxName), 800L, 4_096);
        if (hasSess.isEmpty() || !hasSess.get().isSuccess()) {
            return false;
        }
        Boolean prevPreserve = PRESERVE_TMUX_COPY_MODE_ON_INPUT.get();
        boolean preserveCopy =
                Boolean.TRUE.equals(prevPreserve)
                        || io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol
                                .isNonExitingCopyModeScrollInput(data, offset, length);
        PRESERVE_TMUX_COPY_MODE_ON_INPUT.set(preserveCopy);
        final String targetPane;
        try {
            targetPane = resolveAndPrepareActiveTmuxPaneForInput(tmuxName);
        } finally {
            if (prevPreserve == null) {
                PRESERVE_TMUX_COPY_MODE_ON_INPUT.remove();
            } else {
                PRESERVE_TMUX_COPY_MODE_ON_INPUT.set(prevPreserve);
            }
        }
        int pos = offset;
        int end = offset + length;
        while (pos < end) {
            int sliceLen = Math.min(256, end - pos);
            List<String> args = new ArrayList<>(sliceLen + 5);
            args.add("send-keys");
            args.add("-t");
            args.add(targetPane);
            args.add("-H");
            for (int i = 0; i < sliceLen; i++) {
                args.add(String.format(Locale.ROOT, "%02x", data[pos + i] & 0xFF));
            }
            Optional<BoundedProcessRunner.ProcessResult> sendRes =
                    BoundedProcessRunner.run(
                            buildTmuxCommand(args.toArray(new String[0])), 1_500L, 4_096);
            if (sendRes.isEmpty() || !sendRes.get().isSuccess()) {
                return false;
            }
            pos += sliceLen;
        }
        return true;
    }

    public void sendInput(String id, byte[] bytes) throws IOException {
        Objects.requireNonNull(bytes, "bytes must not be null");
        if (bytes.length == 0) {
            return;
        }
        ManagedSession session = requireActiveSession(id);
        Boolean prevPreserve = PRESERVE_TMUX_COPY_MODE_ON_INPUT.get();
        boolean preserveCopy =
                io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol
                        .isNonExitingCopyModeScrollInput(bytes, 0, bytes.length);
        PRESERVE_TMUX_COPY_MODE_ON_INPUT.set(preserveCopy);
        try {
            session.writeInput(bytes);
        } finally {
            if (prevPreserve == null) {
                PRESERVE_TMUX_COPY_MODE_ON_INPUT.remove();
            } else {
                PRESERVE_TMUX_COPY_MODE_ON_INPUT.set(prevPreserve);
            }
        }
    }

    private String resolveActiveTmuxPaneReadOnly(String tmuxName) {
        if (tmuxName == null || tmuxName.isBlank() || windowsFallbackMode || !isTmuxAvailable()) {
            return tmuxName;
        }
        Optional<String> out =
                BoundedProcessRunner.runForSuccessStdout(
                        buildTmuxCommand(
                                "list-panes",
                                "-s",
                                "-t",
                                tmuxName,
                                "-F",
                                "#{pane_id}\t#{window_active}\t#{pane_active}\t#{pane_in_mode}\t#{pane_mode}"),
                        1_000L,
                        16_384);
        if (out.isEmpty()) {
            return tmuxName;
        }
        String activePane = selectActivePaneFromTmuxList(out.get());
        return (activePane == null || activePane.isEmpty()) ? tmuxName : activePane;
    }

    public Path resolveActiveSessionCwd(String id) {
        ManagedSession session = requireActiveSession(id);
        if (!windowsFallbackMode && session.tmuxSessionName != null && isTmuxAvailable()) {
            String pane = resolveActiveTmuxPaneReadOnly(session.tmuxSessionName);
            Optional<String> out = BoundedProcessRunner.runForSuccessStdout(
                    buildTmuxCommand("display-message", "-p", "-t", pane, "#{pane_current_path}"), 800L, 4_096);
            if (out.isPresent() && !out.get().trim().isEmpty()) {
                try {
                    Path p = Path.of(out.get().trim()).toAbsolutePath().normalize();
                    if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) return p;
                } catch (RuntimeException ignored) {}
            }
        }
        if (session.cwd != null && !session.cwd.trim().isEmpty()) {
            try {
                Path p = Path.of(session.cwd).toAbsolutePath().normalize();
                if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) return p;
            } catch (RuntimeException ignored) {}
        }
        return null;
    }

    public boolean isSessionBracketedPasteActive(String id) { return requireActiveSession(id).shadowBuffer.bracketedPasteMode(); }
    public boolean isSessionWindowsFallback(String id) { requireActiveSession(id); return windowsFallbackMode; }

    public void sendSignal(String id, String signalName) throws IOException {
        ManagedSession session = requireActiveSession(id);
        int posixSignal = PtyHostSupport.parsePosixSignalNumber(signalName);
        session.writeSignal(posixSignal);
    }

    public void resizeSession(String id, int cols, int rows) throws IOException {
        int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, PtyHostSupport.clampDimension(cols, 80, 1000));
        int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, PtyHostSupport.clampDimension(rows, 24, 500));
        ManagedSession session = requireActiveSession(id);
        if (session.resize(safeCols, safeRows)) {
            broadcastSessionListChanged();
        }
    }

    public void resizeSessionFromClient(String id, int cols, int rows) throws IOException { resizeSessionFromClient(id, cols, rows, false); }
    public boolean resizeSessionFromClient(String id, int cols, int rows, boolean forceRedraw) throws IOException {
        ManagedSession s = requireActiveSession(id);
        int sc = AnsiTerminalBuffer.clampCols(cols), sr = AnsiTerminalBuffer.clampRows(rows);
        if (!io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(
                s.desktopViewerPresent(), forceRedraw, s.cols, s.rows, sc, sr)) {
            if ((s.cols != sc || s.rows != sr) && s.shouldBroadcastRejectedResizeNow()) {
                broadcastSessionListChanged();
            }
            return false;
        }
        if (s.resize(sc, sr) || forceRedraw) {
            broadcastSessionListChanged();
        }
        if (forceRedraw) { s.forceRedraw(sc, sr); return true; }
        return false;
    }
    public record AuthoritativeSnapshot(byte[] bytes, long watermark) {}
    public AuthoritativeSnapshot exportAuthoritativeSnapshot(String id, int maxBytes) {
        ManagedSession s = sessionsById.get(id);
        return s == null ? new AuthoritativeSnapshot(new byte[0], -1L) : s.exportAuthoritativeSnapshot(maxBytes);
    }
    void exportAuthoritativeSnapshotAtomically(
            String id, int maxBytes, java.util.function.Consumer<AuthoritativeSnapshot> underOutputLock) {
        if (id == null || id.isEmpty() || underOutputLock == null) {
            return;
        }
        ManagedSession s = sessionsById.get(id);
        if (s != null) {
            s.exportAuthoritativeSnapshotAtomically(maxBytes, underOutputLock);
        }
    }

    public void resizeSessionFromDesktopMirror(String id, int cols, int rows) throws IOException {
        ManagedSession session = requireActiveSession(id);
        int nextRows = rows;
        if (session.tmuxIgnoreSizeLifted && session.rows > 0 && rows > 0 && rows < session.rows) {
            nextRows = session.rows;
        }
        resizeSession(id, cols, nextRows);
    }

    public Path signalsDirectory() {
        return hookSignalReader.signalsDirectory();
    }

    public void writeSessionWatchState(String sessionId, boolean watched, long updatedAtMs) throws IOException {
        requireActiveSession(sessionId);
        watchStateWriter.write(sessionId, watched, updatedAtMs);
    }

    public void releaseMobileSizeConstraint(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null && session.isAlive()) {
            if (session.releaseMobileSizeConstraint() && !closed.get()) {
                try {
                    scheduler.schedule(
                            () -> {
                                if (!closed.get()) {
                                    listSessions(true);
                                    broadcastSessionListChanged();
                                }
                            },
                            150L,
                            TimeUnit.MILLISECONDS);
                } catch (RejectedExecutionException ignored) {
                }
            }
        }
    }

    public List<SessionSummary> listSessions() {
        return listSessions(false);
    }

    public List<SessionSummary> listSessions(boolean forceDiscovery) {
        if (enableTmuxDiscovery && !closed.get()) {
            long sinceLastNanos = System.nanoTime() - lastDiscoveryFinishNanos;
            if (forceDiscovery || !initialDiscoveryCompleted || sinceLastNanos > DISCOVERY_MIN_INTERVAL_NANOS) {
                discoverAndAttachTmuxSessionsSafe();
            }
        }
        return snapshotSummariesInternal();
    }

    private void reconcileDiscoveredTmuxErgonomicsAndModesQuietly() {
        if (windowsFallbackMode || closed.get() || !isTmuxAvailable()) {
            return;
        }
        Set<String> liveNames = new java.util.HashSet<>();
        for (ManagedSession s : sessionsById.values()) {
            if (s != null && s.tmuxSessionName != null && s.isAlive()) {
                liveNames.add(s.tmuxSessionName);
            }
        }
        reconciledDiscoveredTmuxNames.retainAll(liveNames);
        for (ManagedSession s : sessionsById.values()) {
            if (s == null || s.tmuxSessionName == null || !s.isAlive()) {
                continue;
            }
            if (reconciledDiscoveredTmuxNames.contains(s.tmuxSessionName)) {
                continue;
            }
            // Ensure multi-client tmux windows track the latest active viewer geometry (#274)
            BoundedProcessRunner.run(
                    buildTmuxCommand("set-option", "-t", s.tmuxSessionName, "window-size", "latest"),
                    600L,
                    4_096);
            String activePane = resolveActiveTmuxPaneReadOnly(s.tmuxSessionName);
            Optional<String> modeOut =
                    BoundedProcessRunner.runForSuccessStdout(
                            buildTmuxCommand(
                                    "display-message",
                                    "-p",
                                    "-t",
                                    activePane,
                                    io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol
                                            .TMUX_MODE_FORMAT_QUERY),
                            600L,
                            1_024);
            if (modeOut.isPresent() && reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)) {
                synchronized (s.outputLock) {
                    byte[] seed =
                            io.shafthq.chaosterm.core.TmuxScrollAndResizeProtocol
                                    .synthesizeTmuxModeBootstrapAnsi(modeOut.get(), s.shadowBuffer);
                    if (seed.length > 0) {
                        long startOff = s.scrollback.totalBytesWritten();
                        s.scrollback.append(seed);
                        s.shadowBuffer.appendAnsi(new String(seed, StandardCharsets.US_ASCII));
                        s.stateDetector.onPtyOutput(seed, 0, seed.length, System.currentTimeMillis());
                        long endOff = s.scrollback.totalBytesWritten();
                        for (SessionOutputListener sub : s.subscribers) {
                            sub.onOutputWatermarked(
                                    s.sessionId, seed, false, false, startOff, endOff);
                        }
                    }
                }
            }
        }
    }

    public boolean subscribeWithReplay(String sessionId, SessionOutputListener listener) {
        return subscribeWithTailReplay(sessionId, scrollbackBufferBytes, listener);
    }

    public boolean subscribeWithTailReplay(String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        return subscribeWithTailReplayOutcome(sessionId, maxReplayBytes, listener).subscribed();
    }

    public SubscribeReplayOutcome subscribeWithTailReplayOutcome(
            String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        return subscribeWithTailReplayOutcome(sessionId, maxReplayBytes, listener, null);
    }

    public SubscribeReplayOutcome subscribeWithTailReplayOutcome(
            String sessionId,
            int maxReplayBytes,
            SessionOutputListener listener,
            java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeAndReplayOutcome(listener, maxReplayBytes, onCompleteUnderLock);
    }

    public SubscribeReplayOutcome subscribeIfAbsentWithTailReplayOutcome(
            String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        return subscribeIfAbsentWithTailReplayOutcome(sessionId, maxReplayBytes, listener, null);
    }

    public SubscribeReplayOutcome subscribeIfAbsentWithTailReplayOutcome(
            String sessionId,
            int maxReplayBytes,
            SessionOutputListener listener,
            java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeIfAbsentAndReplayOutcome(listener, maxReplayBytes, onCompleteUnderLock);
    }

    /**
     * Subscribes {@code listener} using a client-supplied byte sequence watermark (RETRO-CARBON-08):
     * <ul>
     *   <li>{@code watermark == currentTotal}: emits 0 data chunks and returns {@code endOffset = currentTotal}.</li>
     *   <li>{@code earliestRetained <= watermark < currentTotal} and {@code delta <= maxDeltaBytes}: streams exact
     *       {@code [watermark, currentTotal)} delta with {@code isReplay=false, partialReplay=false}.</li>
     *   <li>Otherwise: streams mode-healed tail slice up to {@code maxDeltaBytes} with true {@code partialFlag}.</li>
     * </ul>
     */
    public SubscribeReplayOutcome subscribeFromResumeWatermark(
            String sessionId,
            long watermark,
            int maxDeltaBytes,
            SessionOutputListener listener) {
        return subscribeFromResumeWatermark(sessionId, watermark, maxDeltaBytes, listener, null);
    }

    public SubscribeReplayOutcome subscribeFromResumeWatermark(
            String sessionId,
            long watermark,
            int maxDeltaBytes,
            SessionOutputListener listener,
            java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeFromWatermark(listener, watermark, maxDeltaBytes, onCompleteUnderLock);
    }

    public boolean replayScrollbackOnly(String sessionId, SessionOutputListener listener) {
        return replayScrollbackOnlyOutcome(sessionId, null, scrollbackBufferBytes, listener).subscribed();
    }

    public SubscribeReplayOutcome replayScrollbackOnlyOutcome(
            String sessionId,
            Long optionalWatermark,
            int maxReplayBytes,
            SessionOutputListener listener) {
        return replayScrollbackOnlyOutcome(sessionId, optionalWatermark, maxReplayBytes, listener, null);
    }

    public SubscribeReplayOutcome replayScrollbackOnlyOutcome(
            String sessionId,
            Long optionalWatermark,
            int maxReplayBytes,
            SessionOutputListener listener,
            java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        if (optionalWatermark != null && optionalWatermark >= 0L) {
            return session.subscribeFromWatermark(
                    listener, optionalWatermark, maxReplayBytes, onCompleteUnderLock);
        }
        return session.replayOnlyOutcome(listener, maxReplayBytes, onCompleteUnderLock);
    }

    public void unsubscribeAll(SessionOutputListener listener) {
        if (listener == null) {
            return;
        }
        for (ManagedSession session : sessionsById.values()) {
            session.unsubscribe(listener);
        }
    }

    public byte[] snapshotScrollback(String sessionId) {
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new byte[0];
        }
        return session.snapshotScrollback();
    }

    public List<String> listSessionIds() {
        return List.copyOf(sessionsById.keySet());
    }

    public long currentOutputWatermark(String sessionId) {
        if (sessionId == null) {
            return 0L;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            return session.currentOutputWatermark();
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        return exited == null ? 0L : exited.totalBytesWritten();
    }

    void captureQuietWatermarkAtomically(String sessionId, LongConsumer underOutputLock) {
        if (sessionId == null || underOutputLock == null) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.captureQuietWatermark(underOutputLock);
        }
    }

    public boolean subscribeQuietWithoutReplay(String sessionId, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return false;
        }
        session.subscribeWithoutReplay(listener);
        return true;
    }

    public void resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        resumeClientFromQuietWatermark(sessionId, watermark, maxTailBytes, null, consumer);
    }

    boolean isSessionAliveOrRetained(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return false;
        }
        if (sessionsById.containsKey(sessionId)) {
            return true;
        }
        return getRecentExitedScrollback(sessionId, System.currentTimeMillis()) != null;
    }

    Optional<ExitedScrollbackSnapshot> catchUpOfflineExitedSession(
            String sessionId,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        if (sessionId == null || consumer == null) {
            return Optional.empty();
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        if (exited == null) {
            return Optional.empty();
        }
        resumeFromExitedSnapshot(exited, watermark, maxTailBytes, consumer);
        return Optional.of(exited);
    }

    List<WsEnvelope> recentAlertsAfterSeq(long lastAlertSeq, long nowMillis) {
        synchronized (recentAlertsLock) {
            if (recentAlerts.isEmpty()) {
                return Collections.emptyList();
            }
            List<WsEnvelope> missed = new ArrayList<>();
            for (WsEnvelope alert : recentAlerts) {
                Long seq = alert.alertSeq();
                Long ts = alert.timestampMs();
                if (seq != null && seq > lastAlertSeq) {
                    if (ts == null || (nowMillis - ts) <= RECENT_ALERT_RETENTION_MS) {
                        missed.add(alert);
                    }
                }
            }
            return missed;
        }
    }

    private void recordAlertAndDispatch(WsEnvelope alert) {
        if (alert == null) {
            return;
        }
        synchronized (recentAlertsLock) {
            while (recentAlerts.size() >= MAX_RETAINED_RECENT_ALERTS) {
                recentAlerts.pollFirst();
            }
            recentAlerts.addLast(alert);
        }
        for (SessionAlertListener listener : sessionAlertListeners) {
            listener.onAlert(alert);
        }
    }

    private void dispatchSessionActivityState(WsEnvelope stateEnvelope) {
        if (stateEnvelope == null) {
            return;
        }
        for (SessionActivityStateListener listener : sessionActivityStateListeners) {
            listener.onActivityStateChanged(stateEnvelope);
        }
    }

    private void recordExitedSessionScrollback(
            String sessionId,
            int exitCode,
            String title,
            String cwd,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long nowMillis) {
        if (closed.get() || sessionId == null || maxRecentExitedSessions <= 0) {
            return;
        }
        synchronized (exitedSnapshotLock) {
            pruneExpiredExitedScrollbacksLocked(nowMillis);
            ExitedScrollbackSnapshot snap = new ExitedScrollbackSnapshot(
                    sessionId,
                    exitCode,
                    title == null ? "" : title,
                    cwd == null ? "" : cwd,
                    tailBytes != null ? tailBytes : new byte[0],
                    totalBytesWritten,
                    modeHealPrefix != null ? modeHealPrefix : new byte[0],
                    nowMillis);
            recentlyExitedScrollbacks.put(sessionId, snap);
            recentlyExitedOrder.remove(sessionId);
            recentlyExitedOrder.addLast(sessionId);
            while (recentlyExitedOrder.size() > maxRecentExitedSessions) {
                String oldest = recentlyExitedOrder.pollFirst();
                if (oldest != null) {
                    recentlyExitedScrollbacks.remove(oldest);
                }
            }
        }
    }

    ExitedScrollbackSnapshot getRecentExitedScrollback(String sessionId, long nowMillis) {
        ExitedScrollbackSnapshot snap = recentlyExitedScrollbacks.get(sessionId);
        if (snap == null) {
            return null;
        }
        if ((nowMillis - snap.exitedAtMillis()) > recentExitedTtlMs) {
            synchronized (exitedSnapshotLock) {
                pruneExpiredExitedScrollbacksLocked(nowMillis);
            }
            return null;
        }
        return snap;
    }

    private void pruneExpiredExitedScrollbacksLocked(long nowMillis) {
        java.util.Iterator<String> it = recentlyExitedOrder.iterator();
        while (it.hasNext()) {
            String sid = it.next();
            ExitedScrollbackSnapshot s = recentlyExitedScrollbacks.get(sid);
            if (s == null || (nowMillis - s.exitedAtMillis()) > recentExitedTtlMs) {
                it.remove();
                recentlyExitedScrollbacks.remove(sid);
            }
        }
    }

    private void resumeFromExitedSnapshot(
            ExitedScrollbackSnapshot snap,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        long currentTotal = snap.totalBytesWritten();
        byte[] retained = snap.tailBytes();
        int retainedSize = retained.length;
        long earliestRetained = currentTotal - retainedSize;
        int safeCap = maxTailBytes > 0 ? maxTailBytes : initialTailReplayBytes;

        if (watermark >= 0L && currentTotal == watermark) {
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        if (watermark >= 0L
                && watermark >= earliestRetained
                && watermark < currentTotal
                && (currentTotal - watermark) <= safeCap) {
            int deltaLen = (int) (currentTotal - watermark);
            int sliceStart = (int) (watermark - earliestRetained);
            for (int off = 0; off < deltaLen; off += REPLAY_CHUNK_BYTES) {
                int end = Math.min(deltaLen, off + REPLAY_CHUNK_BYTES);
                consumer.onCatchupWatermarked(
                        Arrays.copyOfRange(retained, sliceStart + off, sliceStart + end),
                        false,
                        false,
                        false,
                        watermark + off,
                        watermark + end);
            }
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        if (retainedSize == 0) {
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        boolean ringWrapped = currentTotal > retainedSize;
        boolean truncated = (watermark >= 0L)
                ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained || watermark > currentTotal)
                : (retainedSize > safeCap || ringWrapped);
        byte[] healPrefix = truncated ? snap.modeHealPrefix() : new byte[0];
        int tailBudget = truncated ? Math.max(1, safeCap - healPrefix.length) : safeCap;
        int rawStartIdx = (retainedSize > tailBudget) ? (retainedSize - tailBudget) : 0;
        if (truncated) {
            rawStartIdx = trimBrokenSliceStart(retained, rawStartIdx, ringWrapped && rawStartIdx == 0);
        }
        int payloadLen = Math.max(0, retainedSize - rawStartIdx);
        long logicalStartOffset = currentTotal - payloadLen;
        byte[] replayBuf = new byte[healPrefix.length + payloadLen];
        if (healPrefix.length > 0) {
            System.arraycopy(healPrefix, 0, replayBuf, 0, healPrefix.length);
        }
        if (payloadLen > 0) {
            System.arraycopy(retained, rawStartIdx, replayBuf, healPrefix.length, payloadLen);
        }
        for (int off = 0; off < replayBuf.length; off += REPLAY_CHUNK_BYTES) {
            int end = Math.min(replayBuf.length, off + REPLAY_CHUNK_BYTES);
            long chunkEnd = (end >= replayBuf.length)
                    ? currentTotal
                    : Math.min(currentTotal, logicalStartOffset + Math.max(0, end - healPrefix.length));
            long chunkStart = (off == 0)
                    ? logicalStartOffset
                    : Math.min(chunkEnd, logicalStartOffset + Math.max(0, off - healPrefix.length));
            consumer.onCatchupWatermarked(
                    Arrays.copyOfRange(replayBuf, off, end),
                    true,
                    truncated,
                    false,
                    chunkStart,
                    chunkEnd);
        }
        consumer.onCatchupWatermarked(new byte[0], false, truncated, true, currentTotal, currentTotal);
    }

    boolean resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            SessionOutputListener ensureSubscribedListener,
            QuietResumeConsumer consumer) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(consumer, "consumer must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.resumeFromQuietWatermark(watermark, maxTailBytes, ensureSubscribedListener, consumer);
            return true;
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        if (exited == null) {
            return false;
        }
        resumeFromExitedSnapshot(exited, watermark, maxTailBytes, consumer);
        return true;
    }

    public void evaluateAllSessionsDetectorsSafe() {
        if (closed.get()) {
            return;
        }
        long now = System.currentTimeMillis();
        boolean anyStateChanged = false;
        List<WsEnvelope> stateUpdates = null;
        List<WsEnvelope> alerts = null;

        for (ManagedSession session : sessionsById.values()) {
            if (!session.isAlive()) {
                continue;
            }
            try {
                WsEnvelope maybeAlert = session.evaluateStateDetectorTick(now);
                if (session.consumeSummaryDirtyFlag()) {
                    anyStateChanged = true;
                }
                if (session.consumeActivityStateDirtyFlag()) {
                    if (stateUpdates == null) {
                        stateUpdates = new ArrayList<>(2);
                    }
                    stateUpdates.add(session.toActivityStateEnvelope(now));
                }
                if (maybeAlert != null) {
                    if (alerts == null) {
                        alerts = new ArrayList<>(2);
                    }
                    alerts.add(maybeAlert);
                }
            } catch (Exception ignored) {
            }
        }

        if (anyStateChanged) {
            broadcastSessionListChanged();
        }
        if (stateUpdates != null) {
            for (WsEnvelope stateEnv : stateUpdates) {
                dispatchSessionActivityState(stateEnv);
            }
        }
        if (alerts != null) {
            for (WsEnvelope alert : alerts) {
                recordAlertAndDispatch(alert);
            }
        }
    }

    boolean updateSessionTitleForTesting(String sessionId, String newTitle) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.title = newTitle;
        broadcastSessionListChanged();
        return true;
    }

    boolean forceActivityStateTransitionForTesting(String sessionId, String newActivityState, String activeCmd) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.testingActivityStatePinned = true;
        s.activityState = newActivityState;
        if (!SessionSummary.STATE_NEEDS_INPUT.equals(newActivityState)) {
            s.questionPrompt = null;
        }
        if (activeCmd != null) {
            s.activeCommand = activeCmd;
        }
        broadcastSessionListChanged();
        dispatchSessionActivityState(s.toActivityStateEnvelope(System.currentTimeMillis()));
        return true;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            scheduler.shutdownNow();
            DesktopConsoleMirrorServer mirror;
            synchronized (mirrorServerLock) {
                mirror = this.desktopMirrorServer;
                this.desktopMirrorServer = null;
            }
            if (mirror != null) {
                mirror.close();
            }
            List<String> ids = new ArrayList<>(sessionsById.keySet());
            for (String id : ids) {
                ManagedSession s = sessionsById.remove(id);
                if (s != null) {
                    s.terminate(true);
                }
            }
            attachedTmuxSessionIds.clear();
            synchronized (exitedSnapshotLock) {
                recentlyExitedScrollbacks.clear();
                recentlyExitedOrder.clear();
            }
            synchronized (recentAlertsLock) {
                recentAlerts.clear();
            }
        } finally {
            reapTestResourcesQuietly();
            if (shutdownCleanupHook != null) {
                try {
                    Runtime.getRuntime().removeShutdownHook(shutdownCleanupHook);
                } catch (IllegalStateException | SecurityException ignored) {
                }
            }
        }
    }

    private void reapTestResourcesQuietly() {
        if (!testCleanupDone.compareAndSet(false, true)) {
            return;
        }
        if (!windowsFallbackMode && isTestTmuxSocket(tmuxSocketName)) {
            try {
                BoundedProcessRunner.run(
                        List.of(resolveTmuxBinaryPath(), "-L", tmuxSocketName, "kill-server"),
                        2_000L,
                        4_096);
            } catch (RuntimeException ignored) {
            }
        }
        if (ownedEphemeralHomeDir != null) {
            deleteOwnedEphemeralHomeQuietly(ownedEphemeralHomeDir);
        }
    }

    private static void deleteOwnedEphemeralHomeQuietly(Path dir) {
        if (dir == null || dir.getFileName() == null) {
            return;
        }
        if (!dir.getFileName().toString().startsWith(EPHEMERAL_HOME_PREFIX)) {
            return;
        }
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(dir)) {
            return;
        }
        try {
            Files.walkFileTree(
                    dir,
                    EnumSet.noneOf(FileVisitOption.class),
                    8,
                    new SimpleFileVisitor<Path>() {
                        @Override
                        public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes attrs) {
                            if (!Files.isSymbolicLink(d)) {
                                if (ServerRetrospectiveStore.supportsPosix(d)) {
                                    try {
                                        Files.setPosixFilePermissions(d, PERMS_0700);
                                    } catch (IOException | UnsupportedOperationException ignored) {
                                    }
                                }
                                d.toFile().setWritable(true, true);
                            }
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                            try {
                                if (!Files.isSymbolicLink(file)) {
                                    file.toFile().setWritable(true, true);
                                }
                                Files.deleteIfExists(file);
                            } catch (IOException ignored) {
                            }
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult visitFileFailed(Path file, IOException exc) {
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult postVisitDirectory(Path d, IOException exc) {
                            try {
                                Files.deleteIfExists(d);
                            } catch (IOException ignored) {
                            }
                            return FileVisitResult.CONTINUE;
                        }
                    });
        } catch (IOException | RuntimeException ignored) {
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("PtySessionManager is closed");
        }
    }

    private ManagedSession requireActiveSession(String id) {
        Objects.requireNonNull(id, "sessionId must not be null");
        ManagedSession session = sessionsById.get(id);
        if (session == null || !session.isAlive()) {
            throw new NoSuchElementException("Unknown or terminated PTY session: " + id);
        }
        return session;
    }

    private ManagedSession spawnManagedSession(
            String baseTitle,
            String initialDisplayTitle,
            String resolvedCwd,
            int cols,
            int rows,
            String backend,
            String tmuxSessionName,
            String sessionKind,
            List<String> targetCommandArgv) throws IOException {
        return spawnManagedSession(
                baseTitle,
                initialDisplayTitle,
                resolvedCwd,
                cols,
                rows,
                backend,
                tmuxSessionName,
                sessionKind,
                false,
                targetCommandArgv);
    }

    private ManagedSession spawnManagedSession(
            String baseTitle,
            String initialDisplayTitle,
            String resolvedCwd,
            int cols,
            int rows,
            String backend,
            String tmuxSessionName,
            String sessionKind,
            boolean preArmedRemainOnExit,
            List<String> targetCommandArgv) throws IOException {
        String sessionId = UUID.randomUUID().toString();
        List<String> launchArgv;
        boolean usesFramedBridge;

        String targetShellForEnv = (targetCommandArgv != null && !targetCommandArgv.isEmpty())
                ? targetCommandArgv.get(0)
                : "";
        if (!windowsFallbackMode && tmuxSessionName != null) {
            Path tmuxBridge = materializedTmuxBridgePath();
            launchArgv = new ArrayList<>(10);
            launchArgv.add(resolvePython3BinaryPath());
            launchArgv.add("-u");
            launchArgv.add(tmuxBridge.toString());
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.add(tmuxSocketName == null ? "" : tmuxSocketName);
            launchArgv.add(tmuxSessionName);
            launchArgv.add(sessionKind == null ? "external" : sessionKind);
            launchArgv.add(preArmedRemainOnExit ? "1" : "0");
            usesFramedBridge = true;
        } else if (!windowsFallbackMode) {
            Path posixBridge = materializedPosixBridgePath();
            List<String> preparedPtyCommand = hostSudoSupport.preparePosixShellCommand(
                    targetCommandArgv,
                    resolvePython3BinaryPath(),
                    false);
            launchArgv = new ArrayList<>(6 + preparedPtyCommand.size());
            launchArgv.add(resolvePython3BinaryPath());
            launchArgv.add("-u");
            launchArgv.add(posixBridge.toString());
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.addAll(preparedPtyCommand);
            usesFramedBridge = true;
        } else {
            String psExe = PtyHostSupport.resolveWindowsPowerShellExecutable();
            Path conptyBridge = null;
            if (psExe != null) {
                try {
                    conptyBridge = materializedWindowsConptyBridgePath();
                } catch (IOException ignored) {
                    conptyBridge = null;
                }
            }
            if (psExe != null && conptyBridge != null) {
                launchArgv = new ArrayList<>(10 + targetCommandArgv.size());
                launchArgv.add(psExe);
                launchArgv.add("-NoLogo");
                launchArgv.add("-NoProfile");
                launchArgv.add("-ExecutionPolicy");
                launchArgv.add("Bypass");
                launchArgv.add("-File");
                launchArgv.add(conptyBridge.toString());
                launchArgv.add(Integer.toString(cols));
                launchArgv.add(Integer.toString(rows));
                launchArgv.add(resolvedCwd);
                launchArgv.addAll(targetCommandArgv);
                usesFramedBridge = true;
            } else {
                launchArgv = new ArrayList<>(targetCommandArgv);
                usesFramedBridge = false;
            }
        }

        Process process;
        try {
            process = startConfiguredProcess(
                    launchArgv,
                    resolvedCwd,
                    sessionId,
                    tmuxSessionName == null ? targetShellForEnv : "",
                    windowsFallbackMode && !usesFramedBridge,
                    windowsFallbackMode && usesFramedBridge,
                    cols);
        } catch (IOException primaryErr) {
            if (windowsFallbackMode && usesFramedBridge) {
                retroStore.recordWarn(
                        "WINDOWS_CONPTY",
                        "CONPTY_FALLBACK_RAW_PIPE",
                        "PowerShell ConPTY spawn failed; falling back to raw process pipes");
                launchArgv = new ArrayList<>(targetCommandArgv);
                usesFramedBridge = false;
                process = startConfiguredProcess(launchArgv, resolvedCwd, sessionId, "", true, false, cols);
            } else {
                throw primaryErr;
            }
        }
        ManagedSession managed = new ManagedSession(
                sessionId,
                baseTitle,
                initialDisplayTitle,
                resolvedCwd,
                cols,
                rows,
                backend,
                tmuxSessionName,
                process,
                usesFramedBridge);
        sessionsById.put(sessionId, managed);
        managed.startOutputPump();
        return managed;
    }

    private Process startConfiguredProcess(
            List<String> launchArgv,
            String resolvedCwd,
            String sessionId,
            String targetShellForEnv,
            boolean mergeStderr,
            boolean discardBridgeStderr,
            int cols) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(launchArgv);
        pb.directory(Path.of(resolvedCwd).toFile());
        Map<String, String> env = pb.environment();
        CaliberInstallerPtyEnvPolicy.applyTruecolor(env);
        env.put("CHAOSTERM_MANAGED_PTY", "1");
        env.put("CHAOS_TERM_SESSION_ID", sessionId);
        env.put("CHAOS_TERM_VIEWPORT_CLASS", cols < 100 ? "narrow" : "wide");
        env.put(HookSignalReader.ENV_SIGNALS_DIR, hookSignalReader.signalsDirectory().toString());
        if (windowsFallbackMode) {
            PtyHostSupport.refreshWindowsRegistryPathInto(env);
        } else {
            String homeDir = resolveUserHomeDirectory();
            if ((env.get("HOME") == null || env.get("HOME").isBlank()) && !homeDir.isBlank()) {
                env.put("HOME", homeDir);
            }
            env.put("PATH", ensureStandardPosixPath(env.get("PATH")));
            env.put("CHAOSTERM_TMUX_BIN", resolveTmuxBinaryPath());
            hostSudoSupport.applyPosixLaunchEnvironment(env, targetShellForEnv);
        }
        if (mergeStderr) {
            pb.redirectErrorStream(true);
        } else if (discardBridgeStderr) {
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        }
        return pb.start();
    }

    private static String classifyTmuxSessionKind(String sessionName) {
        if (sessionName.startsWith("chaos-desk-")) {
            return "desk";
        }
        if (sessionName.startsWith("headed-")) {
            return "headed";
        }
        if (sessionName.startsWith("headless-")) {
            return "headless";
        }
        return "external";
    }

    private static String folderBasename(String cwdPath) {
        if (cwdPath == null || cwdPath.isBlank()) {
            return "~";
        }
        String norm = cwdPath.trim();
        if ("/".equals(norm)) {
            return "/";
        }
        try {
            Path p = Path.of(norm);
            Path fn = p.getFileName();
            if (fn != null && !fn.toString().isBlank()) {
                return fn.toString();
            }
        } catch (Exception ignored) {
        }
        int slash = norm.lastIndexOf('/');
        return (slash >= 0 && slash + 1 < norm.length()) ? norm.substring(slash + 1) : norm;
    }

    private static String parseDeskTimestampLabel(String sessionName, long createdEpochSec) {
        if (sessionName.startsWith("chaos-desk-")) {
            String rest = sessionName.substring("chaos-desk-".length());
            if (rest.length() >= 6
                    && Character.isDigit(rest.charAt(0))
                    && Character.isDigit(rest.charAt(1))
                    && Character.isDigit(rest.charAt(2))
                    && Character.isDigit(rest.charAt(3))) {
                return rest.substring(0, 2) + ":" + rest.substring(2, 4);
            }
        }
        if (createdEpochSec > 0L) {
            try {
                return DateTimeFormatter.ofPattern("HH:mm")
                        .withZone(ZoneId.systemDefault())
                        .format(Instant.ofEpochSecond(createdEpochSec));
            } catch (Exception ignored) {
            }
        }
        return "";
    }

    private String formatTmuxDisplayTitle(
            String sessionName,
            String baseTitle,
            String paneCommand,
            String resolvedCwd,
            long createdEpochSec) {
        String cmd = (paneCommand == null || paneCommand.isBlank()) ? "bash" : paneCommand.trim();
        String folder = folderBasename(resolvedCwd);
        if (sessionName.startsWith("chaos-desk-")) {
            int ord = tmuxOrdinals.computeIfAbsent(sessionName, k -> deskOrdinalCounter.incrementAndGet());
            String hm = parseDeskTimestampLabel(sessionName, createdEpochSec);
            String suffix = hm.isEmpty() ? "" : (" (" + hm + ")");
            return "desk #" + ord + " · " + cmd + " — " + folder + suffix;
        }
        if (sessionName.startsWith("headed-") || sessionName.startsWith("headless-")) {
            String cleanBase = (baseTitle == null || baseTitle.isBlank()) ? sessionName : baseTitle.trim();
            return cleanBase + " · " + cmd + " — " + folder;
        }
        return sessionName + " · " + cmd + " — " + folder;
    }

    private boolean preArmDiscoveredRootPaneRemainOnExitQuietly(String sessionName) {
        Optional<String> panesOut = BoundedProcessRunner.runForSuccessStdout(
                buildTmuxCommand("list-panes", "-t", sessionName, "-F", "#{pane_id}"), 1_500L, 4_096);
        if (panesOut.isEmpty()) {
            return false;
        }
        String rootPane = null;
        int bestNum = Integer.MAX_VALUE;
        for (String ln : panesOut.get().split("\\R")) {
            String p = ln.trim();
            if (p.startsWith("%") && p.length() > 1) {
                try {
                    int n = Integer.parseInt(p.substring(1));
                    if (n < bestNum) {
                        bestNum = n;
                        rootPane = p;
                    }
                } catch (NumberFormatException ignored) {
                    if (rootPane == null) {
                        rootPane = p;
                    }
                }
            }
        }
        if (rootPane == null) {
            return false;
        }
        String prev = BoundedProcessRunner.runForSuccessStdout(
                        buildTmuxCommand("show-options", "-p", "-v", "-t", rootPane, "remain-on-exit"),
                        1_500L,
                        1_024)
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .orElse("");
        if ("on".equals(prev) || "1".equals(prev) || "true".equals(prev) || "failed".equals(prev)) {
            return false;
        }
        Optional<BoundedProcessRunner.ProcessResult> armRes = BoundedProcessRunner.run(
                buildTmuxCommand("set-option", "-p", "-t", rootPane, "remain-on-exit", "on"),
                2_000L,
                4_096);
        if (armRes.isPresent() && armRes.get().isSuccess()) {
            BoundedProcessRunner.run(
                    buildTmuxCommand("set-option", "-p", "-t", rootPane, "remain-on-exit-format", ""),
                    800L,
                    4_096);
            return true;
        }
        return false;
    }

    public static String formatStartupDiscoverySummary(List<SessionSummary> sessions) {
        if (sessions == null || sessions.isEmpty()) {
            return "Discovered tmux sessions: count=0 []";
        }
        StringBuilder sb = new StringBuilder(128);
        sb.append("Discovered tmux sessions: count=").append(sessions.size()).append(" [");
        for (int i = 0; i < sessions.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            SessionSummary s = sessions.get(i);
            sb.append(s.sessionId()).append(" (").append(s.title()).append(')');
        }
        sb.append(']');
        return sb.toString();
    }

    private void discoverAndAttachTmuxSessionsSafe() {
        if (closed.get() || !enableTmuxDiscovery || !isTmuxAvailable()) {
            return;
        }
        synchronized (discoveryLock) {
            if (closed.get()) {
                return;
            }
            List<String> listCmd = buildTmuxCommand(
                    "list-sessions",
                    "-F",
                    "#{session_name}\t#{pane_current_path}\t#{pane_current_command}\t#{window_width}\t#{window_height}\t#{session_attached}\t#{session_created}\t#{session_path}\t#{pane_pid}");
            Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(listCmd, 1_500L, 131_072);
            if (res.isEmpty() || res.get().timedOut()) {
                return;
            }
            if (!res.get().isSuccess()) {
                boolean wasFirstDiscovery = !initialDiscoveryCompleted;
                detachedTmuxNames.clear();
                initialDiscoveryCompleted = true;
                lastDiscoveryFinishNanos = System.nanoTime();
                if (wasFirstDiscovery) {
                    List<SessionSummary> trackedNow = snapshotSummariesInternal();
                    retroStore.recordInfo(
                            "TMUX",
                            "STARTUP_DISCOVERY",
                            formatStartupDiscoverySummary(trackedNow)
                                    + " (listExitCode="
                                    + res.get().exitCode()
                                    + ", discovered=0, reattached=0, skippedInvalid=0, failed=0, activeTracked="
                                    + trackedNow.size()
                                    + ")");
                }
                return;
            }
            String output = res.get().stdout();
            Map<String, List<Long>> allPanePidsBySession = queryAllTmuxSessionPanePidsQuietly();

            List<String> liveTmuxNames = new ArrayList<>();
            List<String> newlyAttachedIds = new ArrayList<>();
            boolean anyMetadataUpdated = false;
            int skippedInvalid = 0;
            int attachFailed = 0;

            for (String line : output.split("\\R")) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split("\t", -1);
                String sessionName = parts[0].trim();
                if (sessionName.isEmpty() || !isSafeTmuxSessionName(sessionName)) {
                    skippedInvalid++;
                    continue;
                }
                liveTmuxNames.add(sessionName);
                if (detachedTmuxNames.contains(sessionName) || spawningTmuxNames.contains(sessionName)) {
                    continue;
                }
                String panePath = (parts.length >= 2) ? parts[1].trim() : "";
                String fallbackSessPath = (parts.length >= 8) ? parts[7].trim() : "";
                String rawPath = !panePath.isEmpty() ? panePath : fallbackSessPath;
                String paneCmd = (parts.length >= 3) ? parts[2].trim() : "bash";
                int liveCols = (parts.length >= 4) ? parsePositiveIntOrDefault(parts[3].trim(), 100) : 100;
                int liveRows = (parts.length >= 5) ? parsePositiveIntOrDefault(parts[4].trim(), 32) : 32;
                long createdSec = (parts.length >= 7) ? parsePositiveLongOrDefault(parts[6].trim(), 0L) : 0L;
                long panePid = (parts.length >= 9) ? parsePositiveLongOrDefault(parts[8].trim(), 0L) : 0L;

                int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, PtyHostSupport.clampDimension(liveCols, 100, 1000));
                int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, PtyHostSupport.clampDimension(liveRows, 32, 500));
                String resolvedCwd = resolveWorkingDirectory(rawPath);

                String existingId = attachedTmuxSessionIds.get(sessionName);
                if (existingId != null) {
                    ManagedSession existing = sessionsById.get(existingId);
                    if (existing != null && existing.isAlive()) {
                        if (panePid > 0L) {
                            existing.updateRootShellPid(panePid);
                        }
                        existing.updateExtraPanePids(allPanePidsBySession.get(sessionName), panePid);
                        String nextTitle = formatTmuxDisplayTitle(
                                sessionName, existing.baseTitle, paneCmd, resolvedCwd, createdSec);
                        if (existing.updateLiveTmuxMetadata(nextTitle, resolvedCwd, safeCols, safeRows)) {
                            anyMetadataUpdated = true;
                        }
                        continue;
                    }
                    attachedTmuxSessionIds.remove(sessionName, existingId);
                }

                RapidBridgeExitState rapidState = rapidTmuxBridgeExits.get(sessionName);
                if (rapidState != null
                        && rapidState.consecutiveRapidExits() >= RAPID_TMUX_BRIDGE_EXIT_QUARANTINE_THRESHOLD
                        && System.currentTimeMillis() < rapidState.quarantineUntilEpochMs()) {
                    continue;
                }
                if (sessionsById.size() >= maxSessions
                        || spawningTmuxNames.contains(sessionName)
                        || attachedTmuxSessionIds.containsKey(sessionName)) {
                    continue;
                }

                String kind = classifyTmuxSessionKind(sessionName);
                configureTmuxSessionErgonomicsQuietly(sessionName, "headless".equals(kind));
                boolean preArmedDiscoveredRoe = preArmDiscoveredRootPaneRemainOnExitQuietly(sessionName);
                String displayTitle = formatTmuxDisplayTitle(
                        sessionName, sessionName, paneCmd, resolvedCwd, createdSec);
                String badge = "desk".equals(kind)
                        ? "desk"
                        : ("headed".equals(kind) ? "headed" : ("headless".equals(kind) ? "headless" : "tmux"));
                List<String> attachCmd = buildTmuxCommand("attach-session", "-f", "ignore-size", "-t", sessionName);
                try {
                    ManagedSession attached = spawnManagedSession(
                            sessionName,
                            displayTitle,
                            resolvedCwd,
                            safeCols,
                            safeRows,
                            badge,
                            sessionName,
                            kind,
                            preArmedDiscoveredRoe,
                            attachCmd);
                    if (panePid > 0L) {
                        attached.updateRootShellPid(panePid);
                    }
                    attached.updateExtraPanePids(allPanePidsBySession.get(sessionName), panePid);
                    attachedTmuxSessionIds.put(sessionName, attached.sessionId);
                    newlyAttachedIds.add(attached.sessionId);
                } catch (IOException ignored) {
                    attachFailed++;
                }
            }

            boolean wasFirstDiscovery = !initialDiscoveryCompleted;
            detachedTmuxNames.retainAll(liveTmuxNames);
            tmuxOrdinals.keySet().retainAll(liveTmuxNames);
            rapidTmuxBridgeExits.keySet().retainAll(liveTmuxNames);
            reconciledDiscoveredTmuxNames.retainAll(liveTmuxNames);
            reconcileDiscoveredTmuxErgonomicsAndModesQuietly();
            initialDiscoveryCompleted = true;
            lastDiscoveryFinishNanos = System.nanoTime();
            if (wasFirstDiscovery) {
                List<SessionSummary> trackedNow = snapshotSummariesInternal();
                retroStore.recordInfo(
                        "TMUX",
                        "STARTUP_DISCOVERY",
                        formatStartupDiscoverySummary(trackedNow)
                                + " (discovered="
                                + liveTmuxNames.size()
                                + ", reattached="
                                + newlyAttachedIds.size()
                                + ", skippedInvalid="
                                + skippedInvalid
                                + ", failed="
                                + attachFailed
                                + ", activeTracked="
                                + trackedNow.size()
                                + ")");
            }

            if (!newlyAttachedIds.isEmpty() || anyMetadataUpdated) {
                try {
                    broadcastSessionListChanged();
                    for (String newId : newlyAttachedIds) {
                        for (Consumer<String> listener : newSessionListeners) {
                            listener.accept(newId);
                        }
                    }
                } finally {
                    for (String newId : newlyAttachedIds) {
                        ManagedSession s = sessionsById.get(newId);
                        if (s != null) {
                            s.markAttachRegistrationComplete();
                        }
                    }
                }
            }
        }
    }

    private Map<String, List<Long>> queryAllTmuxSessionPanePidsQuietly() {
        if (windowsFallbackMode || !isTmuxAvailable()) {
            return Collections.emptyMap();
        }
        Optional<String> raw = BoundedProcessRunner.runForSuccessStdout(
                buildTmuxCommand("list-panes", "-a", "-F", "#{session_name}\t#{pane_pid}\t#{pane_dead}"),
                800L,
                65_536);
        if (raw.isEmpty() || raw.get().isBlank()) {
            return Collections.emptyMap();
        }
        Map<String, List<Long>> bySession = new java.util.HashMap<>();
        for (String ln : raw.get().split("\\R")) {
            if (ln.isBlank()) {
                continue;
            }
            String[] cols = ln.split("\t", -1);
            if (cols.length < 2) {
                continue;
            }
            String sName = cols[0].trim();
            long pid = parsePositiveLongOrDefault(cols[1].trim(), 0L);
            boolean dead = cols.length >= 3 && "1".equals(cols[2].trim());
            if (!sName.isEmpty() && pid > 0L && !dead) {
                bySession.computeIfAbsent(sName, k -> new ArrayList<>(2)).add(pid);
            }
        }
        return bySession;
    }

    private long queryTmuxPanePidQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return 0L;
        }
        return BoundedProcessRunner
                .runForSuccessStdout(buildTmuxCommand("display-message", "-p", "-t", tmuxName, "#{pane_pid}"), 800L, 4_096)
                .map(s -> parsePositiveLongOrDefault(s.trim(), 0L))
                .orElse(0L);
    }

    private static long parsePositiveLongOrDefault(String s, long fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            long val = Long.parseLong(s);
            return val > 0L ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parsePositiveIntOrDefault(String s, int fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            int val = Integer.parseInt(s);
            return val > 0 ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private void runShortTmuxCleanupCommandQuietly(String... args) {
        BoundedProcessRunner.run(buildTmuxCommand(args), 500L, 8_192);
    }

    private void detachTmuxPipePaneQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        Optional<BoundedProcessRunner.ProcessResult> hasRes =
                BoundedProcessRunner.run(buildTmuxCommand("has-session", "-t", tmuxName), 500L, 4_096);
        if (hasRes.isEmpty() || !hasRes.get().isSuccess()) {
            return;
        }

        runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", tmuxName);
        runShortTmuxCleanupCommandQuietly("set-hook", "-u", "-t", tmuxName, "pane-died");
        runShortTmuxCleanupCommandQuietly("set-option", "-u", "-t", tmuxName, "remain-on-exit");
        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", tmuxName, "remain-on-exit");
        runShortTmuxCleanupCommandQuietly("set-option", "-u", "-t", tmuxName, "remain-on-exit-format");
        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", tmuxName, "remain-on-exit-format");

        Optional<String> panesOut = BoundedProcessRunner.runForSuccessStdout(
                buildTmuxCommand("list-panes", "-s", "-t", tmuxName, "-F", "#{pane_id}"), 500L, 16_384);
        if (panesOut.isPresent()) {
            for (String ln : panesOut.get().split("\\R")) {
                String pid = ln.trim();
                if (pid.startsWith("%")) {
                    runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", pid);
                    runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", pid, "remain-on-exit");
                    runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", pid, "remain-on-exit-format");
                }
            }
        }
    }

    private boolean hasLiveTmuxServerSessionQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return false;
        }
        return BoundedProcessRunner
                .run(buildTmuxCommand("has-session", "-t", tmuxName), 600L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
    }

    private void killTmuxServerSession(String tmuxName) {
        if (windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        BoundedProcessRunner.run(buildTmuxCommand("kill-session", "-t", tmuxName), 1_500L, 8_192);
    }

    static String resolveTmuxBinaryPath() {
        String cached = cachedTmuxBinaryPath;
        if (cached != null) {
            return cached;
        }
        for (String fixedDir : new String[]{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"}) {
            Path candidate = Path.of(fixedDir, "tmux");
            if (Files.isExecutable(candidate)) {
                String resolved = candidate.toString();
                cachedTmuxBinaryPath = resolved;
                return resolved;
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            for (String entry : pathEnv.split(PtyHostSupport.reQuotePathSep())) {
                if (entry == null || entry.isBlank()) {
                    continue;
                }
                try {
                    Path candidate = Path.of(entry.trim(), "tmux");
                    if (Files.isExecutable(candidate)) {
                        String resolved = candidate.toAbsolutePath().normalize().toString();
                        cachedTmuxBinaryPath = resolved;
                        return resolved;
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        return "tmux";
    }

    static String resolvePython3BinaryPath() {
        String cached = cachedPython3BinaryPath;
        if (cached != null) {
            return cached;
        }
        boolean isWindows = HostSudoSupport.OS_WINDOWS.equals(
                HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "")));
        if (!isWindows) {
            String trusted = HostSudoSupport.resolveTrustedPython3BinaryPath();
            if (trusted != null && !trusted.isEmpty()) {
                cachedPython3BinaryPath = trusted;
                return trusted;
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            for (String entry : pathEnv.split(PtyHostSupport.reQuotePathSep())) {
                if (entry == null || entry.isBlank()) {
                    continue;
                }
                try {
                    Path candidate = Path.of(entry.trim(), "python3").toAbsolutePath().normalize();
                    if (!isWindows) {
                        Path trustedCand = HostSudoSupport.validateTrustedPosixExecutable(candidate);
                        if (trustedCand != null) {
                            String resolved = trustedCand.toString();
                            cachedPython3BinaryPath = resolved;
                            return resolved;
                        }
                    } else if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                        String resolved = candidate.toString();
                        cachedPython3BinaryPath = resolved;
                        return resolved;
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        return "python3";
    }

    private Map<String, String> buildManagedPosixLaunchEnv(String targetShell) {
        return buildManagedPosixLaunchEnv(targetShell, 120);
    }

    private Map<String, String> buildManagedPosixLaunchEnv(String targetShell, int cols) {
        Map<String, String> env = new LinkedHashMap<>();
        CaliberInstallerPtyEnvPolicy.applyTruecolor(env);
        env.put("CHAOSTERM_MANAGED_PTY", "1");
        env.put("CHAOS_TERM_VIEWPORT_CLASS", cols < 100 ? "narrow" : "wide");
        String homeDir = resolveUserHomeDirectory();
        if (!homeDir.isBlank()) {
            env.put("HOME", homeDir);
        }
        env.put("PATH", ensureStandardPosixPath(System.getenv("PATH")));
        env.put("CHAOSTERM_TMUX_BIN", resolveTmuxBinaryPath());
        hostSudoSupport.applyPosixLaunchEnvironment(env, targetShell);
        return Collections.unmodifiableMap(env);
    }

    static String ensureStandardPosixPath(String currentPath) {
        return PtyHostSupport.ensureStandardPosixPath(currentPath);
    }

    private List<String> buildTmuxCommand(String... args) {
        List<String> cmd = new ArrayList<>(args.length + 3);
        cmd.add(resolveTmuxBinaryPath());
        if (tmuxSocketName != null) {
            cmd.add("-L");
            cmd.add(tmuxSocketName);
        }
        cmd.addAll(Arrays.asList(args));
        return cmd;
    }

    public boolean isTmuxAvailable() {
        Boolean cached = tmuxBinaryAvailable;
        if (cached != null) {
            return cached;
        }
        boolean ok = BoundedProcessRunner
                .run(List.of(resolveTmuxBinaryPath(), "-V"), 1_500L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
        tmuxBinaryAvailable = ok;
        return ok;
    }

    static boolean isSafeTmuxSessionName(String name) {
        if (name == null || name.isBlank() || name.length() > 128 || name.charAt(0) == '-') {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return false;
            }
            if (c == '"' || c == '\'' || c == '`' || c == '$' || c == ';'
                    || c == '|' || c == '&' || c == '\\' || c == '<' || c == '>') {
                return false;
            }
        }
        return true;
    }

    private List<SessionSummary> snapshotSummariesInternal() {
        List<SessionSummary> list = new ArrayList<>(sessionsById.size());
        for (ManagedSession s : sessionsById.values()) {
            list.add(s.toSummary());
        }
        list.sort(Comparator.comparingLong(SessionSummary::createdEpochMillis)
                .thenComparing(SessionSummary::sessionId));
        return List.copyOf(list);
    }

    private void notifyNewSessionAndListChanged(String sessionId) {
        try {
            broadcastSessionListChanged();
            for (Consumer<String> listener : newSessionListeners) {
                listener.accept(sessionId);
            }
        } finally {
            ManagedSession s = sessionsById.get(sessionId);
            if (s != null) {
                s.markAttachRegistrationComplete();
            }
        }
    }

    private void broadcastSessionListChanged() {
        if (closed.get() || sessionListListeners.isEmpty()) {
            return;
        }
        List<SessionSummary> snapshot = snapshotSummariesInternal();
        for (Consumer<List<SessionSummary>> listener : sessionListListeners) {
            listener.accept(snapshot);
        }
    }

    static List<String> resolveShellCommand(String requestedShell, boolean windowsMode) {
        return PtyHostSupport.resolveShellCommand(requestedShell, windowsMode);
    }

    static boolean isWindowsWslBashStubPath(String candidatePath) {
        return PtyHostSupport.isWindowsWslBashStubPath(candidatePath);
    }

    static String resolveWindowsGitBashExecutable(String pathEnv, Map<String, String> env) {
        return PtyHostSupport.resolveWindowsGitBashExecutable(pathEnv, env);
    }

    static byte[] normalizeWindowsPipeInput(byte[] data) {
        return PtyHostSupport.normalizeWindowsPipeInput(data);
    }

    static String mergeWindowsPathEntries(
            String machinePath, String userPath, String currentPath, Map<String, String> envVars) {
        return PtyHostSupport.mergeWindowsPathEntries(machinePath, userPath, currentPath, envVars);
    }

    static String resolveUserHomeDirectory() {
        return PtyHostSupport.resolveUserHomeDirectory();
    }

    static String resolveWorkingDirectory(String requestedCwd) {
        return PtyHostSupport.resolveWorkingDirectory(requestedCwd);
    }

    /**
     * Advances {@code startIdx} past leading orphaned UTF-8 continuation bytes and, when a slice
     * split an escape sequence at the ring-wrap boundary, trims orphaned OSC/CSI tail fragments.
     */
    static int trimBrokenSliceStart(byte[] slice, int initialIdx, boolean checkOrphanedWrapEscape) {
        int idx = Math.max(0, initialIdx);
        while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
            idx++;
        }
        if (!checkOrphanedWrapEscape || idx >= slice.length) {
            return idx;
        }
        // Check for orphaned OSC tail (BEL 0x07 or ST ESC \ within 256 bytes before any ESC ])
        int oscScanLimit = Math.min(slice.length, idx + 256);
        for (int i = idx; i < oscScanLimit; i++) {
            byte b = slice[i];
            if (b == 0x1B && (i + 1) < slice.length && slice[i + 1] == ']') {
                break;
            }
            if (b == 0x07) {
                idx = i + 1;
                while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                    idx++;
                }
                return idx;
            }
            if (b == 0x1B && (i + 1) < slice.length && slice[i + 1] == '\\') {
                idx = i + 2;
                while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                    idx++;
                }
                return idx;
            }
        }
        // Check for orphaned CSI tail right at idx (e.g. "?1049h" or "38;2;47;125;255m" or "[38;2;0;0;0m")
        int csiEnd = detectOrphanedLeadingCsiTailEnd(slice, idx);
        if (csiEnd > idx) {
            idx = csiEnd;
            while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                idx++;
            }
        }
        return idx;
    }

    private static int detectOrphanedLeadingCsiTailEnd(byte[] slice, int idx) {
        if (idx >= slice.length) {
            return idx;
        }
        int p = idx;
        boolean sawBracket = false;
        boolean sawQuestionOrGt = false;
        boolean sawSemicolon = false;
        int digitCount = 0;
        if (slice[p] == '[') {
            sawBracket = true;
            p++;
        }
        if (p < slice.length && (slice[p] == '?' || slice[p] == '>')) {
            sawQuestionOrGt = true;
            p++;
        }
        int maxScan = Math.min(slice.length, idx + 28);
        while (p < maxScan) {
            byte b = slice[p];
            if (b >= '0' && b <= '9') {
                digitCount++;
                p++;
            } else if (b == ';') {
                sawSemicolon = true;
                p++;
            } else {
                break;
            }
        }
        if (p < maxScan && digitCount > 0 && (sawBracket || sawQuestionOrGt || sawSemicolon)) {
            byte finalByte = slice[p];
            if (finalByte == 'm' || finalByte == 'h' || finalByte == 'l'
                    || finalByte == 'H' || finalByte == 'f' || finalByte == 'J'
                    || finalByte == 'K' || finalByte == 'u' || finalByte == 'r') {
                return p + 1;
            }
        }
        return idx;
    }

    /**
     * When {@code rawStart > earliestRetained}, looks backwards up to 4 KiB in {@code ring}
     * to check whether {@code rawStart} fell inside an unclosed {@code ESC}, {@code CSI}, or {@code OSC}
     * sequence, returning the adjusted {@code rawStart} right after that interrupted sequence.
     */
    static long advanceRawStartPastSplitEscape(
            ByteRingBuffer ring, long earliestRetained, long rawStart, long currentTotal) {
        if (rawStart <= earliestRetained || rawStart >= currentTotal) {
            return rawStart;
        }
        int lookbackLen = (int) Math.min(4096L, rawStart - earliestRetained);
        byte[] prefix = ring.sliceFromTotalOffset(rawStart - lookbackLen, lookbackLen);
        int lastEsc = -1;
        for (int i = prefix.length - 1; i >= 0; i--) {
            if (prefix[i] == 0x1B) {
                lastEsc = i;
                break;
            }
        }
        if (lastEsc < 0) {
            return rawStart;
        }
        int distFromCut = prefix.length - lastEsc;
        if (distFromCut == 1) {
            // Cut fell immediately after 0x1B (ESC); back up 1 byte if budget allows or advance past sequence
            byte[] ahead = ring.sliceFromTotalOffset(rawStart, (int) Math.min(256L, currentTotal - rawStart));
            if (ahead.length > 0 && ahead[0] == '[') {
                for (int j = 1; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c >= 0x40 && c <= 0x7E) {
                        return rawStart + j + 1;
                    }
                }
            } else if (ahead.length > 0 && ahead[0] == ']') {
                int oscAheadLen = (int) Math.min(4096L, currentTotal - rawStart);
                byte[] oscAhead = ring.sliceFromTotalOffset(rawStart, oscAheadLen);
                for (int j = 1; j < oscAhead.length; j++) {
                    if (oscAhead[j] == 0x07) {
                        return rawStart + j + 1;
                    }
                    if (oscAhead[j] == 0x1B && (j + 1) < oscAhead.length && oscAhead[j + 1] == '\\') {
                        return rawStart + j + 2;
                    }
                }
            } else if (ahead.length > 0) {
                return Math.min(currentTotal, rawStart + 1);
            }
            return rawStart;
        }

        byte introducer = prefix[lastEsc + 1];
        if (introducer == '[' && distFromCut <= 256) {
            boolean closedBeforeCut = false;
            for (int i = lastEsc + 2; i < prefix.length; i++) {
                int c = prefix[i] & 0xFF;
                if (c >= 0x40 && c <= 0x7E) {
                    closedBeforeCut = true;
                    break;
                }
            }
            if (!closedBeforeCut) {
                int lookAhead = (int) Math.min(256L, currentTotal - rawStart);
                byte[] ahead = ring.sliceFromTotalOffset(rawStart, lookAhead);
                for (int j = 0; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c >= 0x40 && c <= 0x7E) {
                        return rawStart + j + 1;
                    }
                }
            }
        } else if (introducer == ']') {
            boolean closedBeforeCut = false;
            for (int i = lastEsc + 2; i < prefix.length; i++) {
                int c = prefix[i] & 0xFF;
                if (c == 0x07 || c == 0x18 || c == 0x1A || c == 0x9C) {
                    closedBeforeCut = true;
                    break;
                }
                if (c == 0x1B && (i + 1) < prefix.length && prefix[i + 1] == '\\') {
                    closedBeforeCut = true;
                    break;
                }
            }
            if (!closedBeforeCut) {
                int lookAhead = (int) Math.min(4096L, currentTotal - rawStart);
                byte[] ahead = ring.sliceFromTotalOffset(rawStart, lookAhead);
                for (int j = 0; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c == 0x07 || c == 0x18 || c == 0x1A || c == 0x9C) {
                        return rawStart + j + 1;
                    }
                    if (c == 0x1B && (j + 1) < ahead.length && ahead[j + 1] == '\\') {
                        return rawStart + j + 2;
                    }
                }
            }
        }
        return rawStart;
    }

    private final class ManagedSession {
        final String sessionId;
        final String baseTitle;
        volatile String title;
        volatile boolean customTitleLocked = false;
        volatile String cwd;
        volatile Path worktreeRoot;
        final String backend;
        final String tmuxSessionName;
        final long createdEpochMillis;
        final Process process;
        final boolean usesFramedBridge;

        private final Object inputWriteLock = new Object();
        private final Object writeLock = new Object();
        private final Object outputLock = new Object();
        private final CountDownLatch tmuxBootstrapLatch;
        private final CountDownLatch attachRegistrationLatch = new CountDownLatch(1);
        private final DataOutputStream bridgeOut;
        private final ByteRingBuffer scrollback = new ByteRingBuffer(scrollbackBufferBytes);
        private final List<SessionOutputListener> subscribers = new ArrayList<>();
        private final AnsiTerminalBuffer shadowBuffer;
        private final TerminalAgentStateDetector stateDetector;
        private volatile int cols;
        private volatile int rows;
        private volatile long rootShellPid = 0L;
        private volatile List<Long> extraPanePids = Collections.emptyList();
        private volatile String activityState = SessionSummary.STATE_IDLE;
        private volatile boolean testingActivityStatePinned = false;
        private volatile String activeCommand = "";
        private volatile String agentKind = "";
        private volatile int activeSubagentCount = 0;
        private volatile int hiddenSubagentCount = 0;
        private volatile List<TerminalAgentStateDetector.SubagentInfo> subagents = List.of();
        private volatile TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt = null;
        private volatile boolean activityStateDirty = false;
        private volatile long lastOutputAtMillis = 0L;
        private volatile long lastProcWalkMillis = 0L;
        private volatile TerminalAgentStateDetector.ProcSnapshot cachedProcSnapshot =
                TerminalAgentStateDetector.ProcSnapshot.empty(0L);
        private volatile boolean summaryDirty = false;
        private volatile boolean tmuxIgnoreSizeLifted = false;
        private final java.util.concurrent.atomic.AtomicInteger desktopViewerCount =
                new java.util.concurrent.atomic.AtomicInteger();
        private volatile boolean stopRequested = false;
        private volatile long lastTmuxPanePrepMillis = 0L;
        private volatile boolean bridgeStdinFallbackActive = false;

        private ManagedSession(
                String sessionId,
                String baseTitle,
                String title,
                String cwd,
                int cols,
                int rows,
                String backend,
                String tmuxSessionName,
                Process process,
                boolean usesFramedBridge) {
            this.sessionId = sessionId;
            this.baseTitle = baseTitle;
            this.title = title;
            this.cwd = cwd;
            this.worktreeRoot = resolveWorktreeRoot(cwd);
            this.cols = cols;
            this.rows = rows;
            this.backend = backend;
            this.tmuxSessionName = tmuxSessionName;
            this.createdEpochMillis = System.currentTimeMillis();
            this.process = process;
            this.usesFramedBridge = usesFramedBridge;
            this.tmuxBootstrapLatch = new CountDownLatch(
                    (tmuxSessionName != null && !windowsFallbackMode) ? 1 : 0);
            this.bridgeOut = new DataOutputStream(process.getOutputStream());
            this.shadowBuffer = new AnsiTerminalBuffer(cols, rows, 256);
            this.stateDetector = new TerminalAgentStateDetector(this.shadowBuffer);
            if (!usesFramedBridge) {
                try {
                    this.rootShellPid = process.pid();
                } catch (UnsupportedOperationException ignored) {
                }
            }
        }

        void applyCustomTitle(String requestedCustomTitle) {
            if (requestedCustomTitle == null || requestedCustomTitle.isBlank()) {
                this.customTitleLocked = false;
                this.title = this.baseTitle;
                return;
            }
            StringBuilder cleaned = new StringBuilder(Math.min(120, requestedCustomTitle.length()));
            String trimmed = requestedCustomTitle.trim();
            for (int i = 0; i < trimmed.length() && cleaned.length() < 120; i++) {
                char c = trimmed.charAt(i);
                if (c >= 0x20 && c != 0x7F) {
                    cleaned.append(c);
                }
            }
            if (cleaned.length() == 0) {
                this.customTitleLocked = false;
                this.title = this.baseTitle;
            } else {
                this.customTitleLocked = true;
                this.title = cleaned.toString();
            }
        }

        void updateRootShellPid(long pid) {
            if (pid > 0L) {
                this.rootShellPid = pid;
            }
        }

        void updateExtraPanePids(List<Long> allSessionPanePids, long primaryPid) {
            if (allSessionPanePids == null || allSessionPanePids.size() <= 1) {
                this.extraPanePids = Collections.emptyList();
                return;
            }
            List<Long> extras = new ArrayList<>(allSessionPanePids.size());
            for (Long p : allSessionPanePids) {
                if (p != null && p > 0L && p != primaryPid && !extras.contains(p)) {
                    extras.add(p);
                }
            }
            this.extraPanePids = extras.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(extras);
        }

        long resolveRootShellPid() {
            long cur = this.rootShellPid;
            if (cur > 0L) {
                return cur;
            }
            if (!windowsFallbackMode && tmuxSessionName == null && process.isAlive()) {
                try {
                    long childPid = procInspector.resolveDirectPtyShellChildPid(process.pid());
                    if (childPid > 0L) {
                        this.rootShellPid = childPid;
                        return childPid;
                    }
                } catch (Exception ignored) {
                }
            }
            return 0L;
        }

        boolean consumeSummaryDirtyFlag() {
            if (summaryDirty) {
                summaryDirty = false;
                return true;
            }
            return false;
        }

        boolean consumeActivityStateDirtyFlag() {
            if (activityStateDirty) {
                activityStateDirty = false;
                return true;
            }
            return false;
        }

        WsEnvelope toActivityStateEnvelope(long nowMillis) {
            return WsEnvelope.sessionActivityState(
                    this.sessionId,
                    this.activityState,
                    this.activeCommand,
                    nowMillis,
                    this.activeSubagentCount,
                    this.hiddenSubagentCount,
                    this.subagents,
                    this.questionPrompt,
                    this.agentKind);
        }

        WsEnvelope evaluateStateDetectorTick(long nowMillis) {
            TerminalAgentStateDetector.HookSignal hookSignal = hookSignalReader.readSignal(this.sessionId, nowMillis);
            if (!hookSignal.isPresent() && this.tmuxSessionName != null) {
                hookSignal = hookSignalReader.readSignal(this.tmuxSessionName, nowMillis);
            }
            long shellPid = resolveRootShellPid();
            boolean recentWalkThrottle = this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) >= 0L
                    && (nowMillis - this.lastProcWalkMillis) < PROC_WALK_MIN_INTERVAL_MS;
            boolean idleThrottle = !hookSignal.isPresent()
                    && SessionSummary.STATE_IDLE.equals(this.activityState)
                    && (nowMillis - this.lastOutputAtMillis) > 2_000L
                    && this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) < 2_000L;
            TerminalAgentStateDetector.ProcSnapshot procSnap;
            if (recentWalkThrottle || idleThrottle) {
                procSnap = this.cachedProcSnapshot;
            } else {
                procSnap = procInspector.inspectSessionTrees(this.sessionId, shellPid, this.extraPanePids, nowMillis);
                this.cachedProcSnapshot = procSnap;
                this.lastProcWalkMillis = nowMillis;
                refreshLivePtyWorkingDirectory(shellPid, procSnap.foregroundPgid());
            }

            final TerminalAgentStateDetector.StepEvaluation step;
            final String nextState;
            final String nextCmd;
            final String nextAgentKind;
            final int nextActiveSubs;
            final int nextHiddenSubs;
            final List<TerminalAgentStateDetector.SubagentInfo> nextSubagents;
            final TerminalAgentStateDetector.AgentQuestionPrompt nextPrompt;
            synchronized (stateDetector) {
                step = stateDetector.evaluate(procSnap, hookSignal, nowMillis);
                nextState = step.currentState().name();
                nextCmd = step.activeCommand();
                nextAgentKind = step.effectiveAgentKind().wireName();
                nextActiveSubs = step.activeSubagentCount();
                nextHiddenSubs = step.hiddenSubagentCount();
                nextSubagents = step.subagents();
                nextPrompt = SessionSummary.STATE_NEEDS_INPUT.equals(nextState) ? step.questionPrompt() : null;
                if (!this.testingActivityStatePinned) {
                    boolean stateOrMetaChanged = false;
                    if (!Objects.equals(this.activityState, nextState)) {
                        this.activityState = nextState;
                        stateOrMetaChanged = true;
                    }
                    if (!Objects.equals(this.activeCommand, nextCmd)) {
                        this.activeCommand = nextCmd;
                        stateOrMetaChanged = true;
                    }
                    if (!Objects.equals(this.agentKind, nextAgentKind)) {
                        this.agentKind = nextAgentKind;
                        stateOrMetaChanged = true;
                    }
                    if (this.activeSubagentCount != nextActiveSubs) {
                        this.activeSubagentCount = nextActiveSubs;
                        stateOrMetaChanged = true;
                    }
                    if (this.hiddenSubagentCount != nextHiddenSubs) {
                        this.hiddenSubagentCount = nextHiddenSubs;
                        stateOrMetaChanged = true;
                    }
                    if (!Objects.equals(this.subagents, nextSubagents)) {
                        this.subagents = nextSubagents;
                        stateOrMetaChanged = true;
                    }
                    if (!Objects.equals(this.questionPrompt, nextPrompt)) {
                        this.questionPrompt = nextPrompt;
                        stateOrMetaChanged = true;
                    }
                    if (stateOrMetaChanged) {
                        this.summaryDirty = true;
                        this.activityStateDirty = true;
                    }
                }
            }
            if (step.alert() != null) {
                TerminalAgentStateDetector.AlertEmission em = step.alert();
                long seq = alertSequenceGenerator.incrementAndGet();
                TerminalAgentStateDetector.AgentQuestionPrompt alertPrompt =
                        TerminalAgentStateDetector.AlertKind.NEEDS_INPUT == em.alertKind()
                                ? nextPrompt
                                : null;
                return WsEnvelope.sessionAlert(
                        this.sessionId,
                        this.title,
                        em.alertKind().name(),
                        em.message(),
                        em.timestampMs(),
                        seq,
                        em.state().name(),
                        em.activeCommand(),
                        null,
                        nextActiveSubs,
                        nextHiddenSubs,
                        nextSubagents,
                        alertPrompt)
                        .toBuilder()
                        .agentKind(nextAgentKind.isEmpty() ? null : nextAgentKind)
                        .build();
            }
            return null;
        }

        private void refreshLivePtyWorkingDirectory(long shellPid, long fgPgid) {
            if (windowsFallbackMode || tmuxSessionName != null || shellPid <= 0L) {
                return;
            }
            long candidatePid = (fgPgid > 0L && fgPgid != shellPid) ? fgPgid : shellPid;
            String liveCwd = readProcCwdSymlink(candidatePid);
            if (liveCwd == null && candidatePid != shellPid) {
                liveCwd = readProcCwdSymlink(shellPid);
            }
            if (liveCwd != null && !liveCwd.isBlank() && !Objects.equals(this.cwd, liveCwd)) {
                this.cwd = liveCwd;
                this.summaryDirty = true;
            }
        }

        private String readProcCwdSymlink(long pid) {
            if (pid <= 0L) {
                return null;
            }
            Path cwdLink = procInspector.procRoot().resolve(Long.toString(pid)).resolve("cwd");
            try {
                if (!Files.isSymbolicLink(cwdLink)) {
                    return null;
                }
                Path target = Files.readSymbolicLink(cwdLink).toAbsolutePath().normalize();
                return Files.isDirectory(target) ? target.toString() : null;
            } catch (IOException | SecurityException ignored) {
                return null;
            }
        }

        void markStopRequested() {
            this.stopRequested = true;
        }

        boolean updateLiveTmuxMetadata(String nextTitle, String nextCwd, int liveCols, int liveRows) {
            boolean changed = false;
            if (!this.customTitleLocked
                    && nextTitle != null
                    && !nextTitle.isBlank()
                    && !Objects.equals(this.title, nextTitle)) {
                this.title = nextTitle;
                changed = true;
            }
            if (nextCwd != null && !nextCwd.isBlank() && !Objects.equals(this.cwd, nextCwd)) {
                this.cwd = nextCwd;
                changed = true;
            }
            if (!this.tmuxIgnoreSizeLifted && liveCols > 0 && liveRows > 0) {
                if (this.cols != liveCols || this.rows != liveRows) {
                    this.cols = liveCols;
                    this.rows = liveRows;
                    this.stateDetector.onResize(liveCols, liveRows, System.currentTimeMillis());
                    changed = true;
                }
            }
            return changed;
        }

        void noteDesktopViewer(boolean present) {
            if (present) {
                desktopViewerCount.incrementAndGet();
            } else {
                desktopViewerCount.updateAndGet(v -> v > 0 ? v - 1 : 0);
            }
        }

        private final AtomicLong lastRejectedResizeBroadcastNanos = new AtomicLong(0L);

        boolean shouldBroadcastRejectedResizeNow() {
            long now = System.nanoTime();
            long prev = lastRejectedResizeBroadcastNanos.get();
            if (prev != 0L && (now - prev) < 1_000_000_000L) {
                return false;
            }
            return lastRejectedResizeBroadcastNanos.compareAndSet(prev, now);
        }

        boolean desktopViewerPresent() {
            return desktopViewerCount.get() > 0;
        }

        boolean releaseMobileSizeConstraint() {
            if (tmuxSessionName == null || !usesFramedBridge || !tmuxIgnoreSizeLifted || !process.isAlive()) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = false;
            synchronized (writeLock) {
                try {
                    bridgeOut.writeByte(BRIDGE_OP_PASSIVE_SIZE);
                    bridgeOut.writeInt(0);
                    bridgeOut.flush();
                    return true;
                } catch (IOException ignored) {
                    return false;
                }
            }
        }

        void startOutputPump() {
            Thread pump = new Thread(this::pumpStdoutLoop, "chaosterm-pty-out-" + sessionId.substring(0, 8));
            pump.setDaemon(true);
            pump.start();
        }

        void markAttachRegistrationComplete() {
            attachRegistrationLatch.countDown();
        }

        private void awaitAttachRegistrationQuietly() {
            if (attachRegistrationLatch.getCount() == 0L || stopRequested || closed.get()) {
                return;
            }
            try {
                attachRegistrationLatch.await(1_500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private void awaitTmuxBootstrapQuietly() {
            if (tmuxBootstrapLatch.getCount() == 0L) {
                return;
            }
            try {
                tmuxBootstrapLatch.await(TMUX_BOOTSTRAP_WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private boolean consumeInitialTmuxBootstrapIfPresent(InputStream in) throws IOException {
            try {
                if (tmuxSessionName == null || windowsFallbackMode) {
                    return true;
                }
                return consumeTmuxBootstrapStream(
                        in,
                        sessionId,
                        outputLock,
                        scrollback,
                        subscribers,
                        stateDetector,
                        (raw, ts) -> {
                            this.lastOutputAtMillis = ts;
                            stateDetector.onPtyOutput(raw, 0, raw.length, ts);
                        });
            } finally {
                tmuxBootstrapLatch.countDown();
            }
        }

        private void pumpStdoutLoop() {
            byte[] buf = new byte[16 * 1024];
            try (InputStream in = process.getInputStream()) {
                if (!consumeInitialTmuxBootstrapIfPresent(in)) {
                    return;
                }
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (n == 0) {
                        continue;
                    }
                    byte[] chunk = Arrays.copyOf(buf, n);
                    this.testingActivityStatePinned = false;
                    long now = System.currentTimeMillis();
                    this.lastOutputAtMillis = now;
                    long oscSeqBefore = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkBefore = shadowBuffer.latestOscShellMarkSequence();
                    synchronized (outputLock) {
                        long startOff = scrollback.totalBytesWritten();
                        scrollback.append(chunk);
                        stateDetector.onPtyOutput(chunk, 0, chunk.length, now);
                        long endOff = scrollback.totalBytesWritten();
                        for (SessionOutputListener sub : subscribers) {
                            sub.onOutputWatermarked(sessionId, chunk, false, false, startOff, endOff);
                        }
                    }
                    long oscSeqAfter = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkAfter = shadowBuffer.latestOscShellMarkSequence();
                    if (oscSeqAfter > oscSeqBefore || oscMarkAfter > oscMarkBefore) {
                        for (int oscStep = 0; oscStep < AnsiTerminalBuffer.MAX_RECENT_OSC_NOTIFICATIONS; oscStep++) {
                            WsEnvelope immediateOscAlert = evaluateStateDetectorTick(now);
                            if (consumeSummaryDirtyFlag()) {
                                broadcastSessionListChanged();
                            }
                            if (consumeActivityStateDirtyFlag()) {
                                dispatchSessionActivityState(toActivityStateEnvelope(now));
                            }
                            if (immediateOscAlert != null) {
                                recordAlertAndDispatch(immediateOscAlert);
                            }
                            if (!stateDetector.hasUnprocessedOscNotifications()) {
                                break;
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                tmuxBootstrapLatch.countDown();
                awaitAttachRegistrationQuietly();
                int exitCode = 0;
                try {
                    if (process.waitFor(5_000, TimeUnit.MILLISECONDS)) {
                        exitCode = process.exitValue();
                    } else {
                        process.destroy();
                        if (process.waitFor(500, TimeUnit.MILLISECONDS)) {
                            exitCode = process.exitValue();
                        } else {
                            process.destroyForcibly();
                            exitCode = process.waitFor(500, TimeUnit.MILLISECONDS) ? process.exitValue() : -1;
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    if (process.isAlive()) {
                        process.destroyForcibly();
                        exitCode = -1;
                    } else {
                        try {
                            exitCode = process.exitValue();
                        } catch (IllegalThreadStateException ignored) {
                            exitCode = -1;
                        }
                    }
                } catch (IllegalThreadStateException ignored) {
                    exitCode = -1;
                }
                procInspector.forgetSession(sessionId);
                hookSignalReader.forgetSession(sessionId);
                long exitNow = System.currentTimeMillis();
                long lifetimeMs = Math.max(0L, exitNow - this.createdEpochMillis);
                if (tmuxSessionName != null) {
                    attachedTmuxSessionIds.remove(tmuxSessionName, sessionId);
                    detachTmuxPipePaneQuietly(tmuxSessionName);
                    if (!stopRequested && !closed.get()) {
                        if (lifetimeMs < RAPID_TMUX_BRIDGE_EXIT_WINDOW_MS && hasLiveTmuxServerSessionQuietly(tmuxSessionName)) {
                            RapidBridgeExitState updated = rapidTmuxBridgeExits.compute(
                                    tmuxSessionName,
                                    (k, prev) -> {
                                        int nextCount = (prev == null ? 0 : prev.consecutiveRapidExits()) + 1;
                                        long until = nextCount >= RAPID_TMUX_BRIDGE_EXIT_QUARANTINE_THRESHOLD
                                                ? exitNow + RAPID_TMUX_BRIDGE_QUARANTINE_DURATION_MS
                                                : 0L;
                                        return new RapidBridgeExitState(nextCount, until);
                                    });
                            if (updated.consecutiveRapidExits() == RAPID_TMUX_BRIDGE_EXIT_QUARANTINE_THRESHOLD) {
                                retroStore.recordWarn(
                                        "TMUX",
                                        "BRIDGE_RAPID_EXIT_QUARANTINE",
                                        "Quarantined tmux session " + tmuxSessionName + " for 30s after "
                                                + updated.consecutiveRapidExits() + " rapid bridge exits");
                            }
                        } else {
                            rapidTmuxBridgeExits.remove(tmuxSessionName);
                        }
                    }
                }
                byte[] finalTail;
                long finalTotalWritten;
                byte[] finalHealPrefix;
                synchronized (outputLock) {
                    finalTotalWritten = scrollback.totalBytesWritten();
                    int retained = scrollback.size();
                    int keepLen = Math.min(retained, initialTailReplayBytes);
                    finalTail = (keepLen > 0)
                            ? scrollback.sliceFromTotalOffset(finalTotalWritten - keepLen, keepLen)
                            : new byte[0];
                    finalHealPrefix = buildTerminalModeHealPrefixLocked();
                }
                if (shouldRetainExitedSessionScrollback(
                        lifetimeMs, finalTail.length, finalTotalWritten)) {
                    recordExitedSessionScrollback(
                            sessionId,
                            exitCode,
                            this.title,
                            this.cwd,
                            finalTail,
                            finalTotalWritten,
                            finalHealPrefix,
                            exitNow);
                }
                boolean wasActive = sessionsById.remove(sessionId, this);
                if (wasActive && !closed.get()) {
                    String exitDetail = "Session exited id=" + sessionId
                            + (tmuxSessionName != null ? (" tmux=" + tmuxSessionName) : "")
                            + " exitCode=" + exitCode
                            + " lifetimeMs=" + lifetimeMs
                            + " stopRequested=" + stopRequested;
                    if (!stopRequested && (exitCode != 0 || lifetimeMs < 2_500L)) {
                        retroStore.recordWarn("SESSION", "SESSION_EXITED", exitDetail);
                    } else {
                        retroStore.recordInfo("SESSION", "SESSION_EXITED", exitDetail);
                    }
                }
                DesktopConsoleMirrorServer mirror = PtySessionManager.this.desktopMirrorServer;
                if (mirror != null) {
                    if (stopRequested) {
                        mirror.notifySessionStopped(sessionId);
                    } else {
                        mirror.notifySessionExited(sessionId, exitCode);
                    }
                }
                if (wasActive && !stopRequested && !closed.get()) {
                    TerminalAgentStateDetector.AlertEmission exitEm =
                            stateDetector.onSessionExited(exitCode, exitNow);
                    this.activityState = SessionSummary.STATE_IDLE;
                    this.activeSubagentCount = 0;
                    this.hiddenSubagentCount = 0;
                    this.subagents = List.of();
                    this.questionPrompt = null;
                    long seq = alertSequenceGenerator.incrementAndGet();
                    WsEnvelope exitAlert = WsEnvelope.sessionAlert(
                            sessionId,
                            title,
                            WsEnvelope.ALERT_SESSION_EXITED,
                            exitEm.message(),
                            exitNow,
                            seq,
                            SessionSummary.STATE_IDLE,
                            this.activeCommand,
                            exitCode);
                    recordAlertAndDispatch(exitAlert);
                    for (BiConsumer<String, Integer> exitListener : sessionExitListeners) {
                        exitListener.accept(sessionId, exitCode);
                    }
                }
                broadcastSessionListChanged();
            }
        }

        SubscribeReplayOutcome subscribeAndReplayOutcome(SessionOutputListener listener, int maxReplayBytes) {
            return subscribeAndReplayOutcome(listener, maxReplayBytes, null);
        }

        SubscribeReplayOutcome subscribeAndReplayOutcome(
                SessionOutputListener listener,
                int maxReplayBytes,
                java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                SubscribeReplayOutcome outcome = deliverReplayLocked(listener, maxReplayBytes);
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
                if (onCompleteUnderLock != null && outcome.subscribed()) {
                    onCompleteUnderLock.accept(outcome);
                }
                return outcome;
            }
        }

        SubscribeReplayOutcome subscribeIfAbsentAndReplayOutcome(
                SessionOutputListener listener, int maxReplayBytes) {
            return subscribeIfAbsentAndReplayOutcome(listener, maxReplayBytes, null);
        }

        SubscribeReplayOutcome subscribeIfAbsentAndReplayOutcome(
                SessionOutputListener listener,
                int maxReplayBytes,
                java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                if (subscribers.contains(listener)) {
                    return new SubscribeReplayOutcome(false, false, scrollback.totalBytesWritten());
                }
                SubscribeReplayOutcome outcome = deliverReplayLocked(listener, maxReplayBytes);
                subscribers.add(listener);
                if (onCompleteUnderLock != null && outcome.subscribed()) {
                    onCompleteUnderLock.accept(outcome);
                }
                return outcome;
            }
        }

        SubscribeReplayOutcome replayOnlyOutcome(SessionOutputListener listener, int maxReplayBytes) {
            return replayOnlyOutcome(listener, maxReplayBytes, null);
        }

        SubscribeReplayOutcome replayOnlyOutcome(
                SessionOutputListener listener,
                int maxReplayBytes,
                java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                SubscribeReplayOutcome outcome = deliverReplayLocked(listener, maxReplayBytes);
                if (onCompleteUnderLock != null && outcome.subscribed()) {
                    onCompleteUnderLock.accept(outcome);
                }
                return outcome;
            }
        }

        SubscribeReplayOutcome subscribeFromWatermark(
                SessionOutputListener listener,
                long watermark,
                int maxDeltaBytes) {
            return subscribeFromWatermark(listener, watermark, maxDeltaBytes, null);
        }

        SubscribeReplayOutcome subscribeFromWatermark(
                SessionOutputListener listener,
                long watermark,
                int maxDeltaBytes,
                java.util.function.Consumer<SubscribeReplayOutcome> onCompleteUnderLock) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
                long currentTotal = scrollback.totalBytesWritten();
                int retainedSize = scrollback.size();
                long earliestRetained = currentTotal - retainedSize;
                int safeCap = maxDeltaBytes > 0 ? maxDeltaBytes : initialTailReplayBytes;

                SubscribeReplayOutcome outcome;
                if (watermark == currentTotal) {
                    outcome = new SubscribeReplayOutcome(true, false, currentTotal);
                } else if (watermark >= 0L
                        && watermark >= earliestRetained
                        && watermark < currentTotal
                        && (currentTotal - watermark) <= safeCap) {
                    int deltaLen = (int) (currentTotal - watermark);
                    byte[] delta = scrollback.sliceFromTotalOffset(watermark, deltaLen);
                    for (int off = 0; off < delta.length; off += REPLAY_CHUNK_BYTES) {
                        int end = Math.min(delta.length, off + REPLAY_CHUNK_BYTES);
                        listener.onOutputWatermarked(
                                sessionId,
                                Arrays.copyOfRange(delta, off, end),
                                false,
                                false,
                                watermark + off,
                                watermark + end);
                    }
                    outcome = new SubscribeReplayOutcome(true, false, currentTotal);
                } else {
                    outcome = deliverReplayLocked(listener, safeCap);
                }
                if (onCompleteUnderLock != null && outcome.subscribed()) {
                    onCompleteUnderLock.accept(outcome);
                }
                return outcome;
            }
        }

        private byte[] buildTerminalModeHealPrefixLocked() {
            StringBuilder sb = new StringBuilder(80);
            sb.append("\u001B\\\u001B[0m");
            if (shadowBuffer.isInAltScreen()) {
                sb.append("\u001B[?1049h");
            }
            if (shadowBuffer.applicationCursorKeys()) {
                sb.append("\u001B[?1h");
            }
            TerminalAgentStateDetector.ProcSnapshot procSnap = this.cachedProcSnapshot;
            boolean bp = shadowBuffer.bracketedPasteMode()
                    || (procSnap != null
                            && !procSnap.manualAltTuiActive()
                            && procSnap.agentKind() != TerminalAgentStateDetector.AgentKind.NONE);
            if (bp) {
                sb.append("\u001B[?2004h");
            }
            if (!shadowBuffer.cursorVisible()) {
                sb.append("\u001B[?25l");
            }
            int kittyFlags = shadowBuffer.kittyKeyboardFlags();
            if (kittyFlags > 0) {
                sb.append("\u001B[>").append(kittyFlags).append('u');
            }
            int mouseMode = shadowBuffer.mouseTrackingMode();
            if (mouseMode == 1000 || mouseMode == 1002 || mouseMode == 1003) {
                sb.append("\u001B[?").append(mouseMode).append('h');
            }
            if (shadowBuffer.sgrMouseEncoding()) {
                sb.append("\u001B[?1006h");
            }
            if (shadowBuffer.focusReportingEnabled()) {
                sb.append("\u001B[?1004h");
            }
            return sb.toString().getBytes(StandardCharsets.US_ASCII);
        }

        private SubscribeReplayOutcome deliverReplayLocked(SessionOutputListener listener, int maxReplayBytes) {
            int retainedSize = scrollback.size();
            long totalWritten = scrollback.totalBytesWritten();
            if (retainedSize == 0 || maxReplayBytes <= 0) {
                return new SubscribeReplayOutcome(true, false, totalWritten);
            }
            long earliestRetained = totalWritten - retainedSize;
            boolean truncated = retainedSize > maxReplayBytes;
            boolean ringWrapped = totalWritten > retainedSize;
            boolean partialFlag = truncated || ringWrapped;
            if (partialFlag) {
                byte[] sn = snapOrHealLocked(maxReplayBytes);
                emitSnapChunksLocked(
                        sn,
                        totalWritten,
                        (b, s, e) -> listener.onOutputWatermarked(sessionId, b, true, true, s, e));
                return new SubscribeReplayOutcome(true, true, totalWritten);
            }
            byte[] slice = scrollback.sliceFromTotalOffset(earliestRetained, retainedSize);
            for (int offset = 0; offset < slice.length; offset += REPLAY_CHUNK_BYTES) {
                int end = Math.min(slice.length, offset + REPLAY_CHUNK_BYTES);
                listener.onOutputWatermarked(
                        sessionId,
                        Arrays.copyOfRange(slice, offset, end),
                        true,
                        false,
                        earliestRetained + offset,
                        earliestRetained + end);
            }
            return new SubscribeReplayOutcome(true, false, totalWritten);
        }

        void subscribeWithoutReplay(SessionOutputListener listener) {
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
            }
        }

        long currentOutputWatermark() {
            synchronized (outputLock) {
                return scrollback.totalBytesWritten();
            }
        }

        void captureQuietWatermark(LongConsumer underOutputLock) {
            synchronized (outputLock) {
                underOutputLock.accept(scrollback.totalBytesWritten());
            }
        }

        void resumeFromQuietWatermark(
                long watermark,
                int maxTailBytes,
                SessionOutputListener ensureSubscribedListener,
                QuietResumeConsumer consumer) {
            synchronized (outputLock) {
                if (ensureSubscribedListener != null && !subscribers.contains(ensureSubscribedListener)) {
                    subscribers.add(ensureSubscribedListener);
                }
                long currentTotal = scrollback.totalBytesWritten();
                int retainedSize = scrollback.size();
                long earliestRetained = currentTotal - retainedSize;
                int safeCap = maxTailBytes > 0 ? maxTailBytes : initialTailReplayBytes;

                if (watermark >= 0L && currentTotal == watermark) {
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }

                if (watermark >= 0L
                        && watermark >= earliestRetained
                        && watermark < currentTotal
                        && (currentTotal - watermark) <= safeCap) {
                    int deltaLen = (int) (currentTotal - watermark);
                    byte[] delta = scrollback.sliceFromTotalOffset(watermark, deltaLen);
                    for (int off = 0; off < delta.length; off += REPLAY_CHUNK_BYTES) {
                        int end = Math.min(delta.length, off + REPLAY_CHUNK_BYTES);
                        consumer.onCatchupWatermarked(
                                Arrays.copyOfRange(delta, off, end),
                                false,
                                false,
                                false,
                                watermark + off,
                                watermark + end);
                    }
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }

                if (retainedSize == 0) {
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }
                boolean ringWrapped = currentTotal > retainedSize;
                boolean truncated = (watermark >= 0L)
                        ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained || watermark > currentTotal)
                        : (retainedSize > safeCap || ringWrapped);
                if (truncated) {
                    byte[] sn = snapOrHealLocked(safeCap);
                    emitSnapChunksLocked(
                            sn,
                            currentTotal,
                            (b, s, e) -> consumer.onCatchupWatermarked(b, true, true, false, s, e));
                    consumer.onCatchupWatermarked(new byte[0], false, true, true, currentTotal, currentTotal);
                    return;
                }
                byte[] tail = scrollback.sliceFromTotalOffset(earliestRetained, retainedSize);
                for (int off = 0; off < tail.length; off += REPLAY_CHUNK_BYTES) {
                    int end = Math.min(tail.length, off + REPLAY_CHUNK_BYTES);
                    consumer.onCatchupWatermarked(
                            Arrays.copyOfRange(tail, off, end),
                            true,
                            false,
                            false,
                            earliestRetained + off,
                            earliestRetained + end);
                }
                consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            }
        }

        boolean unsubscribe(SessionOutputListener listener) {
            synchronized (outputLock) {
                return subscribers.remove(listener);
            }
        }

        byte[] snapshotScrollback() {
            synchronized (outputLock) {
                return scrollback.snapshot();
            }
        }

        @FunctionalInterface interface SnapSink { void emit(byte[] b, long s, long e); }
        private byte[] snapOrHealLocked(int max) { byte[] s = shadowBuffer.exportAuthoritativeAnsiSnapshot(max); return s.length > 0 ? s : buildTerminalModeHealPrefixLocked(); }
        private void emitSnapChunksLocked(byte[] sn, long tot, SnapSink sink) {
            for (int o = 0; o < sn.length; o += REPLAY_CHUNK_BYTES) {
                int e = Math.min(sn.length, o + REPLAY_CHUNK_BYTES);
                sink.emit(Arrays.copyOfRange(sn, o, e), -1L, e >= sn.length ? tot : -1L);
            }
        }
        AuthoritativeSnapshot exportAuthoritativeSnapshot(int max) { synchronized (outputLock) { return new AuthoritativeSnapshot(shadowBuffer.exportAuthoritativeAnsiSnapshot(max), scrollback.totalBytesWritten()); } }
        void exportAuthoritativeSnapshotAtomically(int max, java.util.function.Consumer<AuthoritativeSnapshot> underOutputLock) {
            synchronized (outputLock) {
                underOutputLock.accept(new AuthoritativeSnapshot(shadowBuffer.exportAuthoritativeAnsiSnapshot(max), scrollback.totalBytesWritten()));
            }
        }
        void forceRedraw(int rc, int rr) throws IOException {
            if (!usesFramedBridge) return;
            synchronized (writeLock) { bridgeOut.writeByte(BRIDGE_OP_FORCE_REDRAW); bridgeOut.writeInt(4); bridgeOut.writeShort(AnsiTerminalBuffer.clampCols(rc > 0 ? rc : cols)); bridgeOut.writeShort(AnsiTerminalBuffer.clampRows(rr > 0 ? rr : rows)); bridgeOut.flush(); }
        }
        boolean ensureLiveSubscriber(SessionOutputListener listener) {
            if (listener == null) {
                return false;
            }
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
            }
            return true;
        }

        void writeInput(byte[] data) throws IOException {
            long nowMillis = System.currentTimeMillis();
            if (!windowsFallbackMode
                    && tmuxSessionName != null
                    && (nowMillis - this.lastTmuxPanePrepMillis) >= 180L) {
                this.lastTmuxPanePrepMillis = nowMillis;
                resolveAndPrepareActiveTmuxPaneForInput(tmuxSessionName);
            }
            synchronized (inputWriteLock) {
                boolean wrote = false;
                if (this.bridgeStdinFallbackActive && tmuxSessionName != null) {
                    wrote = injectDirectTmuxSendKeysFallback(tmuxSessionName, data, 0, data.length);
                }
                if (!wrote && usesFramedBridge) {
                    int offset = 0;
                    try {
                        while (offset < data.length) {
                            int chunkLen = Math.min(BRIDGE_DATA_SUBFRAME_BYTES, data.length - offset);
                            synchronized (writeLock) {
                                bridgeOut.writeByte(BRIDGE_OP_DATA);
                                bridgeOut.writeInt(chunkLen);
                                bridgeOut.write(data, offset, chunkLen);
                                bridgeOut.flush();
                            }
                            offset += chunkLen;
                        }
                        wrote = true;
                    } catch (IOException pipeErr) {
                        if (tmuxSessionName != null
                                && injectDirectTmuxSendKeysFallback(
                                        tmuxSessionName, data, offset, data.length - offset)) {
                            this.bridgeStdinFallbackActive = true;
                            wrote = true;
                        } else {
                            throw pipeErr;
                        }
                    }
                } else if (!wrote) {
                    byte[] wireData = windowsFallbackMode ? normalizeWindowsPipeInput(data) : data;
                    try {
                        synchronized (writeLock) {
                            OutputStream rawOut = process.getOutputStream();
                            rawOut.write(wireData);
                            rawOut.flush();
                        }
                        wrote = true;
                    } catch (IOException pipeErr) {
                        if (tmuxSessionName != null
                                && injectDirectTmuxSendKeysFallback(
                                        tmuxSessionName, wireData, 0, wireData.length)) {
                            this.bridgeStdinFallbackActive = true;
                            wrote = true;
                        } else {
                            throw pipeErr;
                        }
                    }
                }
            }
            final long postIoMillis = System.currentTimeMillis();
            final boolean changed;
            final WsEnvelope stateFrame;
            synchronized (stateDetector) {
                this.testingActivityStatePinned = false;
                String prevState = this.activityState;
                TerminalAgentStateDetector.AgentQuestionPrompt prevPrompt = this.questionPrompt;
                stateDetector.onUserInput(data, postIoMillis);
                String nextState = stateDetector.currentState().name();
                TerminalAgentStateDetector.AgentQuestionPrompt nextPrompt =
                        SessionSummary.STATE_NEEDS_INPUT.equals(nextState) ? stateDetector.questionPrompt() : null;
                changed = !Objects.equals(prevState, nextState) || !Objects.equals(prevPrompt, nextPrompt);
                if (changed) {
                    this.activityState = nextState;
                    this.questionPrompt = nextPrompt;
                    stateFrame = toActivityStateEnvelope(postIoMillis);
                } else {
                    stateFrame = null;
                }
            }
            if (changed) {
                broadcastSessionListChanged();
                dispatchSessionActivityState(stateFrame);
            }
        }

        boolean resize(int newCols, int newRows) throws IOException {
            boolean changed = (this.cols != newCols || this.rows != newRows);
            boolean firstTmuxMobileResize = (tmuxSessionName != null && !tmuxIgnoreSizeLifted);
            this.cols = newCols;
            this.rows = newRows;
            stateDetector.onResize(newCols, newRows, System.currentTimeMillis());
            if (!usesFramedBridge) {
                return changed;
            }
            if (!changed && !firstTmuxMobileResize && tmuxSessionName == null) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = true;
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_RESIZE);
                bridgeOut.writeInt(4);
                bridgeOut.writeShort(newCols);
                bridgeOut.writeShort(newRows);
                bridgeOut.flush();
            }
            return changed;
        }

        void writeSignal(int posixSignal) throws IOException {
            if (!usesFramedBridge) {
                if (posixSignal == 2) {
                    writeInput(new byte[]{0x03});
                } else if (posixSignal == 9 || posixSignal == 15) {
                    process.destroy();
                }
                return;
            }
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_SIGNAL);
                bridgeOut.writeInt(1);
                bridgeOut.writeByte(posixSignal);
                bridgeOut.flush();
            }
        }

        void terminate(boolean force) {
            if (usesFramedBridge && process.isAlive()) {
                synchronized (writeLock) {
                    try {
                        bridgeOut.writeByte(BRIDGE_OP_CLOSE);
                        bridgeOut.writeInt(0);
                        bridgeOut.flush();
                        bridgeOut.close();
                    } catch (IOException ignored) {
                    }
                }
            }
            try {
                if (!process.waitFor(force ? 500 : 1200, TimeUnit.MILLISECONDS)) {
                    process.destroy();
                    if (!process.waitFor(300, TimeUnit.MILLISECONDS)) {
                        process.destroyForcibly();
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
            if (tmuxSessionName != null) {
                detachTmuxPipePaneQuietly(tmuxSessionName);
            }
        }

        void terminateWorktreeConfined(Map<Long, Long> trackedPids, long gracefulWaitMs) {
            if (usesFramedBridge && process.isAlive()) {
                synchronized (writeLock) {
                    try {
                        bridgeOut.writeByte(BRIDGE_OP_CLOSE);
                        bridgeOut.writeInt(0);
                        bridgeOut.flush();
                        bridgeOut.close();
                    } catch (IOException ignored) {
                    }
                }
            }
            long selfPid = ProcessHandle.current().pid();
            if (trackedPids != null) {
                for (Map.Entry<Long, Long> entry : trackedPids.entrySet()) {
                    long pid = entry.getKey() == null ? -1L : entry.getKey().longValue();
                    long ticks = entry.getValue() == null ? 0L : entry.getValue().longValue();
                    if (pid > 1L && pid != selfPid && procInspector.matchesStartTimeTicks(pid, ticks)) {
                        ProcessHandle.of(pid).ifPresent(ProcessHandle::destroy);
                    }
                }
            }
            process.destroy();
            long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(gracefulWaitMs);
            while (System.nanoTime() < deadlineNs) {
                boolean anyAlive = process.isAlive();
                if (!anyAlive && trackedPids != null) {
                    for (Map.Entry<Long, Long> entry : trackedPids.entrySet()) {
                        long pid = entry.getKey() == null ? -1L : entry.getKey().longValue();
                        long ticks = entry.getValue() == null ? 0L : entry.getValue().longValue();
                        if (pid > 1L && pid != selfPid && procInspector.matchesStartTimeTicks(pid, ticks)) {
                            anyAlive = true;
                            break;
                        }
                    }
                }
                if (!anyAlive) {
                    break;
                }
                java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(25L));
                if (Thread.currentThread().isInterrupted()) {
                    break;
                }
            }
            // Re-verify startTimeTicks immediately before SIGKILL (RETRO-CARBON-09 PID-reuse defense)
            if (trackedPids != null) {
                for (Map.Entry<Long, Long> entry : trackedPids.entrySet()) {
                    long pid = entry.getKey() == null ? -1L : entry.getKey().longValue();
                    long ticks = entry.getValue() == null ? 0L : entry.getValue().longValue();
                    if (pid > 1L && pid != selfPid && procInspector.matchesStartTimeTicks(pid, ticks)) {
                        ProcessHandle.of(pid).ifPresent(ProcessHandle::destroyForcibly);
                    }
                }
            }
            if (process.isAlive()) {
                process.destroyForcibly();
            }
            if (tmuxSessionName != null) {
                detachTmuxPipePaneQuietly(tmuxSessionName);
            }
        }

        boolean isAlive() {
            if (process.isAlive()) {
                return true;
            }
            if (bridgeStdinFallbackActive && tmuxSessionName != null && !stopRequested) {
                return BoundedProcessRunner
                        .run(buildTmuxCommand("has-session", "-t", tmuxSessionName), 500L, 4_096)
                        .map(BoundedProcessRunner.ProcessResult::isSuccess)
                        .orElse(false);
            }
            return false;
        }

        SessionSummary toSummary() {
            return new SessionSummary(
                    sessionId,
                    title,
                    cwd,
                    cols,
                    rows,
                    backend,
                    process.isAlive() || (bridgeStdinFallbackActive && tmuxSessionName != null && !stopRequested),
                    0,
                    shadowBuffer.lastNonEmptyPreviewLine(),
                    createdEpochMillis,
                    activityState,
                    activeCommand,
                    currentOutputWatermark(),
                    0L,
                    customTitleLocked,
                    activeSubagentCount,
                    hiddenSubagentCount,
                    subagents,
                    questionPrompt,
                    agentKind);
        }
    }

    static boolean consumeTmuxBootstrapStream(
            InputStream in,
            String sessionId,
            Object outputLock,
            ByteRingBuffer scrollback,
            List<SessionOutputListener> subscribers,
            TerminalAgentStateDetector stateDetector,
            BiConsumer<byte[], Long> fallbackLiveConsumer) throws IOException {
        byte[] hdr = in.readNBytes(12);
        if (hdr.length == 0) {
            return false;
        }
        if (hdr.length < 12) {
            if (hdr[0] == 0x00) {
                return false;
            }
            long now = System.currentTimeMillis();
            synchronized (outputLock) {
                long startOff = scrollback.totalBytesWritten();
                scrollback.append(hdr);
                long endOff = scrollback.totalBytesWritten();
                for (SessionOutputListener sub : subscribers) {
                    sub.onOutputWatermarked(sessionId, hdr, false, false, startOff, endOff);
                }
            }
            if (fallbackLiveConsumer != null) {
                fallbackLiveConsumer.accept(hdr, now);
            }
            return true;
        }
        if (hdr[0] == 0x00 && hdr[1] == 'C' && hdr[2] == 'H' && hdr[3] == 'A'
                && hdr[4] == 'O' && hdr[5] == 'S' && hdr[6] == 'T' && hdr[7] == 0x00) {
            long bootLen = Integer.toUnsignedLong(
                    ((hdr[8] & 0xFF) << 24)
                            | ((hdr[9] & 0xFF) << 16)
                            | ((hdr[10] & 0xFF) << 8)
                            | (hdr[11] & 0xFF));
            if (bootLen == 0L) {
                return true;
            }
            int ringCap = scrollback.capacity();
            ByteRingBuffer bootTail = new ByteRingBuffer(ringCap);
            byte[] drainBuf = new byte[BOOTSTRAP_DRAIN_CHUNK_BYTES];
            byte[] leadingModes = new byte[0];
            boolean capturedLeading = false;
            long remaining = bootLen;
            while (remaining > 0L) {
                int toRead = (int) Math.min((long) BOOTSTRAP_DRAIN_CHUNK_BYTES, remaining);
                int r = in.read(drainBuf, 0, toRead);
                if (r < 0) {
                    return false;
                }
                if (r == 0) {
                    continue;
                }
                if (!capturedLeading) {
                    capturedLeading = true;
                    leadingModes = extractLeadingDecsetPrefix(drainBuf, r);
                }
                bootTail.append(Arrays.copyOf(drainBuf, r));
                remaining -= r;
            }
            byte[] retained = bootTail.snapshot();
            if (retained.length > 0) {
                boolean bootTruncated = bootLen > ringCap;
                byte[] cleanBoot;
                if (bootTruncated) {
                    byte[] syncReset = "\u001B\\\u001B[0m".getBytes(StandardCharsets.US_ASCII);
                    int prefixLen = leadingModes.length + syncReset.length;
                    int tailBudget = Math.max(1, ringCap - prefixLen);
                    int startIdx = Math.max(0, retained.length - tailBudget);
                    startIdx = trimBrokenSliceStart(retained, startIdx, true);
                    int payloadLen = Math.max(0, retained.length - startIdx);
                    cleanBoot = new byte[prefixLen + payloadLen];
                    if (leadingModes.length > 0) {
                        System.arraycopy(leadingModes, 0, cleanBoot, 0, leadingModes.length);
                    }
                    System.arraycopy(syncReset, 0, cleanBoot, leadingModes.length, syncReset.length);
                    if (payloadLen > 0) {
                        System.arraycopy(retained, startIdx, cleanBoot, prefixLen, payloadLen);
                    }
                } else {
                    cleanBoot = retained;
                }
                if (cleanBoot.length > 0) {
                    if (stateDetector != null) {
                        stateDetector.seedHistoricalBootstrapBytes(cleanBoot, System.currentTimeMillis());
                    }
                    synchronized (outputLock) {
                        long baseOff = scrollback.totalBytesWritten();
                        scrollback.append(cleanBoot);
                        for (int off = 0; off < cleanBoot.length; off += BOOTSTRAP_DRAIN_CHUNK_BYTES) {
                            int end = Math.min(cleanBoot.length, off + BOOTSTRAP_DRAIN_CHUNK_BYTES);
                            byte[] subChunk = Arrays.copyOfRange(cleanBoot, off, end);
                            for (SessionOutputListener sub : subscribers) {
                                sub.onOutputWatermarked(
                                        sessionId,
                                        subChunk,
                                        true,
                                        bootTruncated,
                                        baseOff + off,
                                        baseOff + end);
                            }
                        }
                    }
                }
            }
            return true;
        }
        if (hdr[0] == 0x00) {
            return false;
        }
        long now = System.currentTimeMillis();
        synchronized (outputLock) {
            long startOff = scrollback.totalBytesWritten();
            scrollback.append(hdr);
            long endOff = scrollback.totalBytesWritten();
            for (SessionOutputListener sub : subscribers) {
                sub.onOutputWatermarked(sessionId, hdr, false, false, startOff, endOff);
            }
        }
        if (fallbackLiveConsumer != null) {
            fallbackLiveConsumer.accept(hdr, now);
        }
        return true;
    }

    private static byte[] extractLeadingDecsetPrefix(byte[] buf, int len) {
        int i = 0;
        int limit = Math.min(len, 64);
        while (i + 4 < limit && buf[i] == 0x1B && buf[i + 1] == '[' && buf[i + 2] == '?') {
            int j = i + 3;
            while (j < limit && buf[j] >= '0' && buf[j] <= '9') {
                j++;
            }
            if (j < limit && (buf[j] == 'h' || buf[j] == 'l') && j > i + 3) {
                i = j + 1;
            } else {
                break;
            }
        }
        return i > 0 ? Arrays.copyOf(buf, i) : new byte[0];
    }

    static final class ByteRingBuffer {
        private final byte[] ring;
        private int writePos = 0;
        private int size = 0;
        private long totalBytesWritten = 0L;

        ByteRingBuffer(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("capacity must be > 0");
            }
            this.ring = new byte[capacity];
        }

        int capacity() {
            return ring.length;
        }

        int size() {
            return size;
        }

        long totalBytesWritten() {
            return totalBytesWritten;
        }

        void append(byte[] src) {
            if (src == null || src.length == 0) {
                return;
            }
            totalBytesWritten += src.length;
            int cap = ring.length;
            if (src.length >= cap) {
                System.arraycopy(src, src.length - cap, ring, 0, cap);
                writePos = 0;
                size = cap;
                return;
            }
            int firstCopy = Math.min(src.length, cap - writePos);
            System.arraycopy(src, 0, ring, writePos, firstCopy);
            int remaining = src.length - firstCopy;
            if (remaining > 0) {
                System.arraycopy(src, firstCopy, ring, 0, remaining);
            }
            writePos = (writePos + src.length) % cap;
            size = Math.min(cap, size + src.length);
        }

        byte[] sliceFromTotalOffset(long startTotalOffset, int len) {
            if (len <= 0) {
                return new byte[0];
            }
            long earliest = totalBytesWritten - size;
            if (startTotalOffset < earliest || startTotalOffset + len > totalBytesWritten) {
                throw new IllegalArgumentException(
                        "Requested slice [" + startTotalOffset + ", " + (startTotalOffset + len)
                                + ") outside retained ring [" + earliest + ", " + totalBytesWritten + ")");
            }
            byte[] out = new byte[len];
            int cap = ring.length;
            int baseIdx = (size < cap) ? 0 : writePos;
            int startRingIdx = (int) ((baseIdx + (startTotalOffset - earliest)) % cap);
            int firstPart = Math.min(len, cap - startRingIdx);
            System.arraycopy(ring, startRingIdx, out, 0, firstPart);
            int rem = len - firstPart;
            if (rem > 0) {
                System.arraycopy(ring, 0, out, firstPart, rem);
            }
            return out;
        }

        byte[] snapshot() {
            if (size == 0) {
                return new byte[0];
            }
            byte[] out = new byte[size];
            int cap = ring.length;
            if (size < cap) {
                System.arraycopy(ring, 0, out, 0, size);
            } else {
                int tailLen = cap - writePos;
                System.arraycopy(ring, writePos, out, 0, tailLen);
                if (writePos > 0) {
                    System.arraycopy(ring, 0, out, tailLen, writePos);
                }
            }
            return out;
        }
    }
}
