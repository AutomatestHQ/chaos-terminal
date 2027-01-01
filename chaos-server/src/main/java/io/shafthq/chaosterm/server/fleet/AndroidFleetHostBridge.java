package io.shafthq.chaosterm.server.fleet;

import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.FleetHostPeerContract.HostKind;
import io.shafthq.chaosterm.core.FleetHostPeerContract.NormalizedFleetHostDescriptor;
import io.shafthq.chaosterm.core.FleetHostPeerContract.PeerHost;
import io.shafthq.chaosterm.core.FleetHostPeerContract.TransportState;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.server.BoundedProcessRunner;
import io.shafthq.chaosterm.server.MultiDeviceAllowlistStore;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.regex.Pattern;

/**
 * Server-side bridge merging live {@code CTFM} fleet mesh peers, opt-in local tethered ADB
 * Android hosts, and allowlisted offline paired peers into zero-PII
 * {@link FleetHostPeerContract} snapshots, plus fail-closed remote session launch and lifecycle.
 *
 * <p>Raw USB serials remain strictly server-local in memory and are never serialized to wire frames.
 */
public final class AndroidFleetHostBridge {

    public static final String ENV_ENABLE_ADB_DISCOVERY = "CHAOSTERM_ENABLE_ADB_HOST_DISCOVERY";
    public static final String DEFAULT_ANDROID_SHELL = "/system/bin/sh";
    public static final int MIN_COLS = 20;
    public static final int MAX_COLS = 500;
    public static final int MIN_ROWS = 5;
    public static final int MAX_ROWS = 200;
    public static final int MAX_REMOTE_SESSIONS = 16;
    public static final long DEFAULT_ADB_PROBE_TTL_MS = 3_000L;

    private static final Pattern SAFE_SERIAL_RE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9.:_-]{0,63}$");
    private static final Pattern SAFE_ANDROID_SHELL_RE =
            Pattern.compile("^/(?:system|vendor|apex|data)/[A-Za-z0-9._/-]+$");
    private static final long ADB_PROBE_TIMEOUT_MS = 2_500L;
    private static final int ADB_PROBE_MAX_OUTPUT_BYTES = 65_536;

    public record TetheredAndroidDevice(
            String localSerial,
            String sanitizedModelLabel,
            boolean shizukuReady,
            boolean online) {

        public TetheredAndroidDevice {
            Objects.requireNonNull(localSerial, "localSerial must not be null");
            String trimmed = localSerial.trim();
            if (!SAFE_SERIAL_RE.matcher(trimmed).matches()) {
                throw new IllegalArgumentException("Invalid local ADB serial format");
            }
            localSerial = trimmed;
            sanitizedModelLabel = FleetHostPeerContract.sanitizeDisplayName(
                    sanitizedModelLabel, "Android USB");
        }
    }

    @FunctionalInterface
    public interface AdbDeviceProbe {
        List<TetheredAndroidDevice> listTetheredDevices();
    }

    public record LaunchRequest(
            String sessionId,
            HostKind hostKind,
            String targetPeerId,
            String displayName,
            String title,
            List<String> commandArgv,
            int cols,
            int rows,
            Consumer<byte[]> onOutput,
            IntConsumer onExit) {}

    public interface RemoteSessionHandle {
        SessionSummary summary();

        void sendInput(byte[] data) throws IOException;

        void resize(int cols, int rows) throws IOException;

        void sendSignal(String signal) throws IOException;

        boolean stop(boolean force) throws IOException;
    }

    @FunctionalInterface
    public interface RemoteAndroidSessionLauncher {
        RemoteSessionHandle launch(LaunchRequest request) throws IOException;
    }

    private record SessionEntry(RemoteSessionHandle handle, Runnable releaseSlot) {}

    private final AdbDeviceProbe adbProbe;
    private final boolean isDefaultEnvGatedProbe;
    private final RemoteAndroidSessionLauncher adbSessionLauncher;
    private final RemoteAndroidSessionLauncher relaySessionLauncher;
    private volatile long adbProbeTtlMs;
    private volatile long lastAdbRefreshNanos = 0L;
    private volatile boolean adbCachePopulated = false;
    private volatile Runnable onAdbRefreshComplete;
    private final AtomicBoolean adbRefreshInFlight = new AtomicBoolean(false);
    private volatile Map<String, TetheredAndroidDevice> localAdbDevicesByPeerId =
            Collections.emptyMap();
    private static final int MAX_TRACKED_LAST_SEEN_PEERS = 256;

    private final AtomicInteger reservedSessions = new AtomicInteger(0);
    private final ConcurrentHashMap<String, SessionEntry> activeSessions =
            new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> lastSeenEpochMsByPeerId =
            new ConcurrentHashMap<>();

    public AndroidFleetHostBridge() {
        this(defaultEnvGatedAdbProbe(), null, null, DEFAULT_ADB_PROBE_TTL_MS, true);
    }

    public AndroidFleetHostBridge(AdbDeviceProbe adbProbe) {
        this(adbProbe, null, null, 0L, false);
    }

    public AndroidFleetHostBridge(
            AdbDeviceProbe adbProbe,
            RemoteAndroidSessionLauncher adbSessionLauncher,
            RemoteAndroidSessionLauncher relaySessionLauncher) {
        this(adbProbe, adbSessionLauncher, relaySessionLauncher, 0L, false);
    }

    public AndroidFleetHostBridge(
            AdbDeviceProbe adbProbe,
            RemoteAndroidSessionLauncher adbSessionLauncher,
            RemoteAndroidSessionLauncher relaySessionLauncher,
            long adbProbeTtlMs) {
        this(adbProbe, adbSessionLauncher, relaySessionLauncher, adbProbeTtlMs, false);
    }

    private AndroidFleetHostBridge(
            AdbDeviceProbe adbProbe,
            RemoteAndroidSessionLauncher adbSessionLauncher,
            RemoteAndroidSessionLauncher relaySessionLauncher,
            long adbProbeTtlMs,
            boolean isDefaultEnvGatedProbe) {
        this.adbProbe = (adbProbe == null) ? List::of : adbProbe;
        this.adbSessionLauncher = adbSessionLauncher;
        this.relaySessionLauncher = relaySessionLauncher;
        this.adbProbeTtlMs = Math.max(0L, adbProbeTtlMs);
        this.isDefaultEnvGatedProbe = isDefaultEnvGatedProbe;
    }

    void setAdbProbeTtlMs(long ttlMs) {
        this.adbProbeTtlMs = Math.max(0L, ttlMs);
    }

    public void setOnAdbRefreshComplete(Runnable listener) {
        this.onAdbRefreshComplete = listener;
    }

    private boolean isAdbDiscoveryEnabled() {
        return !isDefaultEnvGatedProbe || "1".equals(System.getenv(ENV_ENABLE_ADB_DISCOVERY));
    }

    public static AdbDeviceProbe defaultEnvGatedAdbProbe() {
        return () -> {
            if (!"1".equals(System.getenv(ENV_ENABLE_ADB_DISCOVERY))) {
                return List.of();
            }
            return probeLocalAdbDevices();
        };
    }

    private static List<TetheredAndroidDevice> probeLocalAdbDevices() {
        Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(
                List.of("adb", "devices", "-l"),
                null,
                null,
                ADB_PROBE_TIMEOUT_MS,
                ADB_PROBE_MAX_OUTPUT_BYTES);
        if (res.isEmpty() || !res.get().isSuccess()) {
            return List.of();
        }
        String[] lines = res.get().stdout().split("\\r?\\n");
        List<TetheredAndroidDevice> found = new ArrayList<>();
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("List of devices") || line.startsWith("*")) {
                continue;
            }
            String[] tokens = line.split("\\s+");
            if (tokens.length < 2) {
                continue;
            }
            String serial = tokens[0];
            if (!SAFE_SERIAL_RE.matcher(serial).matches()) {
                continue;
            }
            String state = tokens[1].toLowerCase(Locale.ROOT);
            boolean online = "device".equals(state);
            String modelLabel = "Android USB";
            for (int i = 2; i < tokens.length; i++) {
                if (tokens[i].startsWith("model:") && tokens[i].length() > 6) {
                    modelLabel = tokens[i].substring(6).replace('_', ' ');
                    break;
                }
            }
            found.add(new TetheredAndroidDevice(serial, modelLabel, false, online));
        }
        return found;
    }

    public List<PeerHost> buildFleetHostPeers(
            Map<String, FleetMeshPeerHandoffFrame> meshPeers,
            Collection<MultiDeviceAllowlistStore.PairedDevice> allowlistedDevices) {
        return buildFleetHostPeers(meshPeers, allowlistedDevices, null);
    }

    public List<PeerHost> buildFleetHostPeers(
            Map<String, FleetMeshPeerHandoffFrame> meshPeers,
            Collection<MultiDeviceAllowlistStore.PairedDevice> allowlistedDevices,
            Map<String, NormalizedFleetHostDescriptor> normalizedDescriptors) {
        return buildFleetHostPeers(meshPeers, allowlistedDevices, normalizedDescriptors, Collections.emptySet());
    }

    public List<PeerHost> buildFleetHostPeers(
            Map<String, FleetMeshPeerHandoffFrame> meshPeers,
            Collection<MultiDeviceAllowlistStore.PairedDevice> allowlistedDevices,
            Map<String, NormalizedFleetHostDescriptor> normalizedDescriptors,
            Set<String> livePairedDeviceIds) {
        Map<String, PeerHost> merged = new HashMap<>();
        Set<String> liveSpkis = new HashSet<>();
        long nowEpochMs = System.currentTimeMillis();

        Map<String, NormalizedFleetHostDescriptor> descriptorBySpki = new HashMap<>();
        if (normalizedDescriptors != null) {
            for (NormalizedFleetHostDescriptor desc : normalizedDescriptors.values()) {
                if (desc != null) {
                    NormalizedFleetHostDescriptor prev = descriptorBySpki.get(desc.spkiSha256());
                    if (prev == null || desc.lastSeenEpochMs() > prev.lastSeenEpochMs()
                            || (desc.lastSeenEpochMs() == prev.lastSeenEpochMs()
                                    && desc.deviceNickname().compareTo(prev.deviceNickname()) < 0)) {
                        descriptorBySpki.put(desc.spkiSha256(), desc);
                    }
                }
            }
        }

        if (meshPeers != null) {
            for (FleetMeshPeerHandoffFrame frame : meshPeers.values()) {
                if (frame == null) {
                    continue;
                }
                final String normalizedId;
                final PeerHost peer;
                try {
                    normalizedId = FleetHostPeerContract.validatePeerId(frame.deviceId());
                    TransportState transport = mapTransport(frame.transport());
                    boolean online = frame.transport().isActiveBright();
                    long lastSeenMs;
                    if (online) {
                        recordPeerLastSeen(normalizedId, nowEpochMs);
                        lastSeenMs = nowEpochMs;
                    } else {
                        lastSeenMs = lastSeenEpochMsByPeerId.getOrDefault(normalizedId, 0L);
                    }
                    String leafSpki = frame.leafSpkiSha256();
                    NormalizedFleetHostDescriptor matchedDesc =
                            (leafSpki == null) ? null : descriptorBySpki.get(leafSpki.toLowerCase(Locale.ROOT));
                    String resolvedOs = (matchedDesc != null)
                            ? matchedDesc.osFamily()
                            : FleetHostPeerContract.OS_ANDROID;
                    HostKind resolvedKind = (matchedDesc != null)
                            ? matchedDesc.hostKind()
                            : HostKind.ANDROID_FLEET_PEER;
                    String resolvedCalver = (matchedDesc != null)
                            ? matchedDesc.calverVersion()
                            : "";
                    peer = new PeerHost(
                            normalizedId,
                            frame.nickname(),
                            resolvedOs,
                            resolvedKind,
                            transport,
                            online,
                            false,
                            frame.streamFps(),
                            frame.generationEpoch(),
                            lastSeenMs,
                            resolvedCalver);
                } catch (IllegalArgumentException ignored) {
                    continue;
                }
                merged.put(peer.peerId(), peer);
                String leafSpki = frame.leafSpkiSha256();
                if (leafSpki != null && leafSpki.length() >= 12) {
                    liveSpkis.add(leafSpki.toLowerCase(Locale.ROOT));
                }
            }
        }

        if (normalizedDescriptors != null) {
            for (NormalizedFleetHostDescriptor desc : descriptorBySpki.values()) {
                if (liveSpkis.contains(desc.spkiSha256())) {
                    continue;
                }
                String peerId = desc.deriveZeroPiiPeerId();
                if (merged.containsKey(peerId)) {
                    continue;
                }
                long lastSeenMs = desc.lastSeenEpochMs();
                if (desc.online()) {
                    long effective = lastSeenMs > 0L ? lastSeenMs : nowEpochMs;
                    recordPeerLastSeen(peerId, effective);
                    lastSeenMs = effective;
                } else if (lastSeenMs <= 0L) {
                    lastSeenMs = lastSeenEpochMsByPeerId.getOrDefault(peerId, 0L);
                }
                PeerHost normalizedPeer = new PeerHost(
                        peerId,
                        desc.deviceNickname(),
                        desc.osFamily(),
                        desc.hostKind(),
                        desc.transport(),
                        desc.online(),
                        false,
                        0,
                        0L,
                        lastSeenMs,
                        desc.calverVersion());
                merged.put(normalizedPeer.peerId(), normalizedPeer);
                liveSpkis.add(desc.spkiSha256());
            }
        }

        Map<String, TetheredAndroidDevice> refreshedAdb = refreshLocalAdbDevices();
        for (Map.Entry<String, TetheredAndroidDevice> entry : refreshedAdb.entrySet()) {
            String peerId = entry.getKey();
            TetheredAndroidDevice dev = entry.getValue();
            long lastSeenMs;
            if (dev.online()) {
                recordPeerLastSeen(peerId, nowEpochMs);
                lastSeenMs = nowEpochMs;
            } else {
                lastSeenMs = lastSeenEpochMsByPeerId.getOrDefault(peerId, 0L);
            }
            PeerHost adbPeer = new PeerHost(
                    peerId,
                    dev.sanitizedModelLabel(),
                    FleetHostPeerContract.OS_ANDROID,
                    HostKind.ANDROID_ADB,
                    dev.online() ? TransportState.ADB_USB : TransportState.OFFLINE,
                    dev.online(),
                    dev.shizukuReady(),
                    0,
                    0L,
                    lastSeenMs);
            merged.put(adbPeer.peerId(), adbPeer);
        }

        if (allowlistedDevices != null) {
            Map<String, Integer> activeSpkiCounts = new HashMap<>();
            for (MultiDeviceAllowlistStore.PairedDevice d : allowlistedDevices) {
                if (d != null && !d.revoked() && d.clientSpkiSha256Hex() != null) {
                    String k = d.clientSpkiSha256Hex().toLowerCase(Locale.ROOT);
                    activeSpkiCounts.put(k, activeSpkiCounts.getOrDefault(k, 0) + 1);
                }
            }
            Set<String> liveIds = (livePairedDeviceIds == null) ? Collections.emptySet() : livePairedDeviceIds;
            for (MultiDeviceAllowlistStore.PairedDevice paired : allowlistedDevices) {
                if (paired == null || paired.revoked()) {
                    continue;
                }
                String spki = paired.clientSpkiSha256Hex();
                if (spki == null || spki.length() < 12) {
                    continue;
                }
                String spkiLower = spki.toLowerCase(Locale.ROOT);
                boolean sharedSpki = activeSpkiCounts.getOrDefault(spkiLower, 0) > 1;
                boolean isOnlineById = liveIds.contains(paired.deviceId());
                if (!isOnlineById && !sharedSpki && liveSpkis.contains(spkiLower)) {
                    continue;
                }
                String peerId = deriveZeroPiiPairedPeerId(paired, sharedSpki);
                if (merged.containsKey(peerId)) {
                    continue;
                }
                long fallbackLastSeen = paired.addedAtEpochMs() > 0L ? paired.addedAtEpochMs() : 0L;
                long lastSeenMs;
                if (isOnlineById) {
                    recordPeerLastSeen(peerId, nowEpochMs);
                    lastSeenMs = nowEpochMs;
                } else {
                    lastSeenMs = lastSeenEpochMsByPeerId.getOrDefault(peerId, fallbackLastSeen);
                }
                String normalizedOs = FleetHostPeerContract.normalizeOsFamily(paired.osFamily());
                HostKind pairedKind = FleetHostPeerContract.OS_ANDROID.equals(normalizedOs)
                        ? HostKind.ANDROID_FLEET_PEER
                        : HostKind.WORKSTATION;
                PeerHost pairedPeer = new PeerHost(
                        peerId,
                        paired.label(),
                        normalizedOs,
                        pairedKind,
                        isOnlineById ? TransportState.LAN_MTLS_DIRECT : TransportState.OFFLINE,
                        isOnlineById,
                        false,
                        0,
                        0L,
                        lastSeenMs);
                merged.put(pairedPeer.peerId(), pairedPeer);
            }
        }

        List<PeerHost> sorted = new ArrayList<>(merged.values());
        sorted.sort(Comparator.comparing(PeerHost::peerId)
                .thenComparing(p -> p.hostKind().name()));
        return sorted.isEmpty() ? List.of() : Collections.unmodifiableList(sorted);
    }

    private void recordPeerLastSeen(String peerId, long epochMs) {
        if (peerId == null || epochMs <= 0L) {
            return;
        }
        if (lastSeenEpochMsByPeerId.size() >= MAX_TRACKED_LAST_SEEN_PEERS
                && !lastSeenEpochMsByPeerId.containsKey(peerId)) {
            String oldestKey = null;
            long oldestTs = Long.MAX_VALUE;
            for (Map.Entry<String, Long> e : lastSeenEpochMsByPeerId.entrySet()) {
                if (e.getValue() < oldestTs) {
                    oldestTs = e.getValue();
                    oldestKey = e.getKey();
                }
            }
            if (oldestKey != null) {
                lastSeenEpochMsByPeerId.remove(oldestKey, oldestTs);
            }
        }
        lastSeenEpochMsByPeerId.put(peerId, epochMs);
    }

    public List<String> resolveAdbShellCommand(
            String targetPeerId, int cols, int rows, String requestedShell) {
        String safePeerId = FleetHostPeerContract.validatePeerId(targetPeerId);
        TetheredAndroidDevice device = localAdbDevicesByPeerId.get(safePeerId);
        if (device == null) {
            Map<String, TetheredAndroidDevice> refreshed;
            if (localAdbDevicesByPeerId.isEmpty() && !adbCachePopulated && isAdbDiscoveryEnabled()) {
                refreshed = executeAdbProbeAndSwap();
            } else {
                refreshed = refreshLocalAdbDevices();
            }
            device = refreshed.get(safePeerId);
        }
        if (device == null) {
            throw new IllegalArgumentException("Unknown ADB target host: " + safePeerId);
        }
        if (!device.online()) {
            throw new IllegalArgumentException("ADB target host is offline: " + safePeerId);
        }
        String localSerial = device.localSerial();
        if (!SAFE_SERIAL_RE.matcher(localSerial).matches()) {
            throw new IllegalArgumentException("Rejected unsafe ADB serial");
        }
        int safeCols = Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
        int safeRows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
        String safeShell = validateAndroidShellPath(requestedShell);
        String remoteCmd = "stty cols " + safeCols + " rows " + safeRows
                + " 2>/dev/null; exec " + safeShell + " -i";
        return List.of("adb", "-s", localSerial, "shell", remoteCmd);
    }

    public String displayNameForAdbPeer(String targetPeerId) {
        if (targetPeerId == null) {
            return "Android USB";
        }
        String safePeerId = targetPeerId.trim().toLowerCase(Locale.ROOT);
        TetheredAndroidDevice dev = localAdbDevicesByPeerId.get(safePeerId);
        return (dev != null) ? dev.sanitizedModelLabel() : safePeerId;
    }

    public FleetMeshPeerHandoffFrame validateRelayTarget(
            String targetPeerId, Map<String, FleetMeshPeerHandoffFrame> meshPeers) {
        String safePeerId = FleetHostPeerContract.validatePeerId(targetPeerId);
        if (meshPeers == null || meshPeers.isEmpty()) {
            throw new IllegalArgumentException("No live Android fleet peers available");
        }
        FleetMeshPeerHandoffFrame frame = meshPeers.get(safePeerId);
        if (frame == null) {
            throw new IllegalArgumentException("Unknown Android fleet peer: " + safePeerId);
        }
        if (!frame.transport().isActiveBright()) {
            throw new SecurityException("Android fleet peer is not online: " + safePeerId);
        }
        return frame;
    }

    public boolean hasRelaySessionLauncher() {
        return relaySessionLauncher != null;
    }

    public boolean hasActiveSession(String sessionId) {
        return sessionId != null && activeSessions.containsKey(sessionId);
    }

    public List<SessionSummary> listActiveSessionSummaries() {
        if (activeSessions.isEmpty()) {
            return List.of();
        }
        List<SessionSummary> out = new ArrayList<>(activeSessions.size());
        for (SessionEntry entry : activeSessions.values()) {
            SessionSummary s = entry.handle().summary();
            if (s != null) {
                out.add(s);
            }
        }
        out.sort(Comparator.comparingLong(SessionSummary::createdEpochMillis)
                .thenComparing(SessionSummary::sessionId));
        return out;
    }

    public SessionSummary launchAdbSession(
            String targetPeerId,
            int cols,
            int rows,
            String requestedShell,
            BiConsumer<String, byte[]> onOutput,
            BiConsumer<String, Integer> onExit) throws IOException {
        reserveSessionSlot();
        AtomicBoolean slotReleased = new AtomicBoolean(false);
        Runnable releaseSlotOnce = () -> {
            if (slotReleased.compareAndSet(false, true)) {
                reservedSessions.decrementAndGet();
            }
        };
        try {
            String safePeerId = FleetHostPeerContract.validatePeerId(targetPeerId);
            List<String> argv = resolveAdbShellCommand(safePeerId, cols, rows, requestedShell);
            String displayName = displayNameForAdbPeer(safePeerId);
            String sessionId = "adb-" + UUID.randomUUID().toString().substring(0, 8);
            String title = FleetHostPeerContract.sanitizeDisplayName(
                    "Android \u00B7 " + displayName, safePeerId);
            // Preserve middle dot in display title when printable
            String fullTitle = "Android \u00B7 " + displayName;
            int safeCols = Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
            int safeRows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
            AtomicBoolean exitedBeforePut = new AtomicBoolean(false);

            IntConsumer wrappedExit = code -> {
                exitedBeforePut.set(true);
                activeSessions.remove(sessionId);
                releaseSlotOnce.run();
                if (onExit != null) {
                    onExit.accept(sessionId, Integer.valueOf(code));
                }
            };
            LaunchRequest req = new LaunchRequest(
                    sessionId,
                    HostKind.ANDROID_ADB,
                    safePeerId,
                    displayName,
                    fullTitle.length() > 64 ? title : fullTitle,
                    argv,
                    safeCols,
                    safeRows,
                    onOutput == null ? bytes -> {} : bytes -> onOutput.accept(sessionId, bytes),
                    wrappedExit);
            RemoteSessionHandle handle = (adbSessionLauncher != null)
                    ? adbSessionLauncher.launch(req)
                    : spawnProcessSession(req, FleetHostPeerContract.BACKEND_ANDROID_ADB);
            activeSessions.put(sessionId, new SessionEntry(handle, releaseSlotOnce));
            if (exitedBeforePut.get()) {
                activeSessions.remove(sessionId);
                releaseSlotOnce.run();
            }
            return handle.summary();
        } catch (Throwable t) {
            releaseSlotOnce.run();
            throw t;
        }
    }

    public SessionSummary launchRelayPeerSession(
            FleetMeshPeerHandoffFrame peerFrame,
            int cols,
            int rows,
            BiConsumer<String, byte[]> onOutput,
            BiConsumer<String, Integer> onExit) throws IOException {
        Objects.requireNonNull(peerFrame, "peerFrame must not be null");
        if (relaySessionLauncher == null) {
            throw new UnsupportedOperationException("Android fleet peer relay hop not configured");
        }
        reserveSessionSlot();
        AtomicBoolean slotReleased = new AtomicBoolean(false);
        Runnable releaseSlotOnce = () -> {
            if (slotReleased.compareAndSet(false, true)) {
                reservedSessions.decrementAndGet();
            }
        };
        try {
            String sessionId = "peer-" + UUID.randomUUID().toString().substring(0, 8);
            String displayName = FleetHostPeerContract.sanitizeDisplayName(
                    peerFrame.nickname(), peerFrame.deviceId());
            String title = "Android \u00B7 " + displayName;
            int safeCols = Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
            int safeRows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
            AtomicBoolean exitedBeforePut = new AtomicBoolean(false);
            IntConsumer wrappedExit = code -> {
                exitedBeforePut.set(true);
                activeSessions.remove(sessionId);
                releaseSlotOnce.run();
                if (onExit != null) {
                    onExit.accept(sessionId, Integer.valueOf(code));
                }
            };
            LaunchRequest req = new LaunchRequest(
                    sessionId,
                    HostKind.ANDROID_FLEET_PEER,
                    peerFrame.deviceId(),
                    displayName,
                    title,
                    List.of(),
                    safeCols,
                    safeRows,
                    onOutput == null ? bytes -> {} : bytes -> onOutput.accept(sessionId, bytes),
                    wrappedExit);
            RemoteSessionHandle handle = relaySessionLauncher.launch(req);
            activeSessions.put(sessionId, new SessionEntry(handle, releaseSlotOnce));
            if (exitedBeforePut.get()) {
                activeSessions.remove(sessionId);
                releaseSlotOnce.run();
            }
            return handle.summary();
        } catch (Throwable t) {
            releaseSlotOnce.run();
            throw t;
        }
    }

    public void sendInput(String sessionId, byte[] data) throws IOException {
        RemoteSessionHandle handle = requireSession(sessionId);
        handle.sendInput(data == null ? new byte[0] : data);
    }

    public void resizeSession(String sessionId, int cols, int rows) throws IOException {
        RemoteSessionHandle handle = requireSession(sessionId);
        int safeCols = Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
        int safeRows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
        handle.resize(safeCols, safeRows);
    }

    public void sendSignal(String sessionId, String signal) throws IOException {
        RemoteSessionHandle handle = requireSession(sessionId);
        handle.sendSignal(signal);
    }

    public boolean stopSession(String sessionId, boolean force) throws IOException {
        SessionEntry entry = activeSessions.remove(sessionId);
        if (entry == null) {
            return false;
        }
        try {
            return entry.handle().stop(force);
        } finally {
            entry.releaseSlot().run();
        }
    }

    public void closeAllSessions() {
        List<SessionEntry> entries = new ArrayList<>(activeSessions.values());
        activeSessions.clear();
        for (SessionEntry entry : entries) {
            try {
                entry.handle().stop(true);
            } catch (IOException ignored) {
            } finally {
                entry.releaseSlot().run();
            }
        }
    }

    private RemoteSessionHandle requireSession(String sessionId) {
        SessionEntry entry = (sessionId == null) ? null : activeSessions.get(sessionId);
        if (entry == null) {
            throw new IllegalArgumentException("Unknown remote Android session: " + sessionId);
        }
        return entry.handle();
    }

    private void reserveSessionSlot() {
        while (true) {
            int current = reservedSessions.get();
            if (current >= MAX_REMOTE_SESSIONS) {
                throw new IllegalStateException(
                        "Maximum remote Android sessions reached (" + MAX_REMOTE_SESSIONS + ")");
            }
            if (reservedSessions.compareAndSet(current, current + 1)) {
                return;
            }
        }
    }

    private Map<String, TetheredAndroidDevice> refreshLocalAdbDevices() {
        long ttlMs = this.adbProbeTtlMs;
        if (ttlMs <= 0L) {
            return executeAdbProbeAndSwap();
        }
        if (isDefaultEnvGatedProbe && !"1".equals(System.getenv(ENV_ENABLE_ADB_DISCOVERY))) {
            localAdbDevicesByPeerId = Collections.emptyMap();
            lastAdbRefreshNanos = System.nanoTime();
            adbCachePopulated = true;
            return Collections.emptyMap();
        }
        long nowNanos = System.nanoTime();
        boolean stale = !adbCachePopulated
                || (nowNanos - lastAdbRefreshNanos) >= TimeUnit.MILLISECONDS.toNanos(ttlMs);
        if (stale && adbRefreshInFlight.compareAndSet(false, true)) {
            Thread worker = new Thread(() -> {
                boolean changed = false;
                try {
                    Map<String, TetheredAndroidDevice> prev = localAdbDevicesByPeerId;
                    Map<String, TetheredAndroidDevice> next = executeAdbProbeAndSwap();
                    changed = !prev.equals(next);
                } catch (RuntimeException ignored) {
                    lastAdbRefreshNanos = System.nanoTime();
                    adbCachePopulated = true;
                } finally {
                    adbRefreshInFlight.set(false);
                }
                if (changed) {
                    Runnable listener = this.onAdbRefreshComplete;
                    if (listener != null) {
                        listener.run();
                    }
                }
            }, "chaosterm-adb-probe");
            worker.setDaemon(true);
            worker.start();
        }
        return localAdbDevicesByPeerId;
    }

    private Map<String, TetheredAndroidDevice> executeAdbProbeAndSwap() {
        List<TetheredAndroidDevice> devices = adbProbe.listTetheredDevices();
        Map<String, TetheredAndroidDevice> next = new HashMap<>();
        if (devices != null) {
            for (TetheredAndroidDevice dev : devices) {
                if (dev == null) {
                    continue;
                }
                String peerId = FleetHostPeerContract.deriveZeroPiiAdbPeerId(dev.localSerial());
                next.put(peerId, dev);
            }
        }
        Map<String, TetheredAndroidDevice> unmodifiable = next.isEmpty()
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(next);
        localAdbDevicesByPeerId = unmodifiable;
        lastAdbRefreshNanos = System.nanoTime();
        adbCachePopulated = true;
        return unmodifiable;
    }

    private static String validateAndroidShellPath(String requestedShell) {
        if (requestedShell == null || requestedShell.trim().isEmpty()) {
            return DEFAULT_ANDROID_SHELL;
        }
        String trimmed = requestedShell.trim();
        if (!SAFE_ANDROID_SHELL_RE.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Disallowed Android shell path");
        }
        for (String segment : trimmed.split("/")) {
            if ("..".equals(segment)) {
                throw new IllegalArgumentException("Disallowed Android shell path traversal");
            }
        }
        return trimmed;
    }

    private static String deriveZeroPiiPairedPeerId(
            MultiDeviceAllowlistStore.PairedDevice paired, boolean sharedSpki) {
        String spki = paired.clientSpkiSha256Hex();
        if (spki == null || spki.length() < 12) {
            return "paired-unknown";
        }
        String spkiPrefix = spki.substring(0, 12).toLowerCase(Locale.ROOT);
        String rawId = paired.deviceId() == null ? "" : paired.deviceId().toLowerCase(Locale.ROOT);
        if (rawId.startsWith("dev-") && rawId.endsWith("-" + spkiPrefix)
                && FleetHostPeerContract.isValidPeerId(rawId)) {
            return rawId;
        }
        if (sharedSpki && !rawId.isEmpty()) {
            String disambiguator = sha256HexLower(spki.toLowerCase(Locale.ROOT) + "|" + rawId)
                    .substring(0, 8);
            return "paired-" + spkiPrefix + "-" + disambiguator;
        }
        return "paired-" + spkiPrefix;
    }

    private static String sha256HexLower(String input) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static TransportState mapTransport(FleetMeshPeerHandoffFrame.LinkTransport transport) {
        if (transport == null) {
            return TransportState.OFFLINE;
        }
        return switch (transport) {
            case LAN_MTLS_DIRECT -> TransportState.LAN_MTLS_DIRECT;
            case E2EE_BLIND_RELAY -> TransportState.E2EE_BLIND_RELAY;
            case IDLE_LINK_REST, OFFLINE_DOCTOR -> TransportState.OFFLINE;
        };
    }

    private static RemoteSessionHandle spawnProcessSession(LaunchRequest req, String backend)
            throws IOException {
        ProcessBuilder pb = new ProcessBuilder(req.commandArgv());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        long createdAtMs = System.currentTimeMillis();
        AtomicBoolean stopped = new AtomicBoolean(false);
        SessionSummary initialSummary = new SessionSummary(
                req.sessionId(),
                req.title(),
                "/",
                req.cols(),
                req.rows(),
                backend,
                true,
                0,
                "",
                createdAtMs);

        Thread pumpThread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream in = process.getInputStream()) {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) {
                        req.onOutput().accept(Arrays.copyOf(buf, n));
                    }
                }
            } catch (IOException ignored) {
            } finally {
                int exitCode = -1;
                try {
                    exitCode = process.waitFor();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                if (stopped.compareAndSet(false, true)) {
                    req.onExit().accept(exitCode);
                }
            }
        }, "chaosterm-adb-pump-" + req.sessionId());
        pumpThread.setDaemon(true);
        pumpThread.start();

        OutputStream procIn = process.getOutputStream();
        return new RemoteSessionHandle() {
            @Override
            public SessionSummary summary() {
                return new SessionSummary(
                        initialSummary.sessionId(),
                        initialSummary.title(),
                        initialSummary.cwd(),
                        initialSummary.cols(),
                        initialSummary.rows(),
                        initialSummary.backend(),
                        process.isAlive(),
                        process.isAlive() ? 0 : process.exitValue(),
                        "",
                        initialSummary.createdEpochMillis());
            }

            @Override
            public void sendInput(byte[] data) throws IOException {
                synchronized (procIn) {
                    procIn.write(data);
                    procIn.flush();
                }
            }

            @Override
            public void resize(int cols, int rows) {
                // Direct adb pipe transport does not expose local TIOCSWINSZ.
            }

            @Override
            public void sendSignal(String signal) throws IOException {
                if ("SIGINT".equalsIgnoreCase(signal) || "INT".equalsIgnoreCase(signal)) {
                    sendInput(new byte[]{0x03});
                } else if ("SIGTERM".equalsIgnoreCase(signal) || "TERM".equalsIgnoreCase(signal)) {
                    stop(false);
                }
            }

            @Override
            public boolean stop(boolean force) {
                if (force) {
                    process.destroyForcibly();
                } else {
                    process.destroy();
                }
                try {
                    if (!process.waitFor(2, TimeUnit.SECONDS)) {
                        process.destroyForcibly();
                        process.waitFor(2, TimeUnit.SECONDS);
                    }
                } catch (InterruptedException e) {
                    process.destroyForcibly();
                    Thread.currentThread().interrupt();
                } finally {
                    closeQuietly(procIn);
                    closeQuietly(process.getInputStream());
                }
                if (stopped.compareAndSet(false, true)) {
                    int code = process.isAlive() ? -1 : process.exitValue();
                    req.onExit().accept(code);
                }
                return true;
            }
        };
    }

    private static void closeQuietly(Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException ignored) {
        }
    }
}
