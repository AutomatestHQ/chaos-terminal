package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Zero-dependency, zero-desugar wire contract for Android and workstation fleet host snapshots
 * and remote target host selection across {@link WsEnvelope#TYPE_FLEET_HOSTS_REQUEST},
 * {@link WsEnvelope#TYPE_FLEET_HOSTS_SNAPSHOT}, and {@link WsEnvelope#TYPE_SESSION_START}.
 */
public final class FleetHostPeerContract {

    public static final String SCHEMA = "fleet-hosts-snapshot/v1";
    public static final int MAX_SNAPSHOT_JSON_CHARS = 4096;
    public static final int MAX_PEERS = 32;
    public static final int MAX_DISPLAY_NAME_CHARS = 48;
    public static final int MAX_STREAM_FPS = 120;
    public static final int MAX_TARGET_JSON_CHARS = 512;

    public static final String BACKEND_ANDROID_ADB = "android-adb";
    public static final String BACKEND_ANDROID_FLEET_PEER = "android-fleet-peer";

    public static final String OS_ANDROID = "android";
    public static final String OS_LINUX = "linux";
    public static final String OS_MACOS = "macos";
    public static final String OS_WINDOWS = "windows";
    public static final String OS_LOCAL = "local";

    private static final Pattern PEER_ID_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9._-]{1,63}$");
    private static final Comparator<PeerHost> PEER_ORDER = new Comparator<PeerHost>() {
        @Override
        public int compare(PeerHost a, PeerHost b) {
            int cmp = a.peerId().compareTo(b.peerId());
            if (cmp != 0) {
                return cmp;
            }
            return a.hostKind().name().compareTo(b.hostKind().name());
        }
    };

    private FleetHostPeerContract() {
    }

    public enum HostKind {
        WORKSTATION,
        ANDROID_ADB,
        ANDROID_FLEET_PEER;

        public static HostKind fromWire(String raw) {
            if (raw == null) {
                return WORKSTATION;
            }
            String norm = raw.trim().toUpperCase(Locale.ROOT);
            if ("ANDROID_ADB".equals(norm)) {
                return ANDROID_ADB;
            }
            if ("ANDROID_FLEET_PEER".equals(norm)) {
                return ANDROID_FLEET_PEER;
            }
            return WORKSTATION;
        }
    }

    public enum TransportState {
        LAN_MTLS_DIRECT("LAN"),
        E2EE_BLIND_RELAY("Relay"),
        ADB_USB("USB ADB"),
        OFFLINE("Offline");

        private final String badgeLabel;

        TransportState(String badgeLabel) {
            this.badgeLabel = badgeLabel;
        }

        public String badgeLabel() {
            return badgeLabel;
        }

        public static TransportState fromWire(String raw) {
            if (raw == null) {
                return OFFLINE;
            }
            String norm = raw.trim().toUpperCase(Locale.ROOT);
            if ("LAN_MTLS_DIRECT".equals(norm)) {
                return LAN_MTLS_DIRECT;
            }
            if ("E2EE_BLIND_RELAY".equals(norm)) {
                return E2EE_BLIND_RELAY;
            }
            if ("ADB_USB".equals(norm)) {
                return ADB_USB;
            }
            return OFFLINE;
        }
    }

    public record PeerHost(
            String peerId,
            String displayName,
            String osFamily,
            HostKind hostKind,
            TransportState transport,
            boolean online,
            boolean shizukuReady,
            int streamFps,
            long generationEpoch,
            long lastSeenEpochMs) {

        public PeerHost(
                String peerId,
                String displayName,
                String osFamily,
                HostKind hostKind,
                TransportState transport,
                boolean online,
                boolean shizukuReady,
                int streamFps,
                long generationEpoch) {
            this(
                    peerId,
                    displayName,
                    osFamily,
                    hostKind,
                    transport,
                    online,
                    shizukuReady,
                    streamFps,
                    generationEpoch,
                    0L);
        }

        public PeerHost {
            peerId = validatePeerId(peerId);
            hostKind = (hostKind == null) ? HostKind.WORKSTATION : hostKind;
            transport = (transport == null) ? TransportState.OFFLINE : transport;
            osFamily = normalizeOsFamily(osFamily);
            displayName = sanitizeDisplayName(displayName, peerId);
            streamFps = clampInt(streamFps, 0, MAX_STREAM_FPS);
            generationEpoch = generationEpoch < 0L ? 0L : generationEpoch;
            lastSeenEpochMs = lastSeenEpochMs < 0L ? 0L : lastSeenEpochMs;
        }
    }

    public record TargetHostSpec(String targetHostId, HostKind hostKind) {
        public TargetHostSpec {
            targetHostId = validatePeerId(targetHostId);
            Objects.requireNonNull(hostKind, "hostKind must not be null");
        }
    }

    public static String deriveZeroPiiAdbPeerId(String rawSerial) {
        if (rawSerial == null) {
            throw new IllegalArgumentException("rawSerial must not be null");
        }
        String trimmed = rawSerial.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("rawSerial must not be blank");
        }
        String digest = LockHashEngine.sha256Hex(trimmed);
        return "adb-" + digest.substring(0, 12);
    }

    public static boolean isValidPeerId(String candidate) {
        return candidate != null && PEER_ID_PATTERN.matcher(candidate).matches();
    }

    public static String validatePeerId(String candidate) {
        if (candidate == null) {
            throw new IllegalArgumentException("peerId must not be null");
        }
        String normalized = candidate.trim().toLowerCase(Locale.ROOT);
        if (!PEER_ID_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException("Invalid peerId");
        }
        return normalized;
    }

    public static String normalizeOsFamily(String raw) {
        if (raw == null) {
            return OS_LOCAL;
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (OS_ANDROID.equals(norm)) {
            return OS_ANDROID;
        }
        if (OS_LINUX.equals(norm)) {
            return OS_LINUX;
        }
        if (OS_MACOS.equals(norm)) {
            return OS_MACOS;
        }
        if (OS_WINDOWS.equals(norm)) {
            return OS_WINDOWS;
        }
        return OS_LOCAL;
    }

    public static String sanitizeDisplayName(String raw, String fallbackPeerId) {
        String source = (raw == null) ? "" : raw;
        StringBuilder sb = new StringBuilder(Math.min(MAX_DISPLAY_NAME_CHARS, source.length()));
        boolean pendingSpace = false;
        for (int i = 0; i < source.length() && sb.length() < MAX_DISPLAY_NAME_CHARS; i++) {
            char c = source.charAt(i);
            if (c == '\u2014' || c == '/' || c == '\\') {
                pendingSpace = sb.length() > 0;
                continue;
            }
            if (c < 0x20 || c > 0x7E) {
                continue;
            }
            if (c == ' ') {
                pendingSpace = sb.length() > 0;
                continue;
            }
            if (pendingSpace) {
                if (sb.length() + 1 >= MAX_DISPLAY_NAME_CHARS) {
                    break;
                }
                sb.append(' ');
                pendingSpace = false;
            }
            sb.append(c);
        }
        if (sb.length() == 0) {
            String fallback = (fallbackPeerId == null || fallbackPeerId.trim().isEmpty())
                    ? "host"
                    : fallbackPeerId.trim();
            return fallback.length() > MAX_DISPLAY_NAME_CHARS
                    ? fallback.substring(0, MAX_DISPLAY_NAME_CHARS)
                    : fallback;
        }
        return sb.toString();
    }

    public static String encodeTargetHostJson(TargetHostSpec spec) {
        Objects.requireNonNull(spec, "spec must not be null");
        StringBuilder sb = new StringBuilder(96);
        sb.append("{\"targetHostId\":");
        StrictJson.appendEscapedString(sb, spec.targetHostId());
        sb.append(",\"hostKind\":");
        StrictJson.appendEscapedString(sb, spec.hostKind().name());
        sb.append('}');
        return sb.toString();
    }

    public static TargetHostSpec decodeTargetHostJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        if (json.length() > MAX_TARGET_JSON_CHARS) {
            throw new IllegalArgumentException("target host JSON exceeds limit");
        }
        Map<String, Object> root = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_TARGET_JSON_CHARS, 4);
        String targetHostId = StrictJson.reqString(root, "targetHostId");
        String rawKind = StrictJson.reqString(root, "hostKind");
        HostKind kind = parseStrictHostKind(rawKind);
        return new TargetHostSpec(targetHostId, kind);
    }

    public static String encodeSnapshot(List<PeerHost> peers) {
        List<PeerHost> sorted = new ArrayList<PeerHost>();
        if (peers != null) {
            for (PeerHost p : peers) {
                if (p != null) {
                    sorted.add(p);
                }
            }
        }
        Collections.sort(sorted, PEER_ORDER);

        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"schema\":");
        StrictJson.appendEscapedString(sb, SCHEMA);
        sb.append(",\"peers\":[");
        int emitted = 0;
        for (int i = 0; i < sorted.size() && emitted < MAX_PEERS; i++) {
            String entry = encodePeerJson(sorted.get(i));
            int extraComma = (emitted > 0) ? 1 : 0;
            // Reserve 2 chars for closing "]}"
            if (sb.length() + extraComma + entry.length() + 2 > MAX_SNAPSHOT_JSON_CHARS) {
                break;
            }
            if (emitted > 0) {
                sb.append(',');
            }
            sb.append(entry);
            emitted++;
        }
        sb.append("]}");
        return sb.toString();
    }

    public static List<PeerHost> decodeSnapshot(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException("Fleet hosts snapshot JSON must not be blank");
        }
        if (json.length() > MAX_SNAPSHOT_JSON_CHARS) {
            throw new IllegalArgumentException(
                    "Fleet hosts snapshot exceeds " + MAX_SNAPSHOT_JSON_CHARS + " chars");
        }
        Map<String, Object> root = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_SNAPSHOT_JSON_CHARS, 8);
        String schema = StrictJson.reqString(root, "schema");
        if (!SCHEMA.equals(schema)) {
            throw new IllegalArgumentException("Unsupported fleet hosts snapshot schema: " + schema);
        }
        Object rawPeers = root.get("peers");
        if (!(rawPeers instanceof List<?> peerList)) {
            throw new IllegalArgumentException("Snapshot must contain a 'peers' array");
        }
        if (peerList.size() > MAX_PEERS) {
            throw new IllegalArgumentException("Snapshot peer count exceeds MAX_PEERS=" + MAX_PEERS);
        }
        Map<String, PeerHost> deduped = new LinkedHashMap<String, PeerHost>(peerList.size());
        for (Object item : peerList) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new IllegalArgumentException("Each peer entry must be a JSON object");
            }
            String peerId = StrictJson.reqString(m, "peerId");
            String displayName = StrictJson.optString(m, "displayName");
            String osFamily = StrictJson.optString(m, "osFamily");
            HostKind hostKind = HostKind.fromWire(StrictJson.optString(m, "hostKind"));
            TransportState transport = TransportState.fromWire(StrictJson.optString(m, "transport"));
            Boolean online = StrictJson.optBool(m, "online");
            Boolean shizukuReady = StrictJson.optBool(m, "shizukuReady");
            int streamFps = StrictJson.optIntOrDefault(m, "streamFps", 0);
            long generationEpoch = StrictJson.optLongOrDefault(m, "generationEpoch", 0L);
            long lastSeenEpochMs = StrictJson.optLongOrDefault(m, "lastSeenEpochMs", 0L);
            PeerHost peer = new PeerHost(
                    peerId,
                    displayName,
                    osFamily,
                    hostKind,
                    transport,
                    Boolean.TRUE.equals(online),
                    Boolean.TRUE.equals(shizukuReady),
                    streamFps,
                    generationEpoch,
                    lastSeenEpochMs);
            deduped.putIfAbsent(peer.peerId(), peer);
        }
        List<PeerHost> out = new ArrayList<PeerHost>(deduped.values());
        Collections.sort(out, PEER_ORDER);
        return out.isEmpty() ? Collections.<PeerHost>emptyList() : Collections.unmodifiableList(out);
    }

    private static String encodePeerJson(PeerHost peer) {
        StringBuilder sb = new StringBuilder(160);
        sb.append("{\"peerId\":");
        StrictJson.appendEscapedString(sb, peer.peerId());
        sb.append(",\"displayName\":");
        StrictJson.appendEscapedString(sb, peer.displayName());
        sb.append(",\"osFamily\":");
        StrictJson.appendEscapedString(sb, peer.osFamily());
        sb.append(",\"hostKind\":");
        StrictJson.appendEscapedString(sb, peer.hostKind().name());
        sb.append(",\"transport\":");
        StrictJson.appendEscapedString(sb, peer.transport().name());
        sb.append(",\"online\":").append(peer.online());
        sb.append(",\"shizukuReady\":").append(peer.shizukuReady());
        sb.append(",\"streamFps\":").append(peer.streamFps());
        sb.append(",\"generationEpoch\":").append(peer.generationEpoch());
        if (peer.lastSeenEpochMs() > 0L) {
            sb.append(",\"lastSeenEpochMs\":").append(peer.lastSeenEpochMs());
        }
        sb.append('}');
        return sb.toString();
    }

    private static HostKind parseStrictHostKind(String raw) {
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        if ("WORKSTATION".equals(norm)) {
            return HostKind.WORKSTATION;
        }
        if ("ANDROID_ADB".equals(norm)) {
            return HostKind.ANDROID_ADB;
        }
        if ("ANDROID_FLEET_PEER".equals(norm)) {
            return HostKind.ANDROID_FLEET_PEER;
        }
        throw new IllegalArgumentException("Unknown hostKind: " + raw);
    }

    private static int clampInt(int value, int min, int max) {
        if (value < min) {
            return min;
        }
        if (value > max) {
            return max;
        }
        return value;
    }
}
