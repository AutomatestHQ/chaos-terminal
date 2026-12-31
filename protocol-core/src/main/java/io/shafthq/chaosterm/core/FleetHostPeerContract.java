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
    public static final String DESCRIPTOR_SCHEMA = "chaos-fleet-host-descriptor/v1";
    public static final String WAKE_SCHEMA = "chaos-fleet-wake/v1";
    public static final String WAKE_TRANSCRIPT_PREFIX = "CHAOSTERM_FLEET_WAKE_V1";
    public static final int MAX_SNAPSHOT_JSON_CHARS = 4096;
    public static final int MAX_DESCRIPTOR_JSON_CHARS = 1024;
    public static final int MAX_WAKE_JSON_CHARS = 2048;
    public static final int MAX_PEERS = 32;
    public static final int MAX_DISPLAY_NAME_CHARS = 48;
    public static final int MAX_STREAM_FPS = 120;
    public static final int MAX_TARGET_JSON_CHARS = 512;
    public static final long MAX_WAKE_AGE_MS = 120_000L;
    public static final long MAX_WAKE_FUTURE_SKEW_MS = 30_000L;

    public static final String BACKEND_ANDROID_ADB = "android-adb";
    public static final String BACKEND_ANDROID_FLEET_PEER = "android-fleet-peer";

    public static final String OS_ANDROID = "android";
    public static final String OS_IOS = "ios";
    public static final String OS_LINUX = "linux";
    public static final String OS_MACOS = "macos";
    public static final String OS_WINDOWS = "windows";
    public static final String OS_LOCAL = "local";

    private static final Pattern PEER_ID_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9._-]{1,63}$");
    private static final Pattern DEVICE_NICKNAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,31}$");
    private static final Pattern HANDSET_MODEL_CODE_PATTERN =
            Pattern.compile("^[a-z]\\d{2}(?:ultra|plus|fe|edge)?$");
    private static final Pattern HEX64_PATTERN = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern HEX16_PATTERN = Pattern.compile("^[0-9a-f]{16}$");
    private static final Pattern NONCE_HEX_PATTERN = Pattern.compile("^[0-9a-f]{32,64}$");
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
            long lastSeenEpochMs,
            String calverVersion) {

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
                    0L,
                    "");
        }

        public PeerHost(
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
                    lastSeenEpochMs,
                    "");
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
            calverVersion = sanitizeOptionalCalverVersion(calverVersion);
        }
    }

    /**
     * Normalized fleet host descriptor aligned with Chaos Control {@code named_devices}
     * ({@code device_nickname}, {@code os_family}, {@code spki_sha256}, {@code calver_version})
     * while preserving Chaos Terminal's frozen mTLS 1.3 leaf-SPKI pinning contract.
     */
    public record NormalizedFleetHostDescriptor(
            String deviceNickname,
            String osFamily,
            String spkiSha256,
            String calverVersion,
            HostKind hostKind,
            TransportState transport,
            boolean online,
            long lastSeenEpochMs) {

        public NormalizedFleetHostDescriptor(
                String deviceNickname,
                String osFamily,
                String spkiSha256,
                String calverVersion) {
            this(
                    deviceNickname,
                    osFamily,
                    spkiSha256,
                    calverVersion,
                    OS_ANDROID.equals(normalizeOsFamily(osFamily))
                            ? HostKind.ANDROID_FLEET_PEER
                            : HostKind.WORKSTATION,
                    TransportState.LAN_MTLS_DIRECT,
                    true,
                    0L);
        }

        public NormalizedFleetHostDescriptor {
            deviceNickname = validateDeviceNickname(deviceNickname);
            osFamily = normalizeOsFamily(osFamily);
            spkiSha256 = validateSpkiSha256(spkiSha256);
            calverVersion = validateCalverVersion(calverVersion);
            hostKind = (hostKind == null)
                    ? (OS_ANDROID.equals(osFamily) ? HostKind.ANDROID_FLEET_PEER : HostKind.WORKSTATION)
                    : hostKind;
            transport = (transport == null) ? TransportState.OFFLINE : transport;
            lastSeenEpochMs = Math.max(0L, lastSeenEpochMs);
        }

        public String spkiSha256Prefix() {
            return spkiSha256.substring(0, 16);
        }

        public String deriveZeroPiiPeerId() {
            return "fleet-" + deviceNickname + "-" + spkiSha256.substring(0, 12);
        }

        public PeerHost toZeroPiiPeerHost(long generationEpoch) {
            return new PeerHost(
                    deriveZeroPiiPeerId(),
                    deviceNickname,
                    osFamily,
                    hostKind,
                    transport,
                    online,
                    false,
                    0,
                    Math.max(0L, generationEpoch),
                    lastSeenEpochMs,
                    calverVersion);
        }
    }

    /**
     * Authenticated wake-on-reconnect trigger signed with HMAC-SHA256 over the canonical
     * descriptor transcript so sleeping mobile clients re-establish pinned mTLS sessions
     * promptly when a fleet workstation comes back online.
     */
    public record WakeOnReconnectTrigger(
            String deviceNickname,
            String osFamily,
            String spkiSha256,
            String calverVersion,
            long timestampMs,
            String nonceHex,
            String hmacSha256Hex) {

        public WakeOnReconnectTrigger {
            deviceNickname = validateDeviceNickname(deviceNickname);
            osFamily = normalizeOsFamily(osFamily);
            spkiSha256 = validateSpkiSha256(spkiSha256);
            calverVersion = validateCalverVersion(calverVersion);
            if (timestampMs <= 0L) {
                throw new IllegalArgumentException("Wake trigger timestampMs must be > 0");
            }
            nonceHex = validateNonceHex(nonceHex);
            hmacSha256Hex = validateSpkiSha256(hmacSha256Hex);
        }

        public String canonicalTranscript() {
            return buildWakeTranscript(
                    deviceNickname, osFamily, spkiSha256, calverVersion, timestampMs, nonceHex);
        }

        public boolean verifySignatureConstantTime(String installationSaltHex) {
            if (installationSaltHex == null || installationSaltHex.trim().isEmpty()) {
                return false;
            }
            try {
                byte[] key = LockHashEngine.decodeHex(installationSaltHex.trim());
                String expected = LockHashEngine.hmacSha256Hex(key, canonicalTranscript());
                return LockHashEngine.constantTimeEqualsHex(expected, hmacSha256Hex);
            } catch (IllegalArgumentException e) {
                return false;
            }
        }

        public WakeOnReconnectNotice toZeroPiiNotice() {
            return new WakeOnReconnectNotice(
                    deviceNickname,
                    osFamily,
                    spkiSha256.substring(0, 16),
                    calverVersion,
                    timestampMs);
        }
    }

    /**
     * Zero-PII wake-on-reconnect notification fanned out over live authenticated mTLS 1.3
     * sockets without exposing raw 64-hex SPKI digests on broadcast frames.
     */
    public record WakeOnReconnectNotice(
            String deviceNickname,
            String osFamily,
            String spkiSha256Prefix,
            String calverVersion,
            long timestampMs) {

        public WakeOnReconnectNotice {
            deviceNickname = validateDeviceNickname(deviceNickname);
            osFamily = normalizeOsFamily(osFamily);
            spkiSha256Prefix = validateSpkiPrefix16(spkiSha256Prefix);
            calverVersion = validateCalverVersion(calverVersion);
            if (timestampMs <= 0L) {
                throw new IllegalArgumentException("Wake notice timestampMs must be > 0");
            }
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
        if (OS_IOS.equals(norm)) {
            return OS_IOS;
        }
        if (OS_LINUX.equals(norm)) {
            return OS_LINUX;
        }
        if (OS_MACOS.equals(norm) || "darwin".equals(norm) || "mac".equals(norm)) {
            return OS_MACOS;
        }
        if (OS_WINDOWS.equals(norm) || "win".equals(norm) || "win32".equals(norm)) {
            return OS_WINDOWS;
        }
        return OS_LOCAL;
    }

    public static String validateDeviceNickname(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("device_nickname must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if ("desktop".equals(norm) || "mobile".equals(norm)) {
            throw new IllegalArgumentException("Reserved Chaos Control slot name not allowed as device_nickname");
        }
        if (HANDSET_MODEL_CODE_PATTERN.matcher(norm).matches()
                || !DEVICE_NICKNAME_PATTERN.matcher(norm).matches()) {
            throw new IllegalArgumentException("Invalid or disallowed device_nickname");
        }
        return norm;
    }

    public static String validateSpkiSha256(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("spki_sha256 must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_PATTERN.matcher(norm).matches()) {
            throw new IllegalArgumentException("Invalid 64-hex spki_sha256");
        }
        return norm;
    }

    public static String validateSpkiPrefix16(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("spki_sha256_prefix must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (!HEX16_PATTERN.matcher(norm).matches()) {
            throw new IllegalArgumentException("Invalid 16-hex spki_sha256_prefix");
        }
        return norm;
    }

    public static String validateCalverVersion(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("calver_version must not be blank");
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("v")) {
            trimmed = trimmed.substring(1);
        }
        if (!ChaosTerminalVersion.isValidVersion(trimmed)) {
            throw new IllegalArgumentException("Invalid calver_version: " + raw);
        }
        return trimmed;
    }

    private static String sanitizeOptionalCalverVersion(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("v")) {
            trimmed = trimmed.substring(1);
        }
        return ChaosTerminalVersion.isValidVersion(trimmed) ? trimmed : "";
    }

    private static String validateNonceHex(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("nonce_hex must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (!NONCE_HEX_PATTERN.matcher(norm).matches()) {
            throw new IllegalArgumentException("Invalid wake nonce_hex");
        }
        return norm;
    }

    public static String buildWakeTranscript(
            String deviceNickname,
            String osFamily,
            String spkiSha256,
            String calverVersion,
            long timestampMs,
            String nonceHex) {
        return WAKE_TRANSCRIPT_PREFIX
                + "|" + validateDeviceNickname(deviceNickname)
                + "|" + normalizeOsFamily(osFamily)
                + "|" + validateSpkiSha256(spkiSha256)
                + "|" + validateCalverVersion(calverVersion)
                + "|" + timestampMs
                + "|" + validateNonceHex(nonceHex);
    }

    public static WakeOnReconnectTrigger signWakeTrigger(
            String deviceNickname,
            String osFamily,
            String spkiSha256,
            String calverVersion,
            long timestampMs,
            String nonceHex,
            String installationSaltHex) {
        if (timestampMs <= 0L) {
            throw new IllegalArgumentException("timestampMs must be > 0");
        }
        if (installationSaltHex == null || installationSaltHex.trim().isEmpty()) {
            throw new IllegalArgumentException("installationSaltHex must not be blank");
        }
        String cleanNick = validateDeviceNickname(deviceNickname);
        String cleanOs = normalizeOsFamily(osFamily);
        String cleanSpki = validateSpkiSha256(spkiSha256);
        String cleanVer = validateCalverVersion(calverVersion);
        String cleanNonce = validateNonceHex(nonceHex);
        String transcript = buildWakeTranscript(
                cleanNick, cleanOs, cleanSpki, cleanVer, timestampMs, cleanNonce);
        String hmac = LockHashEngine.hmacSha256Hex(
                LockHashEngine.decodeHex(installationSaltHex.trim()), transcript);
        return new WakeOnReconnectTrigger(
                cleanNick, cleanOs, cleanSpki, cleanVer, timestampMs, cleanNonce, hmac);
    }

    public static String encodeNormalizedDescriptorJson(NormalizedFleetHostDescriptor d) {
        Objects.requireNonNull(d, "descriptor must not be null");
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"schema\":");
        StrictJson.appendEscapedString(sb, DESCRIPTOR_SCHEMA);
        sb.append(",\"device_nickname\":");
        StrictJson.appendEscapedString(sb, d.deviceNickname());
        sb.append(",\"os_family\":");
        StrictJson.appendEscapedString(sb, d.osFamily());
        sb.append(",\"spki_sha256\":");
        StrictJson.appendEscapedString(sb, d.spkiSha256());
        sb.append(",\"calver_version\":");
        StrictJson.appendEscapedString(sb, d.calverVersion());
        sb.append(",\"host_kind\":");
        StrictJson.appendEscapedString(sb, d.hostKind().name());
        sb.append(",\"transport\":");
        StrictJson.appendEscapedString(sb, d.transport().name());
        sb.append(",\"online\":").append(d.online());
        if (d.lastSeenEpochMs() > 0L) {
            sb.append(",\"last_seen_epoch_ms\":").append(d.lastSeenEpochMs());
        }
        sb.append('}');
        return sb.toString();
    }

    public static NormalizedFleetHostDescriptor decodeNormalizedDescriptorJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException("Normalized fleet descriptor JSON must not be blank");
        }
        if (json.length() > MAX_DESCRIPTOR_JSON_CHARS) {
            throw new IllegalArgumentException("Normalized fleet descriptor JSON exceeds cap");
        }
        Map<String, Object> root = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_DESCRIPTOR_JSON_CHARS, 4);
        String schema = StrictJson.optString(root, "schema");
        if (schema != null && !schema.isEmpty() && !DESCRIPTOR_SCHEMA.equals(schema)) {
            throw new IllegalArgumentException("Unsupported fleet descriptor schema: " + schema);
        }
        String nickname = StrictJson.reqString(root, "device_nickname");
        String osFamily = StrictJson.reqString(root, "os_family");
        String spki = StrictJson.reqString(root, "spki_sha256");
        String calver = StrictJson.reqString(root, "calver_version");
        String rawKind = StrictJson.optString(root, "host_kind");
        HostKind kind = (rawKind == null || rawKind.isEmpty())
                ? (OS_ANDROID.equals(normalizeOsFamily(osFamily))
                        ? HostKind.ANDROID_FLEET_PEER
                        : HostKind.WORKSTATION)
                : parseStrictHostKind(rawKind);
        TransportState transport = TransportState.fromWire(StrictJson.optString(root, "transport"));
        Boolean onlineObj = StrictJson.optBool(root, "online");
        boolean online = (onlineObj == null) ? transport != TransportState.OFFLINE : onlineObj;
        long lastSeen = StrictJson.optLongOrDefault(root, "last_seen_epoch_ms", 0L);
        return new NormalizedFleetHostDescriptor(
                nickname, osFamily, spki, calver, kind, transport, online, lastSeen);
    }

    public static String encodeWakeTriggerJson(WakeOnReconnectTrigger trigger) {
        Objects.requireNonNull(trigger, "trigger must not be null");
        StringBuilder sb = new StringBuilder(320);
        sb.append("{\"schema\":");
        StrictJson.appendEscapedString(sb, WAKE_SCHEMA);
        sb.append(",\"device_nickname\":");
        StrictJson.appendEscapedString(sb, trigger.deviceNickname());
        sb.append(",\"os_family\":");
        StrictJson.appendEscapedString(sb, trigger.osFamily());
        sb.append(",\"spki_sha256\":");
        StrictJson.appendEscapedString(sb, trigger.spkiSha256());
        sb.append(",\"calver_version\":");
        StrictJson.appendEscapedString(sb, trigger.calverVersion());
        sb.append(",\"timestamp_ms\":").append(trigger.timestampMs());
        sb.append(",\"nonce_hex\":");
        StrictJson.appendEscapedString(sb, trigger.nonceHex());
        sb.append(",\"hmac_sha256_hex\":");
        StrictJson.appendEscapedString(sb, trigger.hmacSha256Hex());
        sb.append('}');
        return sb.toString();
    }

    public static WakeOnReconnectTrigger decodeWakeTriggerJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException("Wake-on-reconnect trigger JSON must not be blank");
        }
        if (json.length() > MAX_WAKE_JSON_CHARS) {
            throw new IllegalArgumentException("Wake-on-reconnect trigger JSON exceeds cap");
        }
        Map<String, Object> root = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_WAKE_JSON_CHARS, 4);
        String schema = StrictJson.reqString(root, "schema");
        if (!WAKE_SCHEMA.equals(schema)) {
            throw new IllegalArgumentException("Unsupported wake-on-reconnect schema: " + schema);
        }
        String nickname = StrictJson.reqString(root, "device_nickname");
        String osFamily = StrictJson.reqString(root, "os_family");
        String spki = StrictJson.reqString(root, "spki_sha256");
        String calver = StrictJson.reqString(root, "calver_version");
        Long ts = StrictJson.optLong(root, "timestamp_ms");
        if (ts == null) {
            throw new IllegalArgumentException("Missing timestamp_ms in wake trigger");
        }
        String nonce = StrictJson.reqString(root, "nonce_hex");
        String hmac = StrictJson.reqString(root, "hmac_sha256_hex");
        return new WakeOnReconnectTrigger(nickname, osFamily, spki, calver, ts, nonce, hmac);
    }

    public static String encodeWakeNoticeJson(WakeOnReconnectNotice notice) {
        Objects.requireNonNull(notice, "notice must not be null");
        StringBuilder sb = new StringBuilder(224);
        sb.append("{\"schema\":");
        StrictJson.appendEscapedString(sb, WAKE_SCHEMA);
        sb.append(",\"device_nickname\":");
        StrictJson.appendEscapedString(sb, notice.deviceNickname());
        sb.append(",\"os_family\":");
        StrictJson.appendEscapedString(sb, notice.osFamily());
        sb.append(",\"spki_sha256_prefix\":");
        StrictJson.appendEscapedString(sb, notice.spkiSha256Prefix());
        sb.append(",\"calver_version\":");
        StrictJson.appendEscapedString(sb, notice.calverVersion());
        sb.append(",\"timestamp_ms\":").append(notice.timestampMs());
        sb.append('}');
        return sb.toString();
    }

    public static WakeOnReconnectNotice decodeWakeNoticeJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException("Wake-on-reconnect notice JSON must not be blank");
        }
        if (json.length() > MAX_WAKE_JSON_CHARS) {
            throw new IllegalArgumentException("Wake-on-reconnect notice JSON exceeds cap");
        }
        Map<String, Object> root = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_WAKE_JSON_CHARS, 4);
        String schema = StrictJson.reqString(root, "schema");
        if (!WAKE_SCHEMA.equals(schema)) {
            throw new IllegalArgumentException("Unsupported wake-on-reconnect schema: " + schema);
        }
        String nickname = StrictJson.reqString(root, "device_nickname");
        String osFamily = StrictJson.reqString(root, "os_family");
        String spkiPrefix = StrictJson.reqString(root, "spki_sha256_prefix");
        String calver = StrictJson.reqString(root, "calver_version");
        Long ts = StrictJson.optLong(root, "timestamp_ms");
        if (ts == null) {
            throw new IllegalArgumentException("Missing timestamp_ms in wake notice");
        }
        return new WakeOnReconnectNotice(nickname, osFamily, spkiPrefix, calver, ts);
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
            String calverVersion = StrictJson.optString(m, "calverVersion");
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
                    lastSeenEpochMs,
                    calverVersion);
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
        if (peer.calverVersion() != null && !peer.calverVersion().isEmpty()) {
            sb.append(",\"calverVersion\":");
            StrictJson.appendEscapedString(sb, peer.calverVersion());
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
