package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.DeepLinkReviewUriValidator;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import io.shafthq.chaosterm.core.StrictJson;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Multi-host paired workstation profile store for M:N pairing across Linux, macOS, Windows, and
 * Local Device sessions (#276).
 *
 * <p>Persists profiles in encrypted Android Keystore storage via {@link PhoneDeviceGuard} (or an
 * in-memory {@link KeyValueBacking} in JVM tests). Adding a new QR/URI or {@code chaosterm://connect}
 * host profile NEVER wipes prior paired hosts. Android minSdk 29 safe.
 */
public final class ServerProfileStore {

    public static final String KEY_PROFILES_JSON = "multi_host_profiles_v1_json";
    public static final String KEY_ACTIVE_PROFILE_ID = "multi_host_active_profile_id_v1";
    public static final int MAX_PROFILES = 64;

    public static final String OS_LINUX = "linux";
    public static final String OS_MACOS = "macos";
    public static final String OS_WINDOWS = "windows";
    public static final String OS_ANDROID = FleetHostPeerContract.OS_ANDROID;
    public static final String OS_LOCAL = "local";

    /** SHA-256 of empty bytes: the only compile-time unsealed placeholder SPKI value. */
    static final String UNSEALED_PLACEHOLDER_SPKI_SHA256_HEX =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public interface KeyValueBacking {
        String getString(String key);

        boolean putString(String key, String value);

        default boolean containsKey(String key) {
            return getString(key) != null;
        }
    }

    public record HostProfile(
            String profileId,
            String displayName,
            String osFamily,
            String lanHost,
            int lanPort,
            String internetEndpoint,
            String serverSpkiSha256Hex,
            String nextServerSpkiSha256Hex,
            long addedAtEpochMs,
            FleetHostPeerContract.HostKind hostKind,
            FleetHostPeerContract.TransportState transportState,
            boolean online,
            boolean shizukuReady,
            boolean ephemeralFleetPeer,
            long lastSeenEpochMs) {

        public HostProfile(
                String profileId,
                String displayName,
                String osFamily,
                String lanHost,
                int lanPort,
                String internetEndpoint,
                String serverSpkiSha256Hex,
                String nextServerSpkiSha256Hex,
                long addedAtEpochMs) {
            this(
                    profileId,
                    displayName,
                    osFamily,
                    lanHost,
                    lanPort,
                    internetEndpoint,
                    serverSpkiSha256Hex,
                    nextServerSpkiSha256Hex,
                    addedAtEpochMs,
                    OS_ANDROID.equals(normalizeOsFamily(osFamily))
                            ? FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER
                            : FleetHostPeerContract.HostKind.WORKSTATION,
                    FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT,
                    true,
                    false,
                    false,
                    0L);
        }

        public HostProfile(
                String profileId,
                String displayName,
                String osFamily,
                String lanHost,
                int lanPort,
                String internetEndpoint,
                String serverSpkiSha256Hex,
                String nextServerSpkiSha256Hex,
                long addedAtEpochMs,
                FleetHostPeerContract.HostKind hostKind,
                FleetHostPeerContract.TransportState transportState,
                boolean online,
                boolean shizukuReady,
                boolean ephemeralFleetPeer) {
            this(
                    profileId,
                    displayName,
                    osFamily,
                    lanHost,
                    lanPort,
                    internetEndpoint,
                    serverSpkiSha256Hex,
                    nextServerSpkiSha256Hex,
                    addedAtEpochMs,
                    hostKind,
                    transportState,
                    online,
                    shizukuReady,
                    ephemeralFleetPeer,
                    0L);
        }

        public HostProfile {
            Objects.requireNonNull(profileId, "profileId");
            String normId = profileId.trim();
            if (normId.isEmpty() || normId.length() > 96) {
                throw new IllegalArgumentException("Invalid profileId");
            }
            profileId = normId;
            displayName = sanitizeDisplayName(displayName, lanHost != null ? lanHost : normId);
            osFamily = normalizeOsFamily(osFamily);
            lanHost = lanHost == null ? "" : lanHost.trim();
            lanPort = (lanPort >= 1 && lanPort <= 65535) ? lanPort : AndroidLockConfig.DEFAULT_CHAOS_PORT;
            internetEndpoint = internetEndpoint == null ? "" : internetEndpoint.trim();
            serverSpkiSha256Hex =
                    serverSpkiSha256Hex == null
                            ? ""
                            : serverSpkiSha256Hex.trim().toLowerCase(Locale.ROOT);
            nextServerSpkiSha256Hex =
                    nextServerSpkiSha256Hex == null
                            ? ""
                            : nextServerSpkiSha256Hex.trim().toLowerCase(Locale.ROOT);
            if (addedAtEpochMs <= 0L) {
                addedAtEpochMs = System.currentTimeMillis();
            }
            if (hostKind == null) {
                hostKind =
                        OS_ANDROID.equals(osFamily)
                                ? FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER
                                : FleetHostPeerContract.HostKind.WORKSTATION;
            }
            if (transportState == null) {
                transportState =
                        ephemeralFleetPeer
                                ? FleetHostPeerContract.TransportState.OFFLINE
                                : FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT;
            }
            if (lastSeenEpochMs < 0L) {
                lastSeenEpochMs = 0L;
            }
        }
    }

    private final KeyValueBacking backing;
    private final boolean lockedProductionBuild;
    private final String configuredDefaultSpkiHex;
    private final Map<String, HostProfile> profilesById = new LinkedHashMap<>();
    private final Map<String, HostProfile> liveFleetPeersById = new LinkedHashMap<>();
    private String activeProfileId = "";
    private String ephemeralActiveProfileId = "";
    private boolean profilesKeyReturnedNull = false;
    private boolean transientLockedStore = false;

    public ServerProfileStore(PhoneDeviceGuard deviceGuard, AndroidLockConfig defaultConfig) {
        this(
                new KeyValueBacking() {
                    @Override
                    public String getString(String key) {
                        return deviceGuard != null ? deviceGuard.getEncryptedString(key) : null;
                    }

                    @Override
                    public boolean putString(String key, String value) {
                        return deviceGuard != null && deviceGuard.putEncryptedString(key, value);
                    }

                    @Override
                    public boolean containsKey(String key) {
                        return deviceGuard != null && deviceGuard.hasEncryptedKey(key);
                    }
                },
                defaultConfig);
    }

    public ServerProfileStore(KeyValueBacking backing, AndroidLockConfig defaultConfig) {
        this.backing = Objects.requireNonNull(backing, "backing");
        this.lockedProductionBuild =
                AndroidLockConfig.LOCKED_PRODUCTION_BUILD
                        || (defaultConfig != null && defaultConfig.lockedProductionBuild());
        this.configuredDefaultSpkiHex =
                (defaultConfig != null
                                && defaultConfig.pinnedServerSpkiSha256Hex() != null
                                && !defaultConfig.pinnedServerSpkiSha256Hex().trim().isEmpty())
                        ? defaultConfig.pinnedServerSpkiSha256Hex().trim()
                        : AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX;
        loadLocked();
        boolean keyExistsButLocked =
                profilesById.isEmpty()
                        && profilesKeyReturnedNull
                        && backing.containsKey(KEY_PROFILES_JSON);
        if (keyExistsButLocked) {
            // Keystore is transiently locked (e.g., UserNotAuthenticatedException):
            // keep an in-memory fallback only and never overwrite encrypted KEY_PROFILES_JSON.
            this.transientLockedStore = true;
            if (defaultConfig != null) {
                seedDefaultProfile(defaultConfig, false);
            }
        } else if (profilesById.isEmpty() && defaultConfig != null) {
            seedDefaultProfile(defaultConfig, true);
        }
    }

    public synchronized boolean isTransientLockedStore() {
        return transientLockedStore;
    }

    boolean isTransientlyLocked() {
        return isTransientLockedStore();
    }

    private boolean ensureUnlockedForMutationLocked() {
        if (!this.transientLockedStore) {
            return true;
        }
        String raw = backing.getString(KEY_PROFILES_JSON);
        if (raw != null) {
            this.transientLockedStore = false;
            loadFromRawLocked(raw);
            return true;
        }
        if (backing.containsKey(KEY_PROFILES_JSON)) {
            return false;
        }
        this.transientLockedStore = false;
        return true;
    }

    boolean isLockedProductionBuild() {
        return lockedProductionBuild;
    }

    String configuredDefaultSpkiHex() {
        return configuredDefaultSpkiHex;
    }

    private void seedDefaultProfile(AndroidLockConfig config, boolean persist) {
        String spki = config.pinnedServerSpkiSha256Hex();
        String host = config.defaultServerHost();
        if (host == null || host.trim().isEmpty()) {
            return;
        }
        String id = deriveProfileId(host, spki);
        HostProfile seed =
                new HostProfile(
                        id,
                        "Primary Workstation",
                        OS_LINUX,
                        host,
                        config.defaultServerPort(),
                        config.defaultInternetEndpoint(),
                        spki,
                        "",
                        System.currentTimeMillis());
        profilesById.put(id, seed);
        if (activeProfileId.isEmpty()) {
            activeProfileId = id;
        }
        if (persist) {
            persistLocked();
        }
    }

    public synchronized void mergeLiveFleetPeers(List<FleetHostPeerContract.PeerHost> peers) {
        Map<String, HostProfile> previousPeers = new LinkedHashMap<>(liveFleetPeersById);
        liveFleetPeersById.clear();
        if (peers != null) {
            long now = System.currentTimeMillis();
            for (FleetHostPeerContract.PeerHost peer : peers) {
                if (peer == null) {
                    continue;
                }
                if (profilesById.containsKey(peer.peerId())) {
                    continue;
                }
                long lastSeenMs = peer.lastSeenEpochMs();
                if (lastSeenMs <= 0L) {
                    if (peer.online()) {
                        lastSeenMs = now;
                    } else {
                        HostProfile prev = previousPeers.get(peer.peerId());
                        if (prev != null && prev.lastSeenEpochMs() > 0L) {
                            lastSeenMs = prev.lastSeenEpochMs();
                        }
                    }
                }
                String resolvedOs = normalizeOsFamily(peer.osFamily());
                if (OS_LOCAL.equals(resolvedOs)
                        && (peer.hostKind() == FleetHostPeerContract.HostKind.ANDROID_ADB
                                || peer.hostKind() == FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER)) {
                    resolvedOs = OS_ANDROID;
                }
                HostProfile profile =
                        new HostProfile(
                                peer.peerId(),
                                peer.displayName(),
                                resolvedOs,
                                "",
                                AndroidLockConfig.DEFAULT_CHAOS_PORT,
                                "",
                                "",
                                "",
                                now,
                                peer.hostKind(),
                                peer.transport(),
                                peer.online(),
                                peer.shizukuReady(),
                                true,
                                lastSeenMs);
                liveFleetPeersById.put(profile.profileId(), profile);
            }
        }
        if (!ephemeralActiveProfileId.isEmpty()
                && !liveFleetPeersById.containsKey(ephemeralActiveProfileId)) {
            ephemeralActiveProfileId = "";
        }
    }

    private List<HostProfile> mergedProfilesLocked() {
        List<HostProfile> merged =
                new ArrayList<>(profilesById.size() + liveFleetPeersById.size());
        merged.addAll(profilesById.values());
        for (HostProfile peer : liveFleetPeersById.values()) {
            if (!profilesById.containsKey(peer.profileId())) {
                merged.add(peer);
            }
        }
        return merged;
    }

    public synchronized List<HostProfile> listProfiles() {
        ensureUnlockedForMutationLocked();
        return Collections.unmodifiableList(mergedProfilesLocked());
    }

    public synchronized Map<String, List<HostProfile>> listGroupedByOs() {
        ensureUnlockedForMutationLocked();
        Map<String, List<HostProfile>> grouped = new LinkedHashMap<>();
        grouped.put("Linux", new ArrayList<>());
        grouped.put("macOS", new ArrayList<>());
        grouped.put("Windows", new ArrayList<>());
        grouped.put("Android", new ArrayList<>());
        for (HostProfile p : mergedProfilesLocked()) {
            String bucket = osGroupLabel(p.osFamily());
            List<HostProfile> list = grouped.get(bucket);
            if (list == null) {
                list = new ArrayList<>();
                grouped.put(bucket, list);
            }
            list.add(p);
        }
        Map<String, List<HostProfile>> nonEmpty = new LinkedHashMap<>();
        for (Map.Entry<String, List<HostProfile>> e : grouped.entrySet()) {
            if (!e.getValue().isEmpty()) {
                nonEmpty.put(e.getKey(), Collections.unmodifiableList(e.getValue()));
            }
        }
        return Collections.unmodifiableMap(nonEmpty);
    }

    public synchronized HostProfile activeProfile() {
        ensureUnlockedForMutationLocked();
        if (!ephemeralActiveProfileId.isEmpty()
                && liveFleetPeersById.containsKey(ephemeralActiveProfileId)) {
            return liveFleetPeersById.get(ephemeralActiveProfileId);
        }
        if (!activeProfileId.isEmpty() && profilesById.containsKey(activeProfileId)) {
            return profilesById.get(activeProfileId);
        }
        if (!profilesById.isEmpty()) {
            return profilesById.values().iterator().next();
        }
        if (!liveFleetPeersById.isEmpty()) {
            return liveFleetPeersById.values().iterator().next();
        }
        return null;
    }

    public synchronized String activeProfileId() {
        HostProfile active = activeProfile();
        return active != null ? active.profileId() : "";
    }

    public synchronized boolean setActiveProfile(String profileId) {
        if (!ensureUnlockedForMutationLocked()) {
            return false;
        }
        if (profileId == null) {
            return false;
        }
        String key = profileId.trim();
        if (profilesById.containsKey(key)) {
            this.ephemeralActiveProfileId = "";
            this.activeProfileId = key;
            persistLocked();
            return true;
        }
        if (liveFleetPeersById.containsKey(key)) {
            this.ephemeralActiveProfileId = key;
            return true;
        }
        return false;
    }

    public synchronized HostProfile findById(String profileId) {
        ensureUnlockedForMutationLocked();
        if (profileId == null || profileId.trim().isEmpty()) {
            return null;
        }
        String key = profileId.trim();
        HostProfile persisted = profilesById.get(key);
        if (persisted != null) {
            return persisted;
        }
        return liveFleetPeersById.get(key);
    }

    public static String canonicalizeHost(String host) {
        if (host == null) {
            return "";
        }
        String norm = host.trim().toLowerCase(Locale.ROOT);
        while (norm.endsWith(".")) {
            norm = norm.substring(0, norm.length() - 1);
        }
        if (norm.startsWith("[") && norm.endsWith("]") && norm.indexOf(':') >= 0) {
            norm = norm.substring(1, norm.length() - 1);
            while (norm.endsWith(".")) {
                norm = norm.substring(0, norm.length() - 1);
            }
        }
        int colonIdx = norm.indexOf(':');
        if (colonIdx >= 0) {
            int zone = norm.indexOf('%');
            if (zone > colonIdx) {
                norm = norm.substring(0, zone);
            }
            while (norm.endsWith(".")) {
                norm = norm.substring(0, norm.length() - 1);
            }
        }
        if (norm.isEmpty()) {
            return "";
        }
        if ("localhost".equals(norm)) {
            return "localhost";
        }
        byte[] ipv4 = parseIpv4Literal(norm);
        if (ipv4 != null) {
            if ((ipv4[0] & 0xFF) == 127) {
                return "localhost";
            }
            try {
                return InetAddress.getByAddress(null, ipv4).getHostAddress();
            } catch (UnknownHostException ignored) {
                return norm;
            }
        }
        byte[] ipv6 = parseIpv6Literal(norm);
        if (ipv6 != null) {
            if (isIpv4CompatibleLoopback(ipv6)) {
                return "localhost";
            }
            try {
                InetAddress addr = InetAddress.getByAddress(null, ipv6);
                if (addr.isLoopbackAddress()) {
                    return "localhost";
                }
                return addr.getHostAddress().toLowerCase(Locale.ROOT);
            } catch (UnknownHostException ignored) {
                return norm;
            }
        }
        return norm;
    }

    private static boolean isIpv4CompatibleLoopback(byte[] ipv6) {
        if (ipv6 == null || ipv6.length != 16) {
            return false;
        }
        for (int i = 0; i < 12; i++) {
            if (ipv6[i] != 0) {
                return false;
            }
        }
        return (ipv6[12] & 0xFF) == 127;
    }

    private static byte[] parseIpv4Literal(String s) {
        if (s == null || s.isEmpty() || s.charAt(0) == '.' || s.charAt(s.length() - 1) == '.') {
            return null;
        }
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3 || (p.length() > 1 && p.charAt(0) == '0')) {
                return null;
            }
            int val = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
                val = val * 10 + (c - '0');
            }
            if (val > 255) {
                return null;
            }
            out[i] = (byte) val;
        }
        return out;
    }

    private static byte[] parseIpv6Literal(String s) {
        if (s == null || s.indexOf(':') < 0) {
            return null;
        }
        int doubleColon = s.indexOf("::");
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 2) >= 0) {
            return null;
        }
        String headPart = doubleColon >= 0 ? s.substring(0, doubleColon) : s;
        String tailPart = doubleColon >= 0 ? s.substring(doubleColon + 2) : "";
        List<Integer> headGroups = parseIpv6Groups(headPart, doubleColon < 0);
        if (headGroups == null) {
            return null;
        }
        List<Integer> tailGroups =
                doubleColon >= 0 ? parseIpv6Groups(tailPart, true) : Collections.emptyList();
        if (tailGroups == null) {
            return null;
        }
        int totalGroups = headGroups.size() + tailGroups.size();
        if (doubleColon >= 0) {
            if (totalGroups >= 8) {
                return null;
            }
        } else if (totalGroups != 8) {
            return null;
        }
        byte[] out = new byte[16];
        int pos = 0;
        for (int g : headGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        int zeroGroups = 8 - totalGroups;
        pos += zeroGroups * 2;
        for (int g : tailGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        return out;
    }

    private static List<Integer> parseIpv6Groups(String part, boolean allowIpv4Tail) {
        if (part.isEmpty()) {
            return Collections.emptyList();
        }
        String[] tokens = part.split(":", -1);
        List<Integer> groups = new ArrayList<>(tokens.length + 1);
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (tok.indexOf('.') >= 0) {
                if (!allowIpv4Tail || i != tokens.length - 1) {
                    return null;
                }
                byte[] v4 = parseIpv4Literal(tok);
                if (v4 == null) {
                    return null;
                }
                groups.add(((v4[0] & 0xFF) << 8) | (v4[1] & 0xFF));
                groups.add(((v4[2] & 0xFF) << 8) | (v4[3] & 0xFF));
                continue;
            }
            if (tok.length() > 4) {
                return null;
            }
            int val = 0;
            for (int j = 0; j < tok.length(); j++) {
                int d = Character.digit(tok.charAt(j), 16);
                if (d < 0) {
                    return null;
                }
                val = (val << 4) | d;
            }
            groups.add(val);
        }
        return groups;
    }

    public synchronized HostProfile findByHostIgnoreCase(String host) {
        String normHost = canonicalizeHost(host);
        if (normHost.isEmpty()) {
            return null;
        }
        for (HostProfile p : profilesById.values()) {
            if (normHost.equals(canonicalizeHost(p.lanHost()))) {
                return p;
            }
        }
        return null;
    }

    public synchronized HostProfile findMatchingHostOrPin(String host, String serverSpkiHex) {
        String normHost = canonicalizeHost(host);
        String normSpki = serverSpkiHex == null ? "" : serverSpkiHex.trim().toLowerCase(Locale.ROOT);
        for (HostProfile p : profilesById.values()) {
            if (!normSpki.isEmpty()
                    && (normSpki.equalsIgnoreCase(p.serverSpkiSha256Hex())
                            || (!p.nextServerSpkiSha256Hex().isEmpty()
                                    && normSpki.equalsIgnoreCase(p.nextServerSpkiSha256Hex())))) {
                return p;
            }
            if (!normHost.isEmpty() && normHost.equals(canonicalizeHost(p.lanHost()))) {
                return p;
            }
        }
        return null;
    }

    static boolean isUnsealedPlaceholderPin(String spkiHex) {
        return isUnsealedPlaceholderPin(
                spkiHex,
                AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX,
                AndroidLockConfig.LOCKED_PRODUCTION_BUILD);
    }

    static boolean isUnsealedPlaceholderPin(String spkiHex, boolean lockedProductionBuild) {
        return isUnsealedPlaceholderPin(
                spkiHex,
                AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX,
                lockedProductionBuild);
    }

    static boolean isUnsealedPlaceholderPin(
            String spkiHex, String compileTimeDefaultPin, boolean lockedProductionBuild) {
        if (lockedProductionBuild) {
            return false;
        }
        String defaultPin = compileTimeDefaultPin == null ? "" : compileTimeDefaultPin.trim();
        if (!UNSEALED_PLACEHOLDER_SPKI_SHA256_HEX.equalsIgnoreCase(defaultPin)) {
            return false;
        }
        String norm = spkiHex == null ? "" : spkiHex.trim();
        return norm.isEmpty() || UNSEALED_PLACEHOLDER_SPKI_SHA256_HEX.equalsIgnoreCase(norm);
    }

    static boolean preservesExistingHostPin(HostProfile existing, String candidateSpkiHex) {
        return preservesExistingHostPin(
                existing,
                candidateSpkiHex,
                AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX,
                AndroidLockConfig.LOCKED_PRODUCTION_BUILD);
    }

    static boolean preservesExistingHostPin(
            HostProfile existing, String candidateSpkiHex, boolean lockedProductionBuild) {
        return preservesExistingHostPin(
                existing,
                candidateSpkiHex,
                AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX,
                lockedProductionBuild);
    }

    static boolean preservesExistingHostPin(
            HostProfile existing,
            String candidateSpkiHex,
            String configuredDefaultPin,
            boolean lockedProductionBuild) {
        if (existing == null) {
            return true;
        }
        if (isUnsealedPlaceholderPin(
                existing.serverSpkiSha256Hex(), configuredDefaultPin, lockedProductionBuild)) {
            return true;
        }
        String cand = candidateSpkiHex == null ? "" : candidateSpkiHex.trim();
        if (cand.equalsIgnoreCase(existing.serverSpkiSha256Hex())) {
            return true;
        }
        return !existing.nextServerSpkiSha256Hex().isEmpty()
                && cand.equalsIgnoreCase(existing.nextServerSpkiSha256Hex());
    }

    public synchronized HostProfile upsertProfile(HostProfile profile) {
        Objects.requireNonNull(profile, "profile");
        if (!ensureUnlockedForMutationLocked()) {
            throw new IllegalStateException(
                    "Host profile store is locked; unlock device before modifying paired hosts");
        }
        if (!profilesById.containsKey(profile.profileId()) && profilesById.size() >= MAX_PROFILES) {
            throw new IllegalStateException("Maximum paired host profile limit reached (" + MAX_PROFILES + ")");
        }
        profilesById.put(profile.profileId(), profile);
        ephemeralActiveProfileId = "";
        activeProfileId = profile.profileId();
        persistLocked();
        return profile;
    }

    /**
     * Adds or updates a paired host profile from a {@code chaosterm://pair/v1} payload without
     * wiping prior paired host profiles.
     */
    public synchronized HostProfile upsertFromPairingPayload(
            SingleQrPairingCodec.Payload payload, String displayName, String osFamily) {
        Objects.requireNonNull(payload, "payload");
        if (!ensureUnlockedForMutationLocked()) {
            throw new IllegalStateException(
                    "Host profile store is locked; unlock device before modifying paired hosts");
        }
        String host = payload.host() == null ? "" : payload.host().trim();
        int port = payload.port() > 0 ? payload.port() : AndroidLockConfig.DEFAULT_CHAOS_PORT;
        HostProfile existingByHost = findByHostIgnoreCase(host);
        if (existingByHost != null
                && !preservesExistingHostPin(
                        existingByHost,
                        payload.serverSpkiSha256Hex(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "pairing URI pin does not preserve the sealed server pin for existing host");
        }
        HostProfile existing = findMatchingHostOrPin(host, payload.serverSpkiSha256Hex());
        if (existing != null
                && !preservesExistingHostPin(
                        existing,
                        payload.serverSpkiSha256Hex(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "pairing URI pin does not preserve the sealed server pin for existing host");
        }
        String id =
                existing != null
                        ? existing.profileId()
                        : deriveProfileId(host, payload.serverSpkiSha256Hex());
        String resolvedName =
                (displayName != null && !displayName.trim().isEmpty())
                        ? displayName.trim()
                        : (existing != null ? existing.displayName() : defaultNameForHost(host));
        String resolvedOs =
                (osFamily != null && !osFamily.trim().isEmpty())
                        ? normalizeOsFamily(osFamily)
                        : (existing != null ? existing.osFamily() : OS_LINUX);
        String resolvedWss = existing != null ? existing.internetEndpoint() : "";
        HostProfile next =
                new HostProfile(
                        id,
                        resolvedName,
                        resolvedOs,
                        host.isEmpty() && existing != null ? existing.lanHost() : host,
                        port,
                        resolvedWss,
                        payload.serverSpkiSha256Hex(),
                        payload.nextServerSpkiSha256Hex(),
                        existing != null ? existing.addedAtEpochMs() : System.currentTimeMillis());
        return upsertProfile(next);
    }

    /**
     * Parses a fail-closed {@code chaosterm://connect?...} URI and adds or updates the host
     * profile without wiping prior paired hosts. Enforces existing-host SPKI continuity so an
     * already-paired host cannot be silently overwritten with an unrelated pin.
     */
    public synchronized HostProfile upsertFromConnectUri(String connectUri) {
        if (!ensureUnlockedForMutationLocked()) {
            throw new IllegalStateException(
                    "Host profile store is locked; unlock device before modifying paired hosts");
        }
        DeepLinkReviewUriValidator.ConnectLink link =
                DeepLinkReviewUriValidator.parseConnect(connectUri);
        HostProfile existingByHost = findByHostIgnoreCase(link.host());
        if (existingByHost != null
                && !preservesExistingHostPin(
                        existingByHost,
                        link.serverSpkiSha256Hex(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "connect URI pin does not preserve the sealed server pin for existing host");
        }
        HostProfile existing = findMatchingHostOrPin(link.host(), link.serverSpkiSha256Hex());
        if (existing != null
                && !preservesExistingHostPin(
                        existing,
                        link.serverSpkiSha256Hex(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "connect URI pin does not preserve the sealed server pin for existing host");
        }
        String id =
                existing != null
                        ? existing.profileId()
                        : deriveProfileId(link.host(), link.serverSpkiSha256Hex());
        String name =
                !link.displayName().isEmpty()
                        ? link.displayName()
                        : (existing != null ? existing.displayName() : defaultNameForHost(link.host()));
        HostProfile next =
                new HostProfile(
                        id,
                        name,
                        link.osFamily(),
                        link.host(),
                        link.port(),
                        link.internetEndpoint().isEmpty() && existing != null
                                ? existing.internetEndpoint()
                                : link.internetEndpoint(),
                        link.serverSpkiSha256Hex(),
                        link.nextServerSpkiSha256Hex(),
                        existing != null ? existing.addedAtEpochMs() : System.currentTimeMillis());
        return upsertProfile(next);
    }

    /**
     * Resolves a paired profile matching a zero-PII 16-hex leaf SPKI prefix from a
     * {@link FleetHostPeerContract.WakeOnReconnectNotice} so sleeping mobile clients re-establish
     * pinned mTLS 1.3 sessions without exposing full SPKI digests on broadcast frames.
     */
    public synchronized HostProfile findBySpkiPrefix(String spkiPrefixHex) {
        ensureUnlockedForMutationLocked();
        String prefix = FleetHostPeerContract.validateSpkiPrefix16(spkiPrefixHex);
        for (HostProfile p : profilesById.values()) {
            if (p.serverSpkiSha256Hex().startsWith(prefix)
                    || (!p.nextServerSpkiSha256Hex().isEmpty()
                            && p.nextServerSpkiSha256Hex().startsWith(prefix))) {
                return p;
            }
        }
        return null;
    }

    /**
     * Projects a paired {@link HostProfile} into a Chaos Control {@code named_devices}-aligned
     * {@link FleetHostPeerContract.NormalizedFleetHostDescriptor}.
     */
    public static FleetHostPeerContract.NormalizedFleetHostDescriptor toNormalizedFleetHostDescriptor(
            HostProfile profile, String deviceNickname, String calverVersion) {
        Objects.requireNonNull(profile, "profile");
        String effectiveNickname = (deviceNickname != null && !deviceNickname.trim().isEmpty())
                ? deviceNickname
                : normalizeNicknameFallback(profile.displayName(), profile.profileId());
        return new FleetHostPeerContract.NormalizedFleetHostDescriptor(
                effectiveNickname,
                profile.osFamily(),
                profile.serverSpkiSha256Hex(),
                calverVersion,
                profile.hostKind(),
                profile.transportState(),
                profile.online(),
                profile.lastSeenEpochMs() > 0L ? profile.lastSeenEpochMs() : profile.addedAtEpochMs());
    }

    /**
     * Upserts a normalized Chaos Fleet descriptor ({@code device_nickname}, {@code os_family},
     * {@code spki_sha256}, {@code calver_version}) while enforcing Chaos Terminal's frozen
     * existing-host SPKI pin continuity invariant.
     */
    public synchronized HostProfile upsertFromNormalizedFleetDescriptor(
            FleetHostPeerContract.NormalizedFleetHostDescriptor descriptor,
            String lanHost,
            int lanPort,
            String internetEndpoint) {
        Objects.requireNonNull(descriptor, "descriptor");
        if (!ensureUnlockedForMutationLocked()) {
            throw new IllegalStateException(
                    "Host profile store is locked; unlock device before modifying paired hosts");
        }
        String cleanHost = lanHost == null ? "" : lanHost.trim();
        HostProfile existingByHost = findByHostIgnoreCase(cleanHost);
        if (existingByHost != null
                && !preservesExistingHostPin(
                        existingByHost,
                        descriptor.spkiSha256(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "normalized fleet descriptor pin does not preserve the sealed server pin for existing host");
        }
        HostProfile existing = findMatchingHostOrPin(cleanHost, descriptor.spkiSha256());
        if (existing != null
                && !preservesExistingHostPin(
                        existing,
                        descriptor.spkiSha256(),
                        configuredDefaultSpkiHex,
                        lockedProductionBuild)) {
            throw new IllegalArgumentException(
                    "normalized fleet descriptor pin does not preserve the sealed server pin for existing host");
        }
        String id = existing != null
                ? existing.profileId()
                : deriveProfileId(
                        cleanHost.isEmpty() ? descriptor.deviceNickname() : cleanHost,
                        descriptor.spkiSha256());
        int resolvedPort = (lanPort >= 1 && lanPort <= 65535)
                ? lanPort
                : (existing != null ? existing.lanPort() : AndroidLockConfig.DEFAULT_CHAOS_PORT);
        String resolvedHost = cleanHost.isEmpty() && existing != null ? existing.lanHost() : cleanHost;
        String cleanWss = internetEndpoint == null ? "" : internetEndpoint.trim();
        String resolvedWss = cleanWss.isEmpty() && existing != null ? existing.internetEndpoint() : cleanWss;
        String resolvedNextSpki = "";
        if (existing != null && !existing.nextServerSpkiSha256Hex().isEmpty()
                && !descriptor.spkiSha256().equalsIgnoreCase(existing.nextServerSpkiSha256Hex())) {
            resolvedNextSpki = existing.nextServerSpkiSha256Hex();
        }
        HostProfile next =
                new HostProfile(
                        id,
                        descriptor.deviceNickname(),
                        descriptor.osFamily(),
                        resolvedHost,
                        resolvedPort,
                        resolvedWss,
                        descriptor.spkiSha256(),
                        resolvedNextSpki,
                        existing != null ? existing.addedAtEpochMs() : System.currentTimeMillis(),
                        descriptor.hostKind(),
                        descriptor.transport(),
                        descriptor.online(),
                        false,
                        false,
                        descriptor.lastSeenEpochMs());
        return upsertProfile(next);
    }

    private static String normalizeNicknameFallback(String displayName, String profileId) {
        String raw = (displayName != null && !displayName.trim().isEmpty()) ? displayName : profileId;
        String slug = raw.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]+", "-");
        slug = slug.replaceAll("^-+", "").replaceAll("-+$", "");
        if (slug.length() > 32) {
            slug = slug.substring(0, 32);
        }
        try {
            return FleetHostPeerContract.validateDeviceNickname(slug);
        } catch (IllegalArgumentException ignored) {
            return "fleet-host";
        }
    }

    public synchronized boolean removeProfile(String profileId) {
        if (!ensureUnlockedForMutationLocked()) {
            throw new IllegalStateException(
                    "Host profile store is locked; unlock device before modifying paired hosts");
        }
        if (profileId == null || !profilesById.containsKey(profileId.trim())) {
            return false;
        }
        String key = profileId.trim();
        profilesById.remove(key);
        ephemeralActiveProfileId = "";
        if (key.equals(activeProfileId)) {
            activeProfileId =
                    profilesById.isEmpty() ? "" : profilesById.keySet().iterator().next();
        }
        persistLocked();
        return true;
    }

    private void loadLocked() {
        String raw = backing.getString(KEY_PROFILES_JSON);
        loadFromRawLocked(raw);
    }

    private void loadFromRawLocked(String raw) {
        profilesById.clear();
        this.profilesKeyReturnedNull = (raw == null);
        String savedActive = backing.getString(KEY_ACTIVE_PROFILE_ID);
        this.activeProfileId = savedActive == null ? "" : savedActive.trim();
        if (raw == null || raw.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> root =
                    StrictJson.parseObject(raw, 256 * 1024, StrictJson.DEFAULT_MAX_DEPTH);
            Object arrObj = root.get("profiles");
            if (!(arrObj instanceof List<?> arr)) {
                return;
            }
            for (int i = 0; i < arr.size() && profilesById.size() < MAX_PROFILES; i++) {
                Object item = arr.get(i);
                if (!(item instanceof Map<?, ?> o)) {
                    continue;
                }
                String id = asString(o.get("profileId"), "").trim();
                if (id.isEmpty()) {
                    continue;
                }
                String osFamily = normalizeOsFamily(asString(o.get("osFamily"), OS_LINUX));
                boolean isAndroid = OS_ANDROID.equals(osFamily);
                String rawKind = asString(o.get("hostKind"), "");
                FleetHostPeerContract.HostKind hostKind =
                        rawKind.isEmpty()
                                ? (isAndroid
                                        ? FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER
                                        : FleetHostPeerContract.HostKind.WORKSTATION)
                                : FleetHostPeerContract.HostKind.fromWire(rawKind);
                String rawTransport = asString(o.get("transportState"), "");
                FleetHostPeerContract.TransportState transportState =
                        rawTransport.isEmpty()
                                ? FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT
                                : FleetHostPeerContract.TransportState.fromWire(rawTransport);
                boolean online = asBoolean(o.get("online"), true);
                boolean shizukuReady = asBoolean(o.get("shizukuReady"), false);
                long lastSeenEpochMs = Math.max(0L, asLong(o.get("lastSeenEpochMs"), 0L));
                HostProfile profile =
                        new HostProfile(
                                id,
                                asString(o.get("displayName"), id),
                                osFamily,
                                asString(o.get("lanHost"), ""),
                                (int) asLong(o.get("lanPort"), AndroidLockConfig.DEFAULT_CHAOS_PORT),
                                asString(o.get("internetEndpoint"), ""),
                                asString(o.get("serverSpkiSha256Hex"), ""),
                                asString(o.get("nextServerSpkiSha256Hex"), ""),
                                asLong(o.get("addedAtEpochMs"), System.currentTimeMillis()),
                                hostKind,
                                transportState,
                                online,
                                shizukuReady,
                                false,
                                lastSeenEpochMs);
                profilesById.put(profile.profileId(), profile);
            }
        } catch (IllegalArgumentException ignored) {
        }
    }

    private void persistLocked() {
        if (this.transientLockedStore) {
            return;
        }
        StringBuilder sb = new StringBuilder(256 + profilesById.size() * 200);
        sb.append("{\"schemaVersion\":1,\"profiles\":[");
        boolean first = true;
        for (HostProfile p : profilesById.values()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append("{\"profileId\":");
            StrictJson.appendEscapedString(sb, p.profileId());
            sb.append(",\"displayName\":");
            StrictJson.appendEscapedString(sb, p.displayName());
            sb.append(",\"osFamily\":");
            StrictJson.appendEscapedString(sb, p.osFamily());
            sb.append(",\"lanHost\":");
            StrictJson.appendEscapedString(sb, p.lanHost());
            sb.append(",\"lanPort\":").append(p.lanPort());
            sb.append(",\"internetEndpoint\":");
            StrictJson.appendEscapedString(sb, p.internetEndpoint());
            sb.append(",\"serverSpkiSha256Hex\":");
            StrictJson.appendEscapedString(sb, p.serverSpkiSha256Hex());
            sb.append(",\"nextServerSpkiSha256Hex\":");
            StrictJson.appendEscapedString(sb, p.nextServerSpkiSha256Hex());
            sb.append(",\"addedAtEpochMs\":").append(p.addedAtEpochMs());
            sb.append(",\"hostKind\":");
            StrictJson.appendEscapedString(sb, p.hostKind().name());
            sb.append(",\"transportState\":");
            StrictJson.appendEscapedString(sb, p.transportState().name());
            sb.append(",\"online\":").append(p.online());
            sb.append(",\"shizukuReady\":").append(p.shizukuReady());
            if (p.lastSeenEpochMs() > 0L) {
                sb.append(",\"lastSeenEpochMs\":").append(p.lastSeenEpochMs());
            }
            sb.append('}');
        }
        sb.append("]}");
        backing.putString(KEY_PROFILES_JSON, sb.toString());
        backing.putString(KEY_ACTIVE_PROFILE_ID, activeProfileId);
    }

    private static String asString(Object v, String fallback) {
        return (v instanceof String s) ? s : fallback;
    }

    private static long asLong(Object v, long fallback) {
        return (v instanceof Number n) ? n.longValue() : fallback;
    }

    private static boolean asBoolean(Object v, boolean fallback) {
        return (v instanceof Boolean b) ? b.booleanValue() : fallback;
    }

    public static String deriveProfileId(String host, String spkiHex) {
        String cleanHost =
                (host == null ? "host" : host.trim().toLowerCase(Locale.ROOT))
                        .replaceAll("[^a-z0-9._-]", "-");
        if (cleanHost.isEmpty()) {
            cleanHost = "host";
        }
        String suffix =
                (spkiHex != null && spkiHex.trim().length() >= 8)
                        ? spkiHex.trim().toLowerCase(Locale.ROOT).substring(0, 8)
                        : "default";
        String id = "host-" + cleanHost + "-" + suffix;
        return id.length() > 96 ? id.substring(0, 96) : id;
    }

    public static String osGroupLabel(String osFamily) {
        String norm = normalizeOsFamily(osFamily);
        if (OS_MACOS.equals(norm)) {
            return "macOS";
        }
        if (OS_WINDOWS.equals(norm)) {
            return "Windows";
        }
        if (OS_ANDROID.equals(norm)) {
            return "Android";
        }
        if (OS_LOCAL.equals(norm)) {
            return "Local Device";
        }
        return "Linux";
    }

    public static String normalizeOsFamily(String raw) {
        String s = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (OS_ANDROID.equals(s)) {
            return OS_ANDROID;
        }
        if ("macos".equals(s) || "darwin".equals(s) || "mac".equals(s)) {
            return OS_MACOS;
        }
        if ("windows".equals(s) || "win".equals(s)) {
            return OS_WINDOWS;
        }
        if ("local".equals(s)) {
            return OS_LOCAL;
        }
        return OS_LINUX;
    }

    private static String defaultNameForHost(String host) {
        if (host == null || host.trim().isEmpty()) {
            return "Workstation";
        }
        return "Host (" + host.trim() + ")";
    }

    private static String sanitizeDisplayName(String raw, String fallback) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) {
            s = fallback == null ? "Workstation" : fallback.trim();
        }
        StringBuilder sb = new StringBuilder(Math.min(48, s.length()));
        for (int i = 0; i < s.length() && sb.length() < 48; i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c <= 0x7E) {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "Workstation" : sb.toString();
    }
}
