package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.DeepLinkReviewUriValidator;
import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import io.shafthq.chaosterm.core.StrictJson;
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
    public static final String OS_LOCAL = "local";

    public interface KeyValueBacking {
        String getString(String key);

        boolean putString(String key, String value);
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
            long addedAtEpochMs) {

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
        }
    }

    private final KeyValueBacking backing;
    private final Map<String, HostProfile> profilesById = new LinkedHashMap<>();
    private String activeProfileId = "";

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
                },
                defaultConfig);
    }

    public ServerProfileStore(KeyValueBacking backing, AndroidLockConfig defaultConfig) {
        this.backing = Objects.requireNonNull(backing, "backing");
        loadLocked();
        if (profilesById.isEmpty() && defaultConfig != null) {
            seedDefaultProfile(defaultConfig);
        }
    }

    private void seedDefaultProfile(AndroidLockConfig config) {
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
        persistLocked();
    }

    public synchronized List<HostProfile> listProfiles() {
        return Collections.unmodifiableList(new ArrayList<>(profilesById.values()));
    }

    public synchronized Map<String, List<HostProfile>> listGroupedByOs() {
        Map<String, List<HostProfile>> grouped = new LinkedHashMap<>();
        grouped.put("Linux", new ArrayList<>());
        grouped.put("macOS", new ArrayList<>());
        grouped.put("Windows", new ArrayList<>());
        for (HostProfile p : profilesById.values()) {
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
        if (!activeProfileId.isEmpty() && profilesById.containsKey(activeProfileId)) {
            return profilesById.get(activeProfileId);
        }
        if (!profilesById.isEmpty()) {
            return profilesById.values().iterator().next();
        }
        return null;
    }

    public synchronized String activeProfileId() {
        HostProfile active = activeProfile();
        return active != null ? active.profileId() : "";
    }

    public synchronized boolean setActiveProfile(String profileId) {
        if (profileId == null || !profilesById.containsKey(profileId.trim())) {
            return false;
        }
        this.activeProfileId = profileId.trim();
        persistLocked();
        return true;
    }

    public synchronized HostProfile findById(String profileId) {
        if (profileId == null || profileId.trim().isEmpty()) {
            return null;
        }
        return profilesById.get(profileId.trim());
    }

    public synchronized HostProfile findByHostIgnoreCase(String host) {
        String normHost = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (normHost.isEmpty()) {
            return null;
        }
        for (HostProfile p : profilesById.values()) {
            if (normHost.equalsIgnoreCase(p.lanHost())) {
                return p;
            }
        }
        return null;
    }

    public synchronized HostProfile findMatchingHostOrPin(String host, String serverSpkiHex) {
        String normHost = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        String normSpki = serverSpkiHex == null ? "" : serverSpkiHex.trim().toLowerCase(Locale.ROOT);
        for (HostProfile p : profilesById.values()) {
            if (!normSpki.isEmpty()
                    && (normSpki.equalsIgnoreCase(p.serverSpkiSha256Hex())
                            || (!p.nextServerSpkiSha256Hex().isEmpty()
                                    && normSpki.equalsIgnoreCase(p.nextServerSpkiSha256Hex())))) {
                return p;
            }
            if (!normHost.isEmpty() && normHost.equalsIgnoreCase(p.lanHost())) {
                return p;
            }
        }
        return null;
    }

    static boolean preservesExistingHostPin(
            HostProfile existing, String candidateSpkiHex, String candidateNextSpkiHex) {
        if (existing == null
                || existing.serverSpkiSha256Hex().isEmpty()
                || AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX.equalsIgnoreCase(
                        existing.serverSpkiSha256Hex())) {
            return true;
        }
        String cand = candidateSpkiHex == null ? "" : candidateSpkiHex.trim();
        String candNext = candidateNextSpkiHex == null ? "" : candidateNextSpkiHex.trim();
        if (cand.equalsIgnoreCase(existing.serverSpkiSha256Hex())) {
            return true;
        }
        if (!existing.nextServerSpkiSha256Hex().isEmpty()
                && cand.equalsIgnoreCase(existing.nextServerSpkiSha256Hex())) {
            return true;
        }
        if (!candNext.isEmpty() && candNext.equalsIgnoreCase(existing.serverSpkiSha256Hex())) {
            return true;
        }
        return !candNext.isEmpty()
                && !existing.nextServerSpkiSha256Hex().isEmpty()
                && candNext.equalsIgnoreCase(existing.nextServerSpkiSha256Hex());
    }

    public synchronized HostProfile upsertProfile(HostProfile profile) {
        Objects.requireNonNull(profile, "profile");
        if (!profilesById.containsKey(profile.profileId()) && profilesById.size() >= MAX_PROFILES) {
            throw new IllegalStateException("Maximum paired host profile limit reached (" + MAX_PROFILES + ")");
        }
        profilesById.put(profile.profileId(), profile);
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
        String host = payload.host() == null ? "" : payload.host().trim();
        int port = payload.port() > 0 ? payload.port() : AndroidLockConfig.DEFAULT_CHAOS_PORT;
        HostProfile existing = findMatchingHostOrPin(host, payload.serverSpkiSha256Hex());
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
        DeepLinkReviewUriValidator.ConnectLink link =
                DeepLinkReviewUriValidator.parseConnect(connectUri);
        HostProfile existingByHost = findByHostIgnoreCase(link.host());
        if (existingByHost != null
                && !preservesExistingHostPin(
                        existingByHost,
                        link.serverSpkiSha256Hex(),
                        link.nextServerSpkiSha256Hex())) {
            throw new IllegalArgumentException(
                    "connect URI pin does not preserve the sealed server pin for existing host");
        }
        HostProfile existing = findMatchingHostOrPin(link.host(), link.serverSpkiSha256Hex());
        if (existing != null
                && !preservesExistingHostPin(
                        existing, link.serverSpkiSha256Hex(), link.nextServerSpkiSha256Hex())) {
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

    public synchronized boolean removeProfile(String profileId) {
        if (profileId == null || !profilesById.containsKey(profileId.trim())) {
            return false;
        }
        String key = profileId.trim();
        profilesById.remove(key);
        if (key.equals(activeProfileId)) {
            activeProfileId =
                    profilesById.isEmpty() ? "" : profilesById.keySet().iterator().next();
        }
        persistLocked();
        return true;
    }

    private void loadLocked() {
        profilesById.clear();
        String raw = backing.getString(KEY_PROFILES_JSON);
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
                HostProfile profile =
                        new HostProfile(
                                id,
                                asString(o.get("displayName"), id),
                                asString(o.get("osFamily"), OS_LINUX),
                                asString(o.get("lanHost"), ""),
                                (int) asLong(o.get("lanPort"), AndroidLockConfig.DEFAULT_CHAOS_PORT),
                                asString(o.get("internetEndpoint"), ""),
                                asString(o.get("serverSpkiSha256Hex"), ""),
                                asString(o.get("nextServerSpkiSha256Hex"), ""),
                                asLong(o.get("addedAtEpochMs"), System.currentTimeMillis()));
                profilesById.put(profile.profileId(), profile);
            }
        } catch (IllegalArgumentException ignored) {
        }
    }

    private void persistLocked() {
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
        if (OS_LOCAL.equals(norm)) {
            return "Local Device";
        }
        return "Linux";
    }

    public static String normalizeOsFamily(String raw) {
        String s = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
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
