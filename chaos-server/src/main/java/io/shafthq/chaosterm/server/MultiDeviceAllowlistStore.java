package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.StrictJson;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Owner-only ({@code 0600}, {@code NOFOLLOW_LINKS}) multi-device pairing allowlist stored in
 * {@code devices.json} for M:N phone/desktop pairing (#276).
 *
 * <p>All SPKI, device-seal, and MAC comparisons run in constant time without short-circuiting across
 * entries. Symlinks and group/world-accessible files fail closed.
 */
public final class MultiDeviceAllowlistStore {

    public static final String DEFAULT_FILE_NAME = "devices.json";
    public static final int MAX_FILE_BYTES = 256 * 1024;
    public static final int MAX_DEVICES = 128;

    private static final Pattern DEVICE_ID_RE = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$");
    private static final Pattern HEX64_RE = Pattern.compile("^[0-9a-f]{64}$");
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
    private static final Set<PosixFilePermission> OWNER_RW_ONLY =
            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    public record PairedDevice(
            String deviceId,
            String label,
            String osFamily,
            String clientSpkiSha256Hex,
            String deviceSealHashHex,
            String macHashHex,
            long addedAtEpochMs,
            boolean revoked) {

        public PairedDevice {
            Objects.requireNonNull(deviceId, "deviceId must not be null");
            String normId = deviceId.trim();
            if (!DEVICE_ID_RE.matcher(normId).matches()) {
                throw new IllegalArgumentException("Invalid paired deviceId: " + deviceId);
            }
            deviceId = normId;
            label = sanitizeLabel(label, normId);
            osFamily = normalizeOsFamily(osFamily);
            clientSpkiSha256Hex = requireHex64("clientSpkiSha256Hex", clientSpkiSha256Hex);
            deviceSealHashHex = optionalHex64("deviceSealHashHex", deviceSealHashHex);
            macHashHex = optionalHex64("macHashHex", macHashHex);
            if (addedAtEpochMs <= 0L) {
                addedAtEpochMs = System.currentTimeMillis();
            }
        }

        public PairedDevice asRevoked() {
            return new PairedDevice(
                    deviceId,
                    label,
                    osFamily,
                    clientSpkiSha256Hex,
                    deviceSealHashHex,
                    macHashHex,
                    addedAtEpochMs,
                    true);
        }
    }

    private final Path storagePath;
    private final Map<String, PairedDevice> devicesById = new LinkedHashMap<>();

    private MultiDeviceAllowlistStore(Path storagePath, List<PairedDevice> initialDevices) {
        this.storagePath = (storagePath == null) ? null : storagePath.toAbsolutePath().normalize();
        if (initialDevices != null) {
            for (PairedDevice d : initialDevices) {
                if (d != null) {
                    this.devicesById.put(d.deviceId(), d);
                }
            }
        }
    }

    public static MultiDeviceAllowlistStore empty() {
        return new MultiDeviceAllowlistStore(null, List.of());
    }

    public static MultiDeviceAllowlistStore inMemory(List<PairedDevice> devices) {
        return new MultiDeviceAllowlistStore(null, devices);
    }

    public static Path resolveDefaultPath(Path lockConfigPath, Map<String, String> env) {
        if (lockConfigPath != null && lockConfigPath.toAbsolutePath().normalize().getParent() != null) {
            return lockConfigPath.toAbsolutePath().normalize().getParent().resolve(DEFAULT_FILE_NAME);
        }
        Path defaultLock = BuildLockConfig.resolveDefaultExternalConfigPath(env);
        if (defaultLock != null && defaultLock.getParent() != null) {
            return defaultLock.getParent().resolve(DEFAULT_FILE_NAME);
        }
        return Path.of(System.getProperty("user.home", "."), ".config", "chaos-terminal", DEFAULT_FILE_NAME)
                .toAbsolutePath()
                .normalize();
    }

    public static MultiDeviceAllowlistStore loadIfPresent(Path devicesFile) {
        Objects.requireNonNull(devicesFile, "devicesFile must not be null");
        Path normalized = devicesFile.toAbsolutePath().normalize();
        if (!Files.isSymbolicLink(normalized) && !Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
            return new MultiDeviceAllowlistStore(normalized, List.of());
        }
        return loadStrict(normalized);
    }

    public static MultiDeviceAllowlistStore loadStrict(Path devicesFile) {
        Objects.requireNonNull(devicesFile, "devicesFile must not be null");
        Path normalized = devicesFile.toAbsolutePath().normalize();
        BuildLockConfig.verifyStrictOwnerOnlyFile(normalized);
        final byte[] raw;
        try (InputStream in = Files.newInputStream(normalized, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
            raw = in.readNBytes(MAX_FILE_BYTES + 1);
        } catch (IOException e) {
            throw new SecurityException("Failed to read devices allowlist: " + normalized.getFileName(), e);
        }
        if (raw.length > MAX_FILE_BYTES) {
            throw new SecurityException("devices.json exceeds " + MAX_FILE_BYTES + "-byte limit");
        }
        String json = new String(raw, StandardCharsets.UTF_8).trim();
        if (json.isEmpty()) {
            throw new SecurityException("devices.json must not be empty");
        }
        Map<String, Object> root =
                StrictJson.parseObjectRejectingDuplicateKeys(json, MAX_FILE_BYTES, StrictJson.DEFAULT_MAX_DEPTH);
        Object arrObj = root.get("devices");
        if (!(arrObj instanceof List<?> list)) {
            throw new SecurityException("devices.json must contain a 'devices' JSON array");
        }
        List<PairedDevice> parsed = new ArrayList<>(Math.min(list.size(), MAX_DEVICES));
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> map)) {
                throw new SecurityException("devices.json entry must be a JSON object");
            }
            if (parsed.size() >= MAX_DEVICES) {
                throw new SecurityException("devices.json exceeds max paired device limit (" + MAX_DEVICES + ")");
            }
            String deviceId = asString(map.get("deviceId"));
            String label = asString(map.get("label"));
            String osFamily = asString(map.get("osFamily"));
            String spki = asString(map.get("clientSpkiSha256Hex"));
            String sealHash = asString(map.get("deviceSealHashHex"));
            String macHash = asString(map.get("macHashHex"));
            long addedAt = asLong(map.get("addedAtEpochMs"), System.currentTimeMillis());
            boolean revoked = Boolean.TRUE.equals(map.get("revoked"));
            parsed.add(new PairedDevice(deviceId, label, osFamily, spki, sealHash, macHash, addedAt, revoked));
        }
        return new MultiDeviceAllowlistStore(normalized, parsed);
    }

    public synchronized Optional<Path> storagePath() {
        return Optional.ofNullable(storagePath);
    }

    public synchronized boolean isEmpty() {
        return devicesById.isEmpty();
    }

    public synchronized List<PairedDevice> listAll() {
        return Collections.unmodifiableList(new ArrayList<>(devicesById.values()));
    }

    public synchronized List<PairedDevice> listActive() {
        List<PairedDevice> active = new ArrayList<>(devicesById.size());
        for (PairedDevice d : devicesById.values()) {
            if (!d.revoked()) {
                active.add(d);
            }
        }
        return Collections.unmodifiableList(active);
    }

    public synchronized Optional<PairedDevice> findById(String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(devicesById.get(deviceId.trim()));
    }

    public synchronized void addOrUpdate(PairedDevice device) {
        Objects.requireNonNull(device, "device must not be null");
        if (!devicesById.containsKey(device.deviceId()) && devicesById.size() >= MAX_DEVICES) {
            throw new IllegalStateException("Cannot exceed max paired devices (" + MAX_DEVICES + ")");
        }
        devicesById.put(device.deviceId(), device);
    }

    public synchronized boolean revoke(String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return false;
        }
        String key = deviceId.trim();
        PairedDevice existing = devicesById.get(key);
        if (existing == null || existing.revoked()) {
            return false;
        }
        devicesById.put(key, existing.asRevoked());
        return true;
    }

    public synchronized Set<String> revokedSpkiPins() {
        Set<String> pins = new LinkedHashSet<>();
        for (PairedDevice d : devicesById.values()) {
            if (d.revoked()) {
                pins.add(d.clientSpkiSha256Hex());
            }
        }
        return Collections.unmodifiableSet(pins);
    }

    public synchronized boolean isSpkiRevokedConstantTime(String candidateSpkiHex) {
        if (candidateSpkiHex == null || candidateSpkiHex.isBlank()) {
            return false;
        }
        boolean revoked = false;
        for (PairedDevice d : devicesById.values()) {
            if (d.revoked()
                    && LockHashEngine.constantTimeEqualsHex(candidateSpkiHex, d.clientSpkiSha256Hex())) {
                revoked = true;
            }
        }
        return revoked;
    }

    public synchronized Set<String> activeSpkiPins() {
        Set<String> revoked = revokedSpkiPins();
        Set<String> pins = new LinkedHashSet<>();
        for (PairedDevice d : devicesById.values()) {
            if (!d.revoked() && !revoked.contains(d.clientSpkiSha256Hex())) {
                pins.add(d.clientSpkiSha256Hex());
            }
        }
        return Collections.unmodifiableSet(pins);
    }

    public synchronized Optional<PairedDevice> findActiveBySpkiConstantTime(String candidateSpkiHex) {
        if (candidateSpkiHex == null || candidateSpkiHex.isBlank()) {
            return Optional.empty();
        }
        boolean revoked = false;
        PairedDevice matched = null;
        for (PairedDevice d : devicesById.values()) {
            boolean spkiEq =
                    LockHashEngine.constantTimeEqualsHex(candidateSpkiHex, d.clientSpkiSha256Hex());
            if (spkiEq) {
                if (d.revoked()) {
                    revoked = true;
                } else if (matched == null) {
                    matched = d;
                }
            }
        }
        return (revoked || matched == null) ? Optional.empty() : Optional.of(matched);
    }

    public synchronized List<PairedDevice> findAllActiveBySpkiConstantTime(String candidateSpkiHex) {
        if (candidateSpkiHex == null || candidateSpkiHex.isBlank()) {
            return List.of();
        }
        boolean anyRevoked = false;
        List<PairedDevice> matches = new ArrayList<>();
        for (PairedDevice d : devicesById.values()) {
            boolean spkiEq =
                    LockHashEngine.constantTimeEqualsHex(candidateSpkiHex, d.clientSpkiSha256Hex());
            if (spkiEq) {
                if (d.revoked()) {
                    anyRevoked = true;
                } else {
                    matches.add(d);
                }
            }
        }
        return (anyRevoked || matches.isEmpty()) ? List.of() : Collections.unmodifiableList(matches);
    }

    public synchronized Optional<PairedDevice> findActiveBySpkiAndSealHashConstantTime(
            String candidateSpkiHex, String candidateSealHashHex) {
        if (candidateSpkiHex == null
                || candidateSpkiHex.isBlank()
                || candidateSealHashHex == null
                || candidateSealHashHex.isBlank()) {
            return Optional.empty();
        }
        List<PairedDevice> candidates = findAllActiveBySpkiConstantTime(candidateSpkiHex);
        PairedDevice matched = null;
        for (PairedDevice d : candidates) {
            if (!d.deviceSealHashHex().isEmpty()
                    && LockHashEngine.constantTimeEqualsAnyHex(candidateSealHashHex, d.deviceSealHashHex())
                    && matched == null) {
                matched = d;
            }
        }
        return Optional.ofNullable(matched);
    }

    public synchronized Optional<PairedDevice> findActiveBySpkiAndRawSealConstantTime(
            String candidateSpkiHex, String saltHex, String rawSeal, int pbkdf2Iterations) {
        if (candidateSpkiHex == null
                || candidateSpkiHex.isBlank()
                || rawSeal == null
                || rawSeal.isBlank()) {
            return Optional.empty();
        }
        List<PairedDevice> candidates = findAllActiveBySpkiConstantTime(candidateSpkiHex);
        PairedDevice matched = null;
        for (PairedDevice d : candidates) {
            if (!d.deviceSealHashHex().isEmpty()
                    && LockHashEngine.matchesAnyConstantTime(
                            saltHex, rawSeal, d.deviceSealHashHex(), pbkdf2Iterations)
                    && matched == null) {
                matched = d;
            }
        }
        return Optional.ofNullable(matched);
    }

    public synchronized boolean matchesAnyActiveSpkiConstantTime(String candidateSpkiHex) {
        return findActiveBySpkiConstantTime(candidateSpkiHex).isPresent();
    }

    public synchronized boolean matchesAnyActiveDeviceSealHashConstantTime(String candidateSealHashHex) {
        if (candidateSealHashHex == null || candidateSealHashHex.isBlank()) {
            return false;
        }
        Set<String> revoked = revokedSpkiPins();
        boolean matched = false;
        for (PairedDevice d : devicesById.values()) {
            if (!d.revoked()
                    && !revoked.contains(d.clientSpkiSha256Hex())
                    && !d.deviceSealHashHex().isEmpty()
                    && LockHashEngine.constantTimeEqualsHex(candidateSealHashHex, d.deviceSealHashHex())) {
                matched = true;
            }
        }
        return matched;
    }

    public synchronized boolean matchesAnyActiveDeviceSealRawConstantTime(
            String saltHex, String rawSeal, int pbkdf2Iterations) {
        if (rawSeal == null || rawSeal.isBlank()) {
            return false;
        }
        Set<String> revoked = revokedSpkiPins();
        boolean matched = false;
        for (PairedDevice d : devicesById.values()) {
            if (!d.revoked()
                    && !revoked.contains(d.clientSpkiSha256Hex())
                    && !d.deviceSealHashHex().isEmpty()
                    && LockHashEngine.matchesConstantTime(
                            saltHex, rawSeal, d.deviceSealHashHex(), pbkdf2Iterations)) {
                matched = true;
            }
        }
        return matched;
    }

    public synchronized boolean matchesAnyActiveMacConstantTime(
            String saltHex, String normalizedMac, int pbkdf2Iterations) {
        if (normalizedMac == null || normalizedMac.isBlank()) {
            return false;
        }
        Set<String> revoked = revokedSpkiPins();
        boolean matched = false;
        for (PairedDevice d : devicesById.values()) {
            if (!d.revoked()
                    && !revoked.contains(d.clientSpkiSha256Hex())
                    && !d.macHashHex().isEmpty()
                    && LockHashEngine.matchesConstantTime(
                            saltHex, normalizedMac, d.macHashHex(), pbkdf2Iterations)) {
                matched = true;
            }
        }
        return matched;
    }

    public synchronized void save() throws IOException {
        if (storagePath == null) {
            throw new IllegalStateException("In-memory MultiDeviceAllowlistStore has no storagePath");
        }
        saveTo(storagePath);
    }

    public synchronized void saveTo(Path targetPath) throws IOException {
        Objects.requireNonNull(targetPath, "targetPath must not be null");
        Path normalized = targetPath.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new SecurityException("Refusing to write devices allowlist to symbolic link");
        }
        Path parent = normalized.getParent();
        if (parent != null) {
            if (Files.isSymbolicLink(parent)) {
                throw new SecurityException("Refusing to write devices allowlist under symbolic link directory");
            }
            Files.createDirectories(parent);
            enforceOwnerOnlyDir(parent);
        }
        String json = serializeJson();
        Path tmp = Files.createTempFile(parent, ".devices-", ".tmp");
        try {
            enforceOwnerOnlyFile(tmp);
            Files.writeString(tmp, json, StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING);
            enforceOwnerOnlyFile(tmp);
            Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            enforceOwnerOnlyFile(normalized);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    public synchronized String serializeJson() {
        StringBuilder sb = new StringBuilder(256 + devicesById.size() * 192);
        sb.append("{\"schemaVersion\":1,\"devices\":[");
        boolean first = true;
        for (PairedDevice d : devicesById.values()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append("{\"deviceId\":");
            StrictJson.appendEscapedString(sb, d.deviceId());
            sb.append(",\"label\":");
            StrictJson.appendEscapedString(sb, d.label());
            sb.append(",\"osFamily\":");
            StrictJson.appendEscapedString(sb, d.osFamily());
            sb.append(",\"clientSpkiSha256Hex\":");
            StrictJson.appendEscapedString(sb, d.clientSpkiSha256Hex());
            sb.append(",\"deviceSealHashHex\":");
            StrictJson.appendEscapedString(sb, d.deviceSealHashHex());
            sb.append(",\"macHashHex\":");
            StrictJson.appendEscapedString(sb, d.macHashHex());
            sb.append(",\"addedAtEpochMs\":").append(d.addedAtEpochMs());
            sb.append(",\"revoked\":").append(d.revoked());
            sb.append('}');
        }
        sb.append("]}\n");
        return sb.toString();
    }

    private static void enforceOwnerOnlyFile(Path file) throws IOException {
        PosixFileAttributeView view =
                Files.getFileAttributeView(file, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view != null) {
            view.setPermissions(OWNER_RW_ONLY);
        }
    }

    private static void enforceOwnerOnlyDir(Path dir) {
        PosixFileAttributeView view =
                Files.getFileAttributeView(dir, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view != null) {
            try {
                view.setPermissions(
                        Set.of(
                                PosixFilePermission.OWNER_READ,
                                PosixFilePermission.OWNER_WRITE,
                                PosixFilePermission.OWNER_EXECUTE));
            } catch (IOException ignored) {
            }
        }
    }

    private static String sanitizeLabel(String raw, String fallback) {
        String s = (raw == null) ? "" : raw.trim();
        if (s.isEmpty()) {
            return fallback;
        }
        StringBuilder clean = new StringBuilder(Math.min(48, s.length()));
        for (int i = 0; i < s.length() && clean.length() < 48; i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c <= 0x7E) {
                clean.append(c);
            }
        }
        return clean.length() == 0 ? fallback : clean.toString();
    }

    private static String normalizeOsFamily(String raw) {
        String s = (raw == null) ? "" : raw.trim().toLowerCase(Locale.ROOT);
        return switch (s) {
            case "android", "ios", "linux", "macos", "windows" -> s;
            default -> "android";
        };
    }

    private static String requireHex64(String name, String raw) {
        if (raw == null) {
            throw new IllegalArgumentException(name + " must not be null");
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_RE.matcher(lower).matches()) {
            throw new IllegalArgumentException(name + " must be 64 lowercase hex characters");
        }
        return lower;
    }

    private static String optionalHex64(String name, String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        return requireHex64(name, raw);
    }

    private static String asString(Object v) {
        return (v instanceof String s) ? s : "";
    }

    private static long asLong(Object v, long fallback) {
        if (v instanceof Number n) {
            return n.longValue();
        }
        return fallback;
    }
}
