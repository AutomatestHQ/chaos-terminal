package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LockHashEngine;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

/**
 * Immutable build-locked security configuration for the workstation terminal daemon.
 *
 * <p>In production builds ({@code lockedBuild == true}), {@code devLoopbackMode} is unconditionally
 * {@code false} and can never be overridden via CLI flags, system properties, environment variables,
 * or properties files. External configuration files and keystores on POSIX hosts are strictly enforced
 * to be regular non-symlink files with zero group/world permission bits ({@code 0600}/{@code 0400},
 * RETRO-CARBON-12).
 */
public final class BuildLockConfig {

    public static final String DEFAULT_LOCK_RESOURCE = "/chaosterm-lock.properties";
    public static final String DEFAULT_CERT_KEYSTORE_RESOURCE = "/certs/chaos-server-mtls.p12";
    private static final String LEGACY_DEFAULT_KEYSTORE_RESOURCE = "/chaosterm-server.p12";

    public static final int DEFAULT_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_ITERATIONS;
    public static final int MIN_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MIN_ITERATIONS;
    public static final int MAX_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MAX_ITERATIONS;

    // Fail-closed compiled defaults (256-bit zero-match placeholders until sealed by build lock).
    private static final String COMPILED_DEFAULT_SALT_HEX =
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    private static final String COMPILED_UNSEALED_SENTINEL_HASH_HEX =
            "0000000000000000000000000000000000000000000000000000000000000000";
    private static final String COMPILED_DEFAULT_OIDC_CLIENT_ID =
            "unsealed-oidc-client.example.invalid";
    private static final String COMPILED_DEFAULT_KEYSTORE_RESOURCE =
            DEFAULT_CERT_KEYSTORE_RESOURCE;
    public static final String DEFAULT_OIDC_CONFIG_FILE_NAME = "oidc.properties";

    private static final String FULL_256_MASK_HEX =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
    private static final Set<PosixFilePermission> FORBIDDEN_POSIX_PERMS = Set.of(
            PosixFilePermission.GROUP_READ,
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ,
            PosixFilePermission.OTHERS_WRITE,
            PosixFilePermission.OTHERS_EXECUTE);

    private final String installationSaltHex;
    private final String hostHardwareLockHash;
    private final String hostHardwareLockMaskHex;
    private final String allowedPhoneMacHash;
    private final String allowedPhoneDeviceHash;
    private final String allowedOidcIdentityHash;
    private final String oidcClientId;
    private final String oidcIssuer;
    private final String oidcJwksUri;
    private final String pinnedClientSpkiSha256Hex;
    private final String nextServerSpkiSha256Hex;
    private final String serverKeystoreResource;
    private final char[] serverKeystorePassword;
    private final boolean lockedBuild;
    private final boolean devLoopbackMode;
    private final int pbkdf2Iterations;
    private final String hostNicInterface;
    private final Path serverKeystorePath;
    private final MultiDeviceAllowlistStore deviceAllowlist;

    /**
     * Production locked-build constructor ({@code lockedBuild = true}, {@code devLoopbackMode = false}).
     */
    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword) {
        this(
                installationSaltHex,
                hostHardwareLockHash,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                true,
                false);
    }

    /**
     * Explicit constructor allowing {@code devLoopbackMode} ONLY when {@code lockedBuild == false}
     * inside automated test suites.
     */
    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode) {
        this(
                installationSaltHex,
                hostHardwareLockHash,
                FULL_256_MASK_HEX,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode);
    }

    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String hostHardwareLockMaskHex,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode) {
        this(
                installationSaltHex,
                hostHardwareLockHash,
                hostHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                DEFAULT_PBKDF2_ITERATIONS,
                "",
                null);
    }

    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String hostHardwareLockMaskHex,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode,
            int pbkdf2Iterations,
            String hostNicInterface,
            Path serverKeystorePath) {
        this(
                installationSaltHex,
                hostHardwareLockHash,
                hostHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                pbkdf2Iterations,
                hostNicInterface,
                serverKeystorePath,
                "");
    }

    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String hostHardwareLockMaskHex,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode,
            int pbkdf2Iterations,
            String hostNicInterface,
            Path serverKeystorePath,
            String nextServerSpkiSha256Hex) {
        this(
                installationSaltHex,
                hostHardwareLockHash,
                hostHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                "",
                "",
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                pbkdf2Iterations,
                hostNicInterface,
                serverKeystorePath,
                nextServerSpkiSha256Hex,
                MultiDeviceAllowlistStore.empty());
    }

    public BuildLockConfig(
            String installationSaltHex,
            String hostHardwareLockHash,
            String hostHardwareLockMaskHex,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedOidcIdentityHash,
            String oidcClientId,
            String oidcIssuer,
            String oidcJwksUri,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode,
            int pbkdf2Iterations,
            String hostNicInterface,
            Path serverKeystorePath,
            String nextServerSpkiSha256Hex,
            MultiDeviceAllowlistStore deviceAllowlist) {
        if (lockedBuild && devLoopbackMode) {
            throw new SecurityException("devLoopbackMode is strictly forbidden when lockedBuild == true");
        }
        if (pbkdf2Iterations < MIN_PBKDF2_ITERATIONS || pbkdf2Iterations > MAX_PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException(
                    "pbkdf2Iterations out of valid range [" + MIN_PBKDF2_ITERATIONS + ".."
                            + MAX_PBKDF2_ITERATIONS + "]: " + pbkdf2Iterations);
        }
        this.installationSaltHex = requireHexBytes("installationSaltHex", installationSaltHex, 16, 64);
        this.hostHardwareLockHash = requireExactHexBytes("hostHardwareLockHash", hostHardwareLockHash, 32);
        this.hostHardwareLockMaskHex = (hostHardwareLockMaskHex == null || hostHardwareLockMaskHex.isBlank())
                ? FULL_256_MASK_HEX
                : requireExactHexBytes("hostHardwareLockMaskHex", hostHardwareLockMaskHex, 32);
        this.allowedPhoneMacHash = requireAllowedHashList("allowedPhoneMacHash", allowedPhoneMacHash);
        this.allowedPhoneDeviceHash = requireAllowedHashList("allowedPhoneDeviceHash", allowedPhoneDeviceHash);
        this.allowedOidcIdentityHash = requireExactHexBytes("allowedOidcIdentityHash", allowedOidcIdentityHash, 32);
        this.oidcClientId = requireNonBlank("oidcClientId", oidcClientId);
        this.oidcIssuer = sanitizeOptionalUrlList(oidcIssuer);
        this.oidcJwksUri = sanitizeOptionalHttpsUri("oidcJwksUri", oidcJwksUri);
        this.pinnedClientSpkiSha256Hex = requireExactHexBytes("pinnedClientSpkiSha256Hex", pinnedClientSpkiSha256Hex, 32);
        this.nextServerSpkiSha256Hex = optionalExactHexBytes("nextServerSpkiSha256Hex", nextServerSpkiSha256Hex, 32);
        this.serverKeystoreResource = requireNonBlank("serverKeystoreResource", serverKeystoreResource);
        Objects.requireNonNull(serverKeystorePassword, "serverKeystorePassword must not be null");
        if (serverKeystorePassword.length == 0) {
            throw new IllegalArgumentException("serverKeystorePassword must not be empty");
        }
        this.serverKeystorePassword = serverKeystorePassword.clone();
        this.lockedBuild = lockedBuild;
        this.devLoopbackMode = devLoopbackMode;
        this.pbkdf2Iterations = pbkdf2Iterations;
        this.hostNicInterface = sanitizeInterfaceName(hostNicInterface);
        this.serverKeystorePath = (serverKeystorePath == null)
                ? null
                : serverKeystorePath.toAbsolutePath().normalize();
        this.deviceAllowlist = (deviceAllowlist == null) ? MultiDeviceAllowlistStore.empty() : deviceAllowlist;
    }

    /**
     * Loads sealed {@code /chaosterm-lock.properties} using external-config precedence if present in
     * {@code ~/.config/chaos-terminal/chaosterm-lock.properties} or {@code CHAOSTERM_CONFIG}, otherwise
     * from classpath {@code /chaosterm-lock.properties}, falling back to fail-closed compiled defaults.
     */
    public static BuildLockConfig loadDefault() {
        return loadFromClasspathResource(DEFAULT_LOCK_RESOURCE);
    }

    /**
     * Resolves {@link BuildLockConfig} with strict 4-tier precedence (RETRO-CARBON-12):
     * <ol>
     *   <li>Explicit CLI {@code --config <path>}</li>
     *   <li>{@code CHAOSTERM_CONFIG} environment variable</li>
     *   <li>{@code $XDG_CONFIG_HOME/chaos-terminal/chaosterm-lock.properties} (or {@code ~/.config/chaos-terminal/chaosterm-lock.properties})</li>
     *   <li>Classpath {@code /chaosterm-lock.properties} (or fail-closed compiled fallback)</li>
     * </ol>
     */
    public static BuildLockConfig loadWithPrecedence(Path explicitCliConfig, Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        if (explicitCliConfig != null) {
            return loadFromExternalOwnerOnlyFile(explicitCliConfig);
        }
        String envCfg = safeEnv.get("CHAOSTERM_CONFIG");
        if (envCfg != null && !envCfg.isBlank()) {
            return loadFromExternalOwnerOnlyFile(Path.of(envCfg.trim()));
        }
        Path xdgCandidate = resolveDefaultExternalConfigPath(safeEnv);
        if (xdgCandidate != null
                && (Files.isSymbolicLink(xdgCandidate) || Files.exists(xdgCandidate, LinkOption.NOFOLLOW_LINKS))) {
            return loadFromExternalOwnerOnlyFile(xdgCandidate);
        }
        return loadFromClasspathResource(DEFAULT_LOCK_RESOURCE);
    }

    public static Path resolveDefaultExternalConfigPath(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String xdg = safeEnv.get("XDG_CONFIG_HOME");
        if (xdg != null && !xdg.isBlank()) {
            return Path.of(xdg.trim(), "chaos-terminal", "chaosterm-lock.properties").toAbsolutePath().normalize();
        }
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (osName.startsWith("windows")) {
            String appData = safeEnv.get("APPDATA");
            if (appData != null && !appData.isBlank()) {
                Path winConfig = Path.of(appData.trim(), "chaos-terminal", "chaosterm-lock.properties")
                        .toAbsolutePath()
                        .normalize();
                if (Files.isSymbolicLink(winConfig) || Files.exists(winConfig, LinkOption.NOFOLLOW_LINKS)) {
                    return winConfig;
                }
            }
        }
        String home = System.getProperty("user.home", "");
        Path homeConfig = (home != null && !home.isBlank())
                ? Path.of(home, ".config", "chaos-terminal", "chaosterm-lock.properties").toAbsolutePath().normalize()
                : null;
        if (homeConfig != null && (Files.isSymbolicLink(homeConfig) || Files.exists(homeConfig, LinkOption.NOFOLLOW_LINKS))) {
            return homeConfig;
        }
        return homeConfig;
    }

    public static BuildLockConfig loadFromExternalOwnerOnlyFile(Path configFile) {
        Objects.requireNonNull(configFile, "configFile must not be null");
        Path normalized = configFile.toAbsolutePath().normalize();
        verifyStrictOwnerOnlyFile(normalized);
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(normalized, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]));
             InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            props.load(reader);
        } catch (IOException e) {
            throw new SecurityException("Failed to read external lock config: " + normalized.getFileName(), e);
        }
        Path parentDir = normalized.getParent();
        if (parentDir != null) {
            Path companionOidc = parentDir.resolve(DEFAULT_OIDC_CONFIG_FILE_NAME);
            if (Files.isSymbolicLink(companionOidc) || Files.exists(companionOidc, LinkOption.NOFOLLOW_LINKS)) {
                verifyStrictOwnerOnlyFile(companionOidc);
                Properties oidcProps = new Properties();
                try (InputStream in = Files.newInputStream(companionOidc, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]));
                     InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                    oidcProps.load(reader);
                } catch (IOException e) {
                    throw new SecurityException("Failed to read companion 0600 OIDC config", e);
                }
                for (String key : oidcProps.stringPropertyNames()) {
                    if (!props.containsKey(key) || props.getProperty(key, "").isBlank()) {
                        props.setProperty(key, oidcProps.getProperty(key));
                    }
                }
            }
        }
        MultiDeviceAllowlistStore allowlist = MultiDeviceAllowlistStore.empty();
        String explicitDevicesPath = pickProp(props, "devicesAllowlistPath", "DEVICES_ALLOWLIST_PATH");
        if (explicitDevicesPath != null && !explicitDevicesPath.isBlank()) {
            allowlist = MultiDeviceAllowlistStore.loadStrict(Path.of(explicitDevicesPath.trim()));
        } else if (parentDir != null) {
            Path companionDevices = parentDir.resolve(MultiDeviceAllowlistStore.DEFAULT_FILE_NAME);
            if (Files.isSymbolicLink(companionDevices) || Files.exists(companionDevices, LinkOption.NOFOLLOW_LINKS)) {
                allowlist = MultiDeviceAllowlistStore.loadStrict(companionDevices);
            }
        }
        BuildLockConfig parsed = fromLockedProperties(props, allowlist);
        if (parsed.serverKeystorePath().isPresent()) {
            verifyStrictOwnerOnlyFile(parsed.serverKeystorePath().get());
        }
        return parsed;
    }

    /**
     * Verifies that {@code path} is a regular file (never a symlink) and, on POSIX filesystems,
     * grants zero {@code GROUP_*} or {@code OTHERS_*} permission bits.
     */
    public static void verifyStrictOwnerOnlyFile(Path path) {
        Objects.requireNonNull(path, "path must not be null");
        String label = (path.getFileName() != null) ? path.getFileName().toString() : "file";
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Refusing symbolic link for sensitive file: " + label);
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Sensitive file missing or not a regular file: " + label);
        }
        PosixFileAttributeView posixView =
                Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posixView != null) {
            try {
                Set<PosixFilePermission> perms = posixView.readAttributes().permissions();
                for (PosixFilePermission forbidden : FORBIDDEN_POSIX_PERMS) {
                    if (perms.contains(forbidden)) {
                        throw new SecurityException(
                                "Insecure permissions on " + label
                                        + ": group/world access bits must be 0 (expected 0600 or 0400)");
                    }
                }
            } catch (IOException e) {
                throw new SecurityException("Unable to verify POSIX file permissions on " + label, e);
            }
        }
    }

    public static BuildLockConfig loadFromClasspathResource(String resourcePath) {
        Objects.requireNonNull(resourcePath, "resourcePath must not be null");
        try (InputStream in = BuildLockConfig.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                return compiledLockedFallback();
            }
            Properties props = new Properties();
            try (InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                props.load(reader);
            }
            return fromLockedProperties(props);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load sealed lock resource: " + resourcePath, e);
        }
    }

    /**
     * Parses a {@link Properties} source into a strictly locked production {@link BuildLockConfig}.
     * Any attempt to specify {@code devLoopbackMode=true} in properties is rejected with a
     * {@link SecurityException}.
     */
    public static BuildLockConfig fromLockedProperties(Properties props) {
        return fromLockedProperties(props, MultiDeviceAllowlistStore.empty());
    }

    public static BuildLockConfig fromLockedProperties(
            Properties props, MultiDeviceAllowlistStore deviceAllowlist) {
        Objects.requireNonNull(props, "props must not be null");
        String attemptedLoopback = props.getProperty("devLoopbackMode", "false").trim();
        if ("true".equalsIgnoreCase(attemptedLoopback)) {
            throw new SecurityException("Sealed lock properties must never enable devLoopbackMode");
        }
        String attemptedLocked = pickProp(props, "lockedBuild", "LOCKED_PRODUCTION_BUILD");
        if (attemptedLocked != null && "false".equalsIgnoreCase(attemptedLocked.trim())) {
            throw new SecurityException("Sealed lock properties must never disable lockedBuild");
        }
        String keystorePassword = requireNonBlank(
                "serverKeystorePassword",
                pickProp(props, "serverKeystorePassword", "SERVER_KEYSTORE_PASSWORD"));
        String rawKsPath = pickProp(props, "serverKeystorePath", "SERVER_KEYSTORE_PATH");
        Path ksPath = (rawKsPath != null && !rawKsPath.isBlank())
                ? Path.of(rawKsPath.trim()).toAbsolutePath().normalize()
                : null;
        String ksRes = pickProp(props, "serverKeystoreResource", "SERVER_KEYSTORE_RESOURCE");
        if ((ksRes == null || ksRes.isBlank()) && ksPath != null) {
            ksRes = ksPath.toString();
        }
        if (ksRes != null && !ksRes.startsWith("/") && !Files.exists(Path.of(ksRes))) {
            ksRes = "/" + ksRes;
        }
        int iterations = DEFAULT_PBKDF2_ITERATIONS;
        String rawIterations = pickProp(props, "pbkdf2Iterations", "PBKDF2_ITERATIONS");
        if (rawIterations != null && !rawIterations.isBlank()) {
            try {
                iterations = Integer.parseInt(rawIterations.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid integer PBKDF2_ITERATIONS: " + rawIterations, e);
            }
        }
        String nicIface = pickProp(props, "hostNicInterface", "CHAOS_NIC_INTERFACE");
        String phoneDevHash = pickProp(
                props,
                "allowedPhoneDeviceHash",
                "ALLOWED_PHONE_DEVICE_HASH",
                "EXPECTED_PHONE_SEAL_HASH",
                "ALLOWED_DEVICE_HASHES",
                "allowed_device_hashes");
        String oidcIdHash = pickPropWithSuffixFallback(
                props,
                new String[]{"allowedOidcIdentityHash", "ALLOWED_OIDC_IDENTITY_HASH", "OIDC_IDENTITY_HASH"},
                new String[]{"_IDENTITY_HASH", "_EMAIL_HASH", "IdentityHash"});
        String clientId = pickPropWithSuffixFallback(
                props,
                new String[]{"oidcClientId", "OIDC_CLIENT_ID"},
                new String[]{"_OAUTH_CLIENT_ID", "OauthClientId"});
        String oidcIssuer = pickProp(props, "oidcIssuer", "OIDC_ISSUER");
        String oidcJwksUri = pickProp(props, "oidcJwksUri", "OIDC_JWKS_URI");

        return new BuildLockConfig(
                pickProp(props, "installationSaltHex", "INSTALLATION_SALT_HEX"),
                pickProp(props, "hostHardwareLockHash", "CHAOS_HARDWARE_LOCK_HASH"),
                pickProp(props, "hostHardwareLockMaskHex", "CHAOS_HARDWARE_LOCK_MASK_HEX"),
                pickProp(props, "allowedPhoneMacHash", "ALLOWED_PHONE_MAC_HASH"),
                phoneDevHash,
                oidcIdHash,
                clientId,
                oidcIssuer,
                oidcJwksUri,
                pickProp(props, "pinnedClientSpkiSha256Hex", "CLIENT_SPKI_SHA256_HEX"),
                ksRes,
                keystorePassword.toCharArray(),
                true,
                false,
                iterations,
                nicIface,
                ksPath,
                pickProp(props, "nextServerSpkiSha256Hex", "NEXT_SERVER_SPKI_SHA256_HEX"),
                deviceAllowlist);
    }

    private static String resolveCompiledDefaultKeystoreResource() {
        if (BuildLockConfig.class.getResource(DEFAULT_CERT_KEYSTORE_RESOURCE) != null) {
            return DEFAULT_CERT_KEYSTORE_RESOURCE;
        }
        if (BuildLockConfig.class.getResource(LEGACY_DEFAULT_KEYSTORE_RESOURCE) != null) {
            return LEGACY_DEFAULT_KEYSTORE_RESOURCE;
        }
        return COMPILED_DEFAULT_KEYSTORE_RESOURCE;
    }

    private static BuildLockConfig compiledLockedFallback() {
        return new BuildLockConfig(
                COMPILED_DEFAULT_SALT_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                FULL_256_MASK_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_DEFAULT_OIDC_CLIENT_ID,
                "",
                "",
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                resolveCompiledDefaultKeystoreResource(),
                "unsealed-keystore-password".toCharArray(),
                true,
                false,
                DEFAULT_PBKDF2_ITERATIONS,
                "",
                null,
                "",
                MultiDeviceAllowlistStore.empty());
    }

    public boolean isUnsealedTemplate() {
        return COMPILED_UNSEALED_SENTINEL_HASH_HEX.equals(hostHardwareLockHash)
                || COMPILED_UNSEALED_SENTINEL_HASH_HEX.equals(pinnedClientSpkiSha256Hex)
                || COMPILED_DEFAULT_OIDC_CLIENT_ID.equals(oidcClientId);
    }

    public String installationSaltHex() {
        return installationSaltHex;
    }

    public String hostHardwareLockHash() {
        return hostHardwareLockHash;
    }

    public String hostHardwareLockMaskHex() {
        return hostHardwareLockMaskHex;
    }

    public String allowedPhoneMacHash() {
        return allowedPhoneMacHash;
    }

    public List<String> allowedPhoneMacHashes() {
        return LockHashEngine.parseAllowedHashListStrict("allowedPhoneMacHash", allowedPhoneMacHash);
    }

    public String allowedPhoneDeviceHash() {
        return allowedPhoneDeviceHash;
    }

    public List<String> allowedPhoneDeviceHashes() {
        return LockHashEngine.parseAllowedHashListStrict("allowedPhoneDeviceHash", allowedPhoneDeviceHash);
    }

    public String allowedOidcIdentityHash() {
        return allowedOidcIdentityHash;
    }

    public String oidcClientId() {
        return oidcClientId;
    }

    public String oidcIssuer() {
        return oidcIssuer;
    }

    public List<String> oidcAllowedIssuers() {
        if (oidcIssuer == null || oidcIssuer.isBlank()) {
            return List.of();
        }
        String[] parts = oidcIssuer.split(",");
        java.util.ArrayList<String> out = new java.util.ArrayList<>(parts.length);
        for (String p : parts) {
            String trimmed = p.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return Collections.unmodifiableList(out);
    }

    public String oidcJwksUri() {
        return oidcJwksUri;
    }

    public MultiDeviceAllowlistStore deviceAllowlist() {
        return deviceAllowlist;
    }

    public Set<String> allAllowedClientSpkiSha256Hex() {
        Set<String> pins = new LinkedHashSet<>();
        if (!deviceAllowlist.isSpkiRevokedConstantTime(pinnedClientSpkiSha256Hex)) {
            pins.add(pinnedClientSpkiSha256Hex);
        }
        pins.addAll(deviceAllowlist.activeSpkiPins());
        return Collections.unmodifiableSet(pins);
    }

    public boolean matchesAllowedClientSpkiConstantTime(String candidateSpkiHex) {
        if (candidateSpkiHex == null || candidateSpkiHex.isBlank()) {
            return false;
        }
        if (deviceAllowlist.isSpkiRevokedConstantTime(candidateSpkiHex)) {
            return false;
        }
        boolean scalarMatch = LockHashEngine.constantTimeEqualsHex(candidateSpkiHex, pinnedClientSpkiSha256Hex);
        boolean multiMatch = deviceAllowlist.matchesAnyActiveSpkiConstantTime(candidateSpkiHex);
        return scalarMatch || multiMatch;
    }

    public boolean matchesAllowedDeviceSealHashConstantTime(String candidateSealHashHex) {
        if (candidateSealHashHex == null || candidateSealHashHex.isBlank()) {
            return false;
        }
        boolean scalarActive = !deviceAllowlist.isSpkiRevokedConstantTime(pinnedClientSpkiSha256Hex);
        boolean scalarMatch = scalarActive
                && LockHashEngine.constantTimeEqualsAnyHex(candidateSealHashHex, allowedPhoneDeviceHash);
        boolean multiMatch = deviceAllowlist.matchesAnyActiveDeviceSealHashConstantTime(candidateSealHashHex);
        return scalarMatch || multiMatch;
    }

    public boolean matchesAllowedDeviceSealRawConstantTime(String rawSeal) {
        if (rawSeal == null || rawSeal.isBlank()) {
            return false;
        }
        boolean scalarActive = !deviceAllowlist.isSpkiRevokedConstantTime(pinnedClientSpkiSha256Hex);
        boolean scalarMatch = scalarActive && LockHashEngine.matchesAnyConstantTime(
                installationSaltHex, rawSeal, allowedPhoneDeviceHash, pbkdf2Iterations);
        boolean multiMatch = deviceAllowlist.matchesAnyActiveDeviceSealRawConstantTime(
                installationSaltHex, rawSeal, pbkdf2Iterations);
        return scalarMatch || multiMatch;
    }

    public boolean matchesAllowedPhoneMacConstantTime(String normalizedMac) {
        if (normalizedMac == null || normalizedMac.isBlank()) {
            return false;
        }
        boolean scalarActive = !deviceAllowlist.isSpkiRevokedConstantTime(pinnedClientSpkiSha256Hex);
        boolean scalarMatch = scalarActive && LockHashEngine.matchesAnyConstantTime(
                installationSaltHex, normalizedMac, allowedPhoneMacHash, pbkdf2Iterations);
        boolean multiMatch = deviceAllowlist.matchesAnyActiveMacConstantTime(
                installationSaltHex, normalizedMac, pbkdf2Iterations);
        return scalarMatch || multiMatch;
    }

    /**
     * Peer-bound device seal hash verification: binds the authenticated peer leaf SPKI to its
     * own allowlist record (or scalar primary record) so Device A cannot reuse Device B's seal.
     */
    public boolean matchesDeviceSealHashForPeerConstantTime(
            String peerLeafSpkiHex, String candidateSealHashHex) {
        if (peerLeafSpkiHex == null
                || peerLeafSpkiHex.isBlank()
                || candidateSealHashHex == null
                || candidateSealHashHex.isBlank()) {
            return false;
        }
        if (deviceAllowlist.isSpkiRevokedConstantTime(peerLeafSpkiHex)) {
            return false;
        }
        java.util.List<MultiDeviceAllowlistStore.PairedDevice> peerEntries =
                deviceAllowlist.findAllActiveBySpkiConstantTime(peerLeafSpkiHex);
        boolean isScalarPeer =
                LockHashEngine.constantTimeEqualsHex(peerLeafSpkiHex, pinnedClientSpkiSha256Hex);
        if (!peerEntries.isEmpty()) {
            boolean anyExplicitSeal = false;
            boolean explicitMatched = false;
            for (MultiDeviceAllowlistStore.PairedDevice entry : peerEntries) {
                String expectedSeal = entry.deviceSealHashHex();
                if (!expectedSeal.isEmpty()) {
                    anyExplicitSeal = true;
                    if (LockHashEngine.constantTimeEqualsAnyHex(candidateSealHashHex, expectedSeal)) {
                        explicitMatched = true;
                    }
                }
            }
            if (anyExplicitSeal) {
                return explicitMatched
                        || (isScalarPeer
                                && LockHashEngine.constantTimeEqualsAnyHex(
                                        candidateSealHashHex, allowedPhoneDeviceHash));
            }
            return isScalarPeer
                    && LockHashEngine.constantTimeEqualsAnyHex(candidateSealHashHex, allowedPhoneDeviceHash);
        }
        return isScalarPeer
                && LockHashEngine.constantTimeEqualsAnyHex(candidateSealHashHex, allowedPhoneDeviceHash);
    }

    /**
     * Peer-bound raw device seal verification for unlocked development builds.
     */
    public boolean matchesDeviceSealRawForPeerConstantTime(String peerLeafSpkiHex, String rawSeal) {
        if (peerLeafSpkiHex == null
                || peerLeafSpkiHex.isBlank()
                || rawSeal == null
                || rawSeal.isBlank()) {
            return false;
        }
        if (deviceAllowlist.isSpkiRevokedConstantTime(peerLeafSpkiHex)) {
            return false;
        }
        java.util.List<MultiDeviceAllowlistStore.PairedDevice> peerEntries =
                deviceAllowlist.findAllActiveBySpkiConstantTime(peerLeafSpkiHex);
        boolean isScalarPeer =
                LockHashEngine.constantTimeEqualsHex(peerLeafSpkiHex, pinnedClientSpkiSha256Hex);
        if (!peerEntries.isEmpty()) {
            boolean anyExplicitSeal = false;
            boolean explicitMatched = false;
            for (MultiDeviceAllowlistStore.PairedDevice entry : peerEntries) {
                String expectedSeal = entry.deviceSealHashHex();
                if (!expectedSeal.isEmpty()) {
                    anyExplicitSeal = true;
                    if (LockHashEngine.matchesAnyConstantTime(
                            installationSaltHex, rawSeal, expectedSeal, pbkdf2Iterations)) {
                        explicitMatched = true;
                    }
                }
            }
            if (anyExplicitSeal) {
                return explicitMatched
                        || (isScalarPeer
                                && LockHashEngine.matchesAnyConstantTime(
                                        installationSaltHex, rawSeal, allowedPhoneDeviceHash, pbkdf2Iterations));
            }
            return isScalarPeer
                    && LockHashEngine.matchesAnyConstantTime(
                            installationSaltHex, rawSeal, allowedPhoneDeviceHash, pbkdf2Iterations);
        }
        return isScalarPeer
                && LockHashEngine.matchesAnyConstantTime(
                        installationSaltHex, rawSeal, allowedPhoneDeviceHash, pbkdf2Iterations);
    }

    /**
     * Peer-bound Layer-2 MAC verification: binds the authenticated peer leaf SPKI to its own MAC
     * hash (or scalar primary record) so Device A cannot connect over LAN using Device B's MAC.
     */
    public boolean matchesPhoneMacForPeerConstantTime(String peerLeafSpkiHex, String normalizedMac) {
        if (peerLeafSpkiHex == null
                || peerLeafSpkiHex.isBlank()
                || normalizedMac == null
                || normalizedMac.isBlank()) {
            return false;
        }
        if (deviceAllowlist.isSpkiRevokedConstantTime(peerLeafSpkiHex)) {
            return false;
        }
        java.util.List<MultiDeviceAllowlistStore.PairedDevice> peerEntries =
                deviceAllowlist.findAllActiveBySpkiConstantTime(peerLeafSpkiHex);
        boolean isScalarPeer =
                LockHashEngine.constantTimeEqualsHex(peerLeafSpkiHex, pinnedClientSpkiSha256Hex);
        if (!peerEntries.isEmpty()) {
            boolean anyExplicitMac = false;
            boolean explicitMatched = false;
            for (MultiDeviceAllowlistStore.PairedDevice entry : peerEntries) {
                String expectedMac = entry.macHashHex();
                if (!expectedMac.isEmpty()) {
                    anyExplicitMac = true;
                    if (LockHashEngine.matchesAnyConstantTime(
                            installationSaltHex, normalizedMac, expectedMac, pbkdf2Iterations)) {
                        explicitMatched = true;
                    }
                }
            }
            if (anyExplicitMac) {
                return explicitMatched
                        || (isScalarPeer
                                && LockHashEngine.matchesAnyConstantTime(
                                        installationSaltHex, normalizedMac, allowedPhoneMacHash, pbkdf2Iterations));
            }
            return isScalarPeer
                    && LockHashEngine.matchesAnyConstantTime(
                            installationSaltHex, normalizedMac, allowedPhoneMacHash, pbkdf2Iterations);
        }
        return isScalarPeer
                && LockHashEngine.matchesAnyConstantTime(
                        installationSaltHex, normalizedMac, allowedPhoneMacHash, pbkdf2Iterations);
    }

    public BuildLockConfig withOidcEndpoints(String nextIssuer, String nextJwksUri) {
        return new BuildLockConfig(
                installationSaltHex,
                hostHardwareLockHash,
                hostHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                nextIssuer,
                nextJwksUri,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                pbkdf2Iterations,
                hostNicInterface,
                serverKeystorePath,
                nextServerSpkiSha256Hex,
                deviceAllowlist);
    }

    public BuildLockConfig withDeviceAllowlist(MultiDeviceAllowlistStore allowlist) {
        return new BuildLockConfig(
                installationSaltHex,
                hostHardwareLockHash,
                hostHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedOidcIdentityHash,
                oidcClientId,
                oidcIssuer,
                oidcJwksUri,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                pbkdf2Iterations,
                hostNicInterface,
                serverKeystorePath,
                nextServerSpkiSha256Hex,
                allowlist);
    }

    public String pinnedClientSpkiSha256Hex() {
        return pinnedClientSpkiSha256Hex;
    }

    public String nextServerSpkiSha256Hex() {
        return nextServerSpkiSha256Hex;
    }

    public String serverKeystoreResource() {
        return serverKeystoreResource;
    }

    public Optional<Path> serverKeystorePath() {
        return Optional.ofNullable(serverKeystorePath);
    }

    public char[] serverKeystorePasswordChars() {
        return serverKeystorePassword.clone();
    }

    public boolean lockedBuild() {
        return lockedBuild;
    }

    public boolean devLoopbackMode() {
        return !lockedBuild && devLoopbackMode;
    }

    public int pbkdf2Iterations() {
        return pbkdf2Iterations;
    }

    public String hostNicInterface() {
        return hostNicInterface;
    }

    private static String sanitizeInterfaceName(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 32) {
            throw new IllegalArgumentException("hostNicInterface exceeds 32 chars");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c >= 0x7F || c == '/' || c == '\\') {
                throw new IllegalArgumentException("Invalid character in hostNicInterface");
            }
        }
        return trimmed;
    }

    private static String pickProp(Properties props, String... keys) {
        String last = null;
        for (String key : keys) {
            String v = props.getProperty(key);
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
            if (v != null) {
                last = v;
            }
        }
        return last;
    }

    private static String pickPropWithSuffixFallback(
            Properties props, String[] exactKeys, String[] legacySuffixes) {
        String direct = pickProp(props, exactKeys);
        if (direct != null && !direct.isBlank()) {
            return direct;
        }
        for (String key : props.stringPropertyNames()) {
            for (String suffix : legacySuffixes) {
                if (key.endsWith(suffix)) {
                    String v = props.getProperty(key);
                    if (v != null && !v.isBlank()) {
                        return v.trim();
                    }
                }
            }
        }
        return direct;
    }

    private static String sanitizeOptionalUrlList(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 512) {
            throw new IllegalArgumentException("oidcIssuer exceeds 512 chars");
        }
        return trimmed;
    }

    private static String sanitizeOptionalHttpsUri(String fieldName, String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        if (!trimmed.startsWith("https://")) {
            throw new IllegalArgumentException(fieldName + " must use https://");
        }
        return trimmed;
    }

    private static String requireNonBlank(String fieldName, String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be null or blank");
        }
        return value.trim();
    }

    private static String requireExactHexBytes(String fieldName, String hex, int expectedBytes) {
        return requireHexBytes(fieldName, hex, expectedBytes, expectedBytes);
    }

    private static String requireAllowedHashList(String fieldName, String rawCsv) {
        return String.join(",", LockHashEngine.parseAllowedHashListStrict(fieldName, rawCsv));
    }

    private static String optionalExactHexBytes(String fieldName, String hex, int expectedBytes) {
        if (hex == null || hex.isBlank()) {
            return "";
        }
        return requireExactHexBytes(fieldName, hex, expectedBytes);
    }

    private static String requireHexBytes(String fieldName, String hex, int minBytes, int maxBytes) {
        String cleaned = requireNonBlank(fieldName, hex).toLowerCase(Locale.ROOT);
        byte[] decoded = LockHashEngine.fromHex(cleaned);
        if (decoded.length < minBytes || decoded.length > maxBytes) {
            throw new IllegalArgumentException(
                    fieldName + " must decode to [" + minBytes + ".." + maxBytes + "] bytes, got " + decoded.length);
        }
        Arrays.fill(decoded, (byte) 0);
        return cleaned;
    }
}
