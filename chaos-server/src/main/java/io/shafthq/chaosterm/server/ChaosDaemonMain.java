package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.EncryptedRendezvousBeacon;
import io.shafthq.chaosterm.core.LiveCompanionConfig;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.RandomAccessFile;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.CodeSource;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;

/**
 * CLI entrypoint for the {@code chaos-server} standalone Java 17 terminal daemon.
 *
 * <p>Wires {@link RuntimeDaemonConfig}, {@link ServerRetrospectiveStore}, zero-{@code argv}
 * {@code TUNNEL_TOKEN} passing ({@code CWE-214}), {@code cloudflared /ready} watchdog supervision,
 * atomic {@code 0600 runtime-status.json}, observable/optional rendezvous beacons, redacted
 * {@code --probe}, and 7-gate {@code --doctor [--json] [--quiet] [--offline]} verification
 * (RETRO-CARBON-12).
 */
public final class ChaosDaemonMain {

    public static final String VERSION = "4.3.5";
    public static final String RELEASE_META_FILENAME = "RELEASE_META.json";
    private static final String CACHED_ADJACENT_RELEASE_META_VERSION =
            readAdjacentReleaseMetaVersionOnce();
    private static final String CACHED_SYSTEM_ENV_VERSION =
            runtimeVersion(System.getenv(), CACHED_ADJACENT_RELEASE_META_VERSION);

    public static String runtimeVersion() {
        return CACHED_SYSTEM_ENV_VERSION;
    }

    public static String runtimeVersion(Map<String, String> env) {
        return runtimeVersion(env, CACHED_ADJACENT_RELEASE_META_VERSION);
    }

    static String runtimeVersion(Map<String, String> env, String cachedTier3Version) {
        if (env != null) {
            String fromEnv = env.get(io.shafthq.chaosterm.core.ChaosTerminalVersion.ENV_DERIVED_VERSION);
            if (io.shafthq.chaosterm.core.ChaosTerminalVersion.isValidVersion(fromEnv)) {
                return io.shafthq.chaosterm.core.ChaosTerminalVersion.resolveVersion(env, null, VERSION);
            }
            String metaEnv = env.get(io.shafthq.chaosterm.core.ChaosTerminalVersion.ENV_RELEASE_META_PATH);
            if (metaEnv != null && !metaEnv.trim().isEmpty()) {
                try {
                    String fromMetaEnv = io.shafthq.chaosterm.core.ChaosTerminalVersion.readReleaseMetaVersion(
                            Path.of(metaEnv.trim()));
                    if (io.shafthq.chaosterm.core.ChaosTerminalVersion.isValidVersion(fromMetaEnv)) {
                        return fromMetaEnv;
                    }
                } catch (InvalidPathException ignored) {
                    // Malformed Tier-2 path falls through cleanly to Tier 3..5.
                }
            }
        }
        if (io.shafthq.chaosterm.core.ChaosTerminalVersion.isValidVersion(cachedTier3Version)) {
            return io.shafthq.chaosterm.core.ChaosTerminalVersion.resolveVersion(
                    Map.of(io.shafthq.chaosterm.core.ChaosTerminalVersion.ENV_DERIVED_VERSION, cachedTier3Version),
                    null,
                    VERSION);
        }
        return io.shafthq.chaosterm.core.ChaosTerminalVersion.resolveVersion(Map.of(), null, VERSION);
    }

    static String runtimeVersion(Map<String, String> env, Path adjacentReleaseMetaPath) {
        return io.shafthq.chaosterm.core.ChaosTerminalVersion.resolveVersion(
                env, adjacentReleaseMetaPath, VERSION);
    }

    private static String readAdjacentReleaseMetaVersionOnce() {
        Path adjacent = resolveAdjacentReleaseMetaPath();
        return adjacent != null
                ? io.shafthq.chaosterm.core.ChaosTerminalVersion.readReleaseMetaVersion(adjacent)
                : null;
    }

    static Path resolveAdjacentReleaseMetaPath() {
        try {
            ProtectionDomain pd = ChaosDaemonMain.class.getProtectionDomain();
            CodeSource cs = pd != null ? pd.getCodeSource() : null;
            return resolveAdjacentReleaseMetaPath(cs != null ? cs.getLocation() : null);
        } catch (SecurityException ex) {
            return null;
        }
    }

    static Path resolveAdjacentReleaseMetaPath(URL codeLocation) {
        if (codeLocation == null) {
            return null;
        }
        try {
            URI targetUri;
            String protocol = codeLocation.getProtocol();
            if ("file".equalsIgnoreCase(protocol)) {
                targetUri = codeLocation.toURI();
            } else if ("jar".equalsIgnoreCase(protocol)) {
                String spec = codeLocation.getFile();
                int bang = spec != null ? spec.indexOf("!/") : -1;
                if (bang <= 0) {
                    return null;
                }
                targetUri = URI.create(spec.substring(0, bang));
                if (!"file".equalsIgnoreCase(targetUri.getScheme())) {
                    return null;
                }
            } else {
                return null;
            }
            if (targetUri.isOpaque()
                    || (targetUri.getRawAuthority() != null && !targetUri.getRawAuthority().isEmpty())
                    || targetUri.getRawQuery() != null
                    || targetUri.getRawFragment() != null) {
                return null;
            }
            String rawPath = targetUri.getRawPath();
            String decodedPath = targetUri.getPath();
            if (rawPath == null
                    || rawPath.startsWith("//")
                    || decodedPath == null
                    || decodedPath.startsWith("//")
                    || decodedPath.indexOf('\\') >= 0) {
                return null;
            }
            Path codePath = Path.of(targetUri);
            if (codePath.toString().startsWith("\\\\")) {
                return null;
            }
            Path fileName = codePath.getFileName();
            if (fileName == null || !fileName.toString().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                return null;
            }
            Path parent = codePath.getParent();
            if (parent == null) {
                return null;
            }
            Path candidate = parent.resolve(RELEASE_META_FILENAME);
            boolean posix = codePath.getFileSystem().supportedFileAttributeViews().contains("posix");
            if (posix) {
                PosixFileAttributes jarAttrs = Files.readAttributes(
                        codePath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                PosixFileAttributes parentAttrs = Files.readAttributes(
                        parent, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                PosixFileAttributes metaAttrs = Files.readAttributes(
                        candidate, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!jarAttrs.isRegularFile() || jarAttrs.isSymbolicLink()
                        || !parentAttrs.isDirectory() || parentAttrs.isSymbolicLink()
                        || !metaAttrs.isRegularFile() || metaAttrs.isSymbolicLink()
                        || parentAttrs.permissions().contains(PosixFilePermission.OTHERS_WRITE)
                        || jarAttrs.permissions().contains(PosixFilePermission.OTHERS_WRITE)
                        || metaAttrs.permissions().contains(PosixFilePermission.OTHERS_WRITE)) {
                    return null;
                }
            } else {
                BasicFileAttributes jarAttrs = Files.readAttributes(
                        codePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                BasicFileAttributes parentAttrs = Files.readAttributes(
                        parent, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                BasicFileAttributes metaAttrs = Files.readAttributes(
                        candidate, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!jarAttrs.isRegularFile() || jarAttrs.isSymbolicLink()
                        || !parentAttrs.isDirectory() || parentAttrs.isSymbolicLink()
                        || !metaAttrs.isRegularFile() || metaAttrs.isSymbolicLink()) {
                    return null;
                }
            }
            return candidate;
        } catch (IOException | URISyntaxException | IllegalArgumentException | SecurityException ex) {
            return null;
        }
    }

    static String formatStartupSelfCheckBanner(String version, String spkiPrefix) {
        return "[chaos-terminal] ChaosTerminal server v" + version
                + " startup self-check OK (mTLS 1.3, server SPKI=" + spkiPrefix + "...)";
    }
    public static final int DEFAULT_PORT = RuntimeDaemonConfig.DEFAULT_PORT;
    public static final int DEFAULT_RELAY_PORT = RuntimeDaemonConfig.DEFAULT_RELAY_PORT;

    public static final int EX_OK = 0;
    public static final int EX_USAGE = 2;
    public static final int EX_UNAVAILABLE = 69;
    public static final int EX_CONFIG = 78;

    private static final String LEGACY_CLASSPATH_KEYSTORE = "/chaosterm-server.p12";
    static final String PERSISTED_TUNNEL_STATE_FILE = "cloudflared-tunnel.json";
    static final String PERSISTED_TUNNEL_LOG_FILE = "cloudflared-tunnel.log";

    record PersistedTunnelState(
            long pid,
            int relayPort,
            int metricsPort,
            boolean hasToken,
            String wssUrl) {}

    record AdoptedCloudflaredTunnel(
            ProcessHandle handle,
            PersistedTunnelState state) {}
    static final Pattern TRYCLOUDFLARE_URL_PATTERN =
            Pattern.compile(
                    "https://(?!api\\.)[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)+\\.trycloudflare\\.com",
                    Pattern.CASE_INSENSITIVE);

    static Optional<String> extractQuickTunnelWssUrl(String logLine) {
        if (logLine == null || logLine.isEmpty()) {
            return Optional.empty();
        }
        Matcher m = TRYCLOUDFLARE_URL_PATTERN.matcher(logLine);
        while (m.find()) {
            String candidate = "wss://" + m.group().substring("https://".length()).toLowerCase(Locale.ROOT);
            if (EncryptedRendezvousBeacon.isValidTunnelWssEndpoint(candidate)) {
                return Optional.of(candidate);
            }
        }
        return Optional.empty();
    }
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private ChaosDaemonMain() {
    }

    public record CliOptions(
            int port,
            String bindHost,
            boolean internetTunnel,
            int relayPort,
            String cloudflaredToken,
            boolean lanOnly,
            boolean probeOnly,
            boolean printVersion,
            boolean printHelp,
            boolean doctorMode,
            boolean doctorJson,
            boolean doctorQuiet,
            boolean doctorOffline,
            boolean statusJson,
            boolean pairUri,
            boolean pairMode,
            String devicesSubcommand,
            String devicesTargetId,
            String pairDeviceId,
            String pairDeviceLabel,
            String pairDeviceOs,
            String pairDeviceSpki,
            String pairDeviceSealHash,
            String pairDeviceMacHash,
            Path explicitDevicesFilePath,
            Path explicitConfigPath,
            Path explicitDaemonPropsPath,
            CliRuntimeOverrides runtimeOverrides) {

        public CliOptions(
                int port,
                String bindHost,
                boolean internetTunnel,
                int relayPort,
                String cloudflaredToken,
                boolean lanOnly,
                boolean probeOnly,
                boolean printVersion,
                boolean printHelp,
                boolean doctorMode,
                boolean doctorJson,
                boolean doctorQuiet,
                boolean doctorOffline,
                boolean statusJson,
                boolean pairUri,
                Path explicitConfigPath,
                Path explicitDaemonPropsPath,
                CliRuntimeOverrides runtimeOverrides) {
            this(
                    port,
                    bindHost,
                    internetTunnel,
                    relayPort,
                    cloudflaredToken,
                    lanOnly,
                    probeOnly,
                    printVersion,
                    printHelp,
                    doctorMode,
                    doctorJson,
                    doctorQuiet,
                    doctorOffline,
                    statusJson,
                    pairUri,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    explicitConfigPath,
                    explicitDaemonPropsPath,
                    runtimeOverrides);
        }

        public CliOptions(
                int port,
                String bindHost,
                boolean internetTunnel,
                int relayPort,
                String cloudflaredToken,
                boolean lanOnly,
                boolean probeOnly,
                boolean printVersion) {
            this(
                    port,
                    bindHost,
                    internetTunnel,
                    relayPort,
                    cloudflaredToken,
                    lanOnly,
                    probeOnly,
                    printVersion,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    null,
                    null,
                    CliRuntimeOverrides.empty());
        }
    }

    public record CliRuntimeOverrides(
            Integer port,
            String bindHost,
            Boolean internetTunnel,
            Boolean tunnelOnly,
            Boolean lanOnly,
            Integer relayPort,
            String cloudflaredToken,
            Path cloudflaredTokenFile,
            Boolean beaconEnabled,
            String beaconRelayUrl,
            Integer beaconIntervalMin,
            Integer maxSessions,
            Integer scrollbackBytes,
            Integer initialReplayBytes,
            Integer exitedRetentionSec,
            Integer maxExitedSessions,
            Integer idleTimeoutMs,
            Long authDeadlineMs,
            Long pingIntervalMs,
            Boolean tmuxDiscovery,
            String tmuxSocket,
            Long tmuxPollMs,
            Path hooksDir,
            Path stateDir,
            String desktopTerminal) {

        public CliRuntimeOverrides(
                Integer port,
                String bindHost,
                Boolean internetTunnel,
                Boolean tunnelOnly,
                Boolean lanOnly,
                Integer relayPort,
                String cloudflaredToken,
                Path cloudflaredTokenFile,
                Boolean beaconEnabled,
                String beaconRelayUrl,
                Integer beaconIntervalMin,
                Integer maxSessions,
                Integer scrollbackBytes,
                Integer initialReplayBytes,
                Integer exitedRetentionSec,
                Integer maxExitedSessions,
                Integer idleTimeoutMs,
                Long authDeadlineMs,
                Long pingIntervalMs,
                Boolean tmuxDiscovery,
                String tmuxSocket,
                Long tmuxPollMs,
                Path hooksDir,
                Path stateDir) {
            this(
                    port, bindHost, internetTunnel, tunnelOnly, lanOnly,
                    relayPort, cloudflaredToken, cloudflaredTokenFile, beaconEnabled, beaconRelayUrl,
                    beaconIntervalMin, maxSessions, scrollbackBytes, initialReplayBytes, exitedRetentionSec,
                    maxExitedSessions, idleTimeoutMs, authDeadlineMs, pingIntervalMs, tmuxDiscovery,
                    tmuxSocket, tmuxPollMs, hooksDir, stateDir, null);
        }

        public static CliRuntimeOverrides empty() {
            return new CliRuntimeOverrides(
                    null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null);
        }

        public void applyTo(RuntimeDaemonConfig.Builder builder) {
            if (port != null) builder.port(port);
            if (bindHost != null) builder.bindHost(bindHost);
            if (internetTunnel != null) builder.internetTunnel(internetTunnel);
            if (tunnelOnly != null) builder.tunnelOnly(tunnelOnly);
            if (lanOnly != null) builder.lanOnly(lanOnly);
            if (relayPort != null) builder.relayPort(relayPort);
            if (cloudflaredTokenFile != null) {
                builder.cloudflaredToken(RuntimeDaemonConfig.readOwnerOnlyTokenFile(cloudflaredTokenFile));
            }
            if (cloudflaredToken != null && !cloudflaredToken.isEmpty()) {
                builder.cloudflaredToken(cloudflaredToken);
            }
            if (beaconEnabled != null) builder.beaconEnabled(beaconEnabled);
            if (beaconRelayUrl != null) builder.beaconRelayUrl(beaconRelayUrl);
            if (beaconIntervalMin != null) builder.beaconIntervalMin(beaconIntervalMin);
            if (maxSessions != null) builder.maxSessions(maxSessions);
            if (scrollbackBytes != null) builder.scrollbackBytes(scrollbackBytes);
            if (initialReplayBytes != null) builder.initialReplayBytes(initialReplayBytes);
            if (exitedRetentionSec != null) builder.exitedRetentionSec(exitedRetentionSec);
            if (maxExitedSessions != null) builder.maxExitedSessions(maxExitedSessions);
            if (idleTimeoutMs != null) builder.idleTimeoutMs(idleTimeoutMs);
            if (authDeadlineMs != null) builder.authDeadlineMs(authDeadlineMs);
            if (pingIntervalMs != null) builder.pingIntervalMs(pingIntervalMs);
            if (tmuxDiscovery != null) builder.tmuxDiscovery(tmuxDiscovery);
            if (tmuxSocket != null) builder.tmuxSocket(tmuxSocket);
            if (tmuxPollMs != null) builder.tmuxPollMs(tmuxPollMs);
            if (hooksDir != null) builder.hooksDir(hooksDir);
            if (stateDir != null) builder.stateDir(stateDir);
            if (desktopTerminal != null) builder.desktopTerminal(desktopTerminal);
        }
    }

    private record DoctorGateResult(boolean ok, int failureExitCode, String status, String detail) {
        static DoctorGateResult pass(String detail) {
            return new DoctorGateResult(true, EX_OK, "PASS", detail);
        }

        static DoctorGateResult skipped(String status, String detail) {
            return new DoctorGateResult(true, EX_OK, status, detail);
        }

        static DoctorGateResult configError(String detail) {
            return new DoctorGateResult(false, EX_CONFIG, "CONFIG_ERROR", detail);
        }

        static DoctorGateResult unavailable(String detail) {
            return new DoctorGateResult(false, EX_UNAVAILABLE, "UNAVAILABLE", detail);
        }
    }

    public static void main(String[] args) {
        int exitCode = executeCli(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int executeCli(String[] args, PrintStream out, PrintStream err) {
        return executeCli(args, System.getenv(), out, err);
    }

    public static int executeCli(String[] args, Map<String, String> env, PrintStream out, PrintStream err) {
        return executeCli(args, env, null, out, err);
    }

    static int executeCli(
            String[] args,
            Map<String, String> env,
            HostHardwareGuard.HardwareProbe probeOverride,
            PrintStream out,
            PrintStream err) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        final CliOptions options;
        try {
            options = parseArgs(args);
        } catch (SecurityException | IllegalArgumentException e) {
            err.println("ChaosTerminal CLI error: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_USAGE;
        }

        if (options.printVersion()) {
            out.println("ChaosTerminal server v" + runtimeVersion(safeEnv) + " (Internet E2EE + LAN mTLS 1.3, Java "
                    + Runtime.version() + ")");
            return EX_OK;
        }

        if (options.printHelp()) {
            printUsage(out, runtimeVersion(safeEnv));
            return EX_OK;
        }

        if (options.statusJson() && (options.pairUri() || options.pairMode() || options.devicesSubcommand() != null)) {
            err.println("ChaosTerminal CLI error: --status-json is mutually exclusive with --pair/--pair-uri/--devices");
            return EX_USAGE;
        }
        if (options.statusJson()) {
            return runStatusJson(options, safeEnv, out, err);
        }
        if (options.devicesSubcommand() != null) {
            return runDevicesCommand(options, safeEnv, out, err);
        }
        if (options.pairMode()) {
            return runPairCommand(options, safeEnv, out, err);
        }
        if (options.pairUri()) {
            return runPairUri(options, safeEnv, out, err);
        }

        if (options.doctorMode()) {
            return runDoctor(options, safeEnv, probeOverride, out, err);
        }

        final BuildLockConfig config;
        final RuntimeDaemonConfig runtimeConfig;
        try {
            config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), safeEnv);
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), safeEnv);
            options.runtimeOverrides().applyTo(rtBuilder);
            runtimeConfig = rtBuilder.build();
        } catch (SecurityException e) {
            err.println("SECURITY CONFIG ABORT: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        } catch (RuntimeException e) {
            err.println("ChaosTerminal config load failed: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        }

        HostHardwareGuard hardwareGuard = new HostHardwareGuard(config);
        if (options.probeOnly()) {
            HostHardwareGuard.FingerprintReport report = hardwareGuard.collectLocalFingerprintReport();
            out.print(report.formatDiagnostics(config.installationSaltHex(), config.pbkdf2Iterations()));
            return EX_OK;
        }

        try {
            startAndBlock(config, runtimeConfig, hardwareGuard, safeEnv, out, err);
            return EX_OK;
        } catch (SecurityException e) {
            err.println("SECURITY ABORT: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        } catch (Exception e) {
            err.println("ChaosTerminal startup failure: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_UNAVAILABLE;
        }
    }

    public static CliOptions parseArgs(String[] args) {
        int port = DEFAULT_PORT;
        String bindHost = RuntimeDaemonConfig.DEFAULT_BIND_HOST;
        boolean internetTunnel = false;
        int relayPort = DEFAULT_RELAY_PORT;
        boolean lanOnly = false;
        boolean probe = false;
        boolean version = false;
        boolean help = false;
        boolean doctor = false;
        boolean doctorJson = false;
        boolean doctorQuiet = false;
        boolean doctorOffline = false;
        boolean statusJson = false;
        boolean pairUri = false;
        boolean pairMode = false;
        String devicesSubcommand = null;
        String devicesTargetId = null;
        String pairDeviceId = null;
        String pairDeviceLabel = null;
        String pairDeviceOs = null;
        String pairDeviceSpki = null;
        String pairDeviceSealHash = null;
        String pairDeviceMacHash = null;
        Path explicitDevicesFilePath = null;
        Path explicitConfigPath = null;
        Path explicitDaemonPropsPath = null;

        Integer ovPort = null;
        String ovBindHost = null;
        Boolean ovInternetTunnel = null;
        Boolean ovTunnelOnly = null;
        Boolean ovLanOnly = null;
        Integer ovRelayPort = null;
        Path ovCloudflaredTokenFile = null;
        Boolean ovBeaconEnabled = null;
        String ovBeaconRelayUrl = null;
        Integer ovBeaconIntervalMin = null;
        Integer ovMaxSessions = null;
        Integer ovScrollbackBytes = null;
        Integer ovInitialReplayBytes = null;
        Integer ovExitedRetentionSec = null;
        Integer ovMaxExitedSessions = null;
        Integer ovIdleTimeoutMs = null;
        Long ovAuthDeadlineMs = null;
        Long ovPingIntervalMs = null;
        Boolean ovTmuxDiscovery = null;
        String ovTmuxSocket = null;
        Long ovTmuxPollMs = null;
        Path ovHooksDir = null;
        Path ovStateDir = null;
        String ovDesktopTerminal = null;

        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if (arg == null) {
                    throw new IllegalArgumentException("CLI option must not be null");
                }
                switch (arg) {
                    case "--probe" -> probe = true;
                    case "--version", "-v" -> version = true;
                    case "--help", "-h" -> help = true;
                    case "--doctor" -> doctor = true;
                    case "--json" -> doctorJson = true;
                    case "--quiet" -> doctorQuiet = true;
                    case "--offline" -> doctorOffline = true;
                    case "--status-json" -> statusJson = true;
                    case "--pair-uri" -> pairUri = true;
                    case "--pair" -> pairMode = true;
                    case "--devices" -> {
                        devicesSubcommand = requireNextArg(args, ++i, "--devices").toLowerCase(Locale.ROOT);
                        if ("revoke".equals(devicesSubcommand)) {
                            devicesTargetId = requireNextArg(args, ++i, "--devices revoke");
                        } else if (!"list".equals(devicesSubcommand)) {
                            throw new IllegalArgumentException(
                                    "Unsupported --devices action: " + devicesSubcommand + " (expected list|revoke)");
                        }
                    }
                    case "--devices-file" -> explicitDevicesFilePath = Path.of(requireNextArg(args, ++i, "--devices-file"));
                    case "--device-id" -> pairDeviceId = requireNextArg(args, ++i, "--device-id");
                    case "--device-label" -> pairDeviceLabel = requireNextArg(args, ++i, "--device-label");
                    case "--device-os" -> pairDeviceOs = requireNextArg(args, ++i, "--device-os");
                    case "--device-spki" -> pairDeviceSpki = requireNextArg(args, ++i, "--device-spki");
                    case "--device-seal-hash" -> pairDeviceSealHash = requireNextArg(args, ++i, "--device-seal-hash");
                    case "--device-mac-hash" -> pairDeviceMacHash = requireNextArg(args, ++i, "--device-mac-hash");
                    case "--internet-tunnel" -> {
                        internetTunnel = true;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--tunnel-only" -> {
                        internetTunnel = true;
                        ovTunnelOnly = Boolean.TRUE;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--lan-only" -> {
                        lanOnly = true;
                        ovLanOnly = Boolean.TRUE;
                    }
                    case "--no-beacon" -> ovBeaconEnabled = Boolean.FALSE;
                    case "--config" -> explicitConfigPath = Path.of(requireNextArg(args, ++i, "--config"));
                    case "--daemon-props" -> explicitDaemonPropsPath = Path.of(requireNextArg(args, ++i, "--daemon-props"));
                    case "--port", "-p" -> {
                        port = validatePort(Integer.parseInt(requireNextArg(args, ++i, arg)));
                        ovPort = port;
                    }
                    case "--tunnel-port" -> {
                        relayPort = validatePort(Integer.parseInt(requireNextArg(args, ++i, "--tunnel-port")));
                        ovRelayPort = relayPort;
                    }
                    case "--cloudflared-token-file" -> {
                        ovCloudflaredTokenFile = Path.of(requireNextArg(args, ++i, "--cloudflared-token-file"));
                        internetTunnel = true;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--bind" -> {
                        bindHost = requireNextArg(args, ++i, "--bind");
                        ovBindHost = bindHost;
                    }
                    case "--beacon-relay-url" -> ovBeaconRelayUrl = requireNextArg(args, ++i, "--beacon-relay-url");
                    case "--beacon-interval-min" ->
                            ovBeaconIntervalMin = Integer.parseInt(requireNextArg(args, ++i, "--beacon-interval-min"));
                    case "--max-sessions" ->
                            ovMaxSessions = Integer.parseInt(requireNextArg(args, ++i, "--max-sessions"));
                    case "--scrollback-bytes" ->
                            ovScrollbackBytes = Integer.parseInt(requireNextArg(args, ++i, "--scrollback-bytes"));
                    case "--initial-replay-bytes" ->
                            ovInitialReplayBytes = Integer.parseInt(requireNextArg(args, ++i, "--initial-replay-bytes"));
                    case "--exited-retention-sec" ->
                            ovExitedRetentionSec = Integer.parseInt(requireNextArg(args, ++i, "--exited-retention-sec"));
                    case "--max-exited-sessions" ->
                            ovMaxExitedSessions = Integer.parseInt(requireNextArg(args, ++i, "--max-exited-sessions"));
                    case "--idle-timeout-ms" ->
                            ovIdleTimeoutMs = Integer.parseInt(requireNextArg(args, ++i, "--idle-timeout-ms"));
                    case "--auth-deadline-ms" ->
                            ovAuthDeadlineMs = Long.parseLong(requireNextArg(args, ++i, "--auth-deadline-ms"));
                    case "--ping-interval-ms" ->
                            ovPingIntervalMs = Long.parseLong(requireNextArg(args, ++i, "--ping-interval-ms"));
                    case "--tmux-discovery" ->
                            ovTmuxDiscovery = RuntimeDaemonConfig.parseStrictBool(requireNextArg(args, ++i, "--tmux-discovery"));
                    case "--tmux-socket" ->
                            ovTmuxSocket = requireNextArg(args, ++i, "--tmux-socket");
                    case "--tmux-poll-ms" ->
                            ovTmuxPollMs = Long.parseLong(requireNextArg(args, ++i, "--tmux-poll-ms"));
                    case "--hooks-dir" ->
                            ovHooksDir = Path.of(requireNextArg(args, ++i, "--hooks-dir"));
                    case "--state-dir" ->
                            ovStateDir = Path.of(requireNextArg(args, ++i, "--state-dir"));
                    case "--desktop-terminal" ->
                            ovDesktopTerminal = DesktopTerminalLauncher.validateConfiguredDesktopTerminal(
                                    requireNextArg(args, ++i, "--desktop-terminal"));
                    default -> {
                        int start = 0;
                        while (start < arg.length()) {
                            int cp = arg.codePointAt(start);
                            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) {
                                break;
                            }
                            start += Character.charCount(cp);
                        }
                        String stripped = arg.substring(start);
                        String norm = stripped.toLowerCase(Locale.ROOT).replaceAll("^-+", "").replace('_', '-');
                        boolean isTokenFile = norm.equals("cloudflared-token-file")
                                || norm.startsWith("cloudflared-token-file=");
                        if (!isTokenFile && norm.startsWith("cloudflared-token")) {
                            throw new SecurityException(
                                    "Raw --cloudflared-token CLI argument is forbidden (CWE-214); "
                                            + "use --cloudflared-token-file <0600-path> or CHAOSTERM_CLOUDFLARED_TOKEN");
                        }
                        int cut = stripped.length();
                        for (int j = 0; j < stripped.length(); ) {
                            int cp = stripped.codePointAt(j);
                            if (cp == '=' || cp == ':' || Character.isWhitespace(cp) || Character.isSpaceChar(cp)) {
                                cut = j;
                                break;
                            }
                            j += Character.charCount(cp);
                        }
                        String safeFlag = stripped.substring(0, cut);
                        String safeLow = safeFlag.toLowerCase(Locale.ROOT);
                        if (safeLow.startsWith("--dev") || safeLow.contains("loopback") || safeLow.contains("insecure")) {
                            throw new SecurityException(
                                    "Loopback/security bypass flags are strictly forbidden in chaos-server: " + safeFlag);
                        }
                        throw new IllegalArgumentException("Unknown CLI option: " + safeFlag);
                    }
                }
            }
        }
        CliRuntimeOverrides overrides = new CliRuntimeOverrides(
                ovPort,
                ovBindHost,
                ovInternetTunnel,
                ovTunnelOnly,
                ovLanOnly,
                ovRelayPort,
                null,
                ovCloudflaredTokenFile,
                ovBeaconEnabled,
                ovBeaconRelayUrl,
                ovBeaconIntervalMin,
                ovMaxSessions,
                ovScrollbackBytes,
                ovInitialReplayBytes,
                ovExitedRetentionSec,
                ovMaxExitedSessions,
                ovIdleTimeoutMs,
                ovAuthDeadlineMs,
                ovPingIntervalMs,
                ovTmuxDiscovery,
                ovTmuxSocket,
                ovTmuxPollMs,
                ovHooksDir,
                ovStateDir,
                ovDesktopTerminal);

        return new CliOptions(
                port,
                bindHost,
                internetTunnel,
                relayPort,
                "",
                lanOnly,
                probe,
                version,
                help,
                doctor,
                doctorJson,
                doctorQuiet,
                doctorOffline,
                statusJson,
                pairUri,
                pairMode,
                devicesSubcommand,
                devicesTargetId,
                pairDeviceId,
                pairDeviceLabel,
                pairDeviceOs,
                pairDeviceSpki,
                pairDeviceSealHash,
                pairDeviceMacHash,
                explicitDevicesFilePath,
                explicitConfigPath,
                explicitDaemonPropsPath,
                overrides);
    }

    private static String requireNextArg(String[] args, int idx, String flagName) {
        if (idx >= args.length || args[idx] == null || args[idx].isBlank()) {
            throw new IllegalArgumentException(flagName + " requires a value");
        }
        return args[idx].trim();
    }

    private static int validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port out of range [1..65535]: " + port);
        }
        return port;
    }

    private static void printUsage(PrintStream out, String displayVersion) {
        out.println("ChaosTerminal server v" + displayVersion + " — Zero-Trust Workstation PTY Multiplexer (by Automatest)");
        out.println("Usage: java -jar chaos-terminal-daemon.jar [options]");
        out.println("  --version, -v                     Print daemon version banner");
        out.println("  --help, -h                        Print this help message");
        out.println("  --doctor [--json] [--quiet] [--offline]  Run 7-gate zero-PII self-test (exit 0/69/78)");
        out.println("  --status-json                     Print <500ms mesh readiness JSON (zero secrets)");
        out.println("  --pair-uri                        Print Single-QR mTLS 1.3 + SPKI pairing URI");
        out.println("  --pair [--device-spki <hex64>]    Print pairing URI or enroll an additional client into 0600 devices.json");
        out.println("  --devices list|revoke <id>        List or revoke paired client devices in 0600 devices.json");
        out.println("  --probe                           Print redacted hardware fingerprint hashes");
        out.println("  --config <path>                   External 0600 chaosterm-lock.properties path");
        out.println("  --daemon-props <path>             External 0600 daemon.properties path");
        out.println("  --port <1..65535>                 Direct TLS 1.3 mTLS bind port (default 9443)");
        out.println("  --bind <ip>                       Direct mTLS bind address (default 0.0.0.0)");
        out.println("  --lan-only                        Enforce strict Layer-2 local ARP/NDP MAC gate");
        out.println("  --internet-tunnel                 Enable loopback E2EE relay + cloudflared supervisor");
        out.println("  --tunnel-only                     Restrict direct listener to 127.0.0.1 + E2EE relay");
        out.println("  --tunnel-port <1..65535>          Loopback E2EE relay port (default 9444)");
        out.println("  --cloudflared-token-file <path>   0600 Cloudflare tunnel token file (zero-argv)");
        out.println("  --no-beacon                       Disable encrypted rendezvous beacon publishing");
        out.println("  --beacon-relay-url <https://...>  Custom HTTPS rendezvous relay base URL");
        out.println("  --beacon-interval-min <0..720>    Beacon refresh interval in minutes (default 90)");
        out.println("  --max-sessions <1..128>           Maximum concurrent PTY/tmux sessions (default 32)");
        out.println("  --state-dir <path>                0700 state directory for NDJSON & runtime status");
        out.println("  --desktop-terminal <mode|bin>     Desktop GUI terminal override (auto|wt|conhost|iterm2|headless)");
    }

    private static int runDoctor(
            CliOptions options,
            Map<String, String> env,
            HostHardwareGuard.HardwareProbe probeOverride,
            PrintStream out,
            PrintStream err) {
        Map<String, DoctorGateResult> gates = new LinkedHashMap<>();
        BuildLockConfig config = null;
        RuntimeDaemonConfig runtimeConfig = null;

        // Gate 1: config_seal
        try {
            config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), env);
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), env);
            options.runtimeOverrides().applyTo(rtBuilder);
            runtimeConfig = rtBuilder.build();
            if (config.isUnsealedTemplate()) {
                gates.put("config_seal", DoctorGateResult.configError(
                        "Unsealed template configuration detected; run provision_and_lock.py"));
            } else {
                gates.put("config_seal", DoctorGateResult.pass(
                        "Sealed configuration verified (PBKDF2=" + config.pbkdf2Iterations() + ")"));
            }
        } catch (RuntimeException e) {
            gates.put("config_seal", DoctorGateResult.configError(
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
        }

        // Gate 2: hardware_gate_0
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("hardware_gate_0", DoctorGateResult.configError(
                    "Hardware seal cannot verify against unsealed configuration"));
        } else {
            try {
                HostHardwareGuard guard = (probeOverride == null)
                        ? new HostHardwareGuard(config)
                        : new HostHardwareGuard(config, probeOverride);
                HostHardwareGuard.FingerprintReport rep = guard.verifyStrictOrAbort();
                gates.put("hardware_gate_0", DoctorGateResult.pass(
                        "Host hardware lock verified (" + rep.physicalNics().size() + " physical NICs)"));
            } catch (RuntimeException e) {
                gates.put("hardware_gate_0", DoctorGateResult.configError(
                        ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            }
        }

        // Gate 3: mtls_keystore_gate_2
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("mtls_keystore_gate_2", DoctorGateResult.configError(
                    "mTLS PKCS12 keystore unsealed or absent"));
        } else {
            char[] ksPass = config.serverKeystorePasswordChars();
            try {
                KeyStore serverKs = loadServerKeyStore(config, ksPass);
                verifyLeafCertificateConstraint(serverKs);
                PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, config.pinnedClientSpkiSha256Hex());
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(serverKs, ksPass);
                gates.put("mtls_keystore_gate_2", DoctorGateResult.pass(
                        "PKCS12 server identity & TLS 1.3 leaf SPKI context verified"));
            } catch (Exception e) {
                gates.put("mtls_keystore_gate_2", DoctorGateResult.configError(
                        ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            } finally {
                Arrays.fill(ksPass, '\0');
            }
        }

        // Gate 4: lan_arp_gate_1
        boolean isWinForArp = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        boolean procArpReadable = Files.isReadable(Path.of("/proc/net/arp"));
        boolean ipNeighAvailable = !isWinForArp
                && BoundedProcessRunner.run(List.of("ip", "-V"), 1_500L, 4_096)
                        .map(BoundedProcessRunner.ProcessResult::isSuccess)
                        .orElse(false);
        List<String> arpProbeCmd = isWinForArp ? List.of("arp", "-a") : List.of("arp", "-an");
        boolean arpCmdAvailable = BoundedProcessRunner.run(arpProbeCmd, 1_500L, 8_192).isPresent();
        if (procArpReadable || ipNeighAvailable || arpCmdAvailable) {
            String ifaceSpec = (config != null && !config.hostNicInterface().isEmpty())
                    ? ("bound-iface=" + config.hostNicInterface())
                    : "auto-iface";
            gates.put("lan_arp_gate_1", DoctorGateResult.pass(
                    "Layer-2 neighbor table accessible (" + ifaceSpec + ")"));
        } else {
            gates.put("lan_arp_gate_1", DoctorGateResult.unavailable(
                    "Neither /proc/net/arp nor ip/arp neighbor utility is available"));
        }

        // Gate 5: oidc_jwks_gate_3
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("oidc_jwks_gate_3", DoctorGateResult.configError(
                    "OIDC Client ID is unsealed placeholder"));
        } else if (options.doctorOffline()) {
            gates.put("oidc_jwks_gate_3", DoctorGateResult.skipped(
                    "SKIPPED_OFFLINE", "OIDC client seal present; live JWKS HTTPS fetch skipped (--offline)"));
        } else if (config.oidcJwksUri().isBlank()) {
            gates.put("oidc_jwks_gate_3", DoctorGateResult.configError(
                    "OIDC_JWKS_URI is not configured in 0600 runtime config"));
        } else {
            try {
                OidcTokenVerifier.HttpOidcJwksProvider provider =
                        new OidcTokenVerifier.HttpOidcJwksProvider(URI.create(config.oidcJwksUri()));
                OidcTokenVerifier.JwksResponse resp = provider.fetchJwks();
                Map<String, Object> parsed = StrictJson.parseObject(resp.bodyJson(), OidcTokenVerifier.MAX_JWKS_BYTES, 16);
                if (parsed.get("keys") instanceof List<?> list && !list.isEmpty()) {
                    gates.put("oidc_jwks_gate_3", DoctorGateResult.pass(
                            "OIDC JWKS HTTPS endpoint reachable (" + list.size() + " active keys)"));
                } else {
                    gates.put("oidc_jwks_gate_3", DoctorGateResult.unavailable("OIDC JWKS returned 0 keys"));
                }
            } catch (Exception e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                gates.put("oidc_jwks_gate_3", DoctorGateResult.unavailable(
                        "JWKS HTTPS check failed: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            }
        }

        // Gate 6: pty_and_tmux (RETRO-CARBON-17: probe cross-OS desktop GUI mode without failing headless CI)
        String configuredDesktopTerminal = (runtimeConfig != null)
                ? runtimeConfig.desktopTerminal()
                : ((options.runtimeOverrides().desktopTerminal() != null)
                        ? options.runtimeOverrides().desktopTerminal()
                        : RuntimeDaemonConfig.DEFAULT_DESKTOP_TERMINAL);
        DesktopTerminalLauncher.DesktopCapabilityProbe desktopProbe;
        try {
            desktopProbe = DesktopTerminalLauncher.probeCapability(configuredDesktopTerminal, env);
        } catch (RuntimeException e) {
            desktopProbe = new DesktopTerminalLauncher.DesktopCapabilityProbe(
                    DesktopTerminalLauncher.MODE_HEADLESS_ONLY,
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
        }
        String desktopGuiDetail = "desktopGui=" + desktopProbe.desktopGuiMode()
                + ((desktopProbe.detail() == null || desktopProbe.detail().isBlank())
                        ? ""
                        : (" [" + desktopProbe.detail() + "]"));
        boolean isWin = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String pyBin = PtySessionManager.resolvePython3BinaryPath();
        boolean pyOk = isWin || BoundedProcessRunner.run(List.of(pyBin, "--version"), 2_000L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
        boolean bridgesOk = !PtySessionManager.posixBridgeResourceSha256().isEmpty()
                && !PtySessionManager.tmuxBridgeResourceSha256().isEmpty();
        if (!pyOk || !bridgesOk) {
            gates.put("pty_and_tmux", DoctorGateResult.unavailable(
                    (!pyOk ? "python3 runtime not found on PATH" : "Bundled PTY bridge resource missing")
                            + " (" + desktopGuiDetail + ")"));
        } else {
            boolean tmuxOk = !isWin
                    && BoundedProcessRunner.run(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-V"), 1_500L, 4_096)
                            .map(BoundedProcessRunner.ProcessResult::isSuccess)
                            .orElse(false);
            gates.put("pty_and_tmux", DoctorGateResult.pass(
                    "POSIX PTY bridge verified ("
                            + (tmuxOk ? "tmux available" : "raw PTY standalone")
                            + ", "
                            + desktopGuiDetail
                            + ")"));
        }

        // Gate 7: tunnel_and_ports
        DoctorGateResult tunnelGate;
        try {
            if (runtimeConfig != null) {
                ServerRetrospectiveStore.ensureSecureDirectory(runtimeConfig.stateDir());
            }
            boolean needTunnelBin = runtimeConfig != null
                    && (runtimeConfig.internetTunnel() || runtimeConfig.tunnelOnly());
            if (needTunnelBin) {
                String cfBin = resolveCloudflaredBinaryPath(env);
                boolean cfOk = BoundedProcessRunner.run(List.of(cfBin, "--version"), 2_000L, 4_096)
                        .map(BoundedProcessRunner.ProcessResult::isSuccess)
                        .orElse(false);
                tunnelGate = cfOk
                        ? DoctorGateResult.pass("cloudflared binary & 0700 state directory verified")
                        : DoctorGateResult.unavailable("cloudflared binary missing for --internet-tunnel/--tunnel-only");
            } else {
                tunnelGate = DoctorGateResult.pass("State directory & listener configuration verified");
            }
        } catch (SecurityException e) {
            tunnelGate = DoctorGateResult.configError(
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
        }
        gates.put("tunnel_and_ports", tunnelGate);

        int finalExitCode = EX_OK;
        for (DoctorGateResult r : gates.values()) {
            if (!r.ok() && r.failureExitCode() == EX_CONFIG) {
                finalExitCode = EX_CONFIG;
                break;
            }
            if (!r.ok() && finalExitCode == EX_OK) {
                finalExitCode = r.failureExitCode();
            }
        }
        String overallStatus = switch (finalExitCode) {
            case EX_OK -> "HEALTHY";
            case EX_CONFIG -> "CONFIG_ERROR";
            default -> "UNAVAILABLE";
        };

        List<SessionSummary> doctorTrackedSessions =
                (runtimeConfig != null && !runtimeConfig.tmuxDiscovery())
                        ? List.of()
                        : PtySessionManager.probeReadOnlyTmuxSessions(
                                runtimeConfig != null ? runtimeConfig.tmuxSocket() : null);
        HostSudoSupport.Snapshot doctorSudoSnap =
                new HostSudoSupport(HostSudoSupport.defaultChaosHomeDir(env)).snapshot();

        if (!options.doctorQuiet()) {
            if (options.doctorJson()) {
                out.println(formatDoctorJson(
                        runtimeVersion(env),
                        overallStatus,
                        finalExitCode,
                        options.doctorOffline(),
                        config == null || config.lockedBuild(),
                        desktopProbe.desktopGuiMode(),
                        gates,
                        doctorTrackedSessions,
                        doctorSudoSnap));
            } else {
                PrintStream target = (finalExitCode == EX_OK) ? out : err;
                target.println("=== ChaosTerminal server v" + runtimeVersion(env) + " Doctor ("
                        + overallStatus + ", desktopGuiMode=" + desktopProbe.desktopGuiMode() + ") ===");
                for (Map.Entry<String, DoctorGateResult> entry : gates.entrySet()) {
                    DoctorGateResult gr = entry.getValue();
                    target.println("  [" + gr.status() + "] " + entry.getKey() + ": " + gr.detail());
                }
            }
        }
        return finalExitCode;
    }

    private static int runStatusJson(
            CliOptions options, Map<String, String> env, PrintStream out, PrintStream err) {
        long startedNs = System.nanoTime();
        BuildLockConfig config = null;
        RuntimeDaemonConfig runtimeConfig = null;
        String status = "UNAVAILABLE";
        int exit = EX_UNAVAILABLE;
        int pinCount = 0;
        String serverSpkiSha256Hex = "";
        boolean tmuxReady = false;
        int sessionCount = 0;
        String listener = "down";
        try {
            config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), env);
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), env);
            options.runtimeOverrides().applyTo(rtBuilder);
            runtimeConfig = rtBuilder.build();
            String clientPin = config.pinnedClientSpkiSha256Hex();
            pinCount = (clientPin == null || clientPin.isBlank() || config.isUnsealedTemplate()) ? 0 : 1;
            serverSpkiSha256Hex = resolveServerSpkiSha256Quietly(config);
            String serverSpkiPrefix =
                    serverSpkiSha256Hex.length() >= 16 ? serverSpkiSha256Hex.substring(0, 16) : serverSpkiSha256Hex;
            serverSpkiSha256Hex = serverSpkiPrefix;
            List<SessionSummary> sessions =
                    PtySessionManager.probeReadOnlyTmuxSessions(
                            runtimeConfig != null ? runtimeConfig.tmuxSocket() : null);
            sessionCount = sessions.size();
            tmuxReady = PtySessionManager.probeTmuxAvailable();
            int effectivePort = runtimeConfig != null ? runtimeConfig.port() : options.port();
            listener = probeLocalMtlsListener(effectivePort) ? "up" : "down";
            if (config.isUnsealedTemplate() || serverSpkiSha256Hex.isEmpty()) {
                status = "CONFIG_ERROR";
                exit = EX_CONFIG;
            } else {
                status = "HEALTHY";
                exit = EX_OK;
            }
        } catch (RuntimeException e) {
            err.println(
                    "ChaosTerminal status probe failed: "
                            + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            status = "CONFIG_ERROR";
            exit = EX_CONFIG;
        }
        CompanionHudAlerts.Snapshot hud = CompanionHudLiveSource.read(env);
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNs);
        String mcpJson =
                hud.mcpPolicyAlert() == null ? "null" : "\"" + hud.mcpPolicyAlert() + "\"";
        StringBuilder mcpMetaJson = new StringBuilder(128);
        if (!hud.mcpPolicyPackage().isEmpty()) {
            mcpMetaJson.append(",\"mcp_policy_package\":");
            StrictJson.appendEscapedString(mcpMetaJson, hud.mcpPolicyPackage());
        }
        if (!hud.mcpPolicyScope().isEmpty()) {
            mcpMetaJson.append(",\"mcp_policy_scope\":");
            StrictJson.appendEscapedString(mcpMetaJson, hud.mcpPolicyScope());
        }
        String mcpPkgAndScopeJson = mcpMetaJson.toString();
        String stuckPattern = hud.stuckDetector().pattern() == null ? "" : hud.stuckDetector().pattern();
        String tier = hud.isolationTier() == null ? "" : hud.isolationTier();
        String json =
                "{\"status\":\""
                        + status
                        + "\",\"version\":\""
                        + runtimeVersion(env)
                        + "\",\"serverSpkiPinPrefix\":\""
                        + serverSpkiSha256Hex
                        + "\",\"mtlsListener\":\""
                        + listener
                        + "\",\"pinnedClientSpkiCount\":"
                        + pinCount
                        + ",\"tmuxReady\":"
                        + tmuxReady
                        + ",\"sessionCount\":"
                        + sessionCount
                        + ",\"mcp_policy_alert\":"
                        + mcpJson
                        + mcpPkgAndScopeJson
                        + ",\"lsp_heap_alert\":"
                        + hud.lspHeapAlert()
                        + ",\"browser_guard\":{\"domain_blocks\":"
                        + hud.browserGuard().domainBlocks()
                        + ",\"secret_taint_active\":"
                        + hud.browserGuard().secretTaintActive()
                        + ",\"orphan_reaps\":"
                        + hud.browserGuard().orphanReaps()
                        + "},\"kernel_sandbox\":{\"active\":"
                        + hud.kernelSandbox().active()
                        + ",\"violations\":"
                        + hud.kernelSandbox().violations()
                        + ",\"userns_ready\":"
                        + hud.kernelSandbox().usernsReady()
                        + "},\"cwv_last\":{\"cls_milli\":"
                        + hud.cwvLast().clsMilli()
                        + ",\"lcp_ms\":"
                        + hud.cwvLast().lcpMs()
                        + ",\"passed\":"
                        + hud.cwvLast().passed()
                        + ",\"sampled\":"
                        + hud.cwvLast().sampled()
                        + "},\"mobile_bridge\":{\"vd_active\":"
                        + hud.mobileBridge().vdActive()
                        + ",\"binder_alive\":"
                        + hud.mobileBridge().binderAlive()
                        + ",\"flag_secure_hit\":"
                        + hud.mobileBridge().flagSecureHit()
                        + "},\"durable_queue\":{\"dead_letters\":"
                        + hud.durableQueue().deadLetters()
                        + "},\"usage_budget\":{\"pct\":"
                        + hud.usageBudget().pct()
                        + "},\"stuck_detector\":{\"alert\":"
                        + hud.stuckDetector().alert()
                        + ",\"pattern\":\"" + stuckPattern.replace("\\", "").replace("\"", "") + "\""
                        + "},\"isolation_tier\":\"" + tier.replace("\\", "").replace("\"", "") + "\""
                        + ",\"elapsedMs\":"
                        + elapsedMs
                        + "}";
        json = MobileOverlayInspectors.mergeHudJson(json, CompanionHudLiveSource.readOverlay(env));
        json =
                MobileOverlayInspectors.includePublishedDiffState(
                        json, CompanionHudLiveSource.readPublishedOverlayJson(env));
        String modelLifecycleJson = CompanionHudLiveSource.readModelLifecycleFrameJson(env);
        if (modelLifecycleJson != null && json.endsWith("}")) {
            json =
                    json.substring(0, json.length() - 1)
                            + ",\"model_lifecycle\":"
                            + modelLifecycleJson
                            + "}";
        }
        String redacted = io.shafthq.chaosterm.core.SensitiveTokenRedactor.redact(json);
        out.println(redacted.equals(json) ? json : redacted);
        return exit;
    }

    private static boolean probeLocalMtlsListener(int port) {
        try (java.net.Socket socket = new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress("127.0.0.1", port), 200);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    static String pairingAdvertiseHost(RuntimeDaemonConfig runtimeConfig) {
        if (runtimeConfig.tunnelOnly()) {
            throw new IllegalStateException(
                    "pair URI is unavailable in tunnel-only mode because the direct listener is loopback-only");
        }
        String bind = runtimeConfig.bindHost() == null ? "" : runtimeConfig.bindHost().trim();
        if (!bind.isEmpty() && io.shafthq.chaosterm.core.SingleQrPairingCodec.isLoopbackHost(bind)) {
            return bind;
        }
        if (!bind.isEmpty()
                && !io.shafthq.chaosterm.core.SingleQrPairingCodec.isWildcardHost(bind)
                && !bindMatchesIgnoredLocalAddress(bind)) {
            return bind;
        }
        String lan = firstLanIpv4();
        if (lan == null || lan.isBlank()) {
            throw new IllegalStateException(
                    "pair URI needs a reachable LAN address; bind is a wildcard and no LAN IPv4 was found");
        }
        return lan;
    }

    private static String firstLanIpv4() {
        String routed = defaultRouteIpv4();
        if (routed != null && !routed.isBlank()) {
            return routed;
        }
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return null;
            }
            String fallback = null;
            while (interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!nif.isUp()
                        || nif.isLoopback()
                        || nif.isVirtual()
                        || HostHardwareGuard.isIgnoredInterface(nif)) {
                    continue;
                }
                Enumeration<InetAddress> addresses = nif.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress address = addresses.nextElement();
                    if (!(address instanceof Inet4Address) || address.isLoopbackAddress()) {
                        continue;
                    }
                    String host = address.getHostAddress();
                    if (address.isSiteLocalAddress() && !address.isLinkLocalAddress()) {
                        return host;
                    }
                    if (fallback == null) {
                        fallback = host;
                    }
                }
            }
            return fallback;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean bindMatchesIgnoredLocalAddress(String bind) {
        InetAddress target;
        try {
            String normalized = io.shafthq.chaosterm.core.SingleQrPairingCodec.normalizeHost(bind);
            if (normalized.indexOf(':') < 0 && !normalized.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.')) {
                return false;
            }
            target = InetAddress.getByName(normalized);
        } catch (Exception ignored) {
            return false;
        }
        if (target.isLoopbackAddress() || target.isAnyLocalAddress()) {
            return false;
        }
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return false;
            }
            while (interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!HostHardwareGuard.isIgnoredInterface(nif)) {
                    continue;
                }
                Enumeration<InetAddress> addresses = nif.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    if (target.equals(addresses.nextElement())) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        return false;
    }

    private static String defaultRouteIpv4() {
        String linux = linuxDefaultRouteIpv4();
        if (linux != null && !linux.isBlank()) {
            return linux;
        }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return commandDefaultRouteIpv4(windowsRouteCommand());
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return macDefaultRouteIpv4();
        }
        return null;
    }

    private static String[] windowsRouteCommand() {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = System.getenv("WINDIR");
        }
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        return new String[] {root + "\\System32\\route.exe", "print", "-4"};
    }

    private static String commandDefaultRouteIpv4(String[] command) {
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            String output;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line).append('\n');
                }
                output = sb.toString();
            }
            if (!process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            return windowsDefaultRouteIpv4(output);
        } catch (Exception ignored) {
            return null;
        }
    }

    static String windowsDefaultRouteIpv4(String routePrint) {
        if (routePrint == null || routePrint.isBlank()) {
            return null;
        }
        String best = null;
        int bestMetric = Integer.MAX_VALUE;
        for (String line : routePrint.split("\\R")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 5 || !"0.0.0.0".equals(parts[0]) || !"0.0.0.0".equals(parts[1])) {
                continue;
            }
            String iface = parts[3];
            if (!iface.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.')) {
                continue;
            }
            int metric;
            try {
                metric = Integer.parseInt(parts[4]);
            } catch (NumberFormatException ex) {
                continue;
            }
            if (metric < bestMetric) {
                bestMetric = metric;
                best = iface;
            }
        }
        return best;
    }

    private static String macDefaultRouteIpv4() {
        try {
            Process process = new ProcessBuilder("/sbin/route", "-n", "get", "default").redirectErrorStream(true).start();
            String iface = null;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("interface:")) {
                        iface = trimmed.substring("interface:".length()).trim();
                    }
                }
            }
            if (!process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            if (iface == null || iface.isBlank() || HostHardwareGuard.isIgnoredInterfaceName(iface)) {
                return null;
            }
            NetworkInterface nif = NetworkInterface.getByName(iface);
            if (nif == null || !nif.isUp() || HostHardwareGuard.isIgnoredInterface(nif)) {
                return null;
            }
            Enumeration<InetAddress> addresses = nif.getInetAddresses();
            while (addresses.hasMoreElements()) {
                InetAddress address = addresses.nextElement();
                if (address instanceof Inet4Address && !address.isLoopbackAddress() && !address.isLinkLocalAddress()) {
                    return address.getHostAddress();
                }
            }
            return null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String linuxDefaultRouteIpv4() {
        Path route = Path.of("/proc/net/route");
        if (!Files.isReadable(route)) {
            return null;
        }
        try {
            String bestIface = null;
            int bestMetric = Integer.MAX_VALUE;
            for (String line : Files.readAllLines(route, StandardCharsets.UTF_8)) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length < 7 || "Iface".equalsIgnoreCase(parts[0]) || !"00000000".equals(parts[1])) {
                    continue;
                }
                if (HostHardwareGuard.isIgnoredInterfaceName(parts[0])) {
                    continue;
                }
                int metric = Integer.parseInt(parts[6]);
                if (metric < bestMetric) {
                    bestMetric = metric;
                    bestIface = parts[0];
                }
            }
            if (bestIface == null) {
                return null;
            }
            NetworkInterface nif = NetworkInterface.getByName(bestIface);
            if (nif == null || !nif.isUp()) {
                return null;
            }
            Enumeration<InetAddress> addresses = nif.getInetAddresses();
            while (addresses.hasMoreElements()) {
                InetAddress address = addresses.nextElement();
                if (address instanceof Inet4Address && !address.isLoopbackAddress()) {
                    return address.getHostAddress();
                }
            }
            return null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static int runPairCommand(
            CliOptions options, Map<String, String> env, PrintStream out, PrintStream err) {
        if (options.pairDeviceSpki() == null || options.pairDeviceSpki().isBlank()) {
            return runPairUri(options, env, out, err);
        }
        try {
            Path devicesPath = resolveDevicesStorePath(options, env);
            MultiDeviceAllowlistStore store = MultiDeviceAllowlistStore.loadIfPresent(devicesPath);
            String spki = options.pairDeviceSpki().trim().toLowerCase(Locale.ROOT);
            String deviceId = (options.pairDeviceId() != null && !options.pairDeviceId().isBlank())
                    ? options.pairDeviceId().trim()
                    : ("dev-client-" + (spki.length() >= 12 ? spki.substring(0, 12) : "000000000000"));
            MultiDeviceAllowlistStore.PairedDevice device = new MultiDeviceAllowlistStore.PairedDevice(
                    deviceId,
                    options.pairDeviceLabel() != null ? options.pairDeviceLabel() : deviceId,
                    options.pairDeviceOs() != null ? options.pairDeviceOs() : "android",
                    spki,
                    options.pairDeviceSealHash() != null ? options.pairDeviceSealHash() : "",
                    options.pairDeviceMacHash() != null ? options.pairDeviceMacHash() : "",
                    System.currentTimeMillis(),
                    false);
            store.addOrUpdate(device);
            store.saveTo(devicesPath);
            out.println("{\"paired\":true,\"deviceId\":\"" + device.deviceId()
                    + "\",\"osFamily\":\"" + device.osFamily()
                    + "\",\"activeDevices\":" + store.listActive().size() + "}");
            return EX_OK;
        } catch (Exception e) {
            err.println("ChaosTerminal --pair failed: "
                    + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        }
    }

    private static int runDevicesCommand(
            CliOptions options, Map<String, String> env, PrintStream out, PrintStream err) {
        try {
            Path devicesPath = resolveDevicesStorePath(options, env);
            MultiDeviceAllowlistStore store = MultiDeviceAllowlistStore.loadIfPresent(devicesPath);
            if ("list".equals(options.devicesSubcommand())) {
                out.print(store.serializeJson());
                return EX_OK;
            }
            if ("revoke".equals(options.devicesSubcommand())) {
                boolean revoked = store.revoke(options.devicesTargetId());
                if (!revoked) {
                    err.println("ChaosTerminal --devices revoke: unknown or already revoked deviceId");
                    return EX_CONFIG;
                }
                store.saveTo(devicesPath);
                err.println("Notice: restart running chaos-terminal daemon (e.g., systemctl --user restart chaos-terminal) to terminate any active sessions for revoked deviceId="
                        + options.devicesTargetId());
                out.println("{\"revoked\":true,\"restartRequired\":true,\"deviceId\":\""
                        + options.devicesTargetId()
                        + "\",\"activeDevices\":" + store.listActive().size() + "}");
                return EX_OK;
            }
            err.println("ChaosTerminal --devices: unsupported action");
            return EX_USAGE;
        } catch (Exception e) {
            err.println("ChaosTerminal --devices failed: "
                    + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        }
    }

    private static Path resolveDevicesStorePath(CliOptions options, Map<String, String> env) {
        if (options.explicitDevicesFilePath() != null) {
            return options.explicitDevicesFilePath().toAbsolutePath().normalize();
        }
        return MultiDeviceAllowlistStore.resolveDefaultPath(options.explicitConfigPath(), env);
    }

    private static int runPairUri(
            CliOptions options, Map<String, String> env, PrintStream out, PrintStream err) {
        char[] ksPass = null;
        try {
            BuildLockConfig config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), env);
            if (config.isUnsealedTemplate()) {
                err.println("ChaosTerminal pair URI unavailable: unsealed configuration");
                return EX_CONFIG;
            }
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), env);
            options.runtimeOverrides().applyTo(rtBuilder);
            RuntimeDaemonConfig runtimeConfig = rtBuilder.build();
            ksPass = config.serverKeystorePasswordChars();
            KeyStore serverKs = loadServerKeyStore(config, ksPass);
            X509Certificate leaf = firstLeafCertificate(serverKs);
            String serverSpki = PinnedMtlsFactory.spkiSha256Hex(leaf);
            String nextSpki = config.nextServerSpkiSha256Hex();
            String uri =
                    io.shafthq.chaosterm.core.SingleQrPairingCodec.encode(
                            new io.shafthq.chaosterm.core.SingleQrPairingCodec.Payload(
                                    serverSpki,
                                    nextSpki,
                                    config.pinnedClientSpkiSha256Hex(),
                                    "chaosterm",
                                    pairingAdvertiseHost(runtimeConfig),
                                    runtimeConfig.port()));
            out.println(uri);
            return EX_OK;
        } catch (Exception e) {
            err.println(
                    "ChaosTerminal pair URI failed: "
                            + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        } finally {
            if (ksPass != null) {
                Arrays.fill(ksPass, '\0');
            }
        }
    }

    private static String resolveServerSpkiSha256Quietly(BuildLockConfig config) {
        if (config == null || config.isUnsealedTemplate()) {
            return "";
        }
        char[] ksPass = null;
        try {
            ksPass = config.serverKeystorePasswordChars();
            KeyStore serverKs = loadServerKeyStore(config, ksPass);
            X509Certificate leaf = firstLeafCertificate(serverKs);
            return PinnedMtlsFactory.spkiSha256Hex(leaf);
        } catch (Exception ignored) {
            return "";
        } finally {
            if (ksPass != null) {
                Arrays.fill(ksPass, '\0');
            }
        }
    }

    private static X509Certificate firstLeafCertificate(KeyStore ks) throws GeneralSecurityException {
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!ks.isKeyEntry(alias)) {
                continue;
            }
            Certificate cert = ks.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                return x509;
            }
        }
        throw new GeneralSecurityException("PKCS12 keystore contains no private key entry with X.509 cert");
    }

    private static void verifyLeafCertificateConstraint(KeyStore ks) throws GeneralSecurityException {
        Enumeration<String> aliases = ks.aliases();
        boolean sawKeyCert = false;
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!ks.isKeyEntry(alias)) {
                continue;
            }
            Certificate cert = ks.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                if (x509.getBasicConstraints() != -1) {
                    throw new GeneralSecurityException("Server leaf certificate must enforce CA:FALSE");
                }
                x509.checkValidity();
                sawKeyCert = true;
            }
        }
        if (!sawKeyCert) {
            throw new GeneralSecurityException("PKCS12 keystore contains no private key entry with X.509 cert");
        }
    }

    static void appendTrackedSessionsJsonFields(StringBuilder sb, List<SessionSummary> trackedSessions) {
        List<SessionSummary> safeList = (trackedSessions != null) ? trackedSessions : List.of();
        sb.append(",\"trackedSessionsCount\":").append(safeList.size());
        sb.append(",\"trackedSessions\":[");
        for (int i = 0; i < safeList.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            SessionSummary s = safeList.get(i);
            sb.append("{\"sessionId\":");
            StrictJson.appendEscapedString(sb, s.sessionId() != null ? s.sessionId() : "");
            sb.append(",\"title\":");
            StrictJson.appendEscapedString(sb, s.title() != null ? s.title() : "");
            sb.append(",\"backend\":");
            StrictJson.appendEscapedString(sb, s.backend() != null ? s.backend() : "PTY");
            sb.append(",\"cols\":").append(s.cols());
            sb.append(",\"rows\":").append(s.rows());
            sb.append('}');
        }
        sb.append(']');
    }

    static String formatDoctorJson(
            String overallStatus,
            int exitCode,
            boolean offline,
            boolean lockedBuild,
            String desktopGuiMode,
            Map<String, DoctorGateResult> gates,
            List<SessionSummary> trackedSessions) {
        return formatDoctorJson(
                overallStatus,
                exitCode,
                offline,
                lockedBuild,
                desktopGuiMode,
                gates,
                trackedSessions,
                null);
    }

    static String formatDoctorJson(
            String overallStatus,
            int exitCode,
            boolean offline,
            boolean lockedBuild,
            String desktopGuiMode,
            Map<String, DoctorGateResult> gates,
            List<SessionSummary> trackedSessions,
            HostSudoSupport.Snapshot sudoSnapshot) {
        return formatDoctorJson(
                runtimeVersion(),
                overallStatus,
                exitCode,
                offline,
                lockedBuild,
                desktopGuiMode,
                gates,
                trackedSessions,
                sudoSnapshot);
    }

    static String formatDoctorJson(
            String displayVersion,
            String overallStatus,
            int exitCode,
            boolean offline,
            boolean lockedBuild,
            String desktopGuiMode,
            Map<String, DoctorGateResult> gates,
            List<SessionSummary> trackedSessions,
            HostSudoSupport.Snapshot sudoSnapshot) {
        StringBuilder sb = new StringBuilder(832);
        sb.append("{\"version\":");
        StrictJson.appendEscapedString(sb, displayVersion);
        sb.append(",\"healthy\":").append(exitCode == EX_OK);
        sb.append(",\"status\":");
        StrictJson.appendEscapedString(sb, overallStatus);
        sb.append(",\"exitCode\":").append(exitCode);
        sb.append(",\"offline\":").append(offline);
        sb.append(",\"lockedBuild\":").append(lockedBuild);
        sb.append(",\"desktopGuiMode\":");
        StrictJson.appendEscapedString(sb, desktopGuiMode);
        if (sudoSnapshot != null) {
            sb.append(",\"hostOsFamily\":");
            StrictJson.appendEscapedString(sb, sudoSnapshot.hostOsFamily());
            sb.append(",\"sudoSupported\":").append(sudoSnapshot.sudoSupported());
            sb.append(",\"allowSudo\":").append(sudoSnapshot.allowSudo());
            sb.append(",\"daemonRestartNeededForSudo\":").append(sudoSnapshot.daemonRestartNeededForSudo());
        }
        sb.append(",\"gates\":{");
        boolean first = true;
        for (Map.Entry<String, DoctorGateResult> entry : gates.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            DoctorGateResult gr = entry.getValue();
            StrictJson.appendEscapedString(sb, entry.getKey());
            sb.append(":{\"ok\":").append(gr.ok());
            sb.append(",\"status\":");
            StrictJson.appendEscapedString(sb, gr.status());
            sb.append(",\"detail\":");
            StrictJson.appendEscapedString(sb, ServerRetrospectiveStore.redactSensitiveTokens(gr.detail()));
            sb.append('}');
        }
        sb.append('}');
        appendTrackedSessionsJsonFields(sb, trackedSessions);
        sb.append('}');
        return sb.toString();
    }

    private static void startAndBlock(
            BuildLockConfig config,
            RuntimeDaemonConfig runtimeConfig,
            HostHardwareGuard hardwareGuard,
            Map<String, String> env,
            PrintStream out,
            PrintStream err) throws IOException, GeneralSecurityException, InterruptedException {
        final String daemonVersion = runtimeVersion(env);
        // 1. Enforce workstation hardware lock BEFORE touching keystores or sockets!
        hardwareGuard.verifyOrAbort();

        ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(runtimeConfig.stateDir());
        retroStore.recordInfo("DAEMON", "STARTUP_BEGIN", "Hardware seal verified; initializing TLS 1.3 context");

        // 2. Load server PKCS12 keystore & initialize TLS 1.3 SPKI-pinned mTLS context + E2EE static identity
        char[] ksPassword = config.serverKeystorePasswordChars();
        final SSLContext sslContext;
        final PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity;
        try {
            KeyStore serverKs = loadServerKeyStore(config, ksPassword);
            sslContext = PinnedMtlsFactory.createServerSslContext(
                    serverKs, ksPassword, config.allAllowedClientSpkiSha256Hex());
            serverIdentity = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(serverKs, ksPassword);
        } finally {
            Arrays.fill(ksPassword, '\0');
        }
        String spkiPrefix = serverIdentity.spkiSha256Hex().length() >= 16
                ? serverIdentity.spkiSha256Hex().substring(0, 16)
                : serverIdentity.spkiSha256Hex();
        out.println(formatStartupSelfCheckBanner(daemonVersion, spkiPrefix));

        // 3. Boot hybrid Internet/LAN ARP gate, OIDC token verifier, PTY multiplexer, and server
        KernelArpMacGate arpGate = new KernelArpMacGate(config, runtimeConfig.lanOnly());
        OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(config);
        String effectiveBindHost = runtimeConfig.tunnelOnly() ? "127.0.0.1" : runtimeConfig.bindHost();
        InetAddress bindAddr = InetAddress.getByName(effectiveBindHost);
        int effectiveDirectPort = runtimeConfig.tunnelOnly() ? 0 : runtimeConfig.port();

        AtomicBoolean stopping = new AtomicBoolean(false);
        AtomicReference<ProcessHandle> activeTunnelProc = new AtomicReference<>();
        AtomicReference<String> latestWssUrl = new AtomicReference<>("");
        AtomicLong lastBeaconPublishAtMs = new AtomicLong(0L);
        AtomicReference<String> lastBeaconStatus = new AtomicReference<>(
                runtimeConfig.beaconEnabled() ? "IDLE" : "DISABLED");
        long startedAtMs = System.currentTimeMillis();

        HostSudoSupport hostSudoSupport = new HostSudoSupport(HostSudoSupport.defaultChaosHomeDir(System.getenv()));
        PtySessionManager ptyManager = new PtySessionManager(runtimeConfig, hostSudoSupport);
        List<SessionSummary> startupSessions = ptyManager.listSessions(true);
        out.println("[chaos-terminal] " + PtySessionManager.formatStartupDiscoverySummary(startupSessions));
        MtlsWebSocketServer wsServer = null;
        AtomicReference<LiveCompanionSessionBridge> liveBridge = new AtomicReference<>();
        try {
            wsServer = new MtlsWebSocketServer(
                    config,
                    sslContext,
                    effectiveDirectPort,
                    bindAddr,
                    arpGate,
                    oidcVerifier,
                    ptyManager,
                    serverIdentity,
                    runtimeConfig,
                    retroStore,
                    () -> {
                        ProcessHandle p = activeTunnelProc.get();
                        return new MtlsWebSocketServer.ExternalTunnelHealth(
                                p != null && p.isAlive(),
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get());
                    });

            if (serverIdentity != null && serverIdentity.spkiSha256Hex() != null && !serverIdentity.spkiSha256Hex().isBlank()) {
                String rawNick = env != null ? env.get("CHAOSTERM_WORKSTATION_NICKNAME") : null;
                if (rawNick == null || rawNick.isBlank()) {
                    rawNick = System.getenv("CHAOSTERM_WORKSTATION_NICKNAME");
                }
                String wsNick = normalizeWorkstationNickname(rawNick);
                String wsOs = io.shafthq.chaosterm.core.FleetHostPeerContract.normalizeOsFamily(
                        System.getProperty("os.name", "linux"));
                try {
                    wsServer.registerLocalWorkstationDescriptor(
                            new io.shafthq.chaosterm.core.FleetHostPeerContract.NormalizedFleetHostDescriptor(
                                    wsNick,
                                    wsOs,
                                    serverIdentity.spkiSha256Hex(),
                                    daemonVersion,
                                    io.shafthq.chaosterm.core.FleetHostPeerContract.HostKind.WORKSTATION,
                                    io.shafthq.chaosterm.core.FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT,
                                    true,
                                    System.currentTimeMillis()));
                } catch (IllegalArgumentException ignored) {
                    wsServer.registerLocalWorkstationDescriptor(
                            new io.shafthq.chaosterm.core.FleetHostPeerContract.NormalizedFleetHostDescriptor(
                                    "workstation",
                                    wsOs,
                                    serverIdentity.spkiSha256Hex(),
                                    daemonVersion,
                                    io.shafthq.chaosterm.core.FleetHostPeerContract.HostKind.WORKSTATION,
                                    io.shafthq.chaosterm.core.FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT,
                                    true,
                                    System.currentTimeMillis()));
                }
            }
            wsServer.start();
            out.println("[chaos-terminal] Direct mTLS 1.3 listener active on " + effectiveBindHost + ":"
                    + wsServer.boundPort()
                    + (runtimeConfig.tunnelOnly()
                            ? " (TUNNEL-ONLY LOOPBACK)"
                            : (runtimeConfig.lanOnly()
                                    ? " (STRICT LAN L2 ARP ONLY)"
                                    : " (Hybrid Internet WAN / Tailscale + Local Wi-Fi L2 ARP)")));

            int boundRelay = -1;
            if ((runtimeConfig.internetTunnel() || runtimeConfig.tunnelOnly()) && !runtimeConfig.lanOnly()) {
                boundRelay = wsServer.startLoopbackInternetRelay(runtimeConfig.relayPort());
                out.println("[chaos-terminal] Mandatory-E2EE loopback tunnel port active on 127.0.0.1:" + boundRelay
                        + " (SPKI-Pinned ECDH P-256 + AES-256-GCM)");
                final int relayPortForSupervisor = boundRelay;
                startCloudflaredSupervisor(
                        relayPortForSupervisor,
                        wsServer.boundPort(),
                        effectiveBindHost,
                        startedAtMs,
                        runtimeConfig,
                        config,
                        serverIdentity,
                        retroStore,
                        stopping,
                        activeTunnelProc,
                        latestWssUrl,
                        lastBeaconPublishAtMs,
                        lastBeaconStatus,
                        daemonVersion,
                        out,
                        err);
            }

            writeRuntimeStatusFileQuietly(
                    runtimeConfig.stateDir(),
                    startedAtMs,
                    effectiveBindHost,
                    wsServer.boundPort(),
                    boundRelay,
                    runtimeConfig,
                    activeTunnelProc.get() != null && activeTunnelProc.get().isAlive(),
                    lastBeaconPublishAtMs.get(),
                    lastBeaconStatus.get(),
                    ptyManager.listSessions(false),
                    ptyManager.hostSudoSnapshot(),
                    daemonVersion);
            retroStore.recordInfo("DAEMON", "LISTENER_ACTIVE", "mTLS port=" + wsServer.boundPort());
            maybeHopControlRelay(serverIdentity, out, err);
            maybeStartStreamingLeaseHud(wsServer, stopping);
            maybeStartCompanionHud(wsServer, ptyManager, stopping);
            maybeStartLiveCompanion(wsServer, stopping, liveBridge, err);

            final MtlsWebSocketServer serverRef = wsServer;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                stopping.set(true);
                // Keep detached cloudflared alive across in-place daemon restarts (KillMode=process)
                // so the new daemon adopts the live Quick Tunnel without rotating its wss:// URL.
                LiveCompanionSessionBridge live = liveBridge.getAndSet(null);
                if (live != null) {
                    live.complete();
                }
                serverRef.close();
                ptyManager.close();
            }, "chaosterm-shutdown-hook"));

            wsServer.awaitTermination();
        } finally {
            stopping.set(true);
            if (wsServer != null) {
                wsServer.close();
            }
            LiveCompanionSessionBridge live = liveBridge.getAndSet(null);
            if (live != null) {
                live.complete();
            }
            ptyManager.close();
        }
    }

    static void writeRuntimeStatusFileQuietly(
            Path stateDir,
            long startedAtMs,
            String directBind,
            int directPort,
            int relayPort,
            RuntimeDaemonConfig runtimeConfig,
            boolean cloudflaredAlive,
            long lastBeaconAtMs,
            String beaconStatus) {
        writeRuntimeStatusFileQuietly(
                stateDir,
                startedAtMs,
                directBind,
                directPort,
                relayPort,
                runtimeConfig,
                cloudflaredAlive,
                lastBeaconAtMs,
                beaconStatus,
                List.of());
    }

    static void writeRuntimeStatusFileQuietly(
            Path stateDir,
            long startedAtMs,
            String directBind,
            int directPort,
            int relayPort,
            RuntimeDaemonConfig runtimeConfig,
            boolean cloudflaredAlive,
            long lastBeaconAtMs,
            String beaconStatus,
            List<SessionSummary> trackedSessions) {
        writeRuntimeStatusFileQuietly(
                stateDir,
                startedAtMs,
                directBind,
                directPort,
                relayPort,
                runtimeConfig,
                cloudflaredAlive,
                lastBeaconAtMs,
                beaconStatus,
                trackedSessions,
                null);
    }

    static void writeRuntimeStatusFileQuietly(
            Path stateDir,
            long startedAtMs,
            String directBind,
            int directPort,
            int relayPort,
            RuntimeDaemonConfig runtimeConfig,
            boolean cloudflaredAlive,
            long lastBeaconAtMs,
            String beaconStatus,
            List<SessionSummary> trackedSessions,
            HostSudoSupport.Snapshot sudoSnapshot) {
        writeRuntimeStatusFileQuietly(
                stateDir,
                startedAtMs,
                directBind,
                directPort,
                relayPort,
                runtimeConfig,
                cloudflaredAlive,
                lastBeaconAtMs,
                beaconStatus,
                trackedSessions,
                sudoSnapshot,
                runtimeVersion());
    }

    static void writeRuntimeStatusFileQuietly(
            Path stateDir,
            long startedAtMs,
            String directBind,
            int directPort,
            int relayPort,
            RuntimeDaemonConfig runtimeConfig,
            boolean cloudflaredAlive,
            long lastBeaconAtMs,
            String beaconStatus,
            List<SessionSummary> trackedSessions,
            HostSudoSupport.Snapshot sudoSnapshot,
            String daemonVersion) {
        if (stateDir == null) {
            return;
        }
        try {
            String effectiveVersion = (daemonVersion != null && !daemonVersion.isBlank())
                    ? daemonVersion
                    : runtimeVersion();
            String mode = runtimeConfig.tunnelOnly()
                    ? "TUNNEL_ONLY"
                    : (runtimeConfig.lanOnly()
                            ? "LAN_ONLY"
                            : (runtimeConfig.internetTunnel() ? "HYBRID_MTLS_AND_TUNNEL" : "HYBRID_MTLS"));
            StringBuilder sb = new StringBuilder(480);
            sb.append("{\"version\":");
            StrictJson.appendEscapedString(sb, effectiveVersion);
            sb.append(",\"pid\":").append(ProcessHandle.current().pid());
            sb.append(",\"startedAtMs\":").append(startedAtMs);
            sb.append(",\"updatedAtMs\":").append(System.currentTimeMillis());
            sb.append(",\"transportMode\":");
            StrictJson.appendEscapedString(sb, mode);
            sb.append(",\"directBind\":");
            StrictJson.appendEscapedString(sb, directBind);
            sb.append(",\"directPort\":").append(directPort);
            sb.append(",\"relayPort\":").append(relayPort);
            sb.append(",\"cloudflaredAlive\":").append(cloudflaredAlive);
            sb.append(",\"beaconEnabled\":").append(runtimeConfig.beaconEnabled());
            sb.append(",\"lastBeaconPublishAtMs\":").append(lastBeaconAtMs);
            sb.append(",\"lastBeaconStatus\":");
            StrictJson.appendEscapedString(sb, beaconStatus == null ? "IDLE" : beaconStatus);
            if (sudoSnapshot != null) {
                sb.append(",\"hostOsFamily\":");
                StrictJson.appendEscapedString(sb, sudoSnapshot.hostOsFamily());
                sb.append(",\"sudoSupported\":").append(sudoSnapshot.sudoSupported());
                sb.append(",\"allowSudo\":").append(sudoSnapshot.allowSudo());
                sb.append(",\"daemonRestartNeededForSudo\":").append(sudoSnapshot.daemonRestartNeededForSudo());
            }
            appendTrackedSessionsJsonFields(sb, trackedSessions);
            sb.append("}\n");
            ServerRetrospectiveStore.writeAtomicOwnerOnlyText(
                    stateDir.resolve("runtime-status.json"), sb.toString());
        } catch (Exception ignored) {
        }
    }

    private static int allocateLocalEphemeralPort() {
        try (ServerSocket ss = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            return ss.getLocalPort();
        } catch (IOException e) {
            return 0;
        }
    }

    static String resolveCloudflaredBinaryPath(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        boolean isWin = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String exeName = isWin ? "cloudflared.exe" : "cloudflared";
        String pathVal = safeEnv.get("PATH");
        if (pathVal == null && isWin) {
            for (Map.Entry<String, String> e : safeEnv.entrySet()) {
                if ("path".equalsIgnoreCase(e.getKey())) {
                    pathVal = e.getValue();
                    break;
                }
            }
        }
        if (pathVal != null && !pathVal.isBlank()) {
            String sep = isWin ? ";" : ":";
            for (String entry : pathVal.split(Pattern.quote(sep))) {
                if (entry == null || entry.isBlank()) {
                    continue;
                }
                try {
                    Path cand = Path.of(entry.trim(), exeName);
                    if (isWin ? Files.isRegularFile(cand) : Files.isExecutable(cand)) {
                        return cand.toAbsolutePath().normalize().toString();
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        if (isWin) {
            for (String envKey : new String[]{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
                String base = safeEnv.get(envKey);
                if (base == null || base.isBlank()) {
                    continue;
                }
                String[] rel = "LOCALAPPDATA".equals(envKey)
                        ? new String[]{"Microsoft", "WinGet", "Links", "cloudflared.exe"}
                        : new String[]{"cloudflared", "cloudflared.exe"};
                try {
                    Path cand = Path.of(base.trim(), rel);
                    if (Files.isRegularFile(cand)) {
                        return cand.toString();
                    }
                } catch (RuntimeException ignored) {
                }
            }
        } else {
            for (String fixedDir : new String[]{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"}) {
                Path cand = Path.of(fixedDir, "cloudflared");
                if (Files.isExecutable(cand)) {
                    return cand.toString();
                }
            }
        }
        return "cloudflared";
    }

    static List<String> buildCloudflaredCommand(int relayPort, int metricsPort, boolean hasToken) {
        return buildCloudflaredCommand("cloudflared", relayPort, metricsPort, hasToken);
    }

    static List<String> buildCloudflaredCommand(
            String cloudflaredBinary, int relayPort, int metricsPort, boolean hasToken) {
        List<String> cmd = new ArrayList<>(10);
        cmd.add((cloudflaredBinary == null || cloudflaredBinary.isBlank()) ? "cloudflared" : cloudflaredBinary);
        cmd.add("tunnel");
        cmd.add("--no-autoupdate");
        if (metricsPort > 0) {
            cmd.add("--metrics");
            cmd.add("127.0.0.1:" + metricsPort);
        }
        if (hasToken) {
            cmd.add("run");
        }
        cmd.add("--url");
        cmd.add("http://127.0.0.1:" + relayPort);
        return List.copyOf(cmd);
    }

    private static void startCloudflaredSupervisor(
            int relayPort,
            int directPort,
            String directBind,
            long startedAtMs,
            RuntimeDaemonConfig runtimeConfig,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            ServerRetrospectiveStore retroStore,
            AtomicBoolean stopping,
            AtomicReference<ProcessHandle> activeTunnelProc,
            AtomicReference<String> latestWssUrl,
            AtomicLong lastBeaconPublishAtMs,
            AtomicReference<String> lastBeaconStatus,
            String daemonVersion,
            PrintStream out,
            PrintStream err) {
        String token = runtimeConfig.cloudflaredToken();
        boolean hasToken = token != null && !token.isEmpty();

        if (runtimeConfig.beaconEnabled() && runtimeConfig.beaconIntervalMin() > 0) {
            long refreshSleepMs = TimeUnit.MINUTES.toMillis(runtimeConfig.beaconIntervalMin());
            Thread beaconRefresher = new Thread(() -> {
                while (!stopping.get()) {
                    try {
                        Thread.sleep(refreshSleepMs);
                    } catch (InterruptedException e) {
                        return;
                    }
                    String wss = latestWssUrl.get();
                    if (wss != null && !wss.isEmpty() && !stopping.get()) {
                        publishEncryptedBeaconWithRetries(
                                wss,
                                runtimeConfig,
                                config,
                                serverIdentity,
                                retroStore,
                                stopping,
                                lastBeaconPublishAtMs,
                                lastBeaconStatus,
                                out,
                                err);
                        writeRuntimeStatusFileQuietly(
                                runtimeConfig.stateDir(),
                                startedAtMs,
                                directBind,
                                directPort,
                                relayPort,
                                runtimeConfig,
                                activeTunnelProc.get() != null && activeTunnelProc.get().isAlive(),
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get(),
                                List.of(),
                                null,
                                daemonVersion);
                    }
                }
            }, "chaosterm-beacon-heartbeat");
            beaconRefresher.setDaemon(true);
            beaconRefresher.start();
        }

        Thread supervisor = new Thread(() -> {
            HttpClient readyClient = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(2))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();

            while (!stopping.get()) {
                Thread watchdog = null;
                try {
                    Optional<AdoptedCloudflaredTunnel> adopted =
                            tryAdoptPersistedCloudflaredTunnel(
                                    runtimeConfig.stateDir(),
                                    relayPort,
                                    hasToken,
                                    readyClient,
                                    c -> c.toLowerCase(Locale.ROOT).contains("cloudflared"));
                    if (adopted.isPresent()) {
                        ProcessHandle handle = adopted.get().handle();
                        PersistedTunnelState st = adopted.get().state();
                        activeTunnelProc.set(handle);
                        retroStore.recordInfo(
                                "TUNNEL",
                                "CLOUDFLARED_ADOPTED",
                                "Adopted live cloudflared tunnel pid=" + handle.pid());
                        String wssUrl = st.wssUrl();
                        if (wssUrl != null && !wssUrl.isEmpty()) {
                            latestWssUrl.set(wssUrl);
                            out.println("========================================================================");
                            out.println("  INTERNET ENDPOINT PRESERVED ACROSS RESTART (Zero-Drop E2EE):");
                            out.println("  Endpoint -> " + wssUrl + " (adopted pid=" + handle.pid() + ")");
                            out.println("========================================================================");
                            if (runtimeConfig.beaconEnabled()) {
                                Thread pub = new Thread(() -> {
                                    publishEncryptedBeaconWithRetries(
                                            wssUrl,
                                            runtimeConfig,
                                            config,
                                            serverIdentity,
                                            retroStore,
                                            stopping,
                                            lastBeaconPublishAtMs,
                                            lastBeaconStatus,
                                            out,
                                            err);
                                    writeRuntimeStatusFileQuietly(
                                            runtimeConfig.stateDir(),
                                            startedAtMs,
                                            directBind,
                                            directPort,
                                            relayPort,
                                            runtimeConfig,
                                            handle.isAlive(),
                                            lastBeaconPublishAtMs.get(),
                                            lastBeaconStatus.get(),
                                            List.of(),
                                            null,
                                            daemonVersion);
                                }, "chaosterm-beacon-publish");
                                pub.setDaemon(true);
                                pub.start();
                            }
                        }
                        writeRuntimeStatusFileQuietly(
                                runtimeConfig.stateDir(),
                                startedAtMs,
                                directBind,
                                directPort,
                                relayPort,
                                runtimeConfig,
                                true,
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get(),
                                List.of(),
                                null,
                                daemonVersion);
                        URI readyUri = URI.create("http://127.0.0.1:" + st.metricsPort() + "/ready");
                        watchdog = new Thread(() -> monitorCloudflaredReadiness(
                                handle, readyClient, readyUri, stopping, retroStore),
                                "chaosterm-cloudflared-watchdog");
                        watchdog.setDaemon(true);
                        watchdog.start();

                        while (!stopping.get() && handle.isAlive()) {
                            Thread.sleep(1_000L);
                        }
                    } else {
                        int metricsPort = allocateLocalEphemeralPort();
                        List<String> cmd = buildCloudflaredCommand(
                                resolveCloudflaredBinaryPath(System.getenv()),
                                relayPort,
                                metricsPort,
                                hasToken);
                        Path tunnelLog = prepareOwnerOnlyTunnelLogFile(runtimeConfig.stateDir());
                        ProcessBuilder pb = new ProcessBuilder(cmd);
                        if (hasToken) {
                            // RETRO-CARBON-12 / CWE-214: Pass Cloudflare tunnel token strictly via environment!
                            pb.environment().put("TUNNEL_TOKEN", token);
                        }
                        configureDetachedTunnelIo(pb, tunnelLog);
                        Process proc = pb.start();
                        ProcessHandle handle = proc.toHandle();
                        activeTunnelProc.set(handle);
                        writePersistedTunnelStateQuietly(
                                runtimeConfig.stateDir(),
                                new PersistedTunnelState(handle.pid(), relayPort, metricsPort, hasToken, ""));
                        retroStore.recordInfo(
                                "TUNNEL",
                                "CLOUDFLARED_STARTED",
                                "Loopback E2EE tunnel process launched");
                        writeRuntimeStatusFileQuietly(
                                runtimeConfig.stateDir(),
                                startedAtMs,
                                directBind,
                                directPort,
                                relayPort,
                                runtimeConfig,
                                true,
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get(),
                                List.of(),
                                null,
                                daemonVersion);

                        URI readyUri = (metricsPort > 0)
                                ? URI.create("http://127.0.0.1:" + metricsPort + "/ready")
                                : null;
                        if (readyUri != null) {
                            watchdog = new Thread(() -> monitorCloudflaredReadiness(
                                    handle, readyClient, readyUri, stopping, retroStore),
                                    "chaosterm-cloudflared-watchdog");
                            watchdog.setDaemon(true);
                            watchdog.start();
                        }

                        long logOffset = 0L;
                        StringBuilder partialLine = new StringBuilder();
                        while (!stopping.get() && handle.isAlive()) {
                            logOffset = drainNewTunnelLogLines(
                                    tunnelLog,
                                    logOffset,
                                    partialLine,
                                    line -> {
                                        Optional<String> extracted = extractQuickTunnelWssUrl(line);
                                        if (extracted.isEmpty()) {
                                            return;
                                        }
                                        String wssUrl = extracted.get();
                                        String prevUrl = latestWssUrl.getAndSet(wssUrl);
                                        if (wssUrl.equalsIgnoreCase(prevUrl)) {
                                            return;
                                        }
                                        writePersistedTunnelStateQuietly(
                                                runtimeConfig.stateDir(),
                                                new PersistedTunnelState(
                                                        handle.pid(),
                                                        relayPort,
                                                        metricsPort,
                                                        hasToken,
                                                        wssUrl));
                                        out.println("========================================================================");
                                        out.println("  INTERNET ENDPOINT READY (Zero-Trust End-to-End AES-256-GCM):");
                                        out.println("  Endpoint -> " + wssUrl);
                                        out.println("========================================================================");
                                        if (runtimeConfig.beaconEnabled()) {
                                            Thread pub = new Thread(() -> {
                                                awaitQuickTunnelEdgeAndDnsReady(
                                                        readyClient,
                                                        readyUri,
                                                        wssUrl,
                                                        handle,
                                                        stopping,
                                                        10_000L);
                                                publishEncryptedBeaconWithRetries(
                                                        wssUrl,
                                                        runtimeConfig,
                                                        config,
                                                        serverIdentity,
                                                        retroStore,
                                                        stopping,
                                                        lastBeaconPublishAtMs,
                                                        lastBeaconStatus,
                                                        out,
                                                        err);
                                                writeRuntimeStatusFileQuietly(
                                                        runtimeConfig.stateDir(),
                                                        startedAtMs,
                                                        directBind,
                                                        directPort,
                                                        relayPort,
                                                        runtimeConfig,
                                                        handle.isAlive(),
                                                        lastBeaconPublishAtMs.get(),
                                                        lastBeaconStatus.get(),
                                                        List.of(),
                                                        null,
                                                        daemonVersion);
                                            }, "chaosterm-beacon-publish");
                                            pub.setDaemon(true);
                                            pub.start();
                                        }
                                    });
                            Thread.sleep(150L);
                        }
                    }
                } catch (IOException e) {
                    String safeMsg = ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage());
                    err.println("[chaos-terminal] cloudflared launch failed (" + safeMsg + "); retrying in 5s...");
                    retroStore.recordWarn("TUNNEL", "CLOUDFLARED_START_FAILED", safeMsg);
                } catch (InterruptedException e) {
                    return;
                } finally {
                    if (watchdog != null) {
                        watchdog.interrupt();
                    }
                    ProcessHandle cur = activeTunnelProc.get();
                    boolean stillAlive = cur != null && cur.isAlive();
                    if (!stopping.get() || !stillAlive) {
                        writeRuntimeStatusFileQuietly(
                                runtimeConfig.stateDir(),
                                startedAtMs,
                                directBind,
                                directPort,
                                relayPort,
                                runtimeConfig,
                                stillAlive,
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get(),
                                List.of(),
                                null,
                                daemonVersion);
                    }
                }
                if (!stopping.get()) {
                    try {
                        Thread.sleep(5_000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "chaosterm-cloudflared-supervisor");
        supervisor.setDaemon(true);
        supervisor.start();
    }

    static void configureDetachedTunnelIo(ProcessBuilder pb, Path tunnelLog) {
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path nullDevice = Path.of(osName.contains("win") ? "NUL" : "/dev/null");
        pb.redirectInput(ProcessBuilder.Redirect.from(nullDevice.toFile()));
        pb.redirectErrorStream(true);
        pb.redirectOutput(ProcessBuilder.Redirect.to(tunnelLog.toFile()));
    }

    static Path prepareOwnerOnlyTunnelLogFile(Path stateDir) throws IOException {
        Path target = (stateDir != null)
                ? stateDir.resolve(PERSISTED_TUNNEL_LOG_FILE)
                : Files.createTempFile("chaosterm-cloudflared-", ".log");
        ServerRetrospectiveStore.writeAtomicOwnerOnlyText(target, "");
        return target;
    }

    static long drainNewTunnelLogLines(
            Path logFile,
            long offset,
            StringBuilder partialLine,
            java.util.function.Consumer<String> lineConsumer) {
        if (logFile == null || !Files.isRegularFile(logFile, LinkOption.NOFOLLOW_LINKS)) {
            return offset;
        }
        try (RandomAccessFile raf = new RandomAccessFile(logFile.toFile(), "r")) {
            long len = raf.length();
            if (len <= offset) {
                return len < offset ? 0L : offset;
            }
            long toRead = Math.min(len - offset, 64 * 1024L);
            byte[] buf = new byte[(int) toRead];
            raf.seek(offset);
            int read = raf.read(buf);
            if (read <= 0) {
                return offset;
            }
            partialLine.append(new String(buf, 0, read, StandardCharsets.UTF_8));
            int nl;
            while ((nl = partialLine.indexOf("\n")) >= 0) {
                String line = partialLine.substring(0, nl);
                if (line.endsWith("\r")) {
                    line = line.substring(0, line.length() - 1);
                }
                partialLine.delete(0, nl + 1);
                lineConsumer.accept(line);
            }
            return offset + read;
        } catch (IOException ignored) {
            return offset;
        }
    }

    static void writePersistedTunnelStateQuietly(Path stateDir, PersistedTunnelState st) {
        if (stateDir == null || st == null) {
            return;
        }
        try {
            StringBuilder sb = new StringBuilder(192);
            sb.append("{\"pid\":").append(st.pid());
            sb.append(",\"relayPort\":").append(st.relayPort());
            sb.append(",\"metricsPort\":").append(st.metricsPort());
            sb.append(",\"hasToken\":").append(st.hasToken());
            sb.append(",\"wssUrl\":");
            StrictJson.appendEscapedString(sb, st.wssUrl() == null ? "" : st.wssUrl());
            sb.append("}\n");
            ServerRetrospectiveStore.writeAtomicOwnerOnlyText(
                    stateDir.resolve(PERSISTED_TUNNEL_STATE_FILE), sb.toString());
        } catch (Exception ignored) {
        }
    }

    static Optional<PersistedTunnelState> readPersistedTunnelStateQuietly(Path stateDir) {
        if (stateDir == null) {
            return Optional.empty();
        }
        Path file = stateDir.resolve(PERSISTED_TUNNEL_STATE_FILE);
        try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                return Optional.empty();
            }
            byte[] raw = Files.readAllBytes(file);
            if (raw.length == 0 || raw.length > 8192) {
                return Optional.empty();
            }
            Map<String, Object> obj =
                    StrictJson.parseObject(new String(raw, StandardCharsets.UTF_8), 8192, 8);
            long pid = (obj.get("pid") instanceof Number n) ? n.longValue() : -1L;
            int relayPort = (obj.get("relayPort") instanceof Number n) ? n.intValue() : -1;
            int metricsPort = (obj.get("metricsPort") instanceof Number n) ? n.intValue() : -1;
            boolean hasToken = Boolean.TRUE.equals(obj.get("hasToken"));
            String wssUrl = (obj.get("wssUrl") instanceof String s) ? s.trim() : "";
            if (pid <= 0L || relayPort <= 0 || metricsPort <= 0) {
                return Optional.empty();
            }
            return Optional.of(
                    new PersistedTunnelState(pid, relayPort, metricsPort, hasToken, wssUrl));
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    static boolean checkCloudflaredReadyOnce(HttpClient readyClient, URI readyUri) {
        if (readyClient == null || readyUri == null) {
            return false;
        }
        try {
            HttpRequest req = HttpRequest.newBuilder(readyUri)
                    .timeout(Duration.ofSeconds(2))
                    .header("User-Agent", OidcTokenVerifier.USER_AGENT)
                    .GET()
                    .build();
            HttpResponse<Void> resp =
                    readyClient.send(req, HttpResponse.BodyHandlers.discarding());
            return resp.statusCode() == 200;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    static boolean isAdoptableTunnelProcess(
            ProcessHandle handle, java.util.function.Predicate<String> commandCheck) {
        if (handle == null || !handle.isAlive()) {
            return false;
        }
        Optional<String> cmdOpt = handle.info().command();
        if (cmdOpt.isPresent() && !cmdOpt.get().isBlank() && commandCheck != null) {
            return commandCheck.test(cmdOpt.get());
        }
        return true;
    }

    static Optional<AdoptedCloudflaredTunnel> tryAdoptPersistedCloudflaredTunnel(
            Path stateDir,
            int expectedRelayPort,
            boolean expectedHasToken,
            HttpClient readyClient,
            java.util.function.Predicate<String> commandCheck) {
        Optional<PersistedTunnelState> stOpt = readPersistedTunnelStateQuietly(stateDir);
        if (stOpt.isEmpty()) {
            return Optional.empty();
        }
        PersistedTunnelState st = stOpt.get();
        if (st.relayPort() != expectedRelayPort || st.hasToken() != expectedHasToken) {
            return Optional.empty();
        }
        if (!expectedHasToken
                && !EncryptedRendezvousBeacon.isValidTunnelWssEndpoint(st.wssUrl())) {
            return Optional.empty();
        }
        Optional<ProcessHandle> handleOpt;
        try {
            handleOpt = ProcessHandle.of(st.pid());
        } catch (Exception ignored) {
            return Optional.empty();
        }
        if (handleOpt.isEmpty() || !isAdoptableTunnelProcess(handleOpt.get(), commandCheck)) {
            return Optional.empty();
        }
        URI readyUri = URI.create("http://127.0.0.1:" + st.metricsPort() + "/ready");
        if (!checkCloudflaredReadyOnce(readyClient, readyUri)) {
            return Optional.empty();
        }
        return Optional.of(new AdoptedCloudflaredTunnel(handleOpt.get(), st));
    }

    static boolean awaitQuickTunnelEdgeAndDnsReady(
            HttpClient readyClient,
            URI readyUri,
            String wssUrl,
            ProcessHandle handle,
            AtomicBoolean stopping,
            long maxWaitMs) {
        long deadlineNanos =
                System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, maxWaitMs));
        String host = null;
        try {
            host = (wssUrl != null && !wssUrl.isEmpty()) ? URI.create(wssUrl).getHost() : null;
        } catch (IllegalArgumentException ignored) {
        }
        while (!stopping.get() && (handle == null || handle.isAlive())) {
            boolean edgeOk = (readyUri == null) || checkCloudflaredReadyOnce(readyClient, readyUri);
            boolean dnsOk = (host == null || host.isBlank());
            if (!dnsOk) {
                try {
                    InetAddress[] addrs = InetAddress.getAllByName(host);
                    dnsOk = addrs != null && addrs.length > 0;
                } catch (IOException ignored) {
                    dnsOk = false;
                }
            }
            if (edgeOk && dnsOk) {
                return true;
            }
            if (System.nanoTime() >= deadlineNanos) {
                return false;
            }
            try {
                Thread.sleep(250L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    private static void monitorCloudflaredReadiness(
            ProcessHandle proc,
            HttpClient readyClient,
            URI readyUri,
            AtomicBoolean stopping,
            ServerRetrospectiveStore retroStore) {
        int consecutiveFailures = 0;
        while (!stopping.get() && proc.isAlive()) {
            try {
                Thread.sleep(30_000L);
            } catch (InterruptedException e) {
                return;
            }
            if (stopping.get() || !proc.isAlive()) {
                return;
            }
            boolean ready = false;
            try {
                HttpRequest req = HttpRequest.newBuilder(readyUri)
                        .timeout(Duration.ofSeconds(3))
                        .header("User-Agent", OidcTokenVerifier.USER_AGENT)
                        .GET()
                        .build();
                HttpResponse<Void> resp = readyClient.send(req, HttpResponse.BodyHandlers.discarding());
                ready = (resp.statusCode() == 200);
            } catch (IOException ignored) {
                ready = false;
            } catch (InterruptedException e) {
                return;
            }
            if (ready) {
                consecutiveFailures = 0;
            } else {
                consecutiveFailures++;
                if (consecutiveFailures >= 3) {
                    retroStore.recordWarn(
                            "TUNNEL",
                            "CLOUDFLARED_UNHEALTHY_RESTART",
                            "3 consecutive /ready checks failed; restarting tunnel");
                    proc.destroy();
                    return;
                }
            }
        }
    }

    private static void publishEncryptedBeaconWithRetries(
            String wssUrl,
            RuntimeDaemonConfig runtimeConfig,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            ServerRetrospectiveStore retroStore,
            AtomicBoolean stopping,
            AtomicLong lastBeaconPublishAtMs,
            AtomicReference<String> lastBeaconStatus,
            PrintStream out,
            PrintStream err) {
        if (!runtimeConfig.beaconEnabled()) {
            lastBeaconStatus.set("DISABLED");
            return;
        }
        String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                config.installationSaltHex(),
                serverIdentity.spkiSha256Hex(),
                config.pinnedClientSpkiSha256Hex());
        long[] backoffsMs = new long[]{0L, 2_000L, 5_000L, 12_000L, 25_000L};
        Exception lastErr = null;
        for (long delay : backoffsMs) {
            if (stopping.get()) return;
            if (delay > 0L) {
                try {
                    Thread.sleep(delay);
                } catch (InterruptedException e) {
                    return;
                }
            }
            try {
                long nowMs = System.currentTimeMillis();
                String sealed = EncryptedRendezvousBeacon.sealBeacon(
                        wssUrl,
                        nowMs,
                        config.installationSaltHex(),
                        serverIdentity,
                        config.pinnedClientSpkiSha256Hex());
                EncryptedRendezvousBeacon.publishBeaconHttps(
                        runtimeConfig.beaconRelayUrl(),
                        topicId,
                        sealed,
                        8_000);
                lastBeaconPublishAtMs.set(nowMs);
                lastBeaconStatus.set("OK");
                retroStore.recordInfo("BEACON", "BEACON_PUBLISHED", "Encrypted rendezvous beacon published");
                out.println("[chaos-terminal] Published SPKI-pinned ECDSA + AES-256-GCM auto-discovery beacon ("
                        + topicId.substring(0, 16) + "...)");
                return;
            } catch (Exception e) {
                lastErr = e;
            }
        }
        lastBeaconStatus.set("FAILED");
        String safeReason = (lastErr == null)
                ? "unknown"
                : ServerRetrospectiveStore.redactSensitiveTokens(lastErr.getClass().getSimpleName() + ": " + lastErr.getMessage());
        err.println("[chaos-terminal] WARNING: Encrypted rendezvous beacon publish failed after retries (" + safeReason + ")");
        retroStore.recordWarn("BEACON", "BEACON_PUBLISH_FAILED", safeReason);
    }

    private static void maybeHopControlRelay(
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            PrintStream out,
            PrintStream err) {
        String relayUrl = System.getenv("CHAOSTERM_CONTROL_RELAY_URL");
        if (relayUrl == null || relayUrl.trim().isEmpty()) {
            return;
        }
        String token = System.getenv("CHAOSTERM_CONTROL_RELAY_TOKEN");
        try {
            io.shafthq.chaosterm.core.RelayDpopHttp.Response response =
                    ServerControlRelayHop.hop(
                            "POST",
                            relayUrl.trim(),
                            token,
                            "{}".getBytes(StandardCharsets.UTF_8),
                            serverIdentity);
            TransportRetryPolicy hopRetry = new TransportRetryPolicy();
            if (TransportRetryPolicy.isKeepAliveAccepted(response.status())
                    || (response.status() >= 200 && response.status() < 300)) {
                hopRetry.onHealthy(System.currentTimeMillis());
            } else {
                hopRetry.onDrop();
            }
            out.println("[chaos-terminal] Control relay DPoP hop status=" + response.status());
        } catch (Exception e) {
            err.println("[chaos-terminal] WARNING: Control relay DPoP hop failed ("
                    + e.getClass().getSimpleName() + ")");
        }
    }

    private static void maybeStartStreamingLeaseHud(
            MtlsWebSocketServer wsServer, AtomicBoolean stopping) {
        final Map<String, String> env = System.getenv();
        final long startedAt = System.currentTimeMillis();
        StreamingLeaseLiveSource.Snapshot initial = StreamingLeaseLiveSource.read(env, startedAt);
        final boolean envCountdown =
                nonEmptyEnv(env, StreamingLeaseLiveSource.ENV_TTL_MS)
                        || nonEmptyEnv(env, StreamingLeaseLiveSource.ENV_DENIAL);
        final long initialTtl = initial.remainingTtlMs();
        Thread hud = new Thread(() -> {
            boolean publishedVisible = false;
            while (!stopping.get()) {
                long now = System.currentTimeMillis();
                StreamingLeaseLiveSource.Snapshot snap = StreamingLeaseLiveSource.read(env, now);
                long remaining = snap.remainingTtlMs();
                String denialLayer = snap.denialLayer();
                if (envCountdown && initialTtl > 0L && denialLayer.isEmpty()) {
                    remaining = Math.max(0L, initialTtl - (now - startedAt));
                }
                boolean visible = remaining > 0L || !denialLayer.isEmpty();
                if (visible || publishedVisible) {
                    wsServer.broadcastStreamingLease(remaining, denialLayer);
                    publishedVisible = visible;
                }
                try {
                    Thread.sleep(1_000L);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "chaosterm-streaming-lease-hud");
        hud.setDaemon(true);
        hud.start();
    }

    private static void maybeStartCompanionHud(
            MtlsWebSocketServer wsServer, PtySessionManager ptyManager, AtomicBoolean stopping) {
        final Map<String, String> env = System.getenv();
        Thread hud = new Thread(() -> {
            TransportRetryPolicy retry = new TransportRetryPolicy();
            boolean publishedVisible = false;
            while (!stopping.get()) {
                long now = System.currentTimeMillis();
                CompanionHudLiveSource.pingKeepAlive(env, retry, now);
                Set<Long> sessionRootPids =
                        ptyManager == null ? Set.of() : ptyManager.activeSessionRootPids();
                CompanionHudAlerts.Snapshot snap = CompanionHudLiveSource.read(env, sessionRootPids);
                MobileOverlayInspectors.Snapshot overlay = CompanionHudLiveSource.readOverlay(env);
                boolean visible = snap.visible() || overlay.visible();
                if (visible || publishedVisible) {
                    String hudJson =
                            MobileOverlayInspectors.mergeHudJson(CompanionHudAlerts.toJson(snap), overlay);
                    hudJson =
                            MobileOverlayInspectors.includePublishedDiffState(
                                    hudJson, CompanionHudLiveSource.readPublishedOverlayJson(env));
                    wsServer.broadcastCompanionHud(hudJson);
                    publishedVisible = visible;
                }
                try {
                    Thread.sleep(1_000L);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "chaosterm-companion-hud");
        hud.setDaemon(true);
        hud.start();
    }

    private static void maybeStartLiveCompanion(
            MtlsWebSocketServer wsServer,
            AtomicBoolean stopping,
            AtomicReference<LiveCompanionSessionBridge> liveBridge,
            PrintStream err) {
        LiveCompanionSessionBridge bridge;
        try {
            bridge = LiveCompanionSessionBridge.fromEnv(System.getenv(), System.currentTimeMillis());
        } catch (RuntimeException ex) {
            err.println("[chaos-terminal] WARNING: Live companion start failed ("
                    + scrubLiveStartError(ex) + ")");
            return;
        }
        if (bridge == null) {
            return;
        }
        liveBridge.set(bridge);
        Thread live = new Thread(() -> {
            boolean seenClient = false;
            while (!stopping.get() && !bridge.completed()) {
                int clients = wsServer.activeClientCount();
                if (clients > 0) {
                    seenClient = true;
                } else if (seenClient) {
                    bridge.onClientDisconnect();
                    return;
                }
                bridge.pumpKeepalive(System.currentTimeMillis());
                try {
                    Thread.sleep(LiveCompanionConfig.KEEPALIVE_INTERVAL_MS);
                } catch (InterruptedException e) {
                    bridge.complete();
                    return;
                }
            }
            bridge.complete();
        }, "chaosterm-live-companion");
        live.setDaemon(true);
        live.start();
    }

    private static String scrubLiveStartError(RuntimeException ex) {
        String msg = ex.getMessage();
        return LiveCompanionConfig.scrubError(
                msg == null ? ex.getClass().getSimpleName() : msg, null);
    }

    private static boolean nonEmptyEnv(Map<String, String> env, String key) {
        if (env == null || key == null) {
            return false;
        }
        String raw = env.get(key);
        return raw != null && !raw.trim().isEmpty();
    }

    public static KeyStore loadServerKeyStore(BuildLockConfig config, char[] password)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(config, "config must not be null");
        Optional<Path> explicitPath = config.serverKeystorePath();
        if (explicitPath.isPresent()) {
            Path fsPath = explicitPath.get();
            BuildLockConfig.verifyStrictOwnerOnlyFile(fsPath);
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream fsStream = Files.newInputStream(fsPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                ks.load(fsStream, password);
                return ks;
            }
        }
        return loadServerKeyStore(config.serverKeystoreResource(), password, config.lockedBuild());
    }

    public static KeyStore loadServerKeyStore(String resourceOrPath, char[] password)
            throws IOException, GeneralSecurityException {
        return loadServerKeyStore(resourceOrPath, password, false);
    }

    private static KeyStore loadServerKeyStore(String resourceOrPath, char[] password, boolean enforceOwnerOnlyOnFs)
            throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream cpStream = ChaosDaemonMain.class.getResourceAsStream(resourceOrPath)) {
            if (cpStream != null) {
                ks.load(cpStream, password);
                return ks;
            }
        }
        if (BuildLockConfig.DEFAULT_CERT_KEYSTORE_RESOURCE.equals(resourceOrPath)) {
            try (InputStream legacyStream = ChaosDaemonMain.class.getResourceAsStream(LEGACY_CLASSPATH_KEYSTORE)) {
                if (legacyStream != null) {
                    ks.load(legacyStream, password);
                    return ks;
                }
            }
        }
        Path fsPath = Path.of(resourceOrPath).toAbsolutePath().normalize();
        if (Files.isSymbolicLink(fsPath)) {
            throw new SecurityException("Refusing symbolic link server keystore: " + fsPath.getFileName());
        }
        if (!Files.isReadable(fsPath)) {
            throw new IOException("Server keystore not found on classpath or filesystem: " + fsPath.getFileName());
        }
        if (enforceOwnerOnlyOnFs) {
            BuildLockConfig.verifyStrictOwnerOnlyFile(fsPath);
        }
        try (InputStream fsStream = Files.newInputStream(fsPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
            ks.load(fsStream, password);
            return ks;
        }
    }

    static String normalizeWorkstationNickname(String raw) {
        if (raw == null || raw.isBlank()) {
            return "workstation";
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(32);
        boolean lastDash = false;
        for (int i = 0; i < lower.length() && sb.length() < 32; i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
                sb.append(c);
                lastDash = false;
            } else if (!lastDash && sb.length() > 0) {
                sb.append('-');
                lastDash = true;
            }
        }
        while (sb.length() > 0 && sb.charAt(sb.length() - 1) == '-') {
            sb.setLength(sb.length() - 1);
        }
        String candidate = sb.toString();
        if (candidate.length() < 2) {
            return "workstation";
        }
        try {
            return io.shafthq.chaosterm.core.FleetHostPeerContract.validateDeviceNickname(candidate);
        } catch (IllegalArgumentException ignored) {
            return "workstation";
        }
    }
}
