package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * macOS daemon parity utilities (BSD default-route LAN resolver, trusted Homebrew/MacPorts tmux
 * binary discovery, launchd LaunchAgent XML builder with 0077 umask) and cross-language golden
 * wire vectors for ChaosTerminal iOS, iPadOS, and macOS clients.
 *
 * <p>Pure JDK 17, zero external dependencies, frozen v4.3.5 versionCode=31 compatibility.
 */
public final class MacOsDaemonParityAndGoldenVectors {

    public static final String LAUNCHD_LABEL = "io.shafthq.chaosterm.daemon";
    public static final int LAUNCHD_UMASK_DECIMAL = 63; // octal 0077
    public static final int PBKDF2_MIN_ROUNDS = 210_000;
    public static final int APPLE_MAX_BUNDLE_VERSION_LEN = 18;

    public static final List<String> TRUSTED_MACOS_TMUX_PATHS = List.of(
            "/opt/homebrew/bin/tmux",
            "/usr/local/bin/tmux",
            "/opt/local/bin/tmux",
            "/usr/bin/tmux");

    private static final Pattern ROUTE_IFACE_PATTERN =
            Pattern.compile("^[ \\t]*interface:[ \\t]*([a-zA-Z0-9._-]+)[ \\t]*\\r?$", Pattern.MULTILINE);
    private static final Pattern IPV4_PATTERN =
            Pattern.compile("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");
    private static final Pattern HEX64_PATTERN = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern CALVER_MARKETING_PATTERN =
            Pattern.compile("^([1-9]\\d*)\\.(20\\d{6})\\.(0|[1-9]\\d*)$");

    private static final Set<String> IGNORED_IFACE_PREFIXES = Set.of(
            "lo", "utun", "tun", "tap", "ppp", "ipsec", "awdl", "llw", "bridge", "gif", "stf", "veth", "docker", "vmnet");

    private MacOsDaemonParityAndGoldenVectors() {
    }

    /**
     * Extracts the primary outbound LAN interface from macOS {@code /sbin/route -n get default}
     * output while rejecting loopback, AWDL, tunnel, and bridge interfaces.
     */
    public static String parseBsdDefaultRouteInterface(String routeOutput) {
        Objects.requireNonNull(routeOutput, "routeOutput");
        Matcher matcher = ROUTE_IFACE_PATTERN.matcher(routeOutput);
        if (!matcher.find()) {
            throw new IllegalArgumentException("No default route interface found in BSD route output");
        }
        String iface = matcher.group(1).trim();
        String lower = iface.toLowerCase(Locale.ROOT);
        for (String prefix : IGNORED_IFACE_PREFIXES) {
            if (lower.startsWith(prefix)) {
                throw new IllegalArgumentException("Rejected virtual or tunnel interface for LAN pairing: " + iface);
            }
        }
        return iface;
    }

    /**
     * Validates a candidate LAN IPv4 address for {@code chaosterm://pair/v1}, rejecting wildcard,
     * loopback, link-local, multicast, and reserved addresses on physical iOS/Android pairing flows.
     */
    public static String validateLanIpv4ForPairUri(String ipv4, boolean allowSimulatorLoopback) {
        Objects.requireNonNull(ipv4, "ipv4");
        String trimmed = ipv4.trim();
        if (!IPV4_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid IPv4 syntax: " + trimmed);
        }
        int firstDot = trimmed.indexOf('.');
        int firstOctet = Integer.parseInt(trimmed.substring(0, firstDot));
        if (firstOctet == 0 || "255.255.255.255".equals(trimmed)) {
            throw new IllegalArgumentException("Wildcard IPv4 forbidden in pair URI: " + trimmed);
        }
        if (firstOctet == 127) {
            if (!allowSimulatorLoopback) {
                throw new IllegalArgumentException("Loopback IPv4 forbidden outside iOS Simulator loopback mode");
            }
            return trimmed;
        }
        if (trimmed.startsWith("169.254.")) {
            throw new IllegalArgumentException("APIPA link-local IPv4 forbidden in pair URI: " + trimmed);
        }
        if (firstOctet >= 224) {
            throw new IllegalArgumentException("Multicast or reserved IPv4 forbidden in pair URI: " + trimmed);
        }
        return trimmed;
    }

    /**
     * Resolves the first existing executable tmux path from trusted macOS locations so launchd
     * user agents succeed without relying on interactive shell PATH initialization.
     */
    public static String resolveMacOsTmuxPath(Set<String> availableExecutablePaths) {
        Objects.requireNonNull(availableExecutablePaths, "availableExecutablePaths");
        for (String candidate : TRUSTED_MACOS_TMUX_PATHS) {
            if (availableExecutablePaths.contains(candidate)) {
                return candidate;
            }
        }
        throw new IllegalStateException("No trusted macOS tmux binary found in " + TRUSTED_MACOS_TMUX_PATHS);
    }

    /**
     * Builds a deterministic {@code chaosterm://pair/v1} Single-QR URI compatible with both
     * Android and iOS/macOS clients, including optional dual-pin rotation.
     */
    public static String buildSingleQrPairUri(
            String currentSpkiHex,
            String nextSpkiHex,
            String hostIpv4,
            int port,
            boolean allowSimulatorLoopback) {
        String cur = requireHex64(currentSpkiHex, "currentSpkiHex");
        String validHost = validateLanIpv4ForPairUri(hostIpv4, allowSimulatorLoopback);
        if (port < 1024 || port > 65535) {
            throw new IllegalArgumentException("Port out of unprivileged range: " + port);
        }
        StringBuilder sb = new StringBuilder(192);
        sb.append("chaosterm://pair/v1?tls=TLSv1.3&serverSpki=").append(cur);
        if (nextSpkiHex != null && !nextSpkiHex.isBlank()) {
            sb.append("&nextServerSpki=").append(requireHex64(nextSpkiHex, "nextSpkiHex"));
        }
        sb.append("&host=").append(validHost).append("&port=").append(port);
        return sb.toString();
    }

    /**
     * Renders a hardened macOS LaunchAgent plist enforcing Umask 63 (octal 0077) and explicit
     * argument vector invocation without shell interpolation.
     */
    public static String renderLaunchAgentPlist(String javaBinaryPath, String daemonJarPath, String configPath) {
        String javaBin = requireAbsoluteSafePath(javaBinaryPath, "javaBinaryPath");
        String jar = requireAbsoluteSafePath(daemonJarPath, "daemonJarPath");
        String cfg = requireAbsoluteSafePath(configPath, "configPath");
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\">\n"
                + "<dict>\n"
                + "  <key>Label</key>\n"
                + "  <string>" + LAUNCHD_LABEL + "</string>\n"
                + "  <key>ProgramArguments</key>\n"
                + "  <array>\n"
                + "    <string>" + javaBin + "</string>\n"
                + "    <string>-jar</string>\n"
                + "    <string>" + jar + "</string>\n"
                + "    <string>--config</string>\n"
                + "    <string>" + cfg + "</string>\n"
                + "  </array>\n"
                + "  <key>RunAtLoad</key>\n"
                + "  <true/>\n"
                + "  <key>KeepAlive</key>\n"
                + "  <true/>\n"
                + "  <key>ProcessType</key>\n"
                + "  <string>Interactive</string>\n"
                + "  <key>Umask</key>\n"
                + "  <integer>" + LAUNCHD_UMASK_DECIMAL + "</integer>\n"
                + "</dict>\n"
                + "</plist>\n";
    }

    /**
     * Validates Apple TN2420 and ITMS-90186 version parity across a main iOS/macOS app bundle and
     * all embedded app extensions (.appex) for ChaosEngine bijective CalVer releases.
     */
    public static boolean validateAppleBundleVersionParity(
            String marketingVersion,
            long bijectiveBuildNumber,
            Map<String, String> extensionMarketingVersions,
            Map<String, Long> extensionBuildNumbers) {
        Objects.requireNonNull(marketingVersion, "marketingVersion");
        Objects.requireNonNull(extensionMarketingVersions, "extensionMarketingVersions");
        Objects.requireNonNull(extensionBuildNumbers, "extensionBuildNumbers");
        if (marketingVersion.length() > APPLE_MAX_BUNDLE_VERSION_LEN) {
            return false;
        }
        Matcher calVerMatcher = CALVER_MARKETING_PATTERN.matcher(marketingVersion);
        if (!calVerMatcher.matches() || !isValidYyyyMmDd(calVerMatcher.group(2))) {
            return false;
        }
        String buildStr = Long.toString(bijectiveBuildNumber);
        if (bijectiveBuildNumber <= 0 || buildStr.length() > APPLE_MAX_BUNDLE_VERSION_LEN) {
            return false;
        }
        for (Map.Entry<String, String> entry : extensionMarketingVersions.entrySet()) {
            if (!marketingVersion.equals(entry.getValue())) {
                return false;
            }
            Long extBuild = extensionBuildNumbers.get(entry.getKey());
            if (extBuild == null || extBuild.longValue() != bijectiveBuildNumber) {
                return false;
            }
        }
        return extensionMarketingVersions.keySet().equals(extensionBuildNumbers.keySet());
    }

    /**
     * Returns immutable cross-language golden wire vectors shared between Java protocol-core and
     * Swift ChaosWireCore on Linux and Apple platforms.
     */
    public static Map<String, String> canonicalGoldenWireVectors() {
        Map<String, String> vectors = new LinkedHashMap<>();
        byte[] sampleSpki = "chaos-apple-secp256r1-spki-golden-v1".getBytes(StandardCharsets.UTF_8);
        vectors.put("spki_input_ascii", "chaos-apple-secp256r1-spki-golden-v1");
        vectors.put("spki_sha256_hex", sha256Hex(sampleSpki));
        vectors.put("osc52_read_probe_denied", "\u001b]52;c;?\u0007");
        vectors.put("paste_traversal_input", "@/etc/passwd");
        vectors.put("paste_traversal_neutralized", "@ /etc/passwd");
        vectors.put("calver_marketing_sample", "4.20261227.0");
        vectors.put("calver_bijective_build_sample", "400360000");
        return Collections.unmodifiableMap(vectors);
    }

    private static boolean isValidYyyyMmDd(String yyyymmdd) {
        try {
            int year = Integer.parseInt(yyyymmdd.substring(0, 4));
            int month = Integer.parseInt(yyyymmdd.substring(4, 6));
            int day = Integer.parseInt(yyyymmdd.substring(6, 8));
            LocalDate.of(year, month, day);
            return true;
        } catch (DateTimeException | NumberFormatException ex) {
            return false;
        }
    }

    private static String requireHex64(String value, String name) {
        Objects.requireNonNull(value, name);
        String norm = value.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_PATTERN.matcher(norm).matches()) {
            throw new IllegalArgumentException(name + " must be 64 lowercase hex chars");
        }
        return norm;
    }

    private static String requireAbsoluteSafePath(String path, String name) {
        Objects.requireNonNull(path, name);
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= path.length() || !Character.isLowSurrogate(path.charAt(i + 1))) {
                    throw new IllegalArgumentException("Unsafe path for " + name + ": " + path);
                }
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)
                    || c < 0x20
                    || c == 0x7F
                    || (c >= 0x80 && c <= 0x9F)
                    || c == 0xFFFE
                    || c == 0xFFFF
                    || ";|&`$<>\"'".indexOf(c) >= 0) {
                throw new IllegalArgumentException("Unsafe path for " + name + ": " + path);
            }
        }
        String trimmed = path.trim();
        if (!trimmed.startsWith("/")) {
            throw new IllegalArgumentException("Unsafe path for " + name + ": " + trimmed);
        }
        for (String seg : trimmed.split("/", -1)) {
            if ("..".equals(seg)) {
                throw new IllegalArgumentException("Unsafe path for " + name + ": " + trimmed);
            }
        }
        return trimmed;
    }

    private static String sha256Hex(byte[] input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
