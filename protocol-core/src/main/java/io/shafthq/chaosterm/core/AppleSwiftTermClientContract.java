package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Contract verifier for the ChaosTerminal iOS, iPadOS, and macOS SwiftTerm 2.0 client:
 * Secure Enclave P-256 leaf-SPKI mTLS 1.3 verification, App Store 2.5.4-clean background
 * lifecycle state machine, zero-SIGWINCH >= 48pt key dock, and [Attach] @path file paste.
 *
 * <p>Android minSdk 29 zero-desugar safe.
 */
public final class AppleSwiftTermClientContract {

    public static final int MIN_KEY_DOCK_HEIGHT_PT = 48;
    public static final int IOS_BG_GRACE_BUDGET_SECONDS = 28;
    public static final int FOREGROUND_RECONNECT_SLA_MS = 200;

    public static final String LOCAL_HOST_URI = "local://host";
    public static final String LOCAL_DEEP_LINK_URI = "chaosterm://local";
    public static final String LOCAL_SESSION_BADGE = "LOCAL";
    public static final String LOCAL_IOS_OS_FAMILY = "ios";

    public static final String CALIBER_DARK_BG = "#0F172A";
    public static final String CALIBER_DARK_SURFACE = "#162033";
    public static final String CALIBER_DARK_GARNET = "#E11D48";
    public static final String CALIBER_LIGHT_CTA = "#C4162A";
    public static final String CALIBER_LIGHT_BG = "#FFFFFF";
    public static final String CALIBER_LIGHT_INK = "#0F172A";

    private static final Pattern HEX64_PATTERN = Pattern.compile("^[0-9a-f]{64}\\z");
    private static final Set<String> FORBIDDEN_BG_MODES =
            Collections.unmodifiableSet(new HashSet<>(Arrays.asList("location", "audio", "voip")));
    private static final Set<String> ALLOWED_ATTACH_DESTINATIONS =
            Collections.unmodifiableSet(new HashSet<>(Arrays.asList("STAGE", "CWD")));
    private static final Set<String> ALLOWED_ATTACH_FORMATS =
            Collections.unmodifiableSet(new HashSet<>(Arrays.asList("AGENT_AT", "SHELL", "STAGE_ONLY")));

    private AppleSwiftTermClientContract() {
    }

    public enum AppleLifecycleAction {
        KEEP_SOCKET_ALIVE_IN_GRACE_WINDOW,
        KEEP_SOCKET_ALIVE_VIA_PUBLIC_PIP_MONITOR,
        FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND
    }

    public record LocalHostTerminalDescriptor(
            String endpointUri,
            String deepLinkUri,
            String badge,
            String osFamily,
            boolean offlineCapable,
            boolean requiresRemoteAuth,
            int defaultCols,
            int defaultRows) {}

    public static LocalHostTerminalDescriptor iosLocalHostDescriptor() {
        return new LocalHostTerminalDescriptor(
                LOCAL_HOST_URI,
                LOCAL_DEEP_LINK_URI,
                LOCAL_SESSION_BADGE,
                LOCAL_IOS_OS_FAMILY,
                true,
                false,
                80,
                24);
    }

    public static boolean isLocalHostUri(String rawUri) {
        if (rawUri == null) {
            return false;
        }
        String trimmed = rawUri.trim();
        if (LOCAL_HOST_URI.equalsIgnoreCase(trimmed)) {
            return true;
        }
        return DeepLinkReviewUriValidator.isLocalUri(trimmed);
    }

    public static boolean validateLocalHostDescriptor(LocalHostTerminalDescriptor descriptor) {
        if (descriptor == null) {
            return false;
        }
        if (!LOCAL_HOST_URI.equals(descriptor.endpointUri())) {
            return false;
        }
        if (!DeepLinkReviewUriValidator.isLocalUri(descriptor.deepLinkUri())) {
            return false;
        }
        if (!LOCAL_SESSION_BADGE.equals(descriptor.badge())) {
            return false;
        }
        if (!descriptor.offlineCapable() || descriptor.requiresRemoteAuth()) {
            return false;
        }
        return descriptor.defaultCols() >= AnsiTerminalBuffer.MIN_TERMINAL_COLS
                && descriptor.defaultCols() <= AnsiTerminalBuffer.MAX_TERMINAL_COLS
                && descriptor.defaultRows() >= AnsiTerminalBuffer.MIN_TERMINAL_ROWS
                && descriptor.defaultRows() <= AnsiTerminalBuffer.MAX_TERMINAL_ROWS;
    }

    public static boolean verifyLeafSpkiPinOnly(
            String tlsProtocol,
            int certChainLength,
            boolean basicConstraintsIsCa,
            String peerSpkiSha256Hex,
            String pinnedCurrentSpkiHex,
            String pinnedNextSpkiHex) {
        if (!"TLSv1.3".equals(tlsProtocol) || certChainLength != 1 || basicConstraintsIsCa) {
            return false;
        }
        if (peerSpkiSha256Hex == null || pinnedCurrentSpkiHex == null) {
            return false;
        }
        String peer = peerSpkiSha256Hex.trim().toLowerCase(Locale.ROOT);
        String cur = pinnedCurrentSpkiHex.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_PATTERN.matcher(peer).matches() || !HEX64_PATTERN.matcher(cur).matches()) {
            return false;
        }
        byte[] peerBytes = peer.getBytes(StandardCharsets.US_ASCII);
        if (MessageDigest.isEqual(peerBytes, cur.getBytes(StandardCharsets.US_ASCII))) {
            return true;
        }
        if (pinnedNextSpkiHex != null && !pinnedNextSpkiHex.trim().isEmpty()) {
            String next = pinnedNextSpkiHex.trim().toLowerCase(Locale.ROOT);
            if (HEX64_PATTERN.matcher(next).matches()
                    && MessageDigest.isEqual(peerBytes, next.getBytes(StandardCharsets.US_ASCII))) {
                return true;
            }
        }
        return false;
    }

    public static AppleLifecycleAction resolveIosBackgroundTransition(
            Set<String> declaredUiBackgroundModes,
            int elapsedBackgroundSeconds,
            boolean pipBuildMonitorActive) {
        Objects.requireNonNull(declaredUiBackgroundModes, "declaredUiBackgroundModes");
        if (elapsedBackgroundSeconds < 0) {
            throw new IllegalArgumentException(
                    "elapsedBackgroundSeconds must be non-negative: " + elapsedBackgroundSeconds);
        }
        for (String mode : declaredUiBackgroundModes) {
            if (mode == null) {
                throw new IllegalArgumentException("declaredUiBackgroundModes must not contain null entries");
            }
            if (FORBIDDEN_BG_MODES.contains(mode.trim().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException(
                        "Forbidden App Store 2.5.4 keep-alive background mode declared: " + mode);
            }
        }
        if (pipBuildMonitorActive) {
            return AppleLifecycleAction.KEEP_SOCKET_ALIVE_VIA_PUBLIC_PIP_MONITOR;
        }
        if (elapsedBackgroundSeconds < IOS_BG_GRACE_BUDGET_SECONDS) {
            return AppleLifecycleAction.KEEP_SOCKET_ALIVE_IN_GRACE_WINDOW;
        }
        return AppleLifecycleAction.FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND;
    }

    public static String routeTouchDragInAltScreen(
            boolean altScreen1049Active,
            boolean sgrMouseCaptureActive,
            boolean selectBypassChipActive,
            int deltaLines) {
        if (selectBypassChipActive) {
            return "LOCAL_SOFT_WRAP_TEXT_SELECTION";
        }
        if (altScreen1049Active || sgrMouseCaptureActive) {
            if (deltaLines == 0) {
                return "NOOP";
            }
            return deltaLines > 0 ? "EMIT_SGR_WHEEL_UP_64" : "EMIT_SGR_WHEEL_DOWN_65";
        }
        return "SCROLL_PRIMARY_BUFFER";
    }

    public static String formatAttachInjectionPayload(
            int dockHeightPt,
            boolean triggersPtySigwinchOnRowToggle,
            String destination,
            String format,
            String stagedPosixPath) {
        if (dockHeightPt < MIN_KEY_DOCK_HEIGHT_PT) {
            throw new IllegalArgumentException("Key dock height below 48pt touch floor: " + dockHeightPt);
        }
        if (triggersPtySigwinchOnRowToggle) {
            throw new IllegalArgumentException("Dock row toggle must not emit transient SIGWINCH");
        }
        if (destination == null || format == null
                || !ALLOWED_ATTACH_DESTINATIONS.contains(destination)
                || !ALLOWED_ATTACH_FORMATS.contains(format)) {
            throw new IllegalArgumentException("Unsupported attach destination/format");
        }
        Objects.requireNonNull(stagedPosixPath, "stagedPosixPath");
        if (hasControlChars(stagedPosixPath)) {
            throw new IllegalArgumentException("Rejected unsafe attachment path");
        }
        String clean = stagedPosixPath.trim();
        if (!isSafeAbsolutePosixFilePath(clean)) {
            throw new IllegalArgumentException("Rejected unsafe attachment path");
        }
        if ("STAGE_ONLY".equals(format)) {
            return "";
        }
        if ("AGENT_AT".equals(format)) {
            return FilePasteWireProtocol.formatAgentAtPathToken(clean, false) + " ";
        }
        return "'" + clean.replace("'", "'\\''") + "' ";
    }

    public static Map<String, String> sessionDrawerTokens(boolean darkTheme) {
        Map<String, String> map = new LinkedHashMap<>();
        if (darkTheme) {
            map.put("bg", CALIBER_DARK_BG);
            map.put("activeTabSurface", CALIBER_DARK_SURFACE);
            map.put("ctaAccent", CALIBER_DARK_GARNET);
            return Collections.unmodifiableMap(map);
        }
        map.put("bg", CALIBER_LIGHT_BG);
        map.put("activeTabInk", CALIBER_LIGHT_INK);
        map.put("ctaAccent", CALIBER_DARK_GARNET);
        return Collections.unmodifiableMap(map);
    }

    private static boolean isSafeAbsolutePosixFilePath(String path) {
        if (path.length() < 2 || !path.startsWith("/") || path.endsWith("/") || path.contains("//")) {
            return false;
        }
        if (hasControlChars(path)) {
            return false;
        }
        String[] segments = path.substring(1).split("/", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasControlChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x1F || (c >= 0x7F && c <= 0x9F) || c == '\u2028' || c == '\u2029') {
                return true;
            }
        }
        return false;
    }
}
