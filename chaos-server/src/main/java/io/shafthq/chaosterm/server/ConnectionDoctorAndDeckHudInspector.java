package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Read-only Connection Doctor mesh probe, allowlisted mobile deck action-grid
 * validator, sensitive-clipboard/OTP redactor, and UTF-8-safe 48 KiB frame
 * truncator for chaos-server over mTLS 1.3.
 *
 * <p>Pure JDK 17, zero external dependencies, frozen v4.3.5 versionCode=31 contract.
 * All read-only inspection calls guarantee toolExecutionTriggered == false and emit
 * zero ANSI escape sequences and zero SIGWINCH mutations.
 */
public final class ConnectionDoctorAndDeckHudInspector {

    public static final int MAX_FRAME_BYTES = 49_152;
    public static final int MAX_RAW_TILE_ID_CHARS = 128;
    public static final int MAX_TILE_ARG_CHARS = 256;
    public static final int DISCOVERY_UDP_PORT = 7718;
    public static final int ADDR_IN_USE_WIN_CODE = 10048;

    public static final String OP_CONNECTION_DOCTOR = "mesh.connection_doctor";
    public static final String OP_CAPABILITY_SUMMARY = "mesh.capability_summary";
    public static final String OP_LIST_TILES = "deck.list_tiles";

    // Caliber Design System v2.0 Dark tokens (zero Sapphire)
    public static final String DARK_BG = "#0F172A";
    public static final String DARK_SURFACE = "#162033";
    public static final String DARK_MUTED = "#526378";
    public static final String DARK_ACCENT = "#C4162A";

    // Caliber Design System v2.0 Light tokens (zero Sapphire)
    public static final String LIGHT_BG = "#F2F7FC";
    public static final String LIGHT_SURFACE = "#FFFFFF";
    public static final String LIGHT_BORDER = "#CBD5E1";
    public static final String LIGHT_INK = "#181D27";

    private static final Pattern RAW_TILE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,48}$");
    private static final Pattern SAFE_TILE_ARG_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._:/=-]{0,255}$");
    private static final Pattern SHELL_META_PATTERN = Pattern.compile("[;&|`$<>\\\\()'\"%^!*?~#\\r\\n]");

    private static final Set<String> READ_ONLY_OPS = Set.of(
            OP_CONNECTION_DOCTOR,
            OP_CAPABILITY_SUMMARY,
            OP_LIST_TILES);

    private ConnectionDoctorAndDeckHudInspector() {
    }

    /** Caliber v2.0 theme selection. */
    public enum ThemeMode {
        DARK,
        LIGHT
    }

    /** Peer mesh path state snapshot for Connection Doctor. */
    public static final class MeshProbeSnapshot {
        private final boolean mtlsVerified;
        private final boolean tailscaleConnected;
        private final boolean usbAdbReady;
        private final boolean lanRoamHealthy;
        private final boolean udp7718Blocked;
        private final int lastBindErrorCode;
        private final boolean dozeWhitelistActive;
        private final boolean uid2000HelperLeaked;
        private final Set<String> activeCapabilities;

        public MeshProbeSnapshot(
                boolean mtlsVerified,
                boolean tailscaleConnected,
                boolean usbAdbReady,
                boolean lanRoamHealthy,
                boolean udp7718Blocked,
                int lastBindErrorCode,
                boolean dozeWhitelistActive,
                boolean uid2000HelperLeaked,
                Set<String> activeCapabilities) {
            this.mtlsVerified = mtlsVerified;
            this.tailscaleConnected = tailscaleConnected;
            this.usbAdbReady = usbAdbReady;
            this.lanRoamHealthy = lanRoamHealthy;
            this.udp7718Blocked = udp7718Blocked;
            this.lastBindErrorCode = lastBindErrorCode;
            this.dozeWhitelistActive = dozeWhitelistActive;
            this.uid2000HelperLeaked = uid2000HelperLeaked;
            this.activeCapabilities = Set.copyOf(Objects.requireNonNull(activeCapabilities, "activeCapabilities"));
        }

        public boolean mtlsVerified() {
            return mtlsVerified;
        }

        public boolean tailscaleConnected() {
            return tailscaleConnected;
        }

        public boolean usbAdbReady() {
            return usbAdbReady;
        }

        public boolean lanRoamHealthy() {
            return lanRoamHealthy;
        }

        public boolean udp7718Blocked() {
            return udp7718Blocked;
        }

        public int lastBindErrorCode() {
            return lastBindErrorCode;
        }

        public boolean dozeWhitelistActive() {
            return dozeWhitelistActive;
        }

        public boolean uid2000HelperLeaked() {
            return uid2000HelperLeaked;
        }

        public Set<String> activeCapabilities() {
            return activeCapabilities;
        }
    }

    /** Immutable Caliber v2.0 status card output for read-only inspector calls. */
    public static final class DoctorReport {
        private final String operation;
        private final boolean healthy;
        private final boolean toolExecutionTriggered;
        private final Map<String, String> themePalette;
        private final List<String> findings;
        private final List<String> remediations;
        private final Map<String, String> statusKeys;

        public DoctorReport(
                String operation,
                boolean healthy,
                boolean toolExecutionTriggered,
                Map<String, String> themePalette,
                List<String> findings,
                List<String> remediations,
                Map<String, String> statusKeys) {
            if (toolExecutionTriggered) {
                throw new IllegalStateException("Read-only doctor report must never trigger tool execution");
            }
            this.operation = Objects.requireNonNull(operation, "operation");
            this.healthy = healthy;
            this.toolExecutionTriggered = false;
            this.themePalette = Map.copyOf(Objects.requireNonNull(themePalette, "themePalette"));
            this.findings = List.copyOf(Objects.requireNonNull(findings, "findings"));
            this.remediations = List.copyOf(Objects.requireNonNull(remediations, "remediations"));
            this.statusKeys = Map.copyOf(Objects.requireNonNull(statusKeys, "statusKeys"));
        }

        public String operation() {
            return operation;
        }

        public boolean healthy() {
            return healthy;
        }

        public boolean toolExecutionTriggered() {
            return toolExecutionTriggered;
        }

        public Map<String, String> themePalette() {
            return themePalette;
        }

        public List<String> findings() {
            return findings;
        }

        public List<String> remediations() {
            return remediations;
        }

        public Map<String, String> statusKeys() {
            return statusKeys;
        }
    }

    /** Decision returned by the allowlisted mobile deck action-grid validator. */
    public static final class DeckActionDecision {
        private final boolean allowed;
        private final String tileId;
        private final String reason;

        public DeckActionDecision(boolean allowed, String tileId, String reason) {
            this.allowed = allowed;
            this.tileId = Objects.requireNonNull(tileId, "tileId");
            this.reason = Objects.requireNonNull(reason, "reason");
        }

        public boolean allowed() {
            return allowed;
        }

        public String tileId() {
            return tileId;
        }

        public String reason() {
            return reason;
        }
    }

    /**
     * Runs a read-only Connection Doctor diagnostic for one of the registered
     * inspector operations (mesh.connection_doctor, mesh.capability_summary, deck.list_tiles).
     */
    public static DoctorReport inspectMesh(String operation, MeshProbeSnapshot snapshot, ThemeMode theme) {
        Objects.requireNonNull(operation, "operation");
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(theme, "theme");
        if (!READ_ONLY_OPS.contains(operation)) {
            throw new IllegalArgumentException("Unsupported read-only inspector op: " + sanitizeLabel(operation));
        }

        List<String> findings = new ArrayList<>();
        List<String> remediations = new ArrayList<>();

        if (!snapshot.mtlsVerified()) {
            findings.add("MTLS_1_3_HANDSHAKE_UNVERIFIED");
            remediations.add("Verify hardware-bound SPKI pin and re-pair via single QR.");
        }
        if (snapshot.udp7718Blocked()) {
            findings.add("UDP_7718_DISCOVERY_BLOCKED");
            remediations.add("Allow inbound UDP port 7718 on host firewall for local LAN discovery.");
        }
        if (snapshot.lastBindErrorCode() == ADDR_IN_USE_WIN_CODE) {
            findings.add("ADDR_IN_USE_10048_ISSUE_1715");
            remediations.add("Terminate stale listener socket or rotate ephemeral control port (ref #1715).");
        } else if (snapshot.lastBindErrorCode() != 0) {
            findings.add("BIND_ERROR_" + snapshot.lastBindErrorCode());
            remediations.add("Inspect listener socket permissions or rotate ephemeral control port (code "
                    + snapshot.lastBindErrorCode() + ").");
        }
        if (!snapshot.dozeWhitelistActive()) {
            findings.add("ANDROID_DOZE_KEEPALIVE_AT_RISK_ISSUE_1729");
            remediations.add("Exempt companion app from battery optimization to sustain keep-alive (ref #1729).");
        }
        if (snapshot.uid2000HelperLeaked()) {
            findings.add("UID_2000_HELPER_LEAK_ISSUE_1675");
            remediations.add("Reap orphaned shell UID-2000 helper process before next session (ref #1675).");
        }

        boolean transportUp = snapshot.tailscaleConnected()
                || snapshot.usbAdbReady()
                || snapshot.lanRoamHealthy();
        if (!transportUp) {
            findings.add("NO_ACTIVE_MESH_TRANSPORT");
            remediations.add("Restore Tailscale mesh, USB-ADB link, or same-subnet LAN route.");
        }

        Map<String, String> keys = new LinkedHashMap<>();
        keys.put("mtls", snapshot.mtlsVerified() ? "OK" : "FAIL");
        keys.put("tailscale", snapshot.tailscaleConnected() ? "UP" : "DOWN");
        keys.put("usb_adb", snapshot.usbAdbReady() ? "UP" : "DOWN");
        keys.put("lan_roam", snapshot.lanRoamHealthy() ? "UP" : "DOWN");
        keys.put("udp_7718", snapshot.udp7718Blocked() ? "BLOCKED" : "OPEN");
        keys.put("last_bind_error", Integer.toString(snapshot.lastBindErrorCode()));
        keys.put("doze_whitelist", snapshot.dozeWhitelistActive() ? "OK" : "AT_RISK");
        keys.put("uid_2000_leak", snapshot.uid2000HelperLeaked() ? "LEAKED" : "CLEAR");
        keys.put("capability_count", Integer.toString(snapshot.activeCapabilities().size()));
        keys.put("protocol", "mTLS-1.3-no-ansi-no-sigwinch");

        return new DoctorReport(
                operation,
                findings.isEmpty(),
                false,
                caliberPalette(theme),
                findings,
                dedupePreserveOrder(remediations),
                keys);
    }

    /** Returns the immutable Caliber Design System v2.0 palette for Dark or Light mode. */
    public static Map<String, String> caliberPalette(ThemeMode theme) {
        Objects.requireNonNull(theme, "theme");
        Map<String, String> palette = new LinkedHashMap<>();
        if (theme == ThemeMode.DARK) {
            palette.put("bg", DARK_BG);
            palette.put("surface", DARK_SURFACE);
            palette.put("muted", DARK_MUTED);
            palette.put("accent", DARK_ACCENT);
        } else {
            palette.put("bg", LIGHT_BG);
            palette.put("surface", LIGHT_SURFACE);
            palette.put("border", LIGHT_BORDER);
            palette.put("ink", LIGHT_INK);
        }
        return Map.copyOf(palette);
    }

    /**
     * Fail-closed validator for mobile deck action-grid tile invocations.
     * Checks raw input before trimming so trailing NUL, ESC, BiDi, and CR/LF
     * characters cannot bypass validation.
     */
    public static DeckActionDecision validateDeckTileAction(
            String requestedTileId,
            String optionalArg,
            Set<String> allowlistedTileIds) {
        Objects.requireNonNull(allowlistedTileIds, "allowlistedTileIds");
        if (requestedTileId == null) {
            return new DeckActionDecision(false, "", "TILE_ID_EMPTY");
        }
        if (requestedTileId.length() > MAX_RAW_TILE_ID_CHARS) {
            return new DeckActionDecision(false, sanitizeTileEcho(requestedTileId), "TILE_ID_INVALID_CHARS");
        }
        if (SHELL_META_PATTERN.matcher(requestedTileId).find()) {
            return new DeckActionDecision(false, sanitizeTileEcho(requestedTileId), "SHELL_METACHAR_REJECTED");
        }
        if (requestedTileId.isBlank()) {
            return new DeckActionDecision(false, "", "TILE_ID_EMPTY");
        }
        if (containsUnsafeControlOrSurrogate(requestedTileId)) {
            return new DeckActionDecision(false, sanitizeTileEcho(requestedTileId), "TILE_ID_INVALID_CHARS");
        }
        String trimmed = stripAsciiSpaces(requestedTileId);
        // Validate strict ASCII before Locale.ROOT folding so Kelvin sign (U+212A) cannot alias 'k'.
        if (!RAW_TILE_ID_PATTERN.matcher(trimmed).matches()) {
            return new DeckActionDecision(false, sanitizeTileEcho(trimmed), "TILE_ID_INVALID_CHARS");
        }
        String normalized = trimmed.toLowerCase(Locale.ROOT);
        if (optionalArg != null && !optionalArg.isEmpty()) {
            if (optionalArg.length() > MAX_TILE_ARG_CHARS) {
                return new DeckActionDecision(false, normalized, "ARG_TOO_LONG");
            }
            if (SHELL_META_PATTERN.matcher(optionalArg).find()) {
                return new DeckActionDecision(false, normalized, "ARG_SHELL_METACHAR_REJECTED");
            }
            if (containsUnsafeControlOrSurrogate(optionalArg)
                    || optionalArg.contains("..")
                    || !SAFE_TILE_ARG_PATTERN.matcher(optionalArg).matches()) {
                return new DeckActionDecision(false, normalized, "ARG_INVALID_CHARS");
            }
        }
        if (!allowlistedTileIds.contains(normalized)) {
            return new DeckActionDecision(false, normalized, "TILE_NOT_ALLOWLISTED");
        }
        return new DeckActionDecision(true, normalized, "ALLOWED");
    }

    /**
     * Redacts sensitive clipboard text (when EXTRA_IS_SENSITIVE is set), ANSI escapes,
     * PEM/prefixed keys/Authorization headers/Bearer tokens/JWTs (reusing shared linear
     * scrubber), and standalone 4-8 Unicode decimal digit OTP codes (ignoring FORMAT invisibles).
     */
    public static String redactSensitiveText(String rawText, boolean extraIsSensitive) {
        Objects.requireNonNull(rawText, "rawText");
        if (extraIsSensitive) {
            return "[REDACTED_SENSITIVE_CLIPBOARD]";
        }
        String withFormat = TerminalHudTextSanitizer.sanitizePreservingFormat(
                rawText,
                TerminalHudTextSanitizer.FLAG_PRESERVE_LF
                        | TerminalHudTextSanitizer.FLAG_PRESERVE_CR
                        | TerminalHudTextSanitizer.FLAG_PRESERVE_TAB
                        | TerminalHudTextSanitizer.FLAG_BREAK_STRING_ON_NEWLINE);
        int rawLen = withFormat.length();
        StringBuilder cleanBuf = new StringBuilder(rawLen);
        int[] cleanToRaw = new int[rawLen + 1];
        int cleanLen = 0;
        for (int i = 0; i < rawLen; ) {
            int cp = withFormat.codePointAt(i);
            int step = Character.charCount(cp);
            if (!isFormatOrTagInvisible(cp)) {
                cleanToRaw[cleanLen] = i;
                cleanBuf.append(withFormat, i, i + step);
                if (step == 2) {
                    cleanToRaw[cleanLen + 1] = i + 1;
                }
                cleanLen += step;
            }
            i += step;
        }
        cleanToRaw[cleanLen] = rawLen;
        String noAnsi = cleanBuf.toString();
        if (cleanLen == rawLen) {
            String scrubbed = ForgeUndoDiffAndSwarmInspector.scrubSecretsWithTags(
                    noAnsi, "[REDACTED_JWT]", "[REDACTED_TOKEN]", "[REDACTED_TOKEN]");
            return redactStandaloneOtpLinear(scrubbed);
        }
        // Scrub secrets on fully Cf/Tag-stripped text (no space injection), using C0 sentinels
        // that cannot appear in sanitized text so non-secret slices preserve Cf/Tag OTP boundaries.
        String tagged = ForgeUndoDiffAndSwarmInspector.scrubSecretsWithTags(
                noAnsi, "\u0001", "\u0002", "\u0002");
        if (tagged.equals(noAnsi)) {
            return stripFormatAndTags(redactStandaloneOtpLinear(withFormat));
        }
        return reconstructWithOtpAndFormatStrip(withFormat, noAnsi, tagged, cleanToRaw);
    }

    /**
     * Truncates text to at most maxBytes raw UTF-8 bytes without splitting any multi-byte
     * sequence. Lone surrogates are replaced with U+FFFD (3 UTF-8 bytes) for consistency.
     * For JSON-escaped mTLS envelopes, use {@link #truncateJsonEscapedUtf8Safe(String, int)}.
     */
    public static String truncateUtf8Safe(String text, int maxBytes) {
        Objects.requireNonNull(text, "text");
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("maxBytes must be positive: " + maxBytes);
        }
        int n = text.length();
        StringBuilder out = new StringBuilder(Math.min(n, maxBytes));
        int usedBytes = 0;
        for (int i = 0; i < n; ) {
            char c = text.charAt(i);
            int stepChars = 1;
            int stepBytes;
            int cp = c;
            if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(text.charAt(i + 1))) {
                stepChars = 2;
                stepBytes = 4;
            } else if (Character.isSurrogate(c)) {
                stepBytes = 3;
                cp = '\uFFFD';
            } else if (c <= 0x7F) {
                stepBytes = 1;
            } else if (c <= 0x7FF) {
                stepBytes = 2;
            } else {
                stepBytes = 3;
            }
            if (stepBytes > maxBytes - usedBytes) {
                break;
            }
            if (stepChars == 2) {
                out.append(c).append(text.charAt(i + 1));
            } else {
                out.append((char) cp);
            }
            usedBytes += stepBytes;
            i += stepChars;
        }
        return out.toString();
    }

    /**
     * Truncates text so its RFC 8259 JSON-escaped UTF-8 length never exceeds maxEscapedBytes,
     * preserving codepoint boundaries and replacing lone surrogates with U+FFFD.
     */
    public static String truncateJsonEscapedUtf8Safe(String text, int maxEscapedBytes) {
        Objects.requireNonNull(text, "text");
        if (maxEscapedBytes <= 0) {
            throw new IllegalArgumentException("maxEscapedBytes must be positive: " + maxEscapedBytes);
        }
        int n = text.length();
        StringBuilder out = new StringBuilder(Math.min(n, maxEscapedBytes));
        int usedBytes = 0;
        for (int i = 0; i < n; ) {
            char c = text.charAt(i);
            int stepChars = 1;
            int stepBytes;
            int cp = c;
            if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(text.charAt(i + 1))) {
                stepChars = 2;
                stepBytes = 4;
            } else if (Character.isSurrogate(c)) {
                stepBytes = 3;
                cp = '\uFFFD';
            } else {
                stepBytes = jsonEscapedCharBytes(c);
            }
            if (stepBytes > maxEscapedBytes - usedBytes) {
                break;
            }
            if (stepChars == 2) {
                out.append(c).append(text.charAt(i + 1));
            } else {
                out.append((char) cp);
            }
            usedBytes += stepBytes;
            i += stepChars;
        }
        return out.toString();
    }

    /** Convenience wrapper enforcing the 48 KiB (49,152 B) raw UTF-8 ceiling. */
    public static String truncateToFrameLimit(String text) {
        return truncateUtf8Safe(text, MAX_FRAME_BYTES);
    }

    private static int jsonEscapedCharBytes(char c) {
        return switch (c) {
            case '"', '\\', '\b', '\f', '\n', '\r', '\t' -> 2;
            default -> c < 0x20 ? 6 : (c <= 0x7F ? 1 : (c <= 0x7FF ? 2 : 3));
        };
    }

    private static String stripAnsiLinear(String raw) {
        return TerminalHudTextSanitizer.sanitize(
                raw,
                TerminalHudTextSanitizer.FLAG_PRESERVE_LF
                        | TerminalHudTextSanitizer.FLAG_PRESERVE_CR
                        | TerminalHudTextSanitizer.FLAG_PRESERVE_TAB
                        | TerminalHudTextSanitizer.FLAG_STRIP_ZWJ
                        | TerminalHudTextSanitizer.FLAG_BREAK_STRING_ON_NEWLINE);
    }

    private static String reconstructWithOtpAndFormatStrip(
            String withFormat, String noAnsi, String tagged, int[] cleanToRaw) {
        int tLen = tagged.length();
        int nLen = noAnsi.length();
        StringBuilder out = new StringBuilder(tLen + 32);
        int searchFrom = 0;
        int i = 0;
        while (i < tLen) {
            char c = tagged.charAt(i);
            if (c == '\u0001') {
                out.append("[REDACTED_JWT]");
                i++;
                continue;
            }
            if (c == '\u0002') {
                out.append("[REDACTED_TOKEN]");
                i++;
                continue;
            }
            int chunkStart = i;
            boolean hasDigit = false;
            while (i < tLen && tagged.charAt(i) != '\u0001' && tagged.charAt(i) != '\u0002') {
                if (Character.isDigit(tagged.charAt(i))) {
                    hasDigit = true;
                }
                i++;
            }
            String chunk = tagged.substring(chunkStart, i);
            int chunkLen = chunk.length();
            if (!hasDigit) {
                out.append(chunk);
                searchFrom = Math.min(nLen, searchFrom + chunkLen);
                continue;
            }
            int matchPos;
            if (chunkStart == 0) {
                matchPos = 0;
            } else if (i == tLen) {
                matchPos = nLen - chunkLen;
            } else {
                matchPos = noAnsi.indexOf(chunk, searchFrom);
            }
            if (matchPos >= 0 && matchPos + chunkLen <= nLen) {
                int rawStart = cleanToRaw[matchPos];
                int rawEnd = cleanToRaw[matchPos + chunkLen];
                String rawSlice = withFormat.substring(rawStart, rawEnd);
                out.append(stripFormatAndTags(redactStandaloneOtpLinear(rawSlice)));
                searchFrom = matchPos + chunkLen;
            } else {
                out.append(redactStandaloneOtpLinear(chunk));
            }
        }
        return out.toString();
    }

    private static String stripFormatAndTags(String s) {
        int n = s.length();
        StringBuilder out = null;
        int copied = 0;
        for (int i = 0; i < n; ) {
            int cp = s.codePointAt(i);
            int step = Character.charCount(cp);
            if (isFormatOrTagInvisible(cp)) {
                if (out == null) {
                    out = new StringBuilder(n);
                }
                out.append(s, copied, i);
                copied = i + step;
            }
            i += step;
        }
        if (out == null) {
            return s;
        }
        out.append(s, copied, n);
        return out.toString();
    }

    private static boolean isFormatOrTagInvisible(int cp) {
        return (cp >= 0xE0000 && cp <= 0xE007F)
                || cp == 0x00AD
                || cp == 0x061C
                || cp == 0x180E
                || (cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F)
                || cp == 0xFEFF
                || Character.getType(cp) == Character.FORMAT;
    }

    private static String redactStandaloneOtpLinear(String s) {
        int n = s.length();
        StringBuilder out = null;
        int i = 0;
        int copied = 0;
        while (i < n) {
            int cp = s.codePointAt(i);
            int step = Character.charCount(cp);
            if (Character.isDigit(cp) && !isWordBoundaryChar(prevCodePoint(s, i))) {
                int digitCount = 1;
                int lastDigitEnd = i + step;
                int j = lastDigitEnd;
                while (j < n) {
                    int ncp = s.codePointAt(j);
                    int nstep = Character.charCount(ncp);
                    if (Character.isDigit(ncp)) {
                        digitCount++;
                        j += nstep;
                        lastDigitEnd = j;
                    } else if (isIgnorableOtpSeparator(ncp)) {
                        j += nstep;
                    } else {
                        break;
                    }
                }
                int afterCp = lastDigitEnd < n ? s.codePointAt(lastDigitEnd) : -1;
                if (digitCount >= 4 && digitCount <= 8 && !isWordBoundaryChar(afterCp)) {
                    if (out == null) {
                        out = new StringBuilder(n + 16);
                    }
                    out.append(s, copied, i).append("[REDACTED_OTP]");
                    copied = lastDigitEnd;
                }
                i = j;
            } else {
                i += step;
            }
        }
        if (out == null) {
            return s;
        }
        out.append(s, copied, n);
        return out.toString();
    }

    private static int prevCodePoint(String s, int index) {
        return index <= 0 ? -1 : s.codePointBefore(index);
    }

    private static boolean isWordBoundaryChar(int cp) {
        if (cp < 0) {
            return false;
        }
        return cp == '_' || Character.isLetterOrDigit(cp);
    }

    private static boolean isIgnorableOtpSeparator(int cp) {
        return isFormatOrTagInvisible(cp);
    }

    private static boolean containsUnsafeControlOrSurrogate(String raw) {
        int n = raw.length();
        for (int i = 0; i < n; ) {
            int cp = raw.codePointAt(i);
            if (cp <= 0xFFFF && Character.isSurrogate((char) cp)) {
                return true;
            }
            int type = Character.getType(cp);
            if (Character.isISOControl(cp)
                    || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR) {
                return true;
            }
            i += Character.charCount(cp);
        }
        return false;
    }

    private static String stripAsciiSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) == ' ') {
            start++;
        }
        while (end > start && s.charAt(end - 1) == ' ') {
            end--;
        }
        return s.substring(start, end);
    }

    private static String sanitizeTileEcho(String raw) {
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), 48));
        for (int i = 0; i < raw.length() && sb.length() < 48; i++) {
            char c = raw.charAt(i);
            boolean safe = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            sb.append(safe ? c : '?');
        }
        return sb.toString();
    }

    private static String sanitizeLabel(String raw) {
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), 48));
        for (int i = 0; i < raw.length() && sb.length() < 48; i++) {
            char c = raw.charAt(i);
            sb.append((c >= 0x20 && c < 0x7F) ? c : '?');
        }
        return sb.toString();
    }

    private static List<String> dedupePreserveOrder(List<String> items) {
        return new ArrayList<>(new LinkedHashSet<>(items));
    }
}
