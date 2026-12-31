package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Clean-room pure-JDK 17 dictation frame guard for TinyASR streaming updates.
 * Enforces linear-time ANSI/control sanitization, zero-SIGWINCH preview isolation,
 * numeric legacy-blue RGB rejection, and manual-enter safety on high-impact commands.
 */
public final class TerminalTinyAsrVoiceDictationAndEouFrame {

    public static final String HUD_STATE_PREVIEW_DIMMED = "PREVIEW_DIMMED";
    public static final String HUD_STATE_COMMITTED_BRIGHT = "COMMITTED_BRIGHT";

    public static final String VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX = "FORBIDDEN_LEGACY_BLUE_HEX";
    public static final String VIOLATION_VOICE_HUD_SIGWINCH_STORM = "VOICE_HUD_SIGWINCH_STORM";

    private static final int FORBIDDEN_R = 0x00;
    private static final int FORBIDDEN_G = 0x55;
    private static final int FORBIDDEN_B = 0x96;

    private static final Pattern DESTRUCTIVE_CMD_PATTERN = Pattern.compile(
            "(?:^|[\\s;|&`(])(?:rm(?:\\s|$)|git\\s+push(?:\\s|$)|sudo(?:\\s|$)"
                    + "|dd(?:\\s|$)|mkfs(?:[.\\s]|$)|chmod(?:\\s|$)|kubectl\\s+delete(?:\\s|$))");

    public record VoiceStreamEvent(
            String eventType,
            String rawText,
            double eouProbability,
            int sigwinchCountDuringPreview
    ) {
        public VoiceStreamEvent {
            Objects.requireNonNull(eventType, "eventType must not be null");
            Objects.requireNonNull(rawText, "rawText must not be null");
        }
    }

    public record DictationDecision(
            String hudState,
            String hudPreviewText,
            String ptyCommittedBytes,
            boolean manualEnterRequired,
            boolean zeroSigwinchVerified,
            List<String> violations
    ) {
        public DictationDecision {
            Objects.requireNonNull(hudState, "hudState must not be null");
            Objects.requireNonNull(hudPreviewText, "hudPreviewText must not be null");
            Objects.requireNonNull(ptyCommittedBytes, "ptyCommittedBytes must not be null");
            violations = List.copyOf(Objects.requireNonNull(violations, "violations must not be null"));
        }
    }

    private TerminalTinyAsrVoiceDictationAndEouFrame() {
    }

    /**
     * Strips 7-bit/C1 ANSI OSC/CSI/DCS/APC/PM/SOS escape sequences, C0/C1/DEL control chars,
     * bidi override codepoints, and trailing synthetic TinyASR "..." ellipsis in O(n) time.
     */
    public static String sanitizeTranscript(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        int n = raw.length();
        int i = 0;
        while (i < n) {
            char c = raw.charAt(i);
            if (c == '\u001B') {
                i = skipEscSequence(raw, i, n);
                continue;
            }
            if (c == '\u009B') {
                i = skipCsiBody(raw, i + 1, n);
                continue;
            }
            if (c == '\u009D' || c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringSequenceBody(raw, i + 1, n, c == '\u009D');
                continue;
            }
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) || isBidiControl(c)) {
                i++;
                continue;
            }
            sb.append(c);
            i++;
        }

        String result = sb.toString().stripTrailing();
        while (result.endsWith("...")) {
            result = result.substring(0, result.length() - 3).stripTrailing();
        }
        return result.strip();
    }

    private static int skipEscSequence(String s, int escIdx, int n) {
        int next = escIdx + 1;
        if (next >= n) {
            return n;
        }
        char cmd = s.charAt(next);
        if (cmd == '[') {
            return skipCsiBody(s, next + 1, n);
        }
        if (cmd == ']') {
            return skipStringSequenceBody(s, next + 1, n, true);
        }
        if (cmd == 'P' || cmd == 'X' || cmd == '^' || cmd == '_') {
            return skipStringSequenceBody(s, next + 1, n, false);
        }
        if (cmd >= 0x20 && cmd <= 0x2F) {
            int j = next + 1;
            while (j < n && s.charAt(j) >= 0x20 && s.charAt(j) <= 0x2F) {
                j++;
            }
            return j < n ? j + 1 : n;
        }
        return next + 1;
    }

    private static int skipCsiBody(String s, int start, int n) {
        int j = start;
        while (j < n) {
            char ch = s.charAt(j);
            if (ch >= 0x40 && ch <= 0x7E) {
                return j + 1;
            }
            if (ch < 0x20 || ch == 0x7F) {
                return j;
            }
            j++;
        }
        return n;
    }

    private static int skipStringSequenceBody(String s, int start, int n, boolean allowBel) {
        int j = start;
        while (j < n) {
            char ch = s.charAt(j);
            if (allowBel && ch == '\u0007') {
                return j + 1;
            }
            if (ch == '\u009C') {
                return j + 1;
            }
            if (ch == '\u001B' && j + 1 < n && s.charAt(j + 1) == '\\') {
                return j + 2;
            }
            j++;
        }
        return n;
    }

    private static boolean isBidiControl(char c) {
        return (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C';
    }

    public static boolean requiresManualEnterGuard(String sanitizedCommand) {
        if (sanitizedCommand == null || sanitizedCommand.isBlank()) {
            return false;
        }
        String normalized = sanitizedCommand.strip().toLowerCase(Locale.ROOT);
        return DESTRUCTIVE_CMD_PATTERN.matcher(normalized).find();
    }

    public static DictationDecision evaluateEvent(VoiceStreamEvent ev, String statusHexColor) {
        Objects.requireNonNull(ev, "ev must not be null");
        List<String> violations = new ArrayList<>();

        if (isForbiddenLegacyBlue(statusHexColor)) {
            violations.add(VIOLATION_FORBIDDEN_LEGACY_BLUE_HEX);
        }

        boolean zeroSigwinchVerified = ev.sigwinchCountDuringPreview() == 0;
        if (!zeroSigwinchVerified) {
            violations.add(VIOLATION_VOICE_HUD_SIGWINCH_STORM + ":count=" + ev.sigwinchCountDuringPreview());
        }

        String sanitized = sanitizeTranscript(ev.rawText());
        boolean manualEnterRequired = requiresManualEnterGuard(sanitized);

        String type = ev.eventType().strip().toLowerCase(Locale.ROOT);
        boolean isCommitType = "commit".equals(type) || "replace".equals(type);
        boolean eouReady = Double.isFinite(ev.eouProbability()) && ev.eouProbability() > 0.5;
        boolean isPartialOrLowEou = "partial".equals(type) || !eouReady || !isCommitType;

        String hudState;
        String ptyCommittedBytes;
        if (isPartialOrLowEou) {
            hudState = HUD_STATE_PREVIEW_DIMMED;
            ptyCommittedBytes = "";
        } else {
            hudState = HUD_STATE_COMMITTED_BRIGHT;
            // Safe-by-default: never inject trailing newline automatically on voice commit.
            ptyCommittedBytes = sanitized;
        }

        return new DictationDecision(
                hudState,
                sanitized,
                ptyCommittedBytes,
                manualEnterRequired,
                zeroSigwinchVerified,
                violations
        );
    }

    private static boolean isForbiddenLegacyBlue(String color) {
        if (color == null || color.isBlank()) {
            return false;
        }
        String trimmed = color.strip();
        if (trimmed.startsWith("#")) {
            trimmed = trimmed.substring(1);
        } else if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
            trimmed = trimmed.substring(2);
        }
        if (trimmed.length() != 6) {
            return false;
        }
        try {
            int rgb = Integer.parseInt(trimmed, 16);
            int r = (rgb >> 16) & 0xFF;
            int g = (rgb >> 8) & 0xFF;
            int b = rgb & 0xFF;
            return r == FORBIDDEN_R && g == FORBIDDEN_G && b == FORBIDDEN_B;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }
}
