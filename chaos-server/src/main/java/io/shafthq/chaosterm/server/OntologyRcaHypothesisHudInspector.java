package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.LinearSecretScrubber;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Formats as-of-T0 Ontology RCA hypothesis HUD cards, verified Evidence-ID pills,
 * 4-color session-drawer badges, and one-tap flywheel feedback frames strictly within <= 48 KiB UTF-8
 * for mTLS 1.3 ChaosTerminal transport with zero SIGWINCH sequences.
 */
public final class OntologyRcaHypothesisHudInspector {

    public static final int MAX_FRAME_UTF8_BYTES = 49152;
    public static final int FROZEN_VERSION_CODE = 31;
    public static final String FROZEN_APP_VERSION = "4.3.5";

    public static final String DARK_BG = "#0F172A";
    public static final String DARK_CARD = "#162033";
    public static final String ACCENT_GARNET = "#C4162A";
    public static final String LIGHT_BG = "#F2F7FC";
    public static final String LIGHT_CARD = "#FFFFFF";
    public static final String LIGHT_INK = "#181D27";

    public enum DrawerStatusBadge {
        ACTIVE_BRIGHT_GREEN,
        ATTENTION_AMBER,
        INACTIVE_DIM_PARKED,
        ALERT_RED
    }

    public enum FlywheelAction {
        APPROVE_HYPOTHESIS,
        REJECT_HYPOTHESIS
    }

    public record EvidencePill(String evidenceId, String namespace, boolean verified) {
        public EvidencePill {
            Objects.requireNonNull(evidenceId, "evidenceId");
            Objects.requireNonNull(namespace, "namespace");
        }
    }

    public record HudHypothesisCard(
            String hypothesisId,
            String targetId,
            String horizon,
            double laplaceLift,
            String oneHourDeltaBadge,
            DrawerStatusBadge statusBadge,
            List<EvidencePill> evidencePills
    ) {
        public HudHypothesisCard {
            Objects.requireNonNull(hypothesisId, "hypothesisId");
            Objects.requireNonNull(targetId, "targetId");
            Objects.requireNonNull(horizon, "horizon");
            Objects.requireNonNull(statusBadge, "statusBadge");
            oneHourDeltaBadge = oneHourDeltaBadge == null ? "" : oneHourDeltaBadge;
            evidencePills = evidencePills == null ? List.of() : List.copyOf(evidencePills);
        }
    }

    public record FlywheelFeedbackPayload(
            FlywheelAction action,
            String hypothesisId,
            String targetId,
            long decidedEpochMs,
            String operatorNote
    ) {
        public FlywheelFeedbackPayload {
            Objects.requireNonNull(action, "action");
            Objects.requireNonNull(hypothesisId, "hypothesisId");
            Objects.requireNonNull(targetId, "targetId");
            if (decidedEpochMs < 0L) {
                throw new IllegalArgumentException("decidedEpochMs must be >= 0");
            }
            operatorNote = operatorNote == null ? "" : operatorNote;
        }
    }

    public record EncodedHudFrame(String jsonPayload, int utf8Bytes, boolean truncated) {
        public EncodedHudFrame {
            Objects.requireNonNull(jsonPayload, "jsonPayload");
            int actualBytes = jsonPayload.getBytes(StandardCharsets.UTF_8).length;
            if (utf8Bytes != actualBytes) {
                throw new IllegalArgumentException("utf8Bytes mismatch: " + utf8Bytes + " != " + actualBytes);
            }
            if (utf8Bytes > MAX_FRAME_UTF8_BYTES) {
                throw new IllegalArgumentException("Frame exceeds 48 KiB mTLS budget: " + utf8Bytes);
            }
        }
    }

    private OntologyRcaHypothesisHudInspector() {}

    public static EncodedHudFrame encodeHudFrame(
            long t0EpochMs,
            String ontologySemVer,
            List<HudHypothesisCard> cards
    ) {
        if (t0EpochMs < 0L) {
            throw new IllegalArgumentException("t0EpochMs must be >= 0");
        }
        Objects.requireNonNull(ontologySemVer, "ontologySemVer");
        List<HudHypothesisCard> safeCards = List.copyOf(Objects.requireNonNull(cards, "cards"));

        String escapedSemVer = escapeJson(scrubSecrets(ontologySemVer));
        String prefixFalse = buildEnvelopePrefix(t0EpochMs, escapedSemVer, false);
        String prefixTrue = buildEnvelopePrefix(t0EpochMs, escapedSemVer, true);
        String suffix = "]}";

        int prefixFalseBytes = prefixFalse.getBytes(StandardCharsets.UTF_8).length;
        int prefixTrueBytes = prefixTrue.getBytes(StandardCharsets.UTF_8).length;
        int suffixBytes = suffix.getBytes(StandardCharsets.UTF_8).length;

        if (prefixFalseBytes + suffixBytes > MAX_FRAME_UTF8_BYTES) {
            String minimal = "{\"schema\":\"odo-hud-v1\",\"t0\":" + t0EpochMs
                    + ",\"sigwinch\":false,\"truncated\":true,\"cards\":[]}";
            return new EncodedHudFrame(minimal, minimal.getBytes(StandardCharsets.UTF_8).length, true);
        }

        // Reserve space for the longer "truncated":false prefix; true is strictly 1 byte smaller.
        int maxCardsBytes = MAX_FRAME_UTF8_BYTES - Math.max(prefixFalseBytes, prefixTrueBytes) - suffixBytes;
        StringBuilder cardsJson = new StringBuilder(Math.min(4096, Math.max(64, maxCardsBytes)));
        int usedBytes = 0;
        boolean truncated = false;
        for (int i = 0; i < safeCards.size(); i++) {
            String cardJson = buildCardJson(safeCards.get(i));
            int comma = i > 0 ? 1 : 0;
            int cardBytes = cardJson.getBytes(StandardCharsets.UTF_8).length;
            if (usedBytes + comma + cardBytes > maxCardsBytes) {
                truncated = true;
                break;
            }
            if (comma > 0) {
                cardsJson.append(',');
            }
            cardsJson.append(cardJson);
            usedBytes += comma + cardBytes;
        }
        String finalJson = (truncated ? prefixTrue : prefixFalse) + cardsJson + suffix;
        return new EncodedHudFrame(finalJson, finalJson.getBytes(StandardCharsets.UTF_8).length, truncated);
    }

    private static String buildEnvelopePrefix(long t0EpochMs, String escapedSemVer, boolean truncated) {
        return "{\"schema\":\"odo-hud-v1\",\"t0\":" + t0EpochMs
                + ",\"ontologySemVer\":\"" + escapedSemVer + '"'
                + ",\"sigwinch\":false"
                + ",\"truncated\":" + truncated
                + ",\"theme\":{\"darkBg\":\"" + DARK_BG
                + "\",\"darkCard\":\"" + DARK_CARD
                + "\",\"accent\":\"" + ACCENT_GARNET
                + "\",\"lightBg\":\"" + LIGHT_BG
                + "\",\"lightCard\":\"" + LIGHT_CARD
                + "\",\"lightInk\":\"" + LIGHT_INK + "\"}"
                + ",\"cards\":[";
    }

    private static String buildCardJson(HudHypothesisCard c) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"hypothesisId\":\"").append(escapeJson(scrubSecrets(c.hypothesisId()))).append('"')
                .append(",\"targetId\":\"").append(escapeJson(scrubSecrets(c.targetId()))).append('"')
                .append(",\"horizon\":\"").append(escapeJson(scrubSecrets(c.horizon()))).append('"')
                .append(",\"laplaceLift\":").append(formatLift(c.laplaceLift()))
                .append(",\"deltaBadge\":\"").append(escapeJson(scrubSecrets(c.oneHourDeltaBadge()))).append('"')
                .append(",\"status\":\"").append(c.statusBadge().name()).append('"')
                .append(",\"evidencePills\":[");
        boolean firstPill = true;
        for (EvidencePill p : c.evidencePills()) {
            if (!p.verified()) {
                continue;
            }
            if (!firstPill) {
                sb.append(',');
            }
            firstPill = false;
            sb.append("{\"id\":\"").append(escapeJson(scrubSecrets(p.evidenceId()))).append('"')
                    .append(",\"ns\":\"").append(escapeJson(scrubSecrets(p.namespace()))).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }

    public static String encodeFlywheelFeedback(FlywheelFeedbackPayload payload) {
        Objects.requireNonNull(payload, "payload");
        String json = "{\"type\":\"ODO_FLYWHEEL_FEEDBACK\",\"action\":\"" + payload.action().name()
                + "\",\"hypothesisId\":\"" + escapeJson(scrubSecrets(payload.hypothesisId()))
                + "\",\"targetId\":\"" + escapeJson(scrubSecrets(payload.targetId()))
                + "\",\"decidedEpochMs\":" + payload.decidedEpochMs()
                + ",\"note\":\"" + escapeJson(scrubSecrets(payload.operatorNote())) + "\"}";
        if (json.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalArgumentException("Flywheel feedback payload exceeds 48 KiB");
        }
        return json;
    }

    public static FlywheelFeedbackPayload decodeFlywheelFeedback(String json) {
        Objects.requireNonNull(json, "json");
        if (json.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalArgumentException("Flywheel feedback payload exceeds 48 KiB");
        }
        String type = null;
        String actionStr = null;
        String hypId = null;
        String targetId = null;
        String note = null;
        Long epoch = null;

        int[] pos = {0};
        skipWs(json, pos);
        expectChar(json, pos, '{');
        skipWs(json, pos);
        if (pos[0] >= json.length() || json.charAt(pos[0]) == '}') {
            throw new IllegalArgumentException("Empty flywheel feedback object");
        }
        while (true) {
            skipWs(json, pos);
            String key = parseJsonString(json, pos);
            skipWs(json, pos);
            expectChar(json, pos, ':');
            skipWs(json, pos);
            switch (key) {
                case "type" -> {
                    if (type != null) {
                        throw new IllegalArgumentException("Duplicate key: type");
                    }
                    type = parseJsonString(json, pos);
                }
                case "action" -> {
                    if (actionStr != null) {
                        throw new IllegalArgumentException("Duplicate key: action");
                    }
                    actionStr = parseJsonString(json, pos);
                }
                case "hypothesisId" -> {
                    if (hypId != null) {
                        throw new IllegalArgumentException("Duplicate key: hypothesisId");
                    }
                    hypId = parseJsonString(json, pos);
                }
                case "targetId" -> {
                    if (targetId != null) {
                        throw new IllegalArgumentException("Duplicate key: targetId");
                    }
                    targetId = parseJsonString(json, pos);
                }
                case "note" -> {
                    if (note != null) {
                        throw new IllegalArgumentException("Duplicate key: note");
                    }
                    note = parseJsonString(json, pos);
                }
                case "decidedEpochMs" -> {
                    if (epoch != null) {
                        throw new IllegalArgumentException("Duplicate key: decidedEpochMs");
                    }
                    epoch = parseJsonLong(json, pos);
                }
                default -> throw new IllegalArgumentException("Unexpected key: " + key);
            }
            skipWs(json, pos);
            if (pos[0] >= json.length()) {
                throw new IllegalArgumentException("Unterminated JSON object");
            }
            char sep = json.charAt(pos[0]++);
            if (sep == '}') {
                break;
            }
            if (sep != ',') {
                throw new IllegalArgumentException("Expected ',' or '}' at index " + (pos[0] - 1));
            }
        }
        skipWs(json, pos);
        if (pos[0] != json.length()) {
            throw new IllegalArgumentException("Trailing content after JSON object");
        }
        if (type != null && !"ODO_FLYWHEEL_FEEDBACK".equals(type)) {
            throw new IllegalArgumentException("Unsupported feedback type: " + type);
        }
        if (actionStr == null || hypId == null || targetId == null || epoch == null || note == null) {
            throw new IllegalArgumentException("Missing required flywheel feedback field");
        }
        return new FlywheelFeedbackPayload(
                FlywheelAction.valueOf(actionStr),
                scrubSecrets(hypId),
                scrubSecrets(targetId),
                epoch,
                scrubSecrets(note)
        );
    }

    /** Linear O(n) idempotent scrubber: strips ANSI/C1/controls, delegates to {@link LinearSecretScrubber}, redacts emails. */
    public static String scrubSecrets(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String s = stripAnsiAndControls(input);
        s = LinearSecretScrubber.scrubSecretsWithTags(s, "[REDACTED]", "[REDACTED]", "[REDACTED]", 4, true);
        return scrubEmailsLinear(s);
    }

    static String stripAnsiAndControls(String s) {
        return TerminalHudTextSanitizer.sanitizeSecurityText(s);
    }

    private static String scrubEmailsLinear(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < n) {
                char next = s.charAt(i + 1);
                if ((next == 'n' || next == 'r' || next == 't')
                        && hasOddPrecedingBackslashes(s, i + 1)) {
                    out.append(c).append(next);
                    i += 2;
                    continue;
                }
            }
            if (isEmailDelimiter(c)) {
                out.append(c);
                i++;
                continue;
            }
            int end = i;
            while (end < n && !isEmailDelimiter(s.charAt(end))) {
                end++;
            }
            int trimmedEnd = end;
            while (trimmedEnd > i && isTrailingPunct(s.charAt(trimmedEnd - 1))) {
                trimmedEnd--;
            }
            String token = s.substring(i, trimmedEnd);
            if (looksLikeEmail(token)) {
                out.append("[EMAIL_REDACTED]").append(s, trimmedEnd, end);
            } else {
                out.append(s, i, end);
            }
            i = end;
        }
        return out.toString();
    }

    private static boolean hasOddPrecedingBackslashes(String s, int idx) {
        int bs = 0;
        int k = idx - 1;
        while (k >= 0 && s.charAt(k) == '\\') {
            bs++;
            k--;
        }
        return (bs & 1) == 1;
    }

    private static boolean isEmailDelimiter(char c) {
        return c <= ' ' || c == '\u007F'
                || c == ',' || c == ';' || c == ':' || c == '='
                || c == '(' || c == ')' || c == '[' || c == ']'
                || c == '{' || c == '}' || c == '"' || c == '\''
                || c == '<' || c == '>' || c == '\\'
                || c == '&' || c == '|';
    }

    private static boolean isTrailingPunct(char c) {
        return c == '.' || c == '!' || c == '?';
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    private static boolean isAsciiHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
    }

    private static boolean looksLikeEmail(String token) {
        int at = token.indexOf('@');
        if (at <= 0 || at >= token.length() - 4 || token.indexOf('@', at + 1) >= 0) {
            return false;
        }
        String domain = token.substring(at + 1);
        int lastDot = domain.lastIndexOf('.');
        if (lastDot <= 0 || lastDot >= domain.length() - 2 || domain.contains("..")) {
            return false;
        }
        for (int i = lastDot + 1; i < domain.length(); i++) {
            if (!isAsciiLetter(domain.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static String formatLift(double v) {
        if (!Double.isFinite(v) || v == 0.0d) {
            return "0.0000";
        }
        return String.format(Locale.ROOT, "%.4f", v);
    }

    private static String escapeJson(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    sb.append(c).append(s.charAt(++i));
                } else {
                    sb.append('\uFFFD');
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                sb.append('\uFFFD');
                continue;
            }
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) {
                        sb.append(' ');
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static void skipWs(String s, int[] pos) {
        while (pos[0] < s.length()) {
            char c = s.charAt(pos[0]);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos[0]++;
            } else {
                break;
            }
        }
    }

    private static void expectChar(String s, int[] pos, char expected) {
        if (pos[0] >= s.length() || s.charAt(pos[0]) != expected) {
            throw new IllegalArgumentException("Expected '" + expected + "' at index " + pos[0]);
        }
        pos[0]++;
    }

    private static String parseJsonString(String s, int[] pos) {
        expectChar(s, pos, '"');
        StringBuilder sb = new StringBuilder();
        while (pos[0] < s.length()) {
            char c = s.charAt(pos[0]++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new IllegalArgumentException("Unescaped control character in JSON string");
            }
            if (c == '\\') {
                if (pos[0] >= s.length()) {
                    throw new IllegalArgumentException("Unterminated escape sequence");
                }
                char esc = s.charAt(pos[0]++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (pos[0] + 4 > s.length()) {
                            throw new IllegalArgumentException("Truncated unicode escape");
                        }
                        for (int k = 0; k < 4; k++) {
                            if (!isAsciiHex(s.charAt(pos[0] + k))) {
                                throw new IllegalArgumentException("Invalid hex digit in unicode escape");
                            }
                        }
                        String hex = s.substring(pos[0], pos[0] + 4);
                        pos[0] += 4;
                        sb.append((char) Integer.parseInt(hex, 16));
                    }
                    default -> throw new IllegalArgumentException("Invalid escape sequence: \\" + esc);
                }
            } else {
                sb.append(c);
            }
        }
        throw new IllegalArgumentException("Unterminated JSON string");
    }

    private static long parseJsonLong(String s, int[] pos) {
        int start = pos[0];
        boolean negative = false;
        if (pos[0] < s.length() && s.charAt(pos[0]) == '-') {
            negative = true;
            pos[0]++;
        }
        int digitsStart = pos[0];
        while (pos[0] < s.length()) {
            char c = s.charAt(pos[0]);
            if (c >= '0' && c <= '9') {
                pos[0]++;
            } else {
                break;
            }
        }
        int digitCount = pos[0] - digitsStart;
        if (digitCount == 0) {
            throw new IllegalArgumentException("Invalid numeric value at index " + start);
        }
        if (digitCount > 1 && s.charAt(digitsStart) == '0') {
            throw new IllegalArgumentException("Leading zero not allowed in JSON number");
        }
        if (negative && digitCount == 1 && s.charAt(digitsStart) == '0') {
            throw new IllegalArgumentException("Negative zero not allowed in JSON number");
        }
        return Long.parseLong(s.substring(start, pos[0]));
    }
}
