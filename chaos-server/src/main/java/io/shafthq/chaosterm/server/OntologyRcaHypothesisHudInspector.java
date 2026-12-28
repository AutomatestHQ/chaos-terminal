package io.shafthq.chaosterm.server;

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

    private static final String[] KEY_PREFIXES = {
        "sk-ant-", "sk-or-", "sk-proj-", "sk-",
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "AKIA", "ASIA", "AIza"
    };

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

    /** Linear O(n) idempotent scrubber: strips ANSI/C1/controls, PEM, JWT, keys, headers, Bearer, emails. */
    public static String scrubSecrets(String input) {
        return scrubSecretsShared(input, "[REDACTED]", true);
    }

    /** Shared package-private zero-regex O(n) scrubber for Wave B server exporters. */
    static String scrubSecretsShared(String input, String tag, boolean redactEmails) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String s = stripAnsiAndControls(input);
        s = scrubPemBlocksLinear(s, tag);
        s = scrubJwtsLinear(s, tag);
        s = scrubPrefixedKeysLinear(s, tag);
        s = scrubHeadersAndBearerLinear(s, tag);
        if (redactEmails) {
            s = scrubEmailsLinear(s);
        }
        return s;
    }

    static String stripAnsiAndControls(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= n) {
                    break;
                }
                char next = s.charAt(i + 1);
                if (next == '[') {
                    i = skipCsi(s, i + 2, n);
                } else if (next == ']') {
                    i = skipOsc(s, i + 2, n);
                } else if (next == 'P' || next == 'X' || next == '^' || next == '_') {
                    i = skipStringTerminated(s, i + 2, n);
                } else if (next >= 0x20 && next <= 0x2F) {
                    i += 2;
                    while (i < n && s.charAt(i) >= 0x20 && s.charAt(i) <= 0x2F) {
                        i++;
                    }
                    if (i < n && s.charAt(i) >= 0x30 && s.charAt(i) <= 0x7E) {
                        i++;
                    }
                } else if (next >= 0x30 && next <= 0x7E) {
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            if (c == '\u009B') {
                i = skipCsi(s, i + 1, n);
                continue;
            }
            if (c == '\u009D') {
                i = skipOsc(s, i + 1, n);
                continue;
            }
            if (c == '\u0090' || c == '\u0098' || c == '\u009E' || c == '\u009F') {
                i = skipStringTerminated(s, i + 1, n);
                continue;
            }
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || (c >= 0x7F && c <= 0x9F)) {
                out.append(' ');
            } else {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    private static int skipCsi(String s, int i, int n) {
        while (i < n) {
            char cc = s.charAt(i);
            if (cc == '\u001B' || cc == '\u0090' || cc == '\u0098'
                    || cc == '\u009B' || cc == '\u009D' || cc == '\u009E' || cc == '\u009F') {
                return i;
            }
            i++;
            if (cc >= 0x40 && cc <= 0x7E) {
                break;
            }
        }
        return i;
    }

    private static int skipOsc(String s, int i, int n) {
        while (i < n) {
            char cc = s.charAt(i++);
            if (cc == '\u0007' || cc == '\u009C') {
                break;
            }
            if (cc == '\u001B' && i < n && s.charAt(i) == '\\') {
                i++;
                break;
            }
        }
        return i;
    }

    private static int skipStringTerminated(String s, int i, int n) {
        while (i < n) {
            char cc = s.charAt(i++);
            if (cc == '\u009C') {
                break;
            }
            if (cc == '\u001B' && i < n && s.charAt(i) == '\\') {
                i++;
                break;
            }
        }
        return i;
    }

    private static String scrubPemBlocksLinear(String s, String tag) {
        int idx = s.indexOf("-----BEGIN ");
        if (idx < 0) {
            return s;
        }
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int pos = 0;
        while (idx >= 0) {
            int headerEnd = -1;
            int limit = Math.min(n, idx + 81);
            for (int k = idx + 11; k < limit; k++) {
                char c = s.charAt(k);
                if (c == '\n' || c == '\r') {
                    break;
                }
                if (c == '-' && s.startsWith("-----", k)) {
                    headerEnd = k;
                    break;
                }
            }
            if (headerEnd >= 0) {
                String label = s.substring(idx + 11, headerEnd);
                if (label.contains("PRIVATE KEY")) {
                    out.append(s, pos, idx).append(tag);
                    String endMarker = "-----END " + label + "-----";
                    int endIdx = s.indexOf(endMarker, headerEnd + 5);
                    pos = endIdx >= 0 ? endIdx + endMarker.length() : n;
                    idx = s.indexOf("-----BEGIN ", pos);
                    continue;
                }
            }
            out.append(s, pos, idx + 11);
            pos = idx + 11;
            idx = s.indexOf("-----BEGIN ", pos);
        }
        out.append(s, pos, n);
        return out.toString();
    }

    private static String scrubJwtsLinear(String s, String tag) {
        if (!s.contains("eyJ")) {
            return s;
        }
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            if (isJwtRunChar(s.charAt(i))) {
                int j = i;
                while (j < n && isJwtRunChar(s.charAt(j))) {
                    j++;
                }
                out.append(redactJwtRun(s.substring(i, j), tag));
                i = j;
            } else {
                out.append(s.charAt(i++));
            }
        }
        return out.toString();
    }

    private static String redactJwtRun(String run, String tag) {
        if (!run.contains("eyJ")) {
            return run;
        }
        String[] segs = run.split("\\.", -1);
        StringBuilder out = new StringBuilder(run.length());
        int i = 0;
        while (i < segs.length) {
            String seg = segs[i];
            int pos = seg.indexOf("eyJ");
            boolean matched = false;
            while (pos != -1) {
                boolean leftOk = pos == 0 || !isAsciiAlphaNum(seg.charAt(pos - 1));
                if (leftOk && seg.length() - pos - 3 >= 8) {
                    boolean isJwe5 = i + 4 < segs.length
                            && (segs[i + 1].isEmpty() || segs[i + 1].length() >= 8)
                            && segs[i + 2].length() >= 8
                            && segs[i + 3].length() >= 8
                            && segs[i + 4].length() >= 8;
                    boolean isJws3 = i + 2 < segs.length
                            && segs[i + 1].length() >= 8
                            && segs[i + 2].length() >= 8;
                    if (isJwe5 || isJws3) {
                        if (out.length() > 0) {
                            out.append('.');
                        }
                        out.append(seg, 0, pos).append(tag);
                        int consume = isJwe5 ? 5 : 3;
                        while (!isJwe5 && consume < 5 && i + consume < segs.length && segs[i + consume].length() >= 8) {
                            consume++;
                        }
                        i += consume;
                        matched = true;
                        break;
                    }
                }
                pos = seg.indexOf("eyJ", pos + 1);
            }
            if (!matched) {
                if (out.length() > 0) {
                    out.append('.');
                }
                out.append(seg);
                i++;
            }
        }
        return out.toString();
    }

    private static String scrubPrefixedKeysLinear(String s, String tag) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            int matchedEnd = -1;
            if (i == 0 || !isAsciiAlphaNum(s.charAt(i - 1))) {
                for (String prefix : KEY_PREFIXES) {
                    if (s.startsWith(prefix, i)) {
                        int j = i + prefix.length();
                        while (j < n && isKeyChar(s.charAt(j))) {
                            j++;
                        }
                        if (j - (i + prefix.length()) >= 4) {
                            matchedEnd = j;
                            break;
                        }
                    }
                }
            }
            if (matchedEnd >= 0) {
                out.append(tag);
                i = matchedEnd;
            } else {
                out.append(s.charAt(i++));
            }
        }
        return out.toString();
    }

    private static String scrubHeadersAndBearerLinear(String s, String tag) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            boolean leftOk = i == 0 || !isAsciiAlphaNum(s.charAt(i - 1));
            if (leftOk) {
                int next = tryMatchHeaderOrBearer(s, i, n, out, tag);
                if (next > i) {
                    i = next;
                    continue;
                }
            }
            out.append(s.charAt(i++));
        }
        return out.toString();
    }

    private static int tryMatchHeaderOrBearer(String s, int start, int n, StringBuilder out, String tag) {
        if (s.regionMatches(true, start, "set-cookie", 0, 10)) {
            int next = tryRedactColonHeader(s, start, 10, n, out, tag, true);
            if (next > start) {
                return next;
            }
        }
        if (s.regionMatches(true, start, "cookie", 0, 6)) {
            int next = tryRedactColonHeader(s, start, 6, n, out, tag, true);
            if (next > start) {
                return next;
            }
        }
        if (s.regionMatches(true, start, "x-api-key", 0, 9)) {
            int next = tryRedactColonHeader(s, start, 9, n, out, tag, false);
            if (next > start) {
                return next;
            }
        }
        if (s.regionMatches(true, start, "authorization", 0, 13)) {
            int p = skipOptionalQuote(s, start + 13, n);
            p = skipHorizontalWs(s, p, n);
            if (p < n && s.charAt(p) == ':') {
                p = skipHorizontalWs(s, p + 1, n);
                p = skipOptionalQuote(s, p, n);
                int schemeLen = matchAuthScheme(s, p);
                if (schemeLen > 0) {
                    int afterWs = skipHorizontalWs(s, p + schemeLen, n);
                    if (afterWs > p + schemeLen) {
                        return redactValueAt(s, start, afterWs, n, out, tag, false);
                    }
                }
            }
        }
        int bearerLen = s.regionMatches(true, start, "bearer", 0, 6) ? 6 : 0;
        if (bearerLen > 0 && (start + 6 == n || !isAsciiAlphaNum(s.charAt(start + 6)))) {
            int afterWs = skipHorizontalWs(s, start + 6, n);
            if (afterWs > start + 6) {
                int qMode = detectQuoteMode(s, afterWs, n);
                int valStart = afterWs + quoteAdvance(qMode);
                if (valStart < n && isBearerTokenStart(s.charAt(valStart))) {
                    int valEnd = scanHeaderValue(s, valStart, n, qMode, false);
                    if (valEnd > valStart && !alreadyRedacted(s, valStart, valEnd, tag)) {
                        out.append(s, start, valStart).append(tag);
                        return valEnd;
                    }
                }
            }
        }
        return start;
    }

    private static int tryRedactColonHeader(
            String s, int start, int nameLen, int n, StringBuilder out, String tag, boolean allowSpaces) {
        int p = skipOptionalQuote(s, start + nameLen, n);
        p = skipHorizontalWs(s, p, n);
        if (p >= n || s.charAt(p) != ':') {
            return start;
        }
        int afterWs = skipHorizontalWs(s, p + 1, n);
        return redactValueAt(s, start, afterWs, n, out, tag, allowSpaces);
    }

    private static int redactValueAt(
            String s, int start, int pos, int n, StringBuilder out, String tag, boolean allowSpaces) {
        int qMode = detectQuoteMode(s, pos, n);
        int valStart = pos + quoteAdvance(qMode);
        int valEnd = scanHeaderValue(s, valStart, n, qMode, allowSpaces);
        if (valEnd <= valStart || alreadyRedacted(s, valStart, valEnd, tag)) {
            return start;
        }
        out.append(s, start, valStart).append(tag);
        return valEnd;
    }

    private static boolean alreadyRedacted(String s, int valStart, int valEnd, String tag) {
        return valEnd - valStart == tag.length() && s.regionMatches(valStart, tag, 0, tag.length());
    }

    private static int matchAuthScheme(String s, int p) {
        if (s.regionMatches(true, p, "bearer", 0, 6)) {
            return 6;
        }
        if (s.regionMatches(true, p, "basic", 0, 5)) {
            return 5;
        }
        return 0;
    }

    private static int detectQuoteMode(String s, int p, int n) {
        if (p >= n) {
            return 0;
        }
        char c = s.charAt(p);
        if (c == '"') {
            return 1;
        }
        if (c == '\'') {
            return 2;
        }
        if (c == '\\' && p + 1 < n) {
            char next = s.charAt(p + 1);
            if (next == '"') {
                return 3;
            }
            if (next == '\'') {
                return 4;
            }
        }
        return 0;
    }

    private static int quoteAdvance(int quoteMode) {
        return quoteMode == 0 ? 0 : (quoteMode <= 2 ? 1 : 2);
    }

    private static int skipOptionalQuote(String s, int p, int n) {
        return p + quoteAdvance(detectQuoteMode(s, p, n));
    }

    private static int skipHorizontalWs(String s, int p, int n) {
        while (p < n && (s.charAt(p) == ' ' || s.charAt(p) == '\t')) {
            p++;
        }
        return p;
    }

    private static int scanHeaderValue(String s, int p, int n, int quoteMode, boolean allowSpaces) {
        while (p < n) {
            char c = s.charAt(p);
            if (c == '\n' || c == '\r' || c == '\u007F' || (c < ' ' && !(allowSpaces && c == '\t'))) {
                break;
            }
            if (!allowSpaces && c == ' ') {
                break;
            }
            if (quoteMode == 1) {
                if (c == '"') {
                    break;
                }
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == '"' || s.charAt(p + 1) == '\\')) {
                    p += 2;
                    continue;
                }
            } else if (quoteMode == 2) {
                if (c == '\'') {
                    break;
                }
            } else if (quoteMode == 3) {
                if (c == '\\' && p + 1 < n && s.charAt(p + 1) == '"') {
                    break;
                }
            } else if (quoteMode == 4) {
                if (c == '\\' && p + 1 < n && s.charAt(p + 1) == '\'') {
                    break;
                }
            } else {
                if (c == '\\' && p + 1 < n && (s.charAt(p + 1) == '"' || s.charAt(p + 1) == '\'')) {
                    break;
                }
                if (c == '"' || c == '\'' || (!allowSpaces && (c == ',' || c == ';'))
                        || c == '}' || c == '{' || c == ']' || c == '[' || c == ')' || c == '<' || c == '>') {
                    break;
                }
            }
            p++;
        }
        return p;
    }

    private static String scrubEmailsLinear(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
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

    private static boolean isEmailDelimiter(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r'
                || c == ',' || c == ';' || c == ':' || c == '='
                || c == '(' || c == ')' || c == '[' || c == ']'
                || c == '{' || c == '}' || c == '"' || c == '\''
                || c == '<' || c == '>';
    }

    private static boolean isTrailingPunct(char c) {
        return c == '.' || c == '!' || c == '?';
    }

    private static boolean isBearerTokenStart(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-' || c == '.' || c == '[';
    }

    private static boolean isJwtRunChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-' || c == '.';
    }

    private static boolean isKeyChar(char c) {
        return isAsciiAlphaNum(c) || c == '_' || c == '-';
    }

    private static boolean isAsciiAlphaNum(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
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
