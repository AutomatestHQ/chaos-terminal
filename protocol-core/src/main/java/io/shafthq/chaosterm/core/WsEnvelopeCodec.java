package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Zero-dependency RFC 8259 JSON encoder/decoder for {@link WsEnvelope} delegating parsing
 * and escaping to {@link StrictJson} while preserving backward-compatible wire omissions.
 */
public final class WsEnvelopeCodec {

    public static final int MAX_JSON_DEPTH = StrictJson.DEFAULT_MAX_DEPTH;

    private WsEnvelopeCodec() {
    }

    public static String encode(WsEnvelope frame) {
        Objects.requireNonNull(frame, "frame must not be null");
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        boolean first = true;
        first = appendStr(sb, first, "type", frame.type());
        first = appendStr(sb, first, "requestId", frame.requestId());
        first = appendStr(sb, first, "idToken", frame.idToken());
        first = appendStr(sb, first, "deviceSeal", frame.deviceSeal());
        first = appendStr(sb, first, "clientAndroidIdHash", frame.clientAndroidIdHash());
        first = appendStr(sb, first, "clientDeviceSealHash", frame.clientDeviceSealHash());
        first = appendLong(sb, first, "timestampMs", frame.timestampMs());
        first = appendStr(sb, first, "nonceHex", frame.nonceHex());
        first = appendStr(sb, first, "transcriptHmacHex", frame.transcriptHmacHex());
        first = appendStr(sb, first, "serverNonceHex", frame.serverNonceHex());
        first = appendStr(sb, first, "hostMacProofHmacHex", frame.hostMacProofHmacHex());
        first = appendStr(sb, first, "sessionId", frame.sessionId());
        first = appendStr(sb, first, "createdSessionId", frame.createdSessionId());
        boolean isSessionTitleFrame =
                WsEnvelope.TYPE_SESSION_ALERT.equals(frame.type())
                        || WsEnvelope.TYPE_SESSION_STARTED.equals(frame.type())
                        || WsEnvelope.TYPE_SESSION_UPDATED.equals(frame.type())
                        || WsEnvelope.TYPE_SESSION_RENAME.equals(frame.type());
        first = appendStr(
                sb,
                first,
                "title",
                (isSessionTitleFrame && frame.title() != null)
                        ? TerminalAgentStateDetector.sanitizeAndRedact(frame.title(), 200)
                        : frame.title());
        first = appendStr(sb, first, "cwd", frame.cwd());
        first = appendInt(sb, first, "cols", frame.cols());
        first = appendInt(sb, first, "rows", frame.rows());
        first = appendStr(sb, first, "shell", frame.shell());
        first = appendStr(sb, first, "backend", frame.backend());
        first = appendBool(sb, first, "headed", frame.headed());
        first = appendStr(sb, first, "signal", frame.signal());
        first = appendBool(sb, first, "force", frame.force());
        first = appendStr(sb, first, "dataBase64", frame.dataBase64());
        first = appendStr(sb, first, "data", frame.data());
        first = appendBool(sb, first, "isReplay", frame.isReplay());
        first = appendBool(sb, first, "partialReplay", frame.partialReplay());
        first = appendBool(sb, first, "replayComplete", frame.replayComplete());
        first = appendInt(sb, first, "exitCode", frame.exitCode());
        first = appendBool(sb, first, "quiet", frame.quiet());
        if (frame.hasExplicitWatchedSessionIds()
                || (frame.watchedSessionIds() != null && !frame.watchedSessionIds().isEmpty())) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"watchedSessionIds\":[");
            List<String> wids = frame.watchedSessionIds();
            if (wids != null) {
                for (int i = 0; i < wids.size(); i++) {
                    if (i > 0) sb.append(',');
                    StrictJson.appendEscapedString(sb, wids.get(i));
                }
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "alertKind", frame.alertKind());
        first = appendLong(sb, first, "alertSeq", frame.alertSeq());
        first = appendStr(sb, first, "activityState", frame.activityState());
        first = appendStr(
                sb,
                first,
                "activeCommand",
                frame.activeCommand() == null
                        ? null
                        : TerminalAgentStateDetector.sanitizeAndRedact(frame.activeCommand(), 200));
        if (frame.agentKind() != null && !frame.agentKind().isEmpty()) {
            first = appendStr(sb, first, "agentKind", frame.agentKind());
        }
        boolean isActStateFrame = WsEnvelope.TYPE_SESSION_ACTIVITY_STATE.equals(frame.type());
        if (isActStateFrame || frame.activeSubagentCount() > 0) {
            first = appendInt(sb, first, "activeSubagentCount", frame.activeSubagentCount());
        }
        if (isActStateFrame || frame.hiddenSubagentCount() > 0) {
            first = appendInt(sb, first, "hiddenSubagentCount", frame.hiddenSubagentCount());
        }
        if (isActStateFrame || (frame.subagents() != null && !frame.subagents().isEmpty())) {
            first = appendSubagents(sb, first, frame.subagents());
        }
        if (frame.questionPrompt() != null) {
            first = appendQuestionPrompt(sb, first, frame.questionPrompt());
        }
        if (frame.resumeWatermarks() != null && !frame.resumeWatermarks().isEmpty()) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"resumeWatermarks\":{");
            boolean firstWm = true;
            for (Map.Entry<String, Long> entry : frame.resumeWatermarks().entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null) {
                    continue;
                }
                if (!firstWm) sb.append(',');
                firstWm = false;
                StrictJson.appendEscapedString(sb, entry.getKey());
                sb.append(':').append(entry.getValue().longValue());
            }
            sb.append('}');
        }
        first = appendLong(sb, first, "lastAlertSeq", frame.lastAlertSeq());
        first = appendLong(sb, first, "startOffset", frame.startOffset());
        first = appendLong(sb, first, "endOffset", frame.endOffset());
        first = appendLong(sb, first, "serverTimestampMs", frame.serverTimestampMs());
        first = appendBool(sb, first, "sudoSupported", frame.sudoSupported());
        first = appendBool(sb, first, "allowSudo", frame.allowSudo());
        first = appendStr(sb, first, "hostOsFamily", frame.hostOsFamily());
        first = appendBool(sb, first, "daemonRestartNeededForSudo", frame.daemonRestartNeededForSudo());
        if (frame.serverHealth() != null) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"serverHealth\":");
            encodeServerHealth(sb, frame.serverHealth());
        }
        if (frame.sessions() != null && (!frame.sessions().isEmpty()
                || WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                || WsEnvelope.TYPE_AUTH_OK.equals(frame.type()))) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"sessions\":[");
            boolean wroteSession = false;
            for (int i = 0; i < frame.sessions().size(); i++) {
                SessionSummary s = frame.sessions().get(i);
                if (s == null) {
                    continue;
                }
                if (wroteSession) sb.append(',');
                wroteSession = true;
                sb.append('{');
                boolean sf = true;
                sf = appendStr(sb, sf, "sessionId", s.sessionId());
                sf = appendStr(sb, sf, "id", s.sessionId());
                sf = appendStr(
                        sb,
                        sf,
                        "title",
                        s.title() == null
                                ? null
                                : TerminalAgentStateDetector.sanitizeAndRedact(s.title(), 200));
                sf = appendStr(sb, sf, "cwd", s.cwd());
                sf = appendInt(sb, sf, "cols", s.cols());
                sf = appendInt(sb, sf, "rows", s.rows());
                sf = appendStr(sb, sf, "backend", s.backend());
                sf = appendBool(sb, sf, "alive", s.alive());
                sf = appendBool(sb, sf, "running", s.alive());
                sf = appendInt(sb, sf, "exitCode", s.exitCode());
                sf = appendStr(
                        sb,
                        sf,
                        "lastLine",
                        s.lastLine() == null
                                ? null
                                : TerminalAgentStateDetector.sanitizeAndRedact(s.lastLine(), 240));
                sf = appendLong(sb, sf, "createdEpochMillis", s.createdEpochMillis());
                sf = appendStr(sb, sf, "activityState", s.activityState());
                sf = appendStr(
                        sb,
                        sf,
                        "activeCommand",
                        s.activeCommand() == null
                                ? null
                                : TerminalAgentStateDetector.sanitizeAndRedact(s.activeCommand(), 200));
                if (s.outputWatermark() != 0L) {
                    sf = appendLong(sb, sf, "outputWatermark", s.outputWatermark());
                }
                if (s.exitedAtMs() != 0L) {
                    sf = appendLong(sb, sf, "exitedAtMs", s.exitedAtMs());
                }
                if (s.customTitleLocked()) {
                    sf = appendBool(sb, sf, "customTitleLocked", Boolean.TRUE);
                }
                if (s.activeSubagentCount() > 0) {
                    sf = appendInt(sb, sf, "activeSubagentCount", s.activeSubagentCount());
                }
                if (s.hiddenSubagentCount() > 0) {
                    sf = appendInt(sb, sf, "hiddenSubagentCount", s.hiddenSubagentCount());
                }
                if (s.subagents() != null && !s.subagents().isEmpty()) {
                    sf = appendSubagents(sb, sf, s.subagents());
                }
                if (s.agentKind() != null && !s.agentKind().isEmpty()) {
                    sf = appendStr(sb, sf, "agentKind", s.agentKind());
                }
                if (s.questionPrompt() != null) {
                    appendQuestionPrompt(sb, sf, s.questionPrompt());
                }
                sb.append('}');
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "code", frame.code());
        String encodedMessage = frame.message();
        if (encodedMessage != null && WsEnvelope.TYPE_SESSION_ALERT.equals(frame.type())) {
            encodedMessage = TerminalAgentStateDetector.truncateCodePointSafe(
                    TerminalAgentStateDetector.redactSecretsIfPresent(encodedMessage),
                    WsEnvelope.MAX_SESSION_ALERT_MESSAGE_CHARS,
                    true);
        }
        appendStr(sb, first, "message", encodedMessage);
        sb.append('}');
        return sb.toString();
    }

    private static void encodeServerHealth(StringBuilder sb, WsEnvelope.ServerHealthSnapshot h) {
        sb.append('{');
        boolean f = true;
        f = appendStr(sb, f, "daemonVersion", h.daemonVersion());
        f = appendLong(sb, f, "uptimeMs", h.uptimeMs());
        f = appendStr(sb, f, "transportMode", h.transportMode());
        f = appendInt(sb, f, "activeClientCount", h.activeClientCount());
        f = appendLong(sb, f, "jvmHeapUsedBytes", h.jvmHeapUsedBytes());
        f = appendLong(sb, f, "jvmHeapMaxBytes", h.jvmHeapMaxBytes());
        f = appendInt(sb, f, "activeSessionsCount", h.activeSessionsCount());
        f = appendInt(sb, f, "retainedExitedSessionsCount", h.retainedExitedSessionsCount());
        f = appendLong(sb, f, "droppedOutputBytes", h.droppedOutputBytes());
        f = appendLong(sb, f, "evictedChunkCount", h.evictedChunkCount());
        f = appendBool(sb, f, "cloudflaredAlive", h.cloudflaredAlive());
        f = appendLong(sb, f, "lastBeaconPublishAtMs", h.lastBeaconPublishAtMs());
        f = appendStr(sb, f, "lastBeaconStatus", h.lastBeaconStatus());
        f = appendLong(sb, f, "oidcJwksCacheAgeSec", h.oidcJwksCacheAgeSec());
        f = appendBool(sb, f, "sudoSupported", h.sudoSupported());
        f = appendBool(sb, f, "allowSudo", h.allowSudo());
        f = appendStr(sb, f, "hostOsFamily", h.hostOsFamily());
        f = appendBool(sb, f, "daemonRestartNeededForSudo", h.daemonRestartNeededForSudo());
        if (!f) sb.append(',');
        sb.append("\"recentEvents\":[");
        List<String> events = h.recentEvents();
        for (int i = 0; i < events.size(); i++) {
            if (i > 0) sb.append(',');
            StrictJson.appendEscapedString(sb, events.get(i));
        }
        sb.append("]}");
    }

    public static WsEnvelope decode(String json) {
        Objects.requireNonNull(json, "json must not be null");
        Map<String, Object> map = StrictJson.parseObject(json, StrictJson.DEFAULT_MAX_INPUT_CHARS, MAX_JSON_DEPTH);
        String type = StrictJson.reqString(map, "type");
        String requestId = StrictJson.optString(map, "requestId");
        String idToken = StrictJson.optString(map, "idToken");
        String deviceSeal = StrictJson.optString(map, "deviceSeal");
        String clientAndroidIdHash = StrictJson.optString(map, "clientAndroidIdHash");
        String clientDeviceSealHash = StrictJson.optString(map, "clientDeviceSealHash");
        Long timestampMs = StrictJson.optLong(map, "timestampMs");
        String nonceHex = StrictJson.optString(map, "nonceHex");
        String transcriptHmacHex = StrictJson.optString(map, "transcriptHmacHex");
        String serverNonceHex = StrictJson.optString(map, "serverNonceHex");
        String hostMacProofHmacHex = StrictJson.optString(map, "hostMacProofHmacHex");
        String sessionId = StrictJson.optString(map, "sessionId");
        String createdSessionId = StrictJson.optString(map, "createdSessionId");
        String rawTitle = StrictJson.optString(map, "title");
        String title = rawTitle;
        if (title != null
                && (WsEnvelope.TYPE_SESSION_ALERT.equals(type)
                        || WsEnvelope.TYPE_SESSION_STARTED.equals(type)
                        || WsEnvelope.TYPE_SESSION_UPDATED.equals(type)
                        || WsEnvelope.TYPE_SESSION_RENAME.equals(type))) {
            title = TerminalAgentStateDetector.sanitizeAndRedact(title, 200);
        }
        String cwd = StrictJson.optString(map, "cwd");
        Integer cols = StrictJson.optInt(map, "cols");
        Integer rows = StrictJson.optInt(map, "rows");
        String shell = StrictJson.optString(map, "shell");
        String backend = StrictJson.optString(map, "backend");
        Boolean headed = StrictJson.optBool(map, "headed");
        String signal = StrictJson.optString(map, "signal");
        Boolean force = StrictJson.optBool(map, "force");
        String dataBase64 = StrictJson.optString(map, "dataBase64");
        String data = StrictJson.optString(map, "data");
        Boolean isReplay = StrictJson.optBool(map, "isReplay");
        Boolean partialReplay = StrictJson.optBool(map, "partialReplay");
        Boolean replayComplete = StrictJson.optBool(map, "replayComplete");
        Integer exitCode = StrictJson.optInt(map, "exitCode");
        String code = StrictJson.optString(map, "code");
        String message = StrictJson.optString(map, "message");
        if (message != null && WsEnvelope.TYPE_SESSION_ALERT.equals(type)) {
            message = TerminalAgentStateDetector.truncateCodePointSafe(
                    TerminalAgentStateDetector.redactSecretsIfPresent(message),
                    WsEnvelope.MAX_SESSION_ALERT_MESSAGE_CHARS,
                    true);
        }
        Boolean quiet = StrictJson.optBool(map, "quiet");

        List<String> watchedSessionIds = null;
        boolean explicitWatchedSessionIds = false;
        if (map.containsKey("watchedSessionIds") && map.get("watchedSessionIds") != null) {
            Object rawWatched = map.get("watchedSessionIds");
            if (!(rawWatched instanceof List<?> wList)) {
                throw new IllegalArgumentException("watchedSessionIds must be a JSON array");
            }
            explicitWatchedSessionIds = true;
            watchedSessionIds = new ArrayList<>(wList.size());
            for (Object item : wList) {
                if (item instanceof String ws && !ws.trim().isEmpty()) {
                    watchedSessionIds.add(ws.trim());
                }
            }
        } else if (WsEnvelope.TYPE_WATCH_MODE_SET.equals(type) && !isBlankString(data)) {
            explicitWatchedSessionIds = true;
            watchedSessionIds = new ArrayList<>();
            for (String tok : data.split(",")) {
                if (!tok.trim().isEmpty()) {
                    watchedSessionIds.add(tok.trim());
                }
            }
        }

        String alertKind = StrictJson.optString(map, "alertKind");
        if (alertKind == null && WsEnvelope.TYPE_SESSION_ALERT.equals(type)) {
            alertKind = code;
        }
        Long alertSeq = StrictJson.optLong(map, "alertSeq");
        String activityState = StrictJson.optString(map, "activityState");
        String rawActiveCmd = StrictJson.optString(map, "activeCommand");
        String activeCommand = rawActiveCmd == null
                ? null
                : TerminalAgentStateDetector.sanitizeAndRedact(rawActiveCmd, 200);
        String rawAgentKind = StrictJson.optString(map, "agentKind");
        String agentKind = (rawAgentKind == null || rawAgentKind.isEmpty())
                ? null
                : TerminalAgentStateDetector.AgentKind.fromWireName(rawAgentKind).wireName();
        int activeSubagentCount = Math.max(0, StrictJson.optIntOrDefault(map, "activeSubagentCount", 0));
        int hiddenSubagentCount = Math.max(0, StrictJson.optIntOrDefault(map, "hiddenSubagentCount", 0));
        List<TerminalAgentStateDetector.SubagentInfo> subagents = decodeSubagents(map.get("subagents"));
        TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt = decodeQuestionPrompt(map.get("questionPrompt"));

        Map<String, Long> resumeWatermarks = null;
        Object rawWatermarks = map.get("resumeWatermarks");
        if (rawWatermarks != null) {
            if (!(rawWatermarks instanceof Map<?, ?> wmMap)) {
                throw new IllegalArgumentException("resumeWatermarks must be a JSON object");
            }
            resumeWatermarks = new LinkedHashMap<>(wmMap.size());
            for (Map.Entry<?, ?> entry : wmMap.entrySet()) {
                if (entry.getKey() instanceof String k && !k.trim().isEmpty() && entry.getValue() != null) {
                    if (!(entry.getValue() instanceof Number n)) {
                        throw new IllegalArgumentException("resumeWatermarks value for '" + k + "' must be numeric");
                    }
                    long wv = n.longValue();
                    if (wv >= 0L) {
                        resumeWatermarks.put(k.trim(), wv);
                    }
                }
            }
        }
        Long lastAlertSeq = StrictJson.optLong(map, "lastAlertSeq");
        Long startOffset = StrictJson.optLong(map, "startOffset");
        if (startOffset == null) {
            startOffset = StrictJson.optLong(map, "resumeWatermark");
        }
        Long endOffset = StrictJson.optLong(map, "endOffset");
        Long serverTimestampMs = StrictJson.optLong(map, "serverTimestampMs");
        Boolean sudoSupported = StrictJson.optBool(map, "sudoSupported");
        Boolean allowSudo = StrictJson.optBool(map, "allowSudo");
        String hostOsFamily = StrictJson.optString(map, "hostOsFamily");
        Boolean daemonRestartNeededForSudo = StrictJson.optBool(map, "daemonRestartNeededForSudo");

        WsEnvelope.ServerHealthSnapshot serverHealth = null;
        Object rawHealth = map.get("serverHealth");
        if (rawHealth != null) {
            if (!(rawHealth instanceof Map<?, ?> hm)) {
                throw new IllegalArgumentException("serverHealth must be a JSON object");
            }
            List<String> recentEvents = new ArrayList<>();
            List<?> rawEvents = StrictJson.optList(hm, "recentEvents");
            if (rawEvents != null) {
                for (Object ev : rawEvents) {
                    if (ev instanceof String es) {
                        recentEvents.add(es);
                    }
                }
            }
            Boolean healthAllowSudo = StrictJson.optBool(hm, "allowSudo");
            Boolean healthRestartNeeded = StrictJson.optBool(hm, "daemonRestartNeededForSudo");
            serverHealth = new WsEnvelope.ServerHealthSnapshot(
                    StrictJson.optString(hm, "daemonVersion"),
                    StrictJson.optLongOrDefault(hm, "uptimeMs", 0L),
                    StrictJson.optString(hm, "transportMode"),
                    StrictJson.optIntOrDefault(hm, "activeClientCount", 0),
                    StrictJson.optLongOrDefault(hm, "jvmHeapUsedBytes", 0L),
                    StrictJson.optLongOrDefault(hm, "jvmHeapMaxBytes", 0L),
                    StrictJson.optIntOrDefault(hm, "activeSessionsCount", 0),
                    StrictJson.optIntOrDefault(hm, "retainedExitedSessionsCount", 0),
                    StrictJson.optLongOrDefault(hm, "droppedOutputBytes", 0L),
                    StrictJson.optLongOrDefault(hm, "evictedChunkCount", 0L),
                    Boolean.TRUE.equals(StrictJson.optBool(hm, "cloudflaredAlive")),
                    StrictJson.optLongOrDefault(hm, "lastBeaconPublishAtMs", 0L),
                    StrictJson.optString(hm, "lastBeaconStatus"),
                    StrictJson.optLongOrDefault(hm, "oidcJwksCacheAgeSec", 0L),
                    recentEvents,
                    StrictJson.optBool(hm, "sudoSupported"),
                    healthAllowSudo,
                    StrictJson.optString(hm, "hostOsFamily"),
                    healthRestartNeeded);
        }

        List<SessionSummary> sessions = new ArrayList<>();
        Object rawSessions = map.get("sessions");
        if (rawSessions instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> sm) {
                    String sid = StrictJson.optString(sm, "sessionId");
                    if (sid == null || sid.isEmpty()) {
                        sid = StrictJson.reqString(sm, "id");
                    }
                    Boolean alive = StrictJson.optBool(sm, "alive");
                    if (alive == null) {
                        alive = StrictJson.optBool(sm, "running");
                    }
                    String rawSessionTitle = StrictJson.optString(sm, "title");
                    String rawLastLine = StrictJson.optString(sm, "lastLine");
                    String rawActCmd = StrictJson.optString(sm, "activeCommand");
                    sessions.add(new SessionSummary(
                            sid,
                            rawSessionTitle == null ? null : TerminalAgentStateDetector.sanitizeAndRedact(rawSessionTitle, 200),
                            StrictJson.optString(sm, "cwd"),
                            StrictJson.optIntOrDefault(sm, "cols", 80),
                            StrictJson.optIntOrDefault(sm, "rows", 24),
                            StrictJson.optString(sm, "backend"),
                            Boolean.TRUE.equals(alive),
                            StrictJson.optIntOrDefault(sm, "exitCode", 0),
                            rawLastLine == null ? null : TerminalAgentStateDetector.sanitizeAndRedact(rawLastLine, 240),
                            StrictJson.optLongOrDefault(sm, "createdEpochMillis", 0L),
                            StrictJson.optString(sm, "activityState"),
                            rawActCmd == null ? null : TerminalAgentStateDetector.sanitizeAndRedact(rawActCmd, 200),
                            StrictJson.optLongOrDefault(sm, "outputWatermark", 0L),
                            StrictJson.optLongOrDefault(sm, "exitedAtMs", 0L),
                            Boolean.TRUE.equals(StrictJson.optBool(sm, "customTitleLocked")),
                            Math.max(0, StrictJson.optIntOrDefault(sm, "activeSubagentCount", 0)),
                            Math.max(0, StrictJson.optIntOrDefault(sm, "hiddenSubagentCount", 0)),
                            decodeSubagents(sm.get("subagents")),
                            decodeQuestionPrompt(sm.get("questionPrompt")),
                            StrictJson.optString(sm, "agentKind")));
                }
            }
        }

        return WsEnvelope.builder(type)
                .requestId(requestId)
                .idToken(idToken)
                .deviceSeal(deviceSeal)
                .clientAndroidIdHash(clientAndroidIdHash)
                .clientDeviceSealHash(clientDeviceSealHash)
                .timestampMs(timestampMs)
                .nonceHex(nonceHex)
                .transcriptHmacHex(transcriptHmacHex)
                .serverNonceHex(serverNonceHex)
                .hostMacProofHmacHex(hostMacProofHmacHex)
                .sessionId(sessionId)
                .createdSessionId(createdSessionId)
                .title(title)
                .cwd(cwd)
                .cols(cols)
                .rows(rows)
                .shell(shell)
                .backend(backend)
                .headed(headed)
                .signal(signal)
                .force(force)
                .dataBase64(dataBase64)
                .data(data)
                .isReplay(isReplay)
                .partialReplay(partialReplay)
                .replayComplete(replayComplete)
                .exitCode(exitCode)
                .sessions(sessions)
                .code(code)
                .message(message)
                .quiet(quiet)
                .watchedSessionIds(watchedSessionIds)
                .explicitWatchedSessionIds(explicitWatchedSessionIds)
                .alertKind(alertKind)
                .alertSeq(alertSeq)
                .activityState(activityState)
                .activeCommand(activeCommand)
                .resumeWatermarks(resumeWatermarks)
                .lastAlertSeq(lastAlertSeq)
                .startOffset(startOffset)
                .endOffset(endOffset)
                .serverTimestampMs(serverTimestampMs)
                .serverHealth(serverHealth)
                .sudoSupported(sudoSupported)
                .allowSudo(allowSudo)
                .hostOsFamily(hostOsFamily)
                .daemonRestartNeededForSudo(daemonRestartNeededForSudo)
                .activeSubagentCount(activeSubagentCount)
                .hiddenSubagentCount(hiddenSubagentCount)
                .subagents(subagents)
                .questionPrompt(questionPrompt)
                .agentKind(agentKind)
                .build();
    }

    private static final int MAX_SUBAGENTS = 16;
    private static final int MAX_SUBAGENT_FIELD_CHARS = 200;
    private static final int MAX_OPTION_LABEL_CHARS = 240;
    private static final int MAX_OPTION_DESC_CHARS = 480;

    private static String sanitizeWireValue(String mode, String wire) {
        if (wire == null || wire.isEmpty()) {
            return "";
        }
        if (TerminalAgentStateDetector.DISPATCH_RAW_KEYS.equals(mode)) {
            return TerminalAgentStateDetector.isSafeRawKeySequence(wire) ? wire : "";
        }
        if (TerminalAgentStateDetector.DISPATCH_LINE_SUBMIT.equals(mode)) {
            return TerminalAgentStateDetector.stripControlsPreservingText(
                    wire, TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS);
        }
        // Reject non-canonical dispatchMode values so unexpected modes cannot carry raw payloads.
        return "";
    }

    private static boolean appendSubagents(
            StringBuilder sb,
            boolean first,
            List<TerminalAgentStateDetector.SubagentInfo> subagents) {
        if (!first) sb.append(',');
        sb.append("\"subagents\":[");
        if (subagents != null) {
            boolean wrote = false;
            int emitted = 0;
            for (int i = 0; i < subagents.size() && emitted < MAX_SUBAGENTS; i++) {
                TerminalAgentStateDetector.SubagentInfo sa = subagents.get(i);
                if (sa == null) {
                    continue;
                }
                if (wrote) sb.append(',');
                wrote = true;
                emitted++;
                sb.append('{');
                boolean f = true;
                f = appendStr(sb, f, "name", TerminalAgentStateDetector.sanitizeAndRedact(sa.name(), MAX_SUBAGENT_FIELD_CHARS));
                f = appendStr(sb, f, "model", TerminalAgentStateDetector.sanitizeAndRedact(sa.model(), MAX_SUBAGENT_FIELD_CHARS));
                f = appendStr(sb, f, "status", TerminalAgentStateDetector.sanitizeAndRedact(sa.status(), MAX_SUBAGENT_FIELD_CHARS));
                f = appendStr(sb, f, "elapsed", TerminalAgentStateDetector.sanitizeAndRedact(sa.elapsed(), 48));
                appendBool(sb, f, "active", sa.active());
                sb.append('}');
            }
        }
        sb.append(']');
        return false;
    }

    private static boolean appendQuestionPrompt(
            StringBuilder sb,
            boolean first,
            TerminalAgentStateDetector.AgentQuestionPrompt qp) {
        if (qp == null) {
            return first;
        }
        if (!first) sb.append(',');
        String safeQ = TerminalAgentStateDetector.sanitizeAndRedact(
                qp.fullQuestion(), TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS);
        String safeKind = TerminalAgentStateDetector.sanitizeAndRedact(qp.promptKind(), 48);
        sb.append("\"questionPrompt\":{");
        boolean f = true;
        f = appendStr(sb, f, "fullQuestion", safeQ);
        f = appendStr(sb, f, "promptKind", safeKind);
        if (!f) sb.append(',');
        sb.append("\"options\":[");
        List<TerminalAgentStateDetector.PromptOption> opts = qp.options();
        if (opts != null) {
            boolean wrote = false;
            int emitted = 0;
            for (int i = 0; i < opts.size() && emitted < TerminalAgentStateDetector.MAX_PROMPT_OPTIONS; i++) {
                TerminalAgentStateDetector.PromptOption opt = opts.get(i);
                if (opt == null) {
                    continue;
                }
                if (wrote) sb.append(',');
                wrote = true;
                emitted++;
                String safeMode = TerminalAgentStateDetector.sanitizeAndRedact(opt.dispatchMode(), 48);
                sb.append('{');
                boolean of = true;
                of = appendInt(sb, of, "number", opt.number());
                of = appendStr(sb, of, "label", TerminalAgentStateDetector.sanitizeAndRedact(opt.label(), MAX_OPTION_LABEL_CHARS));
                of = appendStr(sb, of, "description", TerminalAgentStateDetector.sanitizeAndRedact(opt.description(), MAX_OPTION_DESC_CHARS));
                of = appendBool(sb, of, "focused", opt.focused());
                of = appendStr(sb, of, "dispatchMode", safeMode);
                appendStr(sb, of, "wireValue", sanitizeWireValue(safeMode, opt.wireValue()));
                sb.append('}');
            }
        }
        sb.append("]}");
        return false;
    }

    private static List<TerminalAgentStateDetector.SubagentInfo> decodeSubagents(Object raw) {
        if (!(raw instanceof List<?> list) || list.isEmpty()) {
            return Collections.emptyList();
        }
        List<TerminalAgentStateDetector.SubagentInfo> out = new ArrayList<>(Math.min(list.size(), MAX_SUBAGENTS));
        for (Object item : list) {
            if (item instanceof Map<?, ?> m) {
                String name = StrictJson.optString(m, "name");
                String model = StrictJson.optString(m, "model");
                String status = StrictJson.optString(m, "status");
                String elapsed = StrictJson.optString(m, "elapsed");
                Boolean active = StrictJson.optBool(m, "active");
                out.add(new TerminalAgentStateDetector.SubagentInfo(
                        TerminalAgentStateDetector.sanitizeAndRedact(name == null ? "" : name, MAX_SUBAGENT_FIELD_CHARS),
                        TerminalAgentStateDetector.sanitizeAndRedact(model == null ? "" : model, MAX_SUBAGENT_FIELD_CHARS),
                        TerminalAgentStateDetector.sanitizeAndRedact(status == null ? "" : status, MAX_SUBAGENT_FIELD_CHARS),
                        TerminalAgentStateDetector.sanitizeAndRedact(elapsed == null ? "" : elapsed, 48),
                        Boolean.TRUE.equals(active)));
                if (out.size() >= MAX_SUBAGENTS) {
                    break;
                }
            }
        }
        return out.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(out));
    }

    private static TerminalAgentStateDetector.AgentQuestionPrompt decodeQuestionPrompt(Object raw) {
        if (!(raw instanceof Map<?, ?> qm)) {
            return null;
        }
        String fullQuestion = StrictJson.optString(qm, "fullQuestion");
        fullQuestion = TerminalAgentStateDetector.sanitizeAndRedact(
                fullQuestion == null ? "" : fullQuestion,
                TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS);
        String promptKind = TerminalAgentStateDetector.sanitizeAndRedact(
                StrictJson.optString(qm, "promptKind"), 48);
        List<TerminalAgentStateDetector.PromptOption> options = new ArrayList<>();
        Object rawOpts = qm.get("options");
        if (rawOpts instanceof List<?> oList) {
            for (Object oItem : oList) {
                if (options.size() >= TerminalAgentStateDetector.MAX_PROMPT_OPTIONS) {
                    break;
                }
                if (oItem instanceof Map<?, ?> om) {
                    int num = StrictJson.optIntOrDefault(om, "number", 0);
                    String label = StrictJson.optString(om, "label");
                    String desc = StrictJson.optString(om, "description");
                    Boolean focused = StrictJson.optBool(om, "focused");
                    String mode = TerminalAgentStateDetector.sanitizeAndRedact(
                            StrictJson.optString(om, "dispatchMode"), 48);
                    String wire = StrictJson.optString(om, "wireValue");
                    options.add(new TerminalAgentStateDetector.PromptOption(
                            num,
                            TerminalAgentStateDetector.sanitizeAndRedact(label == null ? "" : label, MAX_OPTION_LABEL_CHARS),
                            TerminalAgentStateDetector.sanitizeAndRedact(desc == null ? "" : desc, MAX_OPTION_DESC_CHARS),
                            Boolean.TRUE.equals(focused),
                            mode,
                            sanitizeWireValue(mode, wire)));
                }
            }
        }
        return new TerminalAgentStateDetector.AgentQuestionPrompt(
                fullQuestion,
                promptKind,
                options);
    }

    private static boolean appendStr(StringBuilder sb, boolean first, String key, String value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':');
        StrictJson.appendEscapedString(sb, value);
        return false;
    }

    private static boolean appendInt(StringBuilder sb, boolean first, String key, Integer value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.intValue());
        return false;
    }

    private static boolean appendLong(StringBuilder sb, boolean first, String key, Long value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.longValue());
        return false;
    }

    private static boolean appendBool(StringBuilder sb, boolean first, String key, Boolean value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.booleanValue());
        return false;
    }

    private static boolean isBlankString(String s) {
        if (s == null || s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (!Character.isWhitespace(cp)) {
                return false;
            }
            i += Character.charCount(cp);
        }
        return true;
    }
}
