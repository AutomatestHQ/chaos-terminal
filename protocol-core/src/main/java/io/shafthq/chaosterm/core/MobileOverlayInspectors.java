package io.shafthq.chaosterm.core;

import java.util.Map;

/**
 * Fail-closed mobile overlay inspectors for step diffs, subordinate cancel,
 * MemFS quota, and local OTel loop warnings. Missing upstream fields stay hidden.
 * Rendering never resizes the PTY grid.
 */
public final class MobileOverlayInspectors {

    public static final int MAX_PREVIEW_CHARS = 2_000;
    public static final int MAX_JSON_CHARS = 4_096;
    public static final int MAX_ID_CHARS = 64;
    public static final String TRANSPORT_MTLS = "mtls-1.3-spki";
    public static final String OP_CHILD_CANCEL = "subordinate.cancel";
    public static final String OP_SHADOW_RESTORE = "workspace.shadow_restore";
    public static final String OP_MEMFS_RECOMPILE = "memfs.recompile";
    public static final String OP_LOOP_HALT = "otel.loop_halt";

    public record DiffState(int added, int changed, int removed, String preview, String recoveryNote) {
        public DiffState {
            added = Math.max(0, added);
            changed = Math.max(0, changed);
            removed = Math.max(0, removed);
            preview = capPreview(preview);
            recoveryNote = capPreview(recoveryNote);
        }

        public static DiffState empty() {
            return new DiffState(0, 0, 0, "", "");
        }

        public boolean visible() {
            return added > 0 || changed > 0 || removed > 0 || !preview.isEmpty() || !recoveryNote.isEmpty();
        }
    }

    public record SubordinateControl(
            String childId, String parentSessionId, String snapshotId, boolean actionCapability) {
        public SubordinateControl {
            childId = sanitizeId(childId);
            parentSessionId = sanitizeId(parentSessionId);
            snapshotId = sanitizeId(snapshotId);
        }

        public static SubordinateControl empty() {
            return new SubordinateControl("", "", "", false);
        }

        public boolean visible() {
            return actionCapability && (!childId.isEmpty() || !snapshotId.isEmpty());
        }

        public boolean canCancelChild() {
            return actionCapability && !childId.isEmpty();
        }

        public boolean canRestoreShadow() {
            return actionCapability && !snapshotId.isEmpty();
        }
    }

    public record MemFsStatus(int usedChars, int maxChars, boolean stale, boolean recompileNeeded) {
        public MemFsStatus {
            usedChars = Math.max(0, usedChars);
            maxChars = Math.max(0, maxChars);
        }

        public static MemFsStatus empty() {
            return new MemFsStatus(0, 0, false, false);
        }

        public boolean visible() {
            return maxChars > 0 || usedChars > 0 || stale || recompileNeeded;
        }

        public int pct() {
            if (maxChars <= 0) {
                return 0;
            }
            long pct = (usedChars * 100L) / maxChars;
            if (pct > 100L) {
                return 100;
            }
            return (int) pct;
        }
    }

    public record OtelWaterfall(int llmCalls, int toolCalls, int costMilliUsd, boolean loopWarning) {
        public OtelWaterfall {
            llmCalls = Math.max(0, llmCalls);
            toolCalls = Math.max(0, toolCalls);
            costMilliUsd = Math.max(0, costMilliUsd);
        }

        public static OtelWaterfall empty() {
            return new OtelWaterfall(0, 0, 0, false);
        }

        public boolean visible() {
            return llmCalls > 0 || toolCalls > 0 || costMilliUsd > 0 || loopWarning;
        }
    }

    public record Snapshot(DiffState diffState, SubordinateControl subordinate, MemFsStatus memfs, OtelWaterfall otel) {
        public Snapshot {
            diffState = diffState == null ? DiffState.empty() : diffState;
            subordinate = subordinate == null ? SubordinateControl.empty() : subordinate;
            memfs = memfs == null ? MemFsStatus.empty() : memfs;
            otel = otel == null ? OtelWaterfall.empty() : otel;
        }

        public static Snapshot empty() {
            return new Snapshot(DiffState.empty(), SubordinateControl.empty(), MemFsStatus.empty(), OtelWaterfall.empty());
        }

        public boolean visible() {
            return diffState.visible() || subordinate.visible() || memfs.visible() || otel.visible();
        }
    }

    private MobileOverlayInspectors() {}

    public static Snapshot parseStatusJson(String json) {
        if (json == null) {
            return Snapshot.empty();
        }
        String trimmed = json.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_JSON_CHARS) {
            return Snapshot.empty();
        }
        try {
            Map<String, Object> map =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            trimmed, MAX_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
            return fromMap(map);
        } catch (RuntimeException ignored) {
            return Snapshot.empty();
        }
    }

    public static Snapshot fromMap(Map<String, Object> map) {
        if (map == null) {
            return Snapshot.empty();
        }
        return new Snapshot(
                parseDiff(first(map, "diff_state", "diffState")),
                parseSubordinate(map),
                parseMemfs(first(map, "memfs", "mem_fs")),
                parseOtel(first(map, "otel", "otel_waterfall")));
    }

    public static String toJson(Snapshot snapshot) {
        return toJson(snapshot, true);
    }

    static String toCompactJson(Snapshot snapshot) {
        return toJson(snapshot, false);
    }

    private static String toJson(Snapshot snapshot, boolean includePreview) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.visible()) {
            return "{}";
        }
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        boolean wrote = false;
        if (snap.diffState().visible()) {
            wrote = appendComma(sb, wrote);
            sb.append("\"diff_state\":{\"added\":")
                    .append(snap.diffState().added())
                    .append(",\"changed\":")
                    .append(snap.diffState().changed())
                    .append(",\"removed\":")
                    .append(snap.diffState().removed())
                    .append(",\"preview\":");
            appendJsonString(sb, includePreview ? snap.diffState().preview() : compactText(snap.diffState().preview()));
            sb.append(",\"recovery_note\":");
            appendJsonString(
                    sb, includePreview ? snap.diffState().recoveryNote() : compactText(snap.diffState().recoveryNote()));
            sb.append('}');
        }
        if (snap.subordinate().visible()) {
            wrote = appendComma(sb, wrote);
            sb.append("\"subordinate\":{\"child_id\":");
            appendJsonString(sb, snap.subordinate().childId());
            sb.append(",\"parent_session_id\":");
            appendJsonString(sb, snap.subordinate().parentSessionId());
            sb.append(",\"snapshot_id\":");
            appendJsonString(sb, snap.subordinate().snapshotId());
            sb.append(",\"action_capability\":").append(snap.subordinate().actionCapability()).append('}');
        }
        if (snap.memfs().visible()) {
            wrote = appendComma(sb, wrote);
            sb.append("\"memfs\":{\"used_chars\":")
                    .append(snap.memfs().usedChars())
                    .append(",\"max_chars\":")
                    .append(snap.memfs().maxChars())
                    .append(",\"stale\":")
                    .append(snap.memfs().stale())
                    .append(",\"recompile_needed\":")
                    .append(snap.memfs().recompileNeeded())
                    .append('}');
        }
        if (snap.otel().visible()) {
            wrote = appendComma(sb, wrote);
            sb.append("\"otel\":{\"llm_calls\":")
                    .append(snap.otel().llmCalls())
                    .append(",\"tool_calls\":")
                    .append(snap.otel().toolCalls())
                    .append(",\"cost_milli_usd\":")
                    .append(snap.otel().costMilliUsd())
                    .append(",\"loop_warning\":")
                    .append(snap.otel().loopWarning())
                    .append('}');
        }
        sb.append('}');
        return sb.toString();
    }

    public static String mergeHudJson(String hudJson, Snapshot overlay) {
        String hud = hudJson == null ? "" : hudJson.trim();
        Snapshot snap = overlay == null ? Snapshot.empty() : overlay;
        if (hud.isEmpty() || hud.charAt(0) != '{' || hud.charAt(hud.length() - 1) != '}') {
            return hud;
        }
        if (!snap.visible()) {
            return hud;
        }
        String merged = mergeInner(hud, toJson(snap));
        if (merged != null) {
            return merged;
        }
        String compact = mergeInner(hud, toCompactJson(snap));
        if (compact != null) {
            return compact;
        }
        return hud;
    }

    private static String mergeInner(String hud, String overlayJson) {
        if (overlayJson == null || overlayJson.length() < 2) {
            return null;
        }
        String inner = overlayJson.substring(1, overlayJson.length() - 1);
        String merged;
        if (hud.length() == 2) {
            merged = "{" + inner + "}";
        } else {
            merged = hud.substring(0, hud.length() - 1) + "," + inner + "}";
        }
        if (merged.length() > MAX_JSON_CHARS) {
            return null;
        }
        return merged;
    }

    public static String formatPillBar(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.visible()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (snap.diffState().visible()) {
            appendPill(
                    sb,
                    "DIFF:+"
                            + snap.diffState().added()
                            + "/~"
                            + snap.diffState().changed()
                            + "/-"
                            + snap.diffState().removed());
            String preview = inspectPreview(snap);
            if (!preview.isEmpty()) {
                if (preview.length() > 80) {
                    preview = preview.substring(0, 80);
                }
                appendPill(sb, preview);
            }
        }
        if (snap.memfs().visible()) {
            appendPill(sb, "MEMFS:" + snap.memfs().usedChars() + "/" + snap.memfs().maxChars());
            if (snap.memfs().recompileNeeded() || snap.memfs().stale()) {
                appendPill(sb, "RECOMPILE");
            }
        }
        if (snap.otel().visible()) {
            appendPill(sb, "OTEL:" + snap.otel().llmCalls() + "/" + snap.otel().toolCalls());
            if (snap.otel().costMilliUsd() > 0) {
                appendPill(sb, "COST:" + formatUsdMilli(snap.otel().costMilliUsd()));
            }
            if (snap.otel().loopWarning()) {
                appendPill(sb, "LOOP");
            }
        }
        if (snap.subordinate().canCancelChild()) {
            appendPill(sb, "CHILD-STOP");
        }
        if (snap.subordinate().canRestoreShadow()) {
            appendPill(sb, "SHADOW-RESTORE");
        }
        return sb.toString();
    }

    public static String inspectPreview(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        String preview = snap.diffState().preview();
        if (preview.isEmpty()) {
            preview = snap.diffState().recoveryNote();
        }
        return capPreview(SensitiveTokenRedactor.redact(preview));
    }

    /**
     * Full SIGWINCH-free inspector body. Empty when every overlay field is omitted.
     * Preview and recovery stay at the already-capped 2000-char limit.
     */
    public static String formatInspectorSheet(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.visible()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (snap.diffState().visible()) {
            sb.append("DIFF:+")
                    .append(snap.diffState().added())
                    .append("/~")
                    .append(snap.diffState().changed())
                    .append("/-")
                    .append(snap.diffState().removed());
            String preview = snap.diffState().preview();
            if (!preview.isEmpty()) {
                sb.append('\n').append(preview);
            }
            String recovery = snap.diffState().recoveryNote();
            if (!recovery.isEmpty()) {
                sb.append('\n').append(recovery);
            }
        }
        if (snap.memfs().visible()) {
            appendSheetLine(
                    sb,
                    "MEMFS:"
                            + snap.memfs().usedChars()
                            + "/"
                            + snap.memfs().maxChars()
                            + " "
                            + snap.memfs().pct()
                            + "%");
            if (snap.memfs().stale()) {
                appendSheetLine(sb, "STALE");
            }
            if (snap.memfs().recompileNeeded()) {
                appendSheetLine(sb, "RECOMPILE");
            }
        }
        if (snap.otel().visible()) {
            appendSheetLine(
                    sb, "OTEL:" + snap.otel().llmCalls() + "/" + snap.otel().toolCalls());
            if (snap.otel().costMilliUsd() > 0) {
                appendSheetLine(sb, "COST:" + formatUsdMilli(snap.otel().costMilliUsd()));
            }
            if (snap.otel().loopWarning()) {
                appendSheetLine(sb, "LOOP");
            }
        }
        if (snap.subordinate().visible()) {
            if (snap.subordinate().canCancelChild()) {
                appendSheetLine(sb, "CHILD:" + snap.subordinate().childId());
            }
            if (snap.subordinate().canRestoreShadow()) {
                appendSheetLine(sb, "SHADOW:" + snap.subordinate().snapshotId());
            }
        }
        return sb.toString();
    }

    /**
     * Overlay actions dispatch over pinned mTLS when the daemon has a live handler.
     * The daemon still fail-closes when Control cannot run the op.
     */
    public static boolean overlayActionsDispatch() {
        return true;
    }

    public static String failClosedActionNote(String op) {
        if (op == null || op.trim().isEmpty()) {
            return "";
        }
        return "Live handler refused. " + op.trim() + " stays local.";
    }

    public static String overlayOpSentNote(String op) {
        if (op == null || op.trim().isEmpty()) {
            return "";
        }
        return "Sent " + op.trim() + " over pinned mTLS.";
    }

    public static String overlayOpResultNote(String resultJson) {
        if (resultJson == null || resultJson.trim().isEmpty()) {
            return "Live handler refused. overlay op stays local.";
        }
        String redacted = capPreview(resultJson.trim());
        if (redacted.length() > 240) {
            return redacted.substring(0, 240);
        }
        return redacted;
    }

    /**
     * Keep a publisher-written empty {@code diff_state} on status JSON.
     * UI pills still hide a zero-count empty preview.
     */
    public static String includePublishedDiffState(String hudJson, String publishedJson) {
        String hud = hudJson == null ? "" : hudJson.trim();
        if (hud.isEmpty() || hud.charAt(0) != '{' || hud.charAt(hud.length() - 1) != '}') {
            return hud;
        }
        if (hud.contains("\"diff_state\"")) {
            return hud;
        }
        if (publishedJson == null || publishedJson.trim().isEmpty()) {
            return hud;
        }
        Snapshot published = parseStatusJson(publishedJson);
        Map<String, Object> map;
        try {
            map =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            publishedJson.trim(), MAX_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
        } catch (RuntimeException ignored) {
            return hud;
        }
        if (map == null || !map.containsKey("diff_state")) {
            return hud;
        }
        StringBuilder extra = new StringBuilder(96);
        extra.append("\"diff_state\":{\"added\":")
                .append(published.diffState().added())
                .append(",\"changed\":")
                .append(published.diffState().changed())
                .append(",\"removed\":")
                .append(published.diffState().removed())
                .append(",\"preview\":");
        appendJsonString(extra, published.diffState().preview());
        extra.append(",\"recovery_note\":");
        appendJsonString(extra, published.diffState().recoveryNote());
        extra.append('}');
        String merged;
        if (hud.length() == 2) {
            merged = "{" + extra + "}";
        } else {
            merged = hud.substring(0, hud.length() - 1) + "," + extra + "}";
        }
        if (merged.length() > MAX_JSON_CHARS) {
            return hud;
        }
        return merged;
    }

    public static String childCancelRequest(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.subordinate().canCancelChild()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(160);
        sb.append("{\"op\":\"").append(OP_CHILD_CANCEL).append("\",\"child_id\":");
        appendJsonString(sb, snap.subordinate().childId());
        sb.append(",\"parent_session_id\":");
        appendJsonString(sb, snap.subordinate().parentSessionId());
        sb.append(",\"transport\":\"").append(TRANSPORT_MTLS).append("\",\"parent_stop\":false}");
        return sb.toString();
    }

    public static String shadowRestoreRequest(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.subordinate().canRestoreShadow()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(128);
        sb.append("{\"op\":\"").append(OP_SHADOW_RESTORE).append("\",\"snapshot_id\":");
        appendJsonString(sb, snap.subordinate().snapshotId());
        sb.append(",\"transport\":\"").append(TRANSPORT_MTLS).append("\"}");
        return sb.toString();
    }

    public static String memfsRecompileRequest(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.memfs().recompileNeeded() && !snap.memfs().stale()) {
            return "";
        }
        return "{\"op\":\"" + OP_MEMFS_RECOMPILE + "\",\"transport\":\"" + TRANSPORT_MTLS + "\",\"cloud_key_upload\":false}";
    }

    public static String loopHaltRequest(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.otel().loopWarning()) {
            return "";
        }
        return "{\"op\":\"" + OP_LOOP_HALT + "\",\"transport\":\"" + TRANSPORT_MTLS + "\",\"remote_tunnel\":false}";
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    public static boolean uploadsCloudKeys() {
        return false;
    }

    public static boolean opensRemoteTunnel() {
        return false;
    }

    static String formatUsdMilli(int costMilliUsd) {
        int milli = Math.max(0, costMilliUsd);
        int dollars = milli / 1000;
        int rem = milli % 1000;
        StringBuilder sb = new StringBuilder(8);
        sb.append('$').append(dollars).append('.');
        if (rem < 100) {
            sb.append('0');
        }
        if (rem < 10) {
            sb.append('0');
        }
        sb.append(rem);
        return sb.toString();
    }

    private static void appendSheetLine(StringBuilder sb, String line) {
        if (sb.length() > 0) {
            sb.append('\n');
        }
        sb.append(line);
    }

    static String compactText(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        if (raw.length() <= 80) {
            return raw;
        }
        return raw.substring(0, 80);
    }

    static String capPreview(String raw) {
        if (raw == null) {
            return "";
        }
        String redacted = redactOverlayPreview(SensitiveTokenRedactor.redact(raw));
        if (redacted.length() <= MAX_PREVIEW_CHARS) {
            return redacted;
        }
        return redacted.substring(0, MAX_PREVIEW_CHARS);
    }

    static String redactOverlayPreview(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        return redactPasswordAssignments(redactMediaUserPaths(raw));
    }

    private static String redactMediaUserPaths(String raw) {
        StringBuilder out = null;
        int copied = 0;
        int i = 0;
        while (i < raw.length()) {
            int hit = raw.indexOf("/media/", i);
            if (hit < 0) {
                break;
            }
            int userStart = hit + 7;
            int userEnd = userStart;
            while (userEnd < raw.length() && raw.charAt(userEnd) != '/' && raw.charAt(userEnd) > ' ') {
                userEnd++;
            }
            if (userEnd > userStart && userEnd < raw.length() && raw.charAt(userEnd) == '/') {
                if (out == null) {
                    out = new StringBuilder(raw.length());
                }
                out.append(raw, copied, hit).append('~');
                copied = userEnd;
                i = userEnd;
            } else {
                i = hit + 1;
            }
        }
        if (out == null) {
            return raw;
        }
        out.append(raw, copied, raw.length());
        return out.toString();
    }

    private static String redactPasswordAssignments(String raw) {
        StringBuilder out = null;
        int copied = 0;
        int i = 0;
        while (i < raw.length()) {
            int hit = indexOfIgnoreCase(raw, "password", i);
            if (hit < 0) {
                break;
            }
            boolean startOk = hit == 0 || !isIdentChar(raw.charAt(hit - 1));
            int keyEnd = hit + 8;
            boolean endOk = keyEnd >= raw.length() || !isIdentChar(raw.charAt(keyEnd));
            int pos = keyEnd;
            while (pos < raw.length() && (raw.charAt(pos) == ' ' || raw.charAt(pos) == '\t')) {
                pos++;
            }
            if (startOk && endOk && pos < raw.length() && (raw.charAt(pos) == '=' || raw.charAt(pos) == ':')) {
                pos++;
                while (pos < raw.length() && (raw.charAt(pos) == ' ' || raw.charAt(pos) == '\t')) {
                    pos++;
                }
                int valEnd = pos;
                while (valEnd < raw.length() && raw.charAt(valEnd) > ' ' && raw.charAt(valEnd) != '"' && raw.charAt(valEnd) != '\'') {
                    valEnd++;
                }
                if (valEnd > pos) {
                    if (out == null) {
                        out = new StringBuilder(raw.length());
                    }
                    out.append(raw, copied, pos).append("<redacted-secret>");
                    copied = valEnd;
                    i = valEnd;
                    continue;
                }
            }
            i = hit + 1;
        }
        if (out == null) {
            return raw;
        }
        out.append(raw, copied, raw.length());
        return out.toString();
    }

    private static int indexOfIgnoreCase(String raw, String needle, int from) {
        int last = raw.length() - needle.length();
        for (int i = Math.max(0, from); i <= last; i++) {
            if (raw.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }

    private static boolean isIdentChar(char c) {
        return (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_';
    }

    static String sanitizeId(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < trimmed.length() && sb.length() < MAX_ID_CHARS; i++) {
            char c = trimmed.charAt(i);
            if ((c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.'
                    || c == '_'
                    || c == ':'
                    || c == '-') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static DiffState parseDiff(Object raw) {
        if (!(raw instanceof Map)) {
            return DiffState.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new DiffState(
                intField(m, "added"),
                intField(m, "changed"),
                intField(m, "removed"),
                stringField(m, "preview"),
                stringField(m, "recovery_note", "recoveryNote"));
    }

    private static SubordinateControl parseSubordinate(Map<String, Object> map) {
        Object raw = first(map, "subordinate", "subordinate_control");
        Map<String, Object> m = map;
        if (raw instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> nested = (Map<String, Object>) raw;
            m = nested;
        } else if (raw != null) {
            return SubordinateControl.empty();
        } else if (!map.containsKey("child_id")
                && !map.containsKey("snapshot_id")
                && !map.containsKey("action_capability")) {
            return SubordinateControl.empty();
        }
        return new SubordinateControl(
                stringField(m, "child_id", "childId"),
                stringField(m, "parent_session_id", "parentSessionId"),
                stringField(m, "snapshot_id", "snapshotId"),
                boolField(m, "action_capability", "actionCapability"));
    }

    private static MemFsStatus parseMemfs(Object raw) {
        if (!(raw instanceof Map)) {
            return MemFsStatus.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        return new MemFsStatus(
                intField(m, "used_chars", "usedChars"),
                intField(m, "max_chars", "maxChars"),
                boolField(m, "stale"),
                boolField(m, "recompile_needed", "recompileNeeded"));
    }

    private static OtelWaterfall parseOtel(Object raw) {
        if (!(raw instanceof Map)) {
            return OtelWaterfall.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) raw;
        int costMilli = intField(m, "cost_milli_usd", "costMilliUsd");
        if (costMilli == 0 && m.get("cost_usd") instanceof Number) {
            double usd = ((Number) m.get("cost_usd")).doubleValue();
            if (usd > 0.0d && usd < 1_000_000.0d) {
                costMilli = (int) Math.round(usd * 1000.0d);
            }
        }
        return new OtelWaterfall(
                intField(m, "llm_calls", "llmCalls"),
                intField(m, "tool_calls", "toolCalls"),
                costMilli,
                boolField(m, "loop_warning", "loopWarning"));
    }

    private static Object first(Map<String, Object> map, String a, String b) {
        Object value = map.get(a);
        return value != null ? value : map.get(b);
    }

    private static String stringField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof String) {
                return (String) value;
            }
        }
        return "";
    }

    private static boolean boolField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Boolean) {
                return ((Boolean) value).booleanValue();
            }
            if (value instanceof String) {
                return "true".equalsIgnoreCase(((String) value).trim());
            }
        }
        return false;
    }

    private static int intField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Number) {
                return ((Number) value).intValue();
            }
            if (value instanceof String) {
                try {
                    return Integer.parseInt(((String) value).trim());
                } catch (NumberFormatException ignored) {
                    return 0;
                }
            }
        }
        return 0;
    }

    private static boolean appendComma(StringBuilder sb, boolean wrote) {
        if (wrote) {
            sb.append(',');
        }
        return true;
    }

    private static void appendPill(StringBuilder sb, String label) {
        if (sb.length() > 0) {
            sb.append(" · ");
        }
        sb.append(label);
    }

    private static void appendJsonString(StringBuilder sb, String value) {
        if (value == null || value.isEmpty()) {
            sb.append("\"\"");
            return;
        }
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c >= 0x20 && c < 0x7f) {
                sb.append(c);
            }
        }
        sb.append('"');
    }
}
