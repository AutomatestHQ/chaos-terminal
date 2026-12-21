package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Zero-SIGWINCH companion HUD snapshot: MCP policy, LSP heap, and browser-guard pills.
 * Status-json parsing tolerates omitted fields and unknown keys.
 */
public final class CompanionHudAlerts {

    public static final String ALERT_UNPINNED = "UNPINNED_GIT_OR_LATEST";
    public static final String ALERT_COPYLEFT = "COPYLEFT_BLOCKED";
    public static final String PILL_MCP_UNPINNED = "MCP-UNPINNED";
    public static final String PILL_MCP_COPYLEFT = "MCP-COPYLEFT";
    public static final String PILL_LSP_HEAP = "LSP-HEAP";
    public static final int MAX_JSON_CHARS = 4_096;

    public record Snapshot(
            String mcpPolicyAlert,
            boolean lspHeapAlert,
            BrowserGuardPillMapper.GuardSnapshot browserGuard) {
        public Snapshot {
            mcpPolicyAlert = normalizeMcpAlert(mcpPolicyAlert);
            browserGuard =
                    browserGuard == null
                            ? BrowserGuardPillMapper.GuardSnapshot.empty()
                            : browserGuard;
        }

        public static Snapshot empty() {
            return new Snapshot(null, false, BrowserGuardPillMapper.GuardSnapshot.empty());
        }

        public boolean visible() {
            return mcpPolicyAlert != null || lspHeapAlert || browserGuard.visible();
        }
    }

    private CompanionHudAlerts() {}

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
        String mcp = stringField(map, "mcp_policy_alert", "mcpPolicyAlert");
        boolean lsp = boolField(map, "lsp_heap_alert", "lspHeapAlert");
        Object guard = map.get("browser_guard");
        if (guard == null) {
            guard = map.get("browserGuard");
        }
        return new Snapshot(mcp, lsp, BrowserGuardPillMapper.parse(guard));
    }

    public static String toJson(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        StringBuilder sb = new StringBuilder(192);
        sb.append("{\"mcp_policy_alert\":");
        if (snap.mcpPolicyAlert() == null) {
            sb.append("null");
        } else {
            sb.append('"').append(snap.mcpPolicyAlert()).append('"');
        }
        sb.append(",\"lsp_heap_alert\":").append(snap.lspHeapAlert());
        BrowserGuardPillMapper.GuardSnapshot guard = snap.browserGuard();
        sb.append(",\"browser_guard\":{\"domain_blocks\":")
                .append(guard.domainBlocks())
                .append(",\"secret_taint_active\":")
                .append(guard.secretTaintActive())
                .append(",\"orphan_reaps\":")
                .append(guard.orphanReaps())
                .append("}}");
        return sb.toString();
    }

    public static List<BrowserGuardPillMapper.Pill> pills(Snapshot snapshot) {
        Snapshot snap = snapshot == null ? Snapshot.empty() : snapshot;
        if (!snap.visible()) {
            return Collections.emptyList();
        }
        List<BrowserGuardPillMapper.Pill> out = new ArrayList<BrowserGuardPillMapper.Pill>(6);
        if (ALERT_UNPINNED.equals(snap.mcpPolicyAlert())) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_MCP_UNPINNED, BrowserGuardPillMapper.TONE_AMBER));
        } else if (ALERT_COPYLEFT.equals(snap.mcpPolicyAlert())) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_MCP_COPYLEFT, "red"));
        }
        if (snap.lspHeapAlert()) {
            out.add(new BrowserGuardPillMapper.Pill(PILL_LSP_HEAP, BrowserGuardPillMapper.TONE_AMBER));
        }
        out.addAll(BrowserGuardPillMapper.pills(snap.browserGuard()));
        return out;
    }

    public static String formatPillBar(Snapshot snapshot) {
        List<BrowserGuardPillMapper.Pill> pills = pills(snapshot);
        if (pills.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < pills.size(); i++) {
            if (i > 0) {
                sb.append(" · ");
            }
            sb.append(pills.get(i).label());
        }
        return sb.toString();
    }

    public static String dominantTone(Snapshot snapshot) {
        List<BrowserGuardPillMapper.Pill> pills = pills(snapshot);
        boolean blue = false;
        for (int i = 0; i < pills.size(); i++) {
            String tone = pills.get(i).tone();
            if ("red".equals(tone) || BrowserGuardPillMapper.TONE_AMBER.equals(tone)) {
                return tone;
            }
            if (BrowserGuardPillMapper.TONE_BLUE.equals(tone)) {
                blue = true;
            }
        }
        return blue ? BrowserGuardPillMapper.TONE_BLUE : BrowserGuardPillMapper.TONE_AMBER;
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    public static String normalizeMcpAlert(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || "null".equalsIgnoreCase(trimmed)) {
            return null;
        }
        if (ALERT_UNPINNED.equals(trimmed) || ALERT_COPYLEFT.equals(trimmed)) {
            return trimmed;
        }
        return null;
    }

    private static String stringField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof String) {
                return (String) value;
            }
        }
        return null;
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
}
