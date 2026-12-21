package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Maps optional {@code browser_guard} status-json counters onto zero-SIGWINCH HUD pills.
 * Unknown keys are ignored. A missing object is a no-op.
 */
public final class BrowserGuardPillMapper {

    public static final String PILL_DOM_GUARD = "DOM-GUARD";
    public static final String PILL_VAULT_MASK = "VAULT-MASK";
    public static final String PILL_WATCHDOG = "WATCHDOG";
    public static final String TONE_AMBER = "amber";
    public static final String TONE_BLUE = "blue";

    public record GuardSnapshot(int domainBlocks, boolean secretTaintActive, int orphanReaps) {
        public GuardSnapshot {
            domainBlocks = Math.max(0, domainBlocks);
            orphanReaps = Math.max(0, orphanReaps);
        }

        public static GuardSnapshot empty() {
            return new GuardSnapshot(0, false, 0);
        }

        public boolean visible() {
            return domainBlocks > 0 || secretTaintActive || orphanReaps > 0;
        }
    }

    public record Pill(String label, String tone) {}

    private BrowserGuardPillMapper() {}

    public static GuardSnapshot parse(Object raw) {
        if (!(raw instanceof Map)) {
            return GuardSnapshot.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) raw;
        int domainBlocks = intField(map, "domain_blocks", "domainBlocks", "domain_blocked");
        boolean secret =
                boolField(map, "secret_taint_active", "secretTaintActive", "secret_typed_masked");
        int reaps = intField(map, "orphan_reaps", "orphanReaps", "browser_watchdog_reaps");
        return new GuardSnapshot(domainBlocks, secret, reaps);
    }

    public static List<Pill> pills(GuardSnapshot snapshot) {
        if (snapshot == null || !snapshot.visible()) {
            return Collections.emptyList();
        }
        List<Pill> out = new ArrayList<Pill>(3);
        if (snapshot.domainBlocks() > 0) {
            out.add(new Pill(PILL_DOM_GUARD, TONE_AMBER));
        }
        if (snapshot.secretTaintActive()) {
            out.add(new Pill(PILL_VAULT_MASK, TONE_BLUE));
        }
        if (snapshot.orphanReaps() > 0) {
            out.add(new Pill(PILL_WATCHDOG, TONE_AMBER));
        }
        return out;
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    private static int intField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Number) {
                return Math.max(0, ((Number) value).intValue());
            }
            if (value instanceof String) {
                try {
                    return Math.max(0, Integer.parseInt(((String) value).trim()));
                } catch (NumberFormatException ignored) {
                    return 0;
                }
            }
        }
        return 0;
    }

    private static boolean boolField(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object value = map.get(keys[i]);
            if (value instanceof Boolean) {
                return ((Boolean) value).booleanValue();
            }
            if (value instanceof String) {
                String trimmed = ((String) value).trim();
                return "true".equalsIgnoreCase(trimmed) || "1".equals(trimmed);
            }
            if (value instanceof Number) {
                return ((Number) value).intValue() != 0;
            }
        }
        return false;
    }
}
