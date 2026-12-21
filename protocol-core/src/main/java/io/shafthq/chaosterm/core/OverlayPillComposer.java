package io.shafthq.chaosterm.core;

/**
 * Combines security, lease, and companion HUD labels so one pill cannot hide another.
 * Composition never resizes the PTY grid.
 */
public final class OverlayPillComposer {

    private OverlayPillComposer() {}

    public static String compose(String securityLabel, String leaseLabel, String companionLabel) {
        StringBuilder sb = new StringBuilder();
        append(sb, securityLabel);
        append(sb, leaseLabel);
        append(sb, companionLabel);
        return sb.toString();
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    private static void append(StringBuilder sb, String label) {
        if (label == null) {
            return;
        }
        String trimmed = label.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        if (sb.length() > 0) {
            sb.append(" · ");
        }
        sb.append(trimmed);
    }
}
