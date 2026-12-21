package io.shafthq.chaosterm.core;

/**
 * Zero-SIGWINCH HUD label for a mobile streaming lease TTL and ChaosControl denial layers.
 */
public final class StreamingLeaseHud {

    public static final String LAYER_PERIMETER_TRANSPORT = "PERIMETER_TRANSPORT";
    public static final String LAYER_LEASE_POLICY = "LEASE_POLICY";
    public static final String LAYER_CONTENT_SCANNER = "CONTENT_SCANNER";

    private StreamingLeaseHud() {}

    public static String format(long remainingTtlMs, String denialLayer) {
        String layer = normalizeLayer(denialLayer);
        if (!layer.isEmpty()) {
            return "Lease denied · " + layer;
        }
        if (remainingTtlMs <= 0L) {
            return "";
        }
        long seconds = remainingTtlMs / 1000L;
        return "Lease " + seconds + "s";
    }

    public static String normalizeLayer(String denialLayer) {
        if (denialLayer == null) {
            return "";
        }
        String trimmed = denialLayer.trim();
        if (LAYER_PERIMETER_TRANSPORT.equals(trimmed)
                || LAYER_LEASE_POLICY.equals(trimmed)
                || LAYER_CONTENT_SCANNER.equals(trimmed)) {
            return trimmed;
        }
        return "";
    }

    public static boolean emitsSigwinch() {
        return false;
    }
}
