package io.shafthq.chaosterm.core;

/**
 * Transport retry counters for mTLS / relay keep-alive. A healthy stretch of
 * {@link #HEALTHY_RESET_MS} clears historical drops. HTTP {@code 202 Accepted}
 * is a keep-alive ack, not a failure. There is no permanent lockout after ten drops.
 */
public final class TransportRetryPolicy {

    public static final long HEALTHY_RESET_MS = 60_000L;
    public static final int HTTP_KEEPALIVE_ACCEPTED = 202;
    public static final int MAX_BACKOFF_SHIFT = 3;
    public static final long MAX_BACKOFF_MS = 8_000L;

    private int attempts;
    private long healthySinceMs = -1L;

    public synchronized void onDrop() {
        healthySinceMs = -1L;
        if (attempts < Integer.MAX_VALUE) {
            attempts++;
        }
    }

    public synchronized void onHealthy(long nowMs) {
        if (healthySinceMs < 0L) {
            healthySinceMs = nowMs;
        }
        if (nowMs - healthySinceMs >= HEALTHY_RESET_MS) {
            attempts = 0;
        }
    }

    public synchronized void reset() {
        attempts = 0;
        healthySinceMs = -1L;
    }

    public synchronized int attempts() {
        return attempts;
    }

    public synchronized boolean permanentlyLockedOut() {
        return false;
    }

    public synchronized long nextDelayMs() {
        int shift = Math.min(Math.max(attempts - 1, 0), MAX_BACKOFF_SHIFT);
        long delay = 1_000L * (1L << shift);
        return Math.min(MAX_BACKOFF_MS, delay);
    }

    public static boolean isKeepAliveAccepted(int httpStatus) {
        return httpStatus == HTTP_KEEPALIVE_ACCEPTED || httpStatus == 200 || httpStatus == 204;
    }

    public static boolean isKeepAliveStatusLine(String statusLine) {
        if (statusLine == null) {
            return false;
        }
        String trimmed = statusLine.trim();
        return trimmed.startsWith("HTTP/1.1 202") || trimmed.startsWith("HTTP/1.0 202");
    }
}
