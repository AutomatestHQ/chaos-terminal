package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Zero-SIGWINCH overlay hysteresis for "Needs You" approval cards. Appearance is debounced,
 * vanish is held across partial TUI redraws, and dismissed prompt fingerprints stay tombstoned
 * through the post-approval redraw grace window.
 */
public final class AgentQuestionBannerStabilizer {

    public static final long APPEAR_DEBOUNCE_MS = 450L;
    public static final long VANISH_HYSTERESIS_MS = 1_200L;
    public static final long POST_APPROVAL_REDRAW_GRACE_MS = 2_000L;

    private String visibleFingerprint = "";
    private String pendingFingerprint = "";
    private long pendingSinceMs = 0L;
    private long lastSeenMs = 0L;
    private boolean visible = false;
    private String tombstoneFingerprint = "";
    private long tombstoneUntilMs = 0L;

    public synchronized boolean onPrompt(String promptText, long nowMs) {
        String fp = fingerprint(promptText);
        if (fp.isEmpty()) {
            return onAbsent(nowMs);
        }
        if (fp.equals(tombstoneFingerprint) && nowMs < tombstoneUntilMs) {
            return visible;
        }
        lastSeenMs = nowMs;
        if (visible && fp.equals(visibleFingerprint)) {
            return true;
        }
        if (!fp.equals(pendingFingerprint)) {
            pendingFingerprint = fp;
            pendingSinceMs = nowMs;
            return visible;
        }
        if ((nowMs - pendingSinceMs) >= APPEAR_DEBOUNCE_MS) {
            visible = true;
            visibleFingerprint = fp;
            pendingFingerprint = "";
            return true;
        }
        return visible;
    }

    public synchronized boolean onAbsent(long nowMs) {
        pendingFingerprint = "";
        if (!visible) {
            return false;
        }
        if ((nowMs - lastSeenMs) < VANISH_HYSTERESIS_MS) {
            return true;
        }
        visible = false;
        visibleFingerprint = "";
        return false;
    }

    public synchronized void dismiss(String promptText, long nowMs) {
        tombstoneFingerprint = fingerprint(promptText);
        tombstoneUntilMs = nowMs + POST_APPROVAL_REDRAW_GRACE_MS;
        visible = false;
        visibleFingerprint = "";
        pendingFingerprint = "";
    }

    public synchronized void clearTombstone() {
        tombstoneFingerprint = "";
        tombstoneUntilMs = 0L;
    }

    public synchronized boolean visible() {
        return visible;
    }

    public static String fingerprint(String promptText) {
        if (promptText == null) {
            return "";
        }
        String trimmed = promptText.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(trimmed.getBytes(StandardCharsets.UTF_8));
            return toHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String toHex(byte[] digest) {
        char[] hex = new char[digest.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < digest.length; i++) {
            int v = digest[i] & 0xFF;
            hex[i * 2] = alphabet[v >>> 4];
            hex[i * 2 + 1] = alphabet[v & 0x0F];
        }
        return new String(hex);
    }
}
