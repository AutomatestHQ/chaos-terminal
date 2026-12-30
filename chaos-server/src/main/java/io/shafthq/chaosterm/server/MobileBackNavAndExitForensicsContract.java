package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Clean-room Wave CVX cross-Chaos Android back-navigation, Caliber v2.1 floating exit toast,
 * and ApplicationExitInfo forensics parity contract for Chaos Terminal.
 *
 * <p>Invariants: <= 32 KiB UTF-8 frame, zero U+2014 em-dashes, zero legacy sapphire (#005596),
 * 180 ms monotonic back-event dedup, 2,200 ms double-swipe exit-confirm window, and zero SIGWINCH.
 */
public final class MobileBackNavAndExitForensicsContract {

    public static final String SCHEMA = "chaosterm-back-and-forensics/v1";
    public static final long BACK_DEDUP_WINDOW_MS = 180L;
    public static final long EXIT_CONFIRM_WINDOW_MS = 2_200L;
    public static final int MAX_PROCESS_SUMMARY_BYTES = 128;
    public static final int MAX_FRAME_UTF8_BYTES = 32_768;
    public static final String BANNED_SAPPHIRE = "#005596";
    private static final Pattern STRICT_HEX_COLOR = Pattern.compile("^#[0-9A-Fa-f]{6}$");

    public enum SurfaceState {
        MODAL_SHEET,
        SESSION_DRAWER,
        FILE_ATTACH_SELECTOR,
        TERMINAL_ROOT
    }

    public enum BackAction {
        IGNORED_DEDUP,
        POP_MODAL_SHEET,
        CLOSE_SESSION_DRAWER,
        CLOSE_FILE_ATTACH_SELECTOR,
        SHOW_FLOATING_EXIT_TOAST,
        EXIT_APP
    }

    public record BackDecision(
            BackAction action,
            SurfaceState nextState,
            boolean exitArmed,
            long exitArmedAtMs,
            String toastMessage
    ) {
    }

    private MobileBackNavAndExitForensicsContract() {
    }

    public static BackDecision evaluateBackSwipe(
            SurfaceState current,
            long nowElapsedMs,
            long lastHandledElapsedMs,
            boolean exitArmed,
            long exitArmedAtMs
    ) {
        Objects.requireNonNull(current, "current");
        if (lastHandledElapsedMs > 0L
                && nowElapsedMs >= lastHandledElapsedMs
                && (nowElapsedMs - lastHandledElapsedMs) < BACK_DEDUP_WINDOW_MS) {
            return new BackDecision(BackAction.IGNORED_DEDUP, current, exitArmed, exitArmedAtMs, "");
        }
        return switch (current) {
            case MODAL_SHEET -> new BackDecision(BackAction.POP_MODAL_SHEET, SurfaceState.TERMINAL_ROOT, false, 0L, "");
            case SESSION_DRAWER -> new BackDecision(BackAction.CLOSE_SESSION_DRAWER, SurfaceState.TERMINAL_ROOT, false, 0L, "");
            case FILE_ATTACH_SELECTOR -> new BackDecision(BackAction.CLOSE_FILE_ATTACH_SELECTOR, SurfaceState.TERMINAL_ROOT, false, 0L, "");
            case TERMINAL_ROOT -> {
                if (exitArmed
                        && exitArmedAtMs > 0L
                        && nowElapsedMs >= exitArmedAtMs
                        && (nowElapsedMs - exitArmedAtMs) <= EXIT_CONFIRM_WINDOW_MS) {
                    yield new BackDecision(BackAction.EXIT_APP, SurfaceState.TERMINAL_ROOT, false, 0L, "");
                }
                yield new BackDecision(
                        BackAction.SHOW_FLOATING_EXIT_TOAST,
                        SurfaceState.TERMINAL_ROOT,
                        true,
                        nowElapsedMs,
                        "Swipe back again to exit"
                );
            }
        };
    }

    public static String classifyExitReason(String androidReason, int status) {
        String norm = androidReason == null ? "REASON_OTHER" : androidReason.trim().toUpperCase(Locale.ROOT);
        if ("REASON_SIGNALED".equals(norm) && status == 9) {
            return "ACTIONABLE_OOM_SIGKILL_9";
        }
        if ("REASON_CRASH".equals(norm)
                || "REASON_CRASH_NATIVE".equals(norm)
                || "REASON_ANR".equals(norm)
                || "REASON_LOW_MEMORY".equals(norm)
                || "REASON_EXCESSIVE_RESOURCE_USAGE".equals(norm)) {
            return "ACTIONABLE_" + norm;
        }
        if ("REASON_USER_REQUESTED".equals(norm) || "REASON_USER_STOPPED".equals(norm) || "REASON_PACKAGE_UPDATED".equals(norm)) {
            return "BENIGN_LIFECYCLE";
        }
        return "OBSERVED_" + norm;
    }

    public static byte[] encodeProcessStateSummary(String sessionTag, String themeMode, int cols, int rows) {
        String cleanSession = sanitizeAsciiToken(sessionTag, 28);
        String cleanTheme = sanitizeAsciiToken(themeMode, 12);
        int clampedCols = Math.max(1, Math.min(999, cols));
        int clampedRows = Math.max(1, Math.min(999, rows));
        String summary = String.format(Locale.ROOT, "app=ct;sess=%s;theme=%s;grid=%dx%d", cleanSession, cleanTheme, clampedCols, clampedRows);
        byte[] utf8 = summary.getBytes(StandardCharsets.UTF_8);
        if (utf8.length <= MAX_PROCESS_SUMMARY_BYTES) {
            return utf8;
        }
        byte[] truncated = new byte[MAX_PROCESS_SUMMARY_BYTES];
        System.arraycopy(utf8, 0, truncated, 0, MAX_PROCESS_SUMMARY_BYTES);
        return truncated;
    }

    public static String encodeDiagnosticFrame(String fingerprintHex, String exitBucket, int sampledCount, String surfaceHex) {
        if (surfaceHex == null) {
            throw new IllegalArgumentException("surfaceHex must be a #RRGGBB color");
        }
        String trimmedHex = surfaceHex.trim();
        if (!STRICT_HEX_COLOR.matcher(trimmedHex).matches()) {
            throw new IllegalArgumentException("surfaceHex must match #RRGGBB");
        }
        String normalizedHex = trimmedHex.toUpperCase(Locale.ROOT);
        if (BANNED_SAPPHIRE.equalsIgnoreCase(normalizedHex)) {
            throw new IllegalArgumentException("Legacy sapphire #005596 is banned");
        }
        String fp = sanitizeAsciiToken(fingerprintHex, 16);
        String bucket = sanitizeAsciiToken(exitBucket, 40);
        String json = String.format(
                Locale.ROOT,
                "{\"schema\":\"%s\",\"fp\":\"%s\",\"bucket\":\"%s\",\"sampled_count\":%d,\"surface_hex\":\"%s\",\"sigwinch\":false}",
                SCHEMA, fp, bucket, Math.max(1, sampledCount), normalizedHex
        );
        if (json.indexOf('\u2014') >= 0 || json.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalStateException("Frame violated Caliber em-dash or 32 KiB cap");
        }
        return json;
    }

    private static String sanitizeAsciiToken(String raw, int maxLen) {
        if (raw == null || raw.isEmpty()) {
            return "none";
        }
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), maxLen));
        for (int i = 0; i < raw.length() && sb.length() < maxLen; i++) {
            char c = raw.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '#') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "none" : sb.toString();
    }
}
