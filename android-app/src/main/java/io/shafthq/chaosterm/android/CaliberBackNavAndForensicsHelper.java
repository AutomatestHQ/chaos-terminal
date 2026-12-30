package io.shafthq.chaosterm.android;

import android.annotation.TargetApi;
import android.app.ActivityManager;
import android.content.Context;
import android.os.Build;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure Android API 29-35 and JVM-testable helper implementing the Caliber v2.1
 * predictive back navigation state machine, floating exit toast tokens, and
 * zero-PII {@code ApplicationExitInfo} process-state summary encoding (#323).
 */
public final class CaliberBackNavAndForensicsHelper {

    public static final long BACK_DEDUP_WINDOW_MS = 180L;
    public static final long EXIT_CONFIRM_WINDOW_MS = 2_200L;
    public static final int MAX_PROCESS_SUMMARY_BYTES = 128;

    private static final String DARK_TOAST_SURFACE_HEX = "#162033";
    private static final String LIGHT_TOAST_SURFACE_HEX = "#FFFFFF";
    private static final String DARK_TOAST_DOT_HEX = "#4ADE32";
    private static final String LIGHT_TOAST_DOT_HEX = "#3C8527";
    private static final String DARK_TOAST_TEXT_HEX = "#F8FAFC";
    private static final String LIGHT_TOAST_TEXT_HEX = "#0F172A";
    private static final String DARK_TOAST_BORDER_HEX = "#334155";
    private static final String LIGHT_TOAST_BORDER_HEX = "#CBD5E1";

    private CaliberBackNavAndForensicsHelper() {}

    public enum SurfaceState {
        MODAL_SHEET,
        SESSION_DRAWER,
        FIND_IN_SCROLLBACK,
        FILE_ATTACH_SELECTOR,
        TERMINAL_ROOT
    }

    public enum BackAction {
        IGNORED_DEDUP,
        POP_MODAL_SHEET,
        CLOSE_SESSION_DRAWER,
        CLOSE_FIND_IN_SCROLLBACK,
        CLOSE_FILE_ATTACH_SELECTOR,
        SHOW_FLOATING_EXIT_TOAST,
        EXIT_APP
    }

    public record BackDecision(
            BackAction action,
            boolean nextExitArmed,
            long nextExitArmedAtMs,
            boolean shouldConsume) {}

    public static BackDecision evaluateBackSwipe(
            SurfaceState current,
            long nowElapsedMs,
            long lastHandledElapsedMs,
            boolean exitArmed,
            long exitArmedAtMs) {
        if (lastHandledElapsedMs > 0L
                && nowElapsedMs >= lastHandledElapsedMs
                && (nowElapsedMs - lastHandledElapsedMs) < BACK_DEDUP_WINDOW_MS) {
            return new BackDecision(BackAction.IGNORED_DEDUP, exitArmed, exitArmedAtMs, true);
        }
        SurfaceState effective = (current != null) ? current : SurfaceState.TERMINAL_ROOT;
        switch (effective) {
            case MODAL_SHEET:
                return new BackDecision(BackAction.POP_MODAL_SHEET, false, -1L, true);
            case SESSION_DRAWER:
                return new BackDecision(BackAction.CLOSE_SESSION_DRAWER, false, -1L, true);
            case FIND_IN_SCROLLBACK:
                return new BackDecision(BackAction.CLOSE_FIND_IN_SCROLLBACK, false, -1L, true);
            case FILE_ATTACH_SELECTOR:
                return new BackDecision(BackAction.CLOSE_FILE_ATTACH_SELECTOR, false, -1L, true);
            case TERMINAL_ROOT:
            default:
                if (exitArmed
                        && exitArmedAtMs > 0L
                        && nowElapsedMs >= exitArmedAtMs
                        && (nowElapsedMs - exitArmedAtMs) <= EXIT_CONFIRM_WINDOW_MS) {
                    return new BackDecision(BackAction.EXIT_APP, false, -1L, true);
                }
                return new BackDecision(
                        BackAction.SHOW_FLOATING_EXIT_TOAST, true, nowElapsedMs, true);
        }
    }

    public static String classifyExitReason(String androidReason, int status) {
        String norm =
                (androidReason == null)
                        ? "REASON_OTHER"
                        : androidReason.trim().toUpperCase(Locale.ROOT);
        if ("REASON_SIGNALED".equals(norm) && status == 9) {
            return "ACTIONABLE_OOM_SIGKILL_9";
        }
        switch (norm) {
            case "REASON_CRASH":
            case "REASON_CRASH_NATIVE":
            case "REASON_ANR":
            case "REASON_LOW_MEMORY":
            case "REASON_EXCESSIVE_RESOURCE_USAGE":
            case "REASON_INITIALIZATION_FAILURE":
            case "REASON_FREEZER":
                return "ACTIONABLE_" + norm;
            case "REASON_EXIT_SELF":
            case "REASON_USER_REQUESTED":
            case "REASON_USER_STOPPED":
            case "REASON_PACKAGE_STATE_CHANGE":
            case "REASON_PACKAGE_UPDATED":
            case "REASON_PERMISSION_CHANGE":
                return "BENIGN_LIFECYCLE";
            default:
                return norm.isEmpty() ? "OBSERVED_REASON_OTHER" : ("OBSERVED_" + norm);
        }
    }

    public static byte[] encodeProcessStateSummary(
            String sessionTag, String themeMode, int cols, int rows) {
        String safeSession = sanitizeToken(sessionTag, "none", 28);
        String safeTheme = sanitizeToken(themeMode, "system", 12).toLowerCase(Locale.ROOT);
        int safeCols = clampRange(cols, 1, 999);
        int safeRows = clampRange(rows, 1, 999);
        String summary =
                String.format(
                        Locale.ROOT,
                        "app=ct;sess=%s;theme=%s;grid=%dx%d",
                        safeSession,
                        safeTheme,
                        safeCols,
                        safeRows);
        byte[] bytes = summary.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= MAX_PROCESS_SUMMARY_BYTES) {
            return bytes;
        }
        byte[] truncated = new byte[MAX_PROCESS_SUMMARY_BYTES];
        System.arraycopy(bytes, 0, truncated, 0, MAX_PROCESS_SUMMARY_BYTES);
        return truncated;
    }

    public static boolean publishProcessStateSummary(
            Context ctx, String sessionTag, String themeMode, int cols, int rows) {
        if (ctx == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return false;
        }
        byte[] payload = encodeProcessStateSummary(sessionTag, themeMode, cols, rows);
        return Api30Forensics.tryPublishSummary(ctx, payload);
    }

    public static String floatingExitToastSurfaceHex(boolean dark) {
        return dark ? DARK_TOAST_SURFACE_HEX : LIGHT_TOAST_SURFACE_HEX;
    }

    public static String floatingExitToastDotHex(boolean dark) {
        return dark ? DARK_TOAST_DOT_HEX : LIGHT_TOAST_DOT_HEX;
    }

    public static String floatingExitToastTextHex(boolean dark) {
        return dark ? DARK_TOAST_TEXT_HEX : LIGHT_TOAST_TEXT_HEX;
    }

    public static String floatingExitToastBorderHex(boolean dark) {
        return dark ? DARK_TOAST_BORDER_HEX : LIGHT_TOAST_BORDER_HEX;
    }

    private static String sanitizeToken(String raw, String fallback, int maxLen) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        String trimmed = raw.trim();
        StringBuilder sb = new StringBuilder(Math.min(maxLen, trimmed.length()));
        for (int i = 0; i < trimmed.length() && sb.length() < maxLen; i++) {
            char c = trimmed.charAt(i);
            boolean allowed =
                    (c >= 'a' && c <= 'z')
                            || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9')
                            || c == '.'
                            || c == '_'
                            || c == '-'
                            || c == ':';
            if (allowed) {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? fallback : sb.toString();
    }

    private static int clampRange(int value, int min, int max) {
        if (value < min) {
            return min;
        }
        return Math.min(value, max);
    }

    @TargetApi(Build.VERSION_CODES.R)
    private static final class Api30Forensics {
        static boolean tryPublishSummary(Context ctx, byte[] payload) {
            try {
                Object svc = ctx.getSystemService(Context.ACTIVITY_SERVICE);
                if (svc instanceof ActivityManager am) {
                    am.setProcessStateSummary(payload);
                    return true;
                }
            } catch (Throwable ignored) {
                // Safe no-op on restricted profiles or JVM stub environments.
            }
            return false;
        }
    }
}
