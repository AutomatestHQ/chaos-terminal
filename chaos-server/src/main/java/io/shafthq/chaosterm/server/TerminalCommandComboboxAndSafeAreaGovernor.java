// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Clean-room governor for ChaosTerminal mobile command/session switcher Combobox (DT17),
 * Android cutout/IME SafeArea insets (DT13), 48dp touch targets (DT08), tabular-nums
 * RTT/uptime clock strip (DT03), <= 180ms capped drawer stagger (DT14), and C1 spring
 * velocity continuity (DT18). Keeps alt-screen ?1049h buffers SIGWINCH-free and <= 16 KiB.
 */
public final class TerminalCommandComboboxAndSafeAreaGovernor {

    public static final int MAX_PAYLOAD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_ANDROID_TOUCH_DP = 48;
    public static final int MIN_TOUCH_GAP_DP = 8;
    public static final double MAX_STAGGER_MS = 180.0;

    private TerminalCommandComboboxAndSafeAreaGovernor() {
    }

    public record SessionItem(String id, String label, String group) {
        public SessionItem {
            Objects.requireNonNull(id, "id");
            if (id.isBlank()) {
                throw new IllegalArgumentException("id must not be blank");
            }
            Objects.requireNonNull(label, "label");
            Objects.requireNonNull(group, "group");
        }
    }

    public record ComboboxSnapshot(
            String query,
            boolean isComposing,
            boolean expanded,
            int activeIndex,
            List<SessionItem> matches,
            String ariaActiveDescendantId,
            boolean committed) {
        public ComboboxSnapshot {
            Objects.requireNonNull(query, "query");
            Objects.requireNonNull(matches, "matches");
            matches = List.copyOf(matches);
        }
    }

    public record SafeAreaInsetsDp(
            int statusBarTop,
            int displayCutoutTop,
            int navBarBottom,
            int imeBottom) {
        public SafeAreaInsetsDp {
            if (statusBarTop < 0 || displayCutoutTop < 0 || navBarBottom < 0 || imeBottom < 0) {
                throw new IllegalArgumentException("SafeArea insets must be non-negative");
            }
        }

        public int effectiveTop() {
            return Math.max(statusBarTop, displayCutoutTop);
        }

        public int effectiveBottom() {
            return Math.max(navBarBottom, imeBottom);
        }

        public int usableHeight(int viewportHeightDp) {
            if (viewportHeightDp < 0) {
                throw new IllegalArgumentException("viewportHeightDp must be non-negative: " + viewportHeightDp);
            }
            long usable = (long) viewportHeightDp - effectiveTop() - effectiveBottom();
            return usable <= 0L ? 0 : (int) Math.min(Integer.MAX_VALUE, usable);
        }
    }

    public record ClockStripMetrics(long rttMs, long uptimeSeconds, String formatted, boolean tabularNums) {
        public ClockStripMetrics {
            if (rttMs < 0L) {
                throw new IllegalArgumentException("rttMs must be non-negative: " + rttMs);
            }
            if (uptimeSeconds < 0L) {
                throw new IllegalArgumentException("uptimeSeconds must be non-negative: " + uptimeSeconds);
            }
            Objects.requireNonNull(formatted, "formatted");
        }
    }

    public record DrawerMotionState(double positionPx, double velocityPxPerSec, double targetPx) {
        public DrawerMotionState {
            if (!Double.isFinite(positionPx)
                    || !Double.isFinite(velocityPxPerSec)
                    || !Double.isFinite(targetPx)) {
                throw new IllegalArgumentException("DrawerMotionState values must be finite");
            }
        }
    }

    /**
     * Fuzzy subsequence match (case-insensitive) for mobile command/session switching.
     */
    public static boolean fuzzyMatch(String candidate, String query) {
        if (candidate == null) {
            return false;
        }
        if (query == null) {
            return true;
        }
        String c = candidate.toLowerCase(Locale.ROOT);
        String q = query.trim().toLowerCase(Locale.ROOT);
        if (q.isEmpty()) {
            return true;
        }
        int qi = 0;
        for (int ci = 0; ci < c.length() && qi < q.length(); ci++) {
            if (c.charAt(ci) == q.charAt(qi)) {
                qi++;
            }
        }
        return qi == q.length();
    }

    /**
     * Computes next WAI-ARIA 1.2 Combobox state while enforcing IME isComposing guard.
     */
    public static ComboboxSnapshot reduceCombobox(
            List<SessionItem> items,
            String query,
            boolean isComposing,
            int requestedIndex,
            boolean enterPressed) {
        Objects.requireNonNull(items, "items");
        String safeQuery = query == null ? "" : query;
        List<SessionItem> matches = new ArrayList<>();
        for (SessionItem item : items) {
            Objects.requireNonNull(item, "item");
            if (fuzzyMatch(item.label(), safeQuery) || fuzzyMatch(item.id(), safeQuery)) {
                matches.add(item);
            }
        }
        int active = matches.isEmpty() ? -1 : Math.floorMod(requestedIndex, matches.size());
        String activeId = active >= 0 ? matches.get(active).id() : "";
        boolean committed = enterPressed && !isComposing && active >= 0;
        return new ComboboxSnapshot(safeQuery, isComposing, !matches.isEmpty(), active, matches, activeId, committed);
    }

    /**
     * Checks that a touch control obeys DT08 (>= 48dp target, >= 8dp spacing).
     */
    public static boolean isTouchTargetCompliant(int sizeDp, int gapDp) {
        return sizeDp >= MIN_ANDROID_TOUCH_DP && gapDp >= MIN_TOUCH_GAP_DP;
    }

    /**
     * Produces fixed-width tabular-nums RTT/uptime clock strip (DT03).
     */
    public static ClockStripMetrics formatClockStrip(long rttMs, long uptimeSeconds) {
        if (rttMs < 0L) {
            throw new IllegalArgumentException("rttMs must be non-negative: " + rttMs);
        }
        if (uptimeSeconds < 0L) {
            throw new IllegalArgumentException("uptimeSeconds must be non-negative: " + uptimeSeconds);
        }
        long clampedRtt = Math.min(9999L, rttMs);
        long hours = (uptimeSeconds / 3600L) % 100L;
        long mins = (uptimeSeconds / 60L) % 60L;
        long secs = uptimeSeconds % 60L;
        String text = String.format(Locale.ROOT, "RTT %04dms | UP %02d:%02d:%02d", clampedRtt, hours, mins, secs);
        return new ClockStripMetrics(clampedRtt, uptimeSeconds, text, true);
    }

    /**
     * Caps per-item stagger delay so total cascade across N items never exceeds 180ms (DT14).
     */
    public static double cappedDrawerStaggerMs(int itemCount, double requestedStepMs) {
        if (itemCount < 0) {
            throw new IllegalArgumentException("itemCount must be non-negative: " + itemCount);
        }
        if (!Double.isFinite(requestedStepMs) || requestedStepMs < 0.0) {
            throw new IllegalArgumentException("requestedStepMs must be finite and non-negative: " + requestedStepMs);
        }
        if (itemCount <= 1) {
            return 0.0;
        }
        double maxStep = MAX_STAGGER_MS / (itemCount - 1);
        return Math.min(requestedStepMs, maxStep);
    }

    /**
     * Retargets an active drawer spring with C1 velocity continuity (DT18).
     */
    public static DrawerMotionState retargetDrawerSpring(DrawerMotionState current, double newTargetPx) {
        Objects.requireNonNull(current, "current");
        if (!Double.isFinite(newTargetPx)) {
            throw new IllegalArgumentException("newTargetPx must be finite: " + newTargetPx);
        }
        return new DrawerMotionState(current.positionPx(), current.velocityPxPerSec(), newTargetPx);
    }

    /**
     * Verifies ?1049h-safe SIGWINCH-free payload stays within the 16 KiB frame cap.
     */
    public static boolean isSigwinchFreePayloadWithinCap(String frameText) {
        Objects.requireNonNull(frameText, "frameText");
        if (containsAltScreenPrivateCsi(frameText)) {
            return false;
        }
        int bytes = frameText.getBytes(StandardCharsets.UTF_8).length;
        return bytes <= Math.min(MAX_PAYLOAD_BYTES, MAX_MTLS_FRAME_BYTES);
    }

    private static boolean containsAltScreenPrivateCsi(String text) {
        int len = text.length();
        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            int paramStart;
            if (c == '\u001B' && i + 2 < len && text.charAt(i + 1) == '[' && text.charAt(i + 2) == '?') {
                paramStart = i + 3;
            } else if (c == '\u009B' && i + 1 < len && text.charAt(i + 1) == '?') {
                paramStart = i + 2;
            } else {
                continue;
            }
            int j = paramStart;
            int currentParam = 0;
            boolean hasDigits = false;
            boolean matchedMode = false;
            while (j < len) {
                char ch = text.charAt(j);
                if (ch >= '0' && ch <= '9') {
                    hasDigits = true;
                    currentParam = currentParam > 10_000 ? 10_000 : (currentParam * 10) + (ch - '0');
                    j++;
                } else if (ch == ';') {
                    if (hasDigits && (currentParam == 1049 || currentParam == 1047 || currentParam == 47)) {
                        matchedMode = true;
                    }
                    currentParam = 0;
                    hasDigits = false;
                    j++;
                } else if (ch == 'h' || ch == 'l') {
                    if (hasDigits && (currentParam == 1049 || currentParam == 1047 || currentParam == 47)) {
                        matchedMode = true;
                    }
                    if (matchedMode) {
                        return true;
                    }
                    i = j;
                    break;
                } else {
                    i = j - 1;
                    break;
                }
            }
            if (j >= len) {
                break;
            }
        }
        return false;
    }
}
