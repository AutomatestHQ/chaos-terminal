package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Pure-JDK 17 ChaosTerminal gesture-anchor & SIGWINCH-free drawer transition guard.
 * Preserves frozen v4.3.5 / versionCode=31 invariants across 60Hz and 120Hz mobile displays.
 */
public final class TerminalDrawerAnchorAndSigwinchGuardFrame {

    private static final Set<String> FOUR_STATUS_KEYS = Set.of("ACTIVE", "IDLE", "RUNNING", "ALERT");
    private static final String FORBIDDEN_HEX = ("#" + "005596");

    private TerminalDrawerAnchorAndSigwinchGuardFrame() {
    }

    public record DrawerGestureSample(
            double headerDriftPx,
            double modifierRowDriftPx,
            int sigwinchCountDuringDrag,
            int refreshHz,
            double worstFrameTimeMs,
            double settleDurationMs,
            boolean hardwareKeyboardTrigger,
            boolean reducedMotionEnabled,
            String statusKey,
            String accentHex) {
    }

    public record GuardReport(boolean ok, double frameBudgetMs, List<String> violations) {
    }

    public static double frameBudgetMs(int refreshHz) {
        return refreshHz >= 120 ? (1000.0 / 120.0) : (1000.0 / 60.0);
    }

    public static GuardReport verify(DrawerGestureSample sample) {
        Objects.requireNonNull(sample, "sample");
        List<String> violations = new ArrayList<>();
        double budget = frameBudgetMs(sample.refreshHz());

        if (!Double.isFinite(sample.headerDriftPx())
                || !Double.isFinite(sample.modifierRowDriftPx())
                || Math.abs(sample.headerDriftPx()) > 0.0
                || Math.abs(sample.modifierRowDriftPx()) > 0.0) {
            violations.add("HUD_OR_MODIFIER_ANCHOR_DRIFT");
        }
        if (sample.sigwinchCountDuringDrag() != 0) {
            violations.add("SIGWINCH_REFLOW_DURING_DRAWER_GESTURE");
        }
        if (!Double.isFinite(sample.worstFrameTimeMs())
                || sample.worstFrameTimeMs() < 0.0
                || sample.worstFrameTimeMs() > budget + 0.05) {
            violations.add("FRAME_BUDGET_EXCEEDED");
        }
        if ((sample.hardwareKeyboardTrigger() || sample.reducedMotionEnabled())
                && (!Double.isFinite(sample.settleDurationMs()) || sample.settleDurationMs() != 0.0)) {
            violations.add("INSTANT_ZERO_MS_SNAP_REQUIRED");
        } else if (!Double.isFinite(sample.settleDurationMs())
                || sample.settleDurationMs() < 0.0
                || sample.settleDurationMs() > 320.0) {
            violations.add("DRAWER_SETTLE_OUT_OF_BOUNDS");
        }

        String key = sample.statusKey() == null ? "" : sample.statusKey().trim().toUpperCase(Locale.ROOT);
        if (!FOUR_STATUS_KEYS.contains(key)) {
            violations.add("INVALID_FOUR_COLOR_STATUS_KEY");
        }
        String hex = sample.accentHex() == null ? "" : sample.accentHex().trim().toUpperCase(Locale.ROOT);
        if (hex.equals(FORBIDDEN_HEX)) {
            violations.add("FORBIDDEN_LEGACY_BLUE_HEX");
        }

        return new GuardReport(violations.isEmpty(), Math.round(budget * 100.0) / 100.0,
                Collections.unmodifiableList(violations));
    }
}
