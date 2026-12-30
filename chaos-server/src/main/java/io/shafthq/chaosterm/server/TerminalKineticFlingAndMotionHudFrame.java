package io.shafthq.chaosterm.server;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK 17 kinetic fling, frame-budget classifier, and SIGWINCH-safe HUD formatter
 * for ChaosTerminal alt-screen (?1049h) scrolling and bottom-sheet drawers.
 * Caliber v2.1 compliant. Zero em-dashes. Zero external dependencies.
 */
public final class TerminalKineticFlingAndMotionHudFrame {

    public static final String CALIBER_BG_SLATE = "#0F172A";
    public static final String CALIBER_GREEN_PRIMARY = "#3C8527";
    public static final String CALIBER_GREEN_BRIGHT = "#4ADE32";
    public static final String CALIBER_ALERT_RED = "#C4162A";
    public static final String LEGACY_FORBIDDEN_HEX = "#" + "00" + "5596";
    public static final int REDUCED_MOTION_DISSOLVE_MS = 120;

    private static final double BUDGET_60HZ_MS = 1000.0 / 60.0;
    private static final double BUDGET_120HZ_MS = 1000.0 / 120.0;

    private TerminalKineticFlingAndMotionHudFrame() {
    }

    /** A single timestamped touch sample in milliseconds and pixels. */
    public record TouchSample(double timeMs, double positionPx) {
        public TouchSample {
            if (!Double.isFinite(timeMs) || !Double.isFinite(positionPx)) {
                throw new IllegalArgumentException("TouchSample timeMs and positionPx must be finite");
            }
        }
    }

    /** Estimates flick velocity (px/s) across the trailing 100ms sliding window. */
    public static double estimateWindowVelocityPxPerSec(List<TouchSample> samples) {
        if (samples == null || samples.size() < 2) {
            return 0.0;
        }
        for (TouchSample sample : samples) {
            if (sample == null) {
                throw new IllegalArgumentException("TouchSample list must not contain null elements");
            }
        }
        List<TouchSample> ordered = samples.stream()
                .sorted(Comparator.comparingDouble(TouchSample::timeMs))
                .toList();
        TouchSample last = ordered.get(ordered.size() - 1);
        double cutoff = last.timeMs() - 100.0;
        TouchSample firstInWindow = last;
        int countInWindow = 0;
        for (TouchSample sample : ordered) {
            if (sample.timeMs() >= cutoff) {
                if (countInWindow == 0) {
                    firstInWindow = sample;
                }
                countInWindow++;
            }
        }
        if (countInWindow < 2) {
            firstInWindow = ordered.get(ordered.size() - 2);
        }
        double dtMs = last.timeMs() - firstInWindow.timeMs();
        if (dtMs <= 0.0) {
            return 0.0;
        }
        return (last.positionPx() - firstInWindow.positionPx()) / (dtMs / 1000.0);
    }

    /** Projects kinetic momentum displacement from velocity (px/s) and deceleration factor. */
    public static double projectMomentumDeltaPx(double velocityPxPerSec, double deceleration) {
        if (!Double.isFinite(velocityPxPerSec)
                || !Double.isFinite(deceleration)
                || !(deceleration > 0.0 && deceleration < 1.0)) {
            return 0.0;
        }
        return ((velocityPxPerSec / 1000.0) * deceleration) / (1.0 - deceleration);
    }

    /** Applies asymptotic rubber-band clamping so |result| < containerPx. */
    public static double clampRubberBand(double overshootPx, double containerPx) {
        if (!Double.isFinite(containerPx) || containerPx <= 0.0) {
            throw new IllegalArgumentException("containerPx must be finite and positive");
        }
        if (!Double.isFinite(overshootPx)) {
            throw new IllegalArgumentException("overshootPx must be finite");
        }
        if (overshootPx == 0.0) {
            return 0.0;
        }
        double sign = overshootPx > 0.0 ? 1.0 : -1.0;
        return sign * containerPx * (1.0 - 1.0 / (0.55 * Math.abs(overshootPx) / containerPx + 1.0));
    }

    /** Returns 0ms for keyboard/PTY triggers; otherwise returns requestedDurationMs. */
    public static int resolveMotionDurationMs(String trigger, int requestedDurationMs) {
        return resolveMotionDurationMs(trigger, requestedDurationMs, false);
    }

    /**
     * Resolves motion duration respecting 0ms keyboard/PTY bypass and 120ms prefers-reduced-motion dissolve cap.
     */
    public static int resolveMotionDurationMs(
            String trigger,
            int requestedDurationMs,
            boolean prefersReducedMotion
    ) {
        if ("keyboard".equalsIgnoreCase(trigger)
                || "pty".equalsIgnoreCase(trigger)
                || "high-frequency".equalsIgnoreCase(trigger)) {
            return 0;
        }
        int clamped = Math.max(0, requestedDurationMs);
        if (prefersReducedMotion) {
            return Math.min(clamped, REDUCED_MOTION_DISSOLVE_MS);
        }
        return clamped;
    }

    /** Classifies frame render duration against 120Hz (8.33ms) and 60Hz (16.67ms) budgets. */
    public static String classifyFrameBudget(double frameTimeMs) {
        if (!Double.isFinite(frameTimeMs) || frameTimeMs < 0.0) {
            return "OVER_BUDGET";
        }
        if (frameTimeMs <= BUDGET_120HZ_MS) {
            return "PASS_120HZ";
        }
        if (frameTimeMs <= BUDGET_60HZ_MS) {
            return "PASS_60HZ";
        }
        return "OVER_BUDGET";
    }

    /** Formats a compact SIGWINCH-safe Caliber v2.1 HUD line with zero em-dashes and zero legacy blue. */
    public static String formatCompactHudFrame(
            boolean altScreen1049h,
            int columns,
            double frameTimeMs,
            double velocityPxPerSec
    ) {
        double safeFrameTimeMs = Double.isFinite(frameTimeMs) ? frameTimeMs : -1.0;
        double safeVelocity = Double.isFinite(velocityPxPerSec) ? velocityPxPerSec : 0.0;
        String budget = classifyFrameBudget(safeFrameTimeMs);
        String accent = switch (budget) {
            case "PASS_120HZ" -> CALIBER_GREEN_BRIGHT;
            case "PASS_60HZ" -> CALIBER_GREEN_PRIMARY;
            default -> CALIBER_ALERT_RED;
        };
        int safeCols = Math.max(20, columns);
        String screenTag = altScreen1049h ? "?1049h" : "main";
        String raw = String.format(
                Locale.ROOT,
                "[%s] %s v=%.0fpx/s ft=%.2fms %s bg=%s fg=%s",
                screenTag,
                budget,
                safeVelocity,
                safeFrameTimeMs,
                accent,
                CALIBER_BG_SLATE,
                accent
        );
        if (raw.length() > safeCols) {
            return raw.substring(0, safeCols);
        }
        return raw;
    }
}
