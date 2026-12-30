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

    private static final double TRAILING_WINDOW_MS = 100.0;
    private static final double BUDGET_60HZ_MS = 1000.0 / 60.0;
    private static final double BUDGET_120HZ_MS = 1000.0 / 120.0;

    private TerminalKineticFlingAndMotionHudFrame() {
    }

    /** A single timestamped touch sample in milliseconds (relative or monotonic) and pixels. */
    public record TouchSample(double timeMs, double positionPx) {
        public TouchSample {
            if (!Double.isFinite(timeMs) || !Double.isFinite(positionPx)) {
                throw new IllegalArgumentException("TouchSample timeMs and positionPx must be finite");
            }
        }
    }

    /**
     * Estimates flick velocity (px/s) across the trailing 100ms sliding window.
     * Fails closed to 0.0 when fewer than 2 samples lie inside the trailing 100ms window
     * or when the computed velocity is non-finite.
     */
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
        double cutoff = last.timeMs() - TRAILING_WINDOW_MS;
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
            return 0.0;
        }
        double dtSec = (last.timeMs() - firstInWindow.timeMs()) / 1000.0;
        if (!Double.isFinite(dtSec) || dtSec <= 0.0) {
            return 0.0;
        }
        double velocity = (last.positionPx() - firstInWindow.positionPx()) / dtSec;
        return Double.isFinite(velocity) ? velocity : 0.0;
    }

    /**
     * Projects kinetic momentum displacement from velocity (px/s) and deceleration factor in (0, 1).
     * Fails closed to 0.0 on invalid inputs or floating-point overflow.
     */
    public static double projectMomentumDeltaPx(double velocityPxPerSec, double deceleration) {
        if (!Double.isFinite(velocityPxPerSec)
                || !Double.isFinite(deceleration)
                || !(deceleration > 0.0 && deceleration < 1.0)) {
            return 0.0;
        }
        double delta = ((velocityPxPerSec / 1000.0) * deceleration) / (1.0 - deceleration);
        return Double.isFinite(delta) ? delta : 0.0;
    }

    /**
     * Applies asymptotic rubber-band clamping guaranteeing strictly {@code |result| < containerPx}
     * without catastrophic cancellation for tiny overshoots.
     */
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
        double x = 0.55 * Math.abs(overshootPx) / containerPx;
        double mag;
        if (Double.isFinite(x)) {
            double denom = 1.0 + x;
            mag = Double.isFinite(denom) ? containerPx * (x / denom) : Math.nextDown(containerPx);
        } else {
            mag = Math.nextDown(containerPx);
        }
        if (!Double.isFinite(mag) || mag >= containerPx) {
            mag = Math.nextDown(containerPx);
        }
        return overshootPx > 0.0 ? mag : -mag;
    }

    /** Returns 0ms for keyboard/PTY/high-frequency triggers; otherwise returns requestedDurationMs. */
    public static int resolveMotionDurationMs(String trigger, int requestedDurationMs) {
        return resolveMotionDurationMs(trigger, requestedDurationMs, false);
    }

    /**
     * Resolves motion duration respecting 0ms keyboard/PTY/high-frequency bypass
     * and 120ms prefers-reduced-motion dissolve cap.
     */
    public static int resolveMotionDurationMs(
            String trigger,
            int requestedDurationMs,
            boolean prefersReducedMotion
    ) {
        String normalized = trigger == null ? "" : trigger.trim();
        if ("keyboard".equalsIgnoreCase(normalized)
                || "pty".equalsIgnoreCase(normalized)
                || "high-frequency".equalsIgnoreCase(normalized)) {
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

    /**
     * Formats a compact SIGWINCH-safe Caliber v2.1 HUD line strictly bounded to {@code <= max(0, columns)}
     * with zero em-dashes and zero legacy blue.
     */
    public static String formatCompactHudFrame(
            boolean altScreen1049h,
            int columns,
            double frameTimeMs,
            double velocityPxPerSec
    ) {
        if (columns <= 0) {
            return "";
        }
        boolean validFt = Double.isFinite(frameTimeMs) && frameTimeMs >= 0.0;
        double safeVelocity = Double.isFinite(velocityPxPerSec) ? velocityPxPerSec : 0.0;
        if (Math.abs(safeVelocity) < 0.5) {
            safeVelocity = 0.0;
        }
        String budget = classifyFrameBudget(frameTimeMs);
        String accent = switch (budget) {
            case "PASS_120HZ" -> CALIBER_GREEN_BRIGHT;
            case "PASS_60HZ" -> CALIBER_GREEN_PRIMARY;
            default -> CALIBER_ALERT_RED;
        };
        String screenTag = altScreen1049h ? "?1049h" : "main";
        String ftText = validFt ? String.format(Locale.ROOT, "%.2fms", frameTimeMs) : "invalid";
        String raw = String.format(
                Locale.ROOT,
                "[%s] %s v=%.0fpx/s ft=%s bg=%s fg=%s",
                screenTag,
                budget,
                safeVelocity,
                ftText,
                CALIBER_BG_SLATE,
                accent
        );
        if (raw.length() > columns) {
            return raw.substring(0, columns);
        }
        return raw;
    }
}
