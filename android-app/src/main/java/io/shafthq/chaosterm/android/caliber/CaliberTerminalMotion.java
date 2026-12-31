package io.shafthq.chaosterm.android.caliber;

import android.animation.TimeInterpolator;
import android.content.Context;
import android.provider.Settings;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.view.animation.PathInterpolator;
import android.widget.HorizontalScrollView;
import android.widget.ScrollView;

/**
 * Caliber Design System v2.1 ({@code caliber-v1}) motion physics and UX law guards [11]..[20]
 * for ChaosTerminal Android (API 29-35, zero third-party deps, zero-desugar safe).
 */
public final class CaliberTerminalMotion {

    public static final String GEOMETRY_ID = "caliber-v1";
    public static final String CALIBER_VERSION = "2.1";
    public static final float MAX_BLUR_PX = 8.0f;

    /** Lazy holder so pure JVM tests can exercise motion laws without triggering android.jar stubs. */
    private static final class EaseOutHolder {
        static final TimeInterpolator INSTANCE =
                new PathInterpolator(0.22f, 1.0f, 0.36f, 1.0f);
    }

    private CaliberTerminalMotion() {}

    /** Shared smooth ease-out curve for low-frequency Caliber transitions. */
    public static TimeInterpolator caliberEaseOut() {
        return EaseOutHolder.INSTANCE;
    }

    /** Reads system {@code ANIMATOR_DURATION_SCALE == 0} safely on API 29-35. */
    public static boolean isReducedMotionEnabled(Context context) {
        if (context == null) {
            return false;
        }
        try {
            float scale =
                    Settings.Global.getFloat(
                            context.getContentResolver(),
                            Settings.Global.ANIMATOR_DURATION_SCALE,
                            1.0f);
            return scale == 0.0f;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /** [11] ConfirmPulse: 220ms subtle confirmation scale pulse (never from 0). */
    public static final class ConfirmPulse {
        public static final long DURATION_MS = 220L;
        public static final float SCALE_PEAK = 1.035f;
        public static final float SCALE_REST = 1.0f;

        private ConfirmPulse() {}

        public static long resolveDurationMs(boolean reducedMotion) {
            return reducedMotion ? 0L : DURATION_MS;
        }

        /**
         * Disables child and padding clipping on a non-scrolling container hosting
         * {@code ConfirmPulse} targets so the {@value #SCALE_PEAK}x border is never clipped.
         */
        public static void disableClipping(ViewGroup container) {
            if (container == null) {
                return;
            }
            container.setClipChildren(false);
            container.setClipToPadding(false);
        }

        /**
         * Ensures the immediate parent {@link ViewGroup} does not clip a pulsing target's
         * {@value #SCALE_PEAK}x border while keeping scroll/pull-to-refresh viewports bounded.
         */
        public static void ensureUnclippedParent(View view) {
            if (view == null) {
                return;
            }
            ViewParent parent = view.getParent();
            if (parent instanceof ViewGroup vg) {
                if (vg instanceof CaliberPullToRefreshLayout
                        || vg instanceof ScrollView
                        || vg instanceof HorizontalScrollView) {
                    vg.setClipToPadding(false);
                    return;
                }
                disableClipping(vg);
            }
        }

        public static void apply(View view, boolean reducedMotion) {
            if (view == null) {
                return;
            }
            view.animate().cancel();
            if (reducedMotion) {
                view.setScaleX(SCALE_REST);
                view.setScaleY(SCALE_REST);
                view.setAlpha(1.0f);
                return;
            }
            ensureUnclippedParent(view);
            long halfMs = DURATION_MS / 2L;
            view.setAlpha(1.0f);
            view.animate()
                    .scaleX(SCALE_PEAK)
                    .scaleY(SCALE_PEAK)
                    .setDuration(halfMs)
                    .setInterpolator(caliberEaseOut())
                    .withEndAction(
                            () ->
                                    view.animate()
                                            .scaleX(SCALE_REST)
                                            .scaleY(SCALE_REST)
                                            .setDuration(halfMs)
                                            .setInterpolator(caliberEaseOut())
                                            .start())
                    .start();
        }
    }

    /** [12] SharedElementMorph: 320ms sheet/pill morph without detaching PTY fd or resizing PTY. */
    public static final class SharedElementMorph {
        public static final long DURATION_MS = 320L;
        public static final boolean DETACHES_PTY_FD = false;
        public static final int SIGWINCH_COUNT = 0;

        private SharedElementMorph() {}

        public static long resolveDurationMs(boolean reducedMotion) {
            return reducedMotion ? 0L : DURATION_MS;
        }

        public static float interpolate(float from, float to, float fraction) {
            float t = Math.max(0.0f, Math.min(1.0f, fraction));
            return from + (to - from) * t;
        }

        public static void applySheetExpand(View view, float startOffsetPx, boolean reducedMotion) {
            if (view == null) {
                return;
            }
            view.animate().cancel();
            if (reducedMotion) {
                view.setTranslationY(0.0f);
                view.setAlpha(1.0f);
                return;
            }
            view.setTranslationY(startOffsetPx);
            view.setAlpha(0.85f);
            view.animate()
                    .translationY(0.0f)
                    .alpha(1.0f)
                    .setDuration(DURATION_MS)
                    .setInterpolator(caliberEaseOut())
                    .start();
        }
    }

    /** [13] OpticalIconSwap: 180ms opacity + 0.92 -> 1.0 scale icon cross-fade. */
    public static final class OpticalIconSwap {
        public static final long DURATION_MS = 180L;
        public static final float SCALE_FROM = 0.92f;
        public static final float SCALE_TO = 1.0f;

        private OpticalIconSwap() {}

        public static long resolveDurationMs(boolean reducedMotion) {
            return reducedMotion ? 0L : DURATION_MS;
        }

        public static void apply(View view, boolean reducedMotion) {
            if (view == null) {
                return;
            }
            view.animate().cancel();
            if (reducedMotion) {
                view.setScaleX(SCALE_TO);
                view.setScaleY(SCALE_TO);
                view.setAlpha(1.0f);
                return;
            }
            view.setScaleX(SCALE_FROM);
            view.setScaleY(SCALE_FROM);
            view.setAlpha(0.0f);
            view.animate()
                    .scaleX(SCALE_TO)
                    .scaleY(SCALE_TO)
                    .alpha(1.0f)
                    .setDuration(DURATION_MS)
                    .setInterpolator(caliberEaseOut())
                    .start();
        }
    }

    /** [14] RubberBandBoundary: d' = (0.55 * |d| * R) / (|d| + 0.55 * R), overflow-safe. */
    public static final class RubberBandBoundary {
        public static final double RESISTANCE_C = 0.55d;

        private RubberBandBoundary() {}

        public static double compute(double distance, double dimension) {
            if (!Double.isFinite(distance) || !Double.isFinite(dimension) || dimension <= 0.0d) {
                return 0.0d;
            }
            double absD = Math.abs(distance);
            if (absD == 0.0d) {
                return 0.0d;
            }
            double mag;
            if (absD >= dimension) {
                double ratio = dimension / absD;
                mag = (RESISTANCE_C * dimension) / (1.0d + RESISTANCE_C * ratio);
            } else {
                double ratio = absD / dimension;
                mag = (RESISTANCE_C * absD) / (ratio + RESISTANCE_C);
            }
            return distance < 0.0d ? -mag : mag;
        }
    }

    /** [15] MaskedDirectionalReveal: restrained directional fade + RTL-aware settle. */
    public static final class MaskedDirectionalReveal {
        public static final long DURATION_MS = 240L;
        public static final float OFFSET_DP = 12.0f;

        public enum Direction {
            UP,
            DOWN,
            START,
            END
        }

        private MaskedDirectionalReveal() {}

        public static long resolveDurationMs(boolean reducedMotion) {
            return reducedMotion ? 0L : DURATION_MS;
        }

        public static float resolveOffsetPx(float density, boolean reducedMotion) {
            if (reducedMotion || !Float.isFinite(density) || density <= 0.0f) {
                return 0.0f;
            }
            return OFFSET_DP * density;
        }

        public static float resolveStartTranslationX(
                Direction direction, float density, boolean reducedMotion, boolean isRtl) {
            if (reducedMotion) {
                return 0.0f;
            }
            float offset = resolveOffsetPx(density, false);
            Direction dir = direction != null ? direction : Direction.UP;
            return switch (dir) {
                case START -> isRtl ? -offset : offset;
                case END -> isRtl ? offset : -offset;
                case UP, DOWN -> 0.0f;
            };
        }

        public static float resolveStartTranslationY(
                Direction direction, float density, boolean reducedMotion) {
            if (reducedMotion) {
                return 0.0f;
            }
            float offset = resolveOffsetPx(density, false);
            Direction dir = direction != null ? direction : Direction.UP;
            return switch (dir) {
                case UP -> offset;
                case DOWN -> -offset;
                case START, END -> 0.0f;
            };
        }

        public static void apply(
                View view, Direction direction, float density, boolean reducedMotion) {
            if (view == null) {
                return;
            }
            view.animate().cancel();
            if (reducedMotion) {
                view.setTranslationX(0.0f);
                view.setTranslationY(0.0f);
                view.setAlpha(1.0f);
                return;
            }
            boolean isRtl = view.getLayoutDirection() == View.LAYOUT_DIRECTION_RTL;
            view.setTranslationX(resolveStartTranslationX(direction, density, false, isRtl));
            view.setTranslationY(resolveStartTranslationY(direction, density, false));
            view.setAlpha(0.0f);
            view.animate()
                    .translationX(0.0f)
                    .translationY(0.0f)
                    .alpha(1.0f)
                    .setDuration(DURATION_MS)
                    .setInterpolator(caliberEaseOut())
                    .start();
        }
    }

    /** [16] StagedFocusScrim: staged scrim + sheet entrance with blur capped at 8px. */
    public static final class StagedFocusScrim {
        public static final long SCRIM_ENTER_MS = 180L;
        public static final long SHEET_ENTER_MS = 260L;
        public static final float TARGET_ALPHA = 0.60f;
        public static final float MAX_BLUR_PX = CaliberTerminalMotion.MAX_BLUR_PX;

        private StagedFocusScrim() {}

        public static float clampBlurPx(float requestedBlurPx) {
            if (!Float.isFinite(requestedBlurPx) || requestedBlurPx <= 0.0f) {
                return 0.0f;
            }
            return Math.min(MAX_BLUR_PX, requestedBlurPx);
        }

        public static void apply(View scrim, View sheet, float sheetOffsetPx, boolean reducedMotion) {
            if (scrim != null) {
                scrim.animate().cancel();
                if (reducedMotion) {
                    scrim.setAlpha(TARGET_ALPHA);
                } else {
                    scrim.setAlpha(0.0f);
                    scrim.animate()
                            .alpha(TARGET_ALPHA)
                            .setDuration(SCRIM_ENTER_MS)
                            .setInterpolator(caliberEaseOut())
                            .start();
                }
            }
            if (sheet != null) {
                sheet.animate().cancel();
                if (reducedMotion) {
                    sheet.setTranslationY(0.0f);
                    sheet.setAlpha(1.0f);
                } else {
                    sheet.setTranslationY(sheetOffsetPx);
                    sheet.setAlpha(0.9f);
                    sheet.animate()
                            .translationY(0.0f)
                            .alpha(1.0f)
                            .setDuration(SHEET_ENTER_MS)
                            .setInterpolator(caliberEaseOut())
                            .start();
                }
            }
        }
    }

    /**
     * [17] FrequencyZeroGate: 0ms for PTY output, keybar strokes, command palette navigation,
     * arrow/tab modifiers, and reduced-motion paths. Zero SIGWINCH and blur capped at 8px.
     */
    public static final class FrequencyZeroGate {
        public static final long HIGH_FREQ_DURATION_MS = 0L;
        public static final int SIGWINCH_COUNT = 0;
        public static final float MAX_BLUR_PX = CaliberTerminalMotion.MAX_BLUR_PX;

        public enum PathKind {
            PTY_OUTPUT(true),
            KEYBAR_KEYSTROKE(true),
            COMMAND_PALETTE_NAV(true),
            ARROW_NAV(true),
            TAB_MODIFIER(true),
            LOW_FREQ_CONFIRM(false),
            LOW_FREQ_SHEET(false),
            LOW_FREQ_ICON(false);

            private final boolean highFrequency;

            PathKind(boolean highFrequency) {
                this.highFrequency = highFrequency;
            }

            public boolean isHighFrequency() {
                return highFrequency;
            }
        }

        private FrequencyZeroGate() {}

        public static long durationMs(PathKind kind, long nominalMs, boolean reducedMotion) {
            if (reducedMotion || kind == null || kind.isHighFrequency() || nominalMs <= 0L) {
                return HIGH_FREQ_DURATION_MS;
            }
            return Math.min(nominalMs, DohertyFlowBudget.MAX_SETTLE_MS);
        }

        public static boolean allowsSigwinch(PathKind kind) {
            return false;
        }

        public static float sanitizedBlurPx(float requestedBlurPx) {
            return StagedFocusScrim.clampBlurPx(requestedBlurPx);
        }
    }

    /** [18] FittsHitTargetGuard: 48dp Android / 48pt iOS house default (exceeds 44pt HIG) / 40px Web / 36px Desktop. */
    public static final class FittsHitTargetGuard {
        public static final int ANDROID_MIN_DP = 48;
        public static final int IOS_MIN_PT = 48;
        public static final int WEB_MIN_PX = 40;
        public static final int DESKTOP_MIN_PX = 36;

        private FittsHitTargetGuard() {}

        public static boolean meetsAndroidFloorDp(int sizeDp) {
            return sizeDp >= ANDROID_MIN_DP;
        }

        public static int expandInsetPx(int currentSizePx, int minTargetPx) {
            long diff = (long) minTargetPx - Math.max(0, currentSizePx);
            return diff <= 0L ? 0 : (int) ((diff + 1L) / 2L);
        }

        public static void enforceMinTouchTarget(View view) {
            if (view == null || view.getResources() == null) {
                return;
            }
            float density = view.getResources().getDisplayMetrics().density;
            int minPx = Math.round(ANDROID_MIN_DP * density);
            if (view.getMinimumWidth() < minPx) {
                view.setMinimumWidth(minPx);
            }
            if (view.getMinimumHeight() < minPx) {
                view.setMinimumHeight(minPx);
            }
        }
    }

    /** [19] HicksProgressiveDisclosure: at most 1 primary CTA per card/sheet/screen. */
    public static final class HicksProgressiveDisclosure {
        public static final int PRIMARY_CTA_MAX = 1;

        private HicksProgressiveDisclosure() {}

        public static boolean isValidPrimaryCtaCount(int primaryCtaCount) {
            return primaryCtaCount >= 0 && primaryCtaCount <= PRIMARY_CTA_MAX;
        }

        public static int requireSinglePrimaryCta(int primaryCtaCount) {
            if (!isValidPrimaryCtaCount(primaryCtaCount)) {
                throw new IllegalArgumentException(
                        "Hick's Law violation: primaryCtaCount="
                                + primaryCtaCount
                                + " exceeds PRIMARY_CTA_MAX="
                                + PRIMARY_CTA_MAX);
            }
            return primaryCtaCount;
        }
    }

    /** [20] DohertyFlowBudget: <= 100ms sync ack feedback, <= 380ms settle (spec ceiling 400ms). */
    public static final class DohertyFlowBudget {
        public static final long MAX_ACK_MS = 100L;
        public static final long MAX_SETTLE_MS = 380L;
        public static final long SPEC_CEILING_MS = 400L;

        private DohertyFlowBudget() {}

        public static boolean isWithinAckBudget(long ackMs) {
            return ackMs >= 0L && ackMs <= MAX_ACK_MS;
        }

        public static boolean isWithinSettleBudget(long settleMs) {
            return settleMs >= 0L && settleMs <= MAX_SETTLE_MS;
        }

        public static void requireWithinBudget(long ackMs, long settleMs) {
            if (!isWithinAckBudget(ackMs)) {
                throw new IllegalArgumentException(
                        "Doherty ack budget exceeded: " + ackMs + "ms (max " + MAX_ACK_MS + "ms)");
            }
            if (!isWithinSettleBudget(settleMs)) {
                throw new IllegalArgumentException(
                        "Doherty settle budget exceeded: "
                                + settleMs
                                + "ms (max "
                                + MAX_SETTLE_MS
                                + "ms)");
            }
        }
    }
}
