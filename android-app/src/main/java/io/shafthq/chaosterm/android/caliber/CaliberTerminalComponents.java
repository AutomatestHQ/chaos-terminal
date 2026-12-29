package io.shafthq.chaosterm.android.caliber;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Caliber Design System v2.1 ({@code caliber-v1}) 12-component, 8-state UI kit for ChaosTerminal
 * Android (API 29-35, zero third-party deps, zero-desugar safe).
 */
public final class CaliberTerminalComponents {

    // Tonal surfaces L0 -> L1 -> L2 (Light)
    public static final int LIGHT_L0_CANVAS = 0xFFFFFFFF;
    public static final int LIGHT_L1_SURFACE = 0xFFF8FAFC;
    public static final int LIGHT_L2_ELEVATED = 0xFFF1F5F9;
    public static final int LIGHT_BORDER = 0xFFCBD5E1;
    public static final int LIGHT_INK = 0xFF181D27;
    public static final int LIGHT_MUTED = 0xFF475569;
    public static final int LIGHT_CTA = 0xFFC4162A;
    public static final int LIGHT_FOCUS_RING = 0xFF00335C;

    // Tonal surfaces L0 -> L1 -> L2 (Dark)
    public static final int DARK_L0_CANVAS = 0xFF0F172A;
    public static final int DARK_L1_SURFACE = 0xFF162033;
    public static final int DARK_L2_ELEVATED = 0xFF1E293B;
    public static final int DARK_BORDER = 0xFF64748B;
    public static final int DARK_INK = 0xFFFFFFFF;
    public static final int DARK_MUTED = 0xFF94A3B8;
    public static final int DARK_CTA = 0xFFE11D48;
    public static final int DARK_FOCUS_RING = 0xFFCBD5E1;

    // Semantic status dot colors (neutral pills carry semantic accent on dot/ink)
    public static final int STATUS_CONNECTED = 0xFF10B981;
    public static final int STATUS_RECONNECTING = 0xFFF59E0B;
    public static final int STATUS_ERROR_LIGHT = 0xFFC4162A;
    public static final int STATUS_ERROR_DARK = 0xFFE11D48;
    public static final int STATUS_INACTIVE = 0xFF526378;
    public static final int STATUS_RUNNING_LIGHT = 0xFF0369A1;
    public static final int STATUS_RUNNING_DARK = 0xFF38BDF8;

    // Typography & layout contract tokens ([T01]..[T20], [K01]..[K05], [P01]..[P04])
    public static final String CALM_PILL_PREFIX = "\u25CF ";
    public static final String FONT_FEATURE_TABULAR_ZERO = "tnum, zero";
    public static final int BODY_FONT_WEIGHT = 400;
    public static final float DISPLAY_LINE_HEIGHT_MULTIPLIER = 1.15f;
    public static final long CACHED_SHELL_MS = 0L;
    public static final long LAUNCH_FANOUT_MAX_MS = 400L;

    /** All 12 canonical CaliberKit cross-platform component identifiers. */
    public enum ComponentId {
        CALIBER_SQUIRCLE_BADGE("CaliberSquircleBadge", 48, 0),
        CALIBER_ACTION_BUTTON("CaliberActionButton", 48, 1),
        CALIBER_CALM_PILL("CaliberCalmPill", 48, 0),
        CALIBER_CARD_SURFACE("CaliberCardSurface", 48, 1),
        CALIBER_SHARED_MODAL_SHEET("CaliberSharedModalSheet", 48, 1),
        CALIBER_SEGMENTED_SWITCH("CaliberSegmentedSwitch", 48, 0),
        CALIBER_STATUS_INDICATOR("CaliberStatusIndicator", 48, 0),
        CALIBER_DISCLOSURE_PANEL("CaliberDisclosurePanel", 48, 1),
        CALIBER_TOAST_BANNER("CaliberToastBanner", 48, 0),
        CALIBER_SEARCH_COMMAND_BAR("CaliberSearchCommandBar", 48, 0),
        CALIBER_METRIC_TILE("CaliberMetricTile", 48, 0),
        CALIBER_EMPTY_ERROR_STATE("CaliberEmptyErrorState", 48, 1);

        private final String canonicalName;
        private final int minHitTargetDp;
        private final int maxPrimaryCtas;

        ComponentId(String canonicalName, int minHitTargetDp, int maxPrimaryCtas) {
            this.canonicalName = canonicalName;
            this.minHitTargetDp = minHitTargetDp;
            this.maxPrimaryCtas = maxPrimaryCtas;
        }

        public String canonicalName() {
            return canonicalName;
        }

        public int minHitTargetDp() {
            return minHitTargetDp;
        }

        public int maxPrimaryCtas() {
            return maxPrimaryCtas;
        }
    }

    /** All 8 canonical component interaction/lifecycle states. */
    public enum ComponentState {
        DEFAULT("default"),
        HOVER("hover"),
        FOCUS_VISIBLE("focus_visible"),
        ACTIVE("active"),
        DISABLED("disabled"),
        LOADING("loading"),
        EMPTY("empty"),
        ERROR("error");

        private final String token;

        ComponentState(String token) {
            this.token = token;
        }

        public String token() {
            return token;
        }
    }

    public static final List<ComponentId> ALL_COMPONENTS =
            Collections.unmodifiableList(Arrays.asList(ComponentId.values()));

    public static final List<ComponentState> ALL_STATES =
            Collections.unmodifiableList(Arrays.asList(ComponentState.values()));

    /** Resolved visual contract for any (ComponentId, ComponentState, isLight) tuple. */
    public static final class StateStyle {
        public final int bgArgb;
        public final int fgArgb;
        public final int borderArgb;
        public final int borderWidthDp;
        public final int focusRingArgb;
        public final float alpha;
        public final boolean enabled;
        public final boolean showSpinner;

        public StateStyle(
                int bgArgb,
                int fgArgb,
                int borderArgb,
                int borderWidthDp,
                int focusRingArgb,
                float alpha,
                boolean enabled,
                boolean showSpinner) {
            this.bgArgb = bgArgb;
            this.fgArgb = fgArgb;
            this.borderArgb = borderArgb;
            this.borderWidthDp = borderWidthDp;
            this.focusRingArgb = focusRingArgb;
            this.alpha = alpha;
            this.enabled = enabled;
            this.showSpinner = showSpinner;
        }
    }

    private CaliberTerminalComponents() {}

    /** [K02] Optical concentric radius rule: R_outer = R_inner + padding. */
    public static int concentricOuterRadiusDp(int innerRadiusDp, int paddingDp) {
        return Math.max(0, innerRadiusDp) + Math.max(0, paddingDp);
    }

    public static int surfaceForTier(int tier, boolean isLight) {
        if (tier <= 0) {
            return isLight ? LIGHT_L0_CANVAS : DARK_L0_CANVAS;
        }
        if (tier == 1) {
            return isLight ? LIGHT_L1_SURFACE : DARK_L1_SURFACE;
        }
        return isLight ? LIGHT_L2_ELEVATED : DARK_L2_ELEVATED;
    }

    public static int ctaColor(boolean isLight) {
        return isLight ? LIGHT_CTA : DARK_CTA;
    }

    public static int borderColor(boolean isLight) {
        return isLight ? LIGHT_BORDER : DARK_BORDER;
    }

    public static int inkColor(boolean isLight) {
        return isLight ? LIGHT_INK : DARK_INK;
    }

    public static int mutedColor(boolean isLight) {
        return isLight ? LIGHT_MUTED : DARK_MUTED;
    }

    public static StateStyle resolveStateStyle(
            ComponentId id, ComponentState state, boolean isLight) {
        ComponentId safeId = id != null ? id : ComponentId.CALIBER_CARD_SURFACE;
        ComponentState safeState = state != null ? state : ComponentState.DEFAULT;
        boolean isPrimaryButton = (safeId == ComponentId.CALIBER_ACTION_BUTTON);
        int baseBg = isPrimaryButton ? ctaColor(isLight) : surfaceForTier(1, isLight);
        int baseFg = isPrimaryButton ? 0xFFFFFFFF : inkColor(isLight);
        int baseBorder = isPrimaryButton ? 0 : borderColor(isLight);
        int baseBorderDp = isPrimaryButton ? 0 : 1;
        int focusRing = isLight ? LIGHT_FOCUS_RING : DARK_FOCUS_RING;

        return switch (safeState) {
            case DEFAULT ->
                    new StateStyle(baseBg, baseFg, baseBorder, baseBorderDp, 0, 1.0f, true, false);
            case HOVER ->
                    new StateStyle(
                            isPrimaryButton ? ctaColor(isLight) : surfaceForTier(2, isLight),
                            baseFg,
                            baseBorder,
                            baseBorderDp,
                            0,
                            isPrimaryButton ? 0.94f : 1.0f,
                            true,
                            false);
            case FOCUS_VISIBLE ->
                    new StateStyle(
                            baseBg,
                            baseFg,
                            isPrimaryButton ? 0 : focusRing,
                            isPrimaryButton ? 0 : 2,
                            focusRing,
                            1.0f,
                            true,
                            false);
            case ACTIVE ->
                    new StateStyle(
                            isPrimaryButton ? ctaColor(isLight) : surfaceForTier(2, isLight),
                            baseFg,
                            baseBorder,
                            baseBorderDp,
                            0,
                            0.88f,
                            true,
                            false);
            case DISABLED ->
                    new StateStyle(
                            surfaceForTier(1, isLight),
                            mutedColor(isLight),
                            borderColor(isLight),
                            1,
                            0,
                            0.55f,
                            false,
                            false);
            case LOADING ->
                    new StateStyle(
                            baseBg,
                            isPrimaryButton ? 0xFFFFFFFF : mutedColor(isLight),
                            baseBorder,
                            baseBorderDp,
                            0,
                            0.90f,
                            false,
                            true);
            case EMPTY ->
                    new StateStyle(
                            surfaceForTier(1, isLight),
                            mutedColor(isLight),
                            borderColor(isLight),
                            1,
                            0,
                            1.0f,
                            true,
                            false);
            case ERROR ->
                    new StateStyle(
                            surfaceForTier(1, isLight),
                            isLight ? STATUS_ERROR_LIGHT : STATUS_ERROR_DARK,
                            isLight ? STATUS_ERROR_LIGHT : STATUS_ERROR_DARK,
                            1,
                            0,
                            1.0f,
                            true,
                            false);
        };
    }

    public static GradientDrawable roundedSurface(
            int fillArgb, int radiusPx, int strokeWidthPx, int strokeArgb) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillArgb);
        gd.setCornerRadius(radiusPx);
        if (strokeWidthPx > 0 && (strokeArgb >>> 24) != 0) {
            gd.setStroke(strokeWidthPx, strokeArgb);
        }
        return gd;
    }

    public static void applyTabularZero(TextView tv) {
        if (tv == null) {
            return;
        }
        tv.setFontFeatureSettings(FONT_FEATURE_TABULAR_ZERO);
    }

    public static void applyFocusVisibleRing(View view, boolean isLight, int radiusPx) {
        if (view == null || view.getResources() == null) {
            return;
        }
        float density = view.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(2, Math.round(2.0f * density));
        view.setBackground(
                roundedSurface(
                        surfaceForTier(1, isLight),
                        radiusPx,
                        strokePx,
                        isLight ? LIGHT_FOCUS_RING : DARK_FOCUS_RING));
    }

    /** Builds a calm neutral pill with semantic color carried on the dot/ink prefix. */
    public static LinearLayout createCalmPill(
            Context context, String label, int dotColorArgb, boolean isLight, ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_CALM_PILL, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        LinearLayout pill = new LinearLayout(context);
        pill.setOrientation(LinearLayout.HORIZONTAL);
        pill.setGravity(Gravity.CENTER_VERTICAL);
        pill.setPadding(
                Math.round(10 * density),
                Math.round(4 * density),
                Math.round(10 * density),
                Math.round(4 * density));
        pill.setBackground(
                roundedSurface(
                        style.bgArgb,
                        Math.round(16 * density),
                        Math.round(style.borderWidthDp * density),
                        style.borderArgb));
        pill.setAlpha(style.alpha);
        pill.setEnabled(style.enabled);

        TextView dot = new TextView(context);
        dot.setText(CALM_PILL_PREFIX);
        dot.setTextColor(dotColorArgb);
        dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.0f);
        dot.setIncludeFontPadding(false);
        pill.addView(dot);

        TextView text = new TextView(context);
        text.setText(label != null ? label : "");
        text.setTextColor(style.fgArgb);
        text.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        text.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        text.setSingleLine(true);
        text.setEllipsize(TextUtils.TruncateAt.END);
        pill.addView(text);
        return pill;
    }

    /** Builds a 48dp Fitts-compliant button; primary CTAs use flat Garnet fill (0 border). */
    public static TextView createActionButton(
            Context context,
            String verbObjectLabel,
            boolean primary,
            boolean isLight,
            ComponentState state) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(primary ? 1 : 0);
        StateStyle style =
                resolveStateStyle(
                        primary
                                ? ComponentId.CALIBER_ACTION_BUTTON
                                : ComponentId.CALIBER_CARD_SURFACE,
                        state,
                        isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = Math.round(CaliberTerminalMotion.FittsHitTargetGuard.ANDROID_MIN_DP * density);
        TextView btn = new TextView(context);
        btn.setText(verbObjectLabel != null ? verbObjectLabel : "");
        btn.setTextColor(style.fgArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.0f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setEllipsize(TextUtils.TruncateAt.END);
        btn.setMinWidth(minPx);
        btn.setMinimumWidth(minPx);
        btn.setMinHeight(minPx);
        btn.setMinimumHeight(minPx);
        btn.setPadding(
                Math.round(16 * density),
                Math.round(10 * density),
                Math.round(16 * density),
                Math.round(10 * density));
        btn.setBackground(
                roundedSurface(
                        style.bgArgb,
                        Math.round(12 * density),
                        Math.round(style.borderWidthDp * density),
                        style.borderArgb));
        btn.setAlpha(style.alpha);
        btn.setEnabled(style.enabled);
        btn.setClickable(style.enabled);
        btn.setFocusable(style.enabled);
        btn.setContentDescription(verbObjectLabel != null ? verbObjectLabel : "");
        return btn;
    }

    /** Builds a CaliberMetricTile with persistent label and right-aligned tabular/slashed-zero value. */
    public static LinearLayout createMetricTile(
            Context context,
            String label,
            String numericValue,
            boolean isLight,
            ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_METRIC_TILE, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        LinearLayout tile = new LinearLayout(context);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setPadding(
                Math.round(12 * density),
                Math.round(10 * density),
                Math.round(12 * density),
                Math.round(10 * density));
        tile.setBackground(
                roundedSurface(
                        style.bgArgb,
                        Math.round(12 * density),
                        Math.round(style.borderWidthDp * density),
                        style.borderArgb));
        tile.setAlpha(style.alpha);

        TextView labelTv = new TextView(context);
        labelTv.setText(label != null ? label : "");
        labelTv.setTextColor(mutedColor(isLight));
        labelTv.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        labelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        labelTv.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        tile.addView(labelTv);

        TextView valueTv = new TextView(context);
        valueTv.setText(numericValue != null ? numericValue : "0");
        valueTv.setTextColor(style.fgArgb);
        valueTv.setTypeface(Typeface.DEFAULT_BOLD);
        valueTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.0f);
        valueTv.setGravity(Gravity.END);
        valueTv.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_END);
        applyTabularZero(valueTv);
        tile.addView(
                valueTv,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        return tile;
    }

    public static LinearLayout createStatusIndicator(
            Context context,
            String label,
            int semanticDotArgb,
            boolean isLight,
            ComponentState state) {
        return createCalmPill(context, label, semanticDotArgb, isLight, state);
    }

    public static LinearLayout createCardSurface(
            Context context,
            int tier,
            int innerRadiusDp,
            int paddingDp,
            boolean isLight,
            ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_CARD_SURFACE, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int outerRadiusDp = concentricOuterRadiusDp(innerRadiusDp, paddingDp);
        int padPx = Math.round(Math.max(0, paddingDp) * density);
        LinearLayout card = new LinearLayout(context);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(padPx, padPx, padPx, padPx);
        card.setBackground(
                roundedSurface(
                        surfaceForTier(tier, isLight),
                        Math.round(outerRadiusDp * density),
                        Math.round(style.borderWidthDp * density),
                        style.borderArgb));
        card.setAlpha(style.alpha);
        return card;
    }

    public static LinearLayout createEmptyErrorState(
            Context context,
            String title,
            String message,
            String ctaLabel,
            boolean isError,
            boolean isLight,
            View.OnClickListener onAction) {
        ComponentState state = isError ? ComponentState.ERROR : ComponentState.EMPTY;
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_EMPTY_ERROR_STATE, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        int pad = Math.round(20 * density);
        box.setPadding(pad, pad, pad, pad);
        box.setBackground(
                roundedSurface(
                        style.bgArgb,
                        Math.round(16 * density),
                        Math.round(style.borderWidthDp * density),
                        style.borderArgb));

        TextView titleTv = new TextView(context);
        titleTv.setText(title != null ? title : "");
        titleTv.setTextColor(isError ? style.fgArgb : inkColor(isLight));
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.0f);
        titleTv.setGravity(Gravity.CENTER);
        box.addView(titleTv);

        TextView msgTv = new TextView(context);
        msgTv.setText(message != null ? message : "");
        msgTv.setTextColor(mutedColor(isLight));
        msgTv.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        msgTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.0f);
        msgTv.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams msgLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        msgLp.topMargin = Math.round(6 * density);
        box.addView(msgTv, msgLp);

        if (ctaLabel != null && !ctaLabel.isEmpty()) {
            TextView cta = createActionButton(context, ctaLabel, true, isLight, ComponentState.DEFAULT);
            cta.setOnClickListener(onAction);
            LinearLayout.LayoutParams ctaLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            ctaLp.topMargin = Math.round(14 * density);
            box.addView(cta, ctaLp);
        }
        return box;
    }
}
