package io.shafthq.chaosterm.android.caliber;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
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
    public static final int LIGHT_INTERACTIVE_BORDER = 0xFF526378;
    public static final int LIGHT_INK = 0xFF181D27;
    public static final int LIGHT_MUTED = 0xFF475569;
    public static final int LIGHT_CTA = 0xFFC4162A;
    public static final int LIGHT_FOCUS_RING = 0xFF00335C;

    // Tonal surfaces L0 -> L1 -> L2 (Dark)
    public static final int DARK_L0_CANVAS = 0xFF0F172A;
    public static final int DARK_L1_SURFACE = 0xFF162033;
    public static final int DARK_L2_ELEVATED = 0xFF1E293B;
    public static final int DARK_BORDER = 0xFF64748B;
    public static final int DARK_INTERACTIVE_BORDER = 0xFF64748B;
    public static final int DARK_INK = 0xFFFFFFFF;
    public static final int DARK_MUTED = 0xFF94A3B8;
    // Reserved strictly for dark CTA button fill.
    public static final int DARK_CTA = 0xFFE11D48;
    public static final int DARK_FOCUS_RING = 0xFFCBD5E1;

    // Non-PTY 3-size chrome typography scale (Caliber v2.1: 14 / 12.5 / 11sp)
    public static final float CHROME_TEXT_PRIMARY_SP = 14.0f;
    public static final float CHROME_TEXT_SECONDARY_SP = 12.5f;
    public static final float CHROME_TEXT_META_SP = 11.0f;

    // Semantic status dot & error text colors split by polarity (matches ThemePalette)
    public static final int STATUS_CONNECTED_LIGHT = 0xFF15803D;
    public static final int STATUS_CONNECTED_DARK = 0xFF22C55E;
    public static final int STATUS_RECONNECTING_LIGHT = 0xFFB45309;
    public static final int STATUS_RECONNECTING_DARK = 0xFFF59E0B;
    public static final int STATUS_ERROR_LIGHT = 0xFFC4162A;
    public static final int STATUS_ERROR_DARK_TEXT = 0xFFF87171;
    public static final int STATUS_INACTIVE_LIGHT = 0xFF526378;
    public static final int STATUS_INACTIVE_DARK = 0xFF64748B;
    public static final int STATUS_RUNNING_LIGHT = 0xFF0369A1;
    public static final int STATUS_RUNNING_DARK = 0xFF38BDF8;

    // Typography & layout contract tokens ([T01]..[T20], [K01]..[K05], [P01]..[P04])
    public static final String CALM_PILL_PREFIX = "\u25CF ";
    public static final String FONT_FEATURE_TABULAR_ZERO = "tnum, zero";
    public static final int BODY_FONT_WEIGHT = 400;
    public static final float DISPLAY_LINE_HEIGHT_MULTIPLIER = 1.15f;
    public static final long CACHED_SHELL_MS = 0L;
    public static final long LAUNCH_FANOUT_MAX_MS = 400L;

    /** Callback when a segment in {@link #createSegmentedSwitch} is tapped. */
    public interface OnSegmentSelectedListener {
        void onSegmentSelected(int index);
    }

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

    /** WCAG 2.2 SC 1.4.11 >= 3.0:1 interactive control border (#64748B dark / #526378 light). */
    public static int interactiveBorderColor(boolean isLight) {
        return isLight ? LIGHT_INTERACTIVE_BORDER : DARK_INTERACTIVE_BORDER;
    }

    public static int inkColor(boolean isLight) {
        return isLight ? LIGHT_INK : DARK_INK;
    }

    public static int mutedColor(boolean isLight) {
        return isLight ? LIGHT_MUTED : DARK_MUTED;
    }

    public static int statusConnectedColor(boolean isLight) {
        return isLight ? STATUS_CONNECTED_LIGHT : STATUS_CONNECTED_DARK;
    }

    public static int statusReconnectingColor(boolean isLight) {
        return isLight ? STATUS_RECONNECTING_LIGHT : STATUS_RECONNECTING_DARK;
    }

    public static int statusErrorColor(boolean isLight) {
        return isLight ? STATUS_ERROR_LIGHT : STATUS_ERROR_DARK_TEXT;
    }

    public static int statusInactiveColor(boolean isLight) {
        return isLight ? STATUS_INACTIVE_LIGHT : STATUS_INACTIVE_DARK;
    }

    public static int statusRunningColor(boolean isLight) {
        return isLight ? STATUS_RUNNING_LIGHT : STATUS_RUNNING_DARK;
    }

    public static StateStyle resolveStateStyle(
            ComponentId id, ComponentState state, boolean isLight) {
        return resolveStateStyle(id, state, isLight, 1);
    }

    public static StateStyle resolveStateStyle(
            ComponentId id, ComponentState state, boolean isLight, int tier) {
        ComponentId safeId = id != null ? id : ComponentId.CALIBER_CARD_SURFACE;
        ComponentState safeState = state != null ? state : ComponentState.DEFAULT;
        boolean isPrimaryButton = (safeId == ComponentId.CALIBER_ACTION_BUTTON);
        int baseBg = isPrimaryButton ? ctaColor(isLight) : surfaceForTier(tier, isLight);
        int hoverBg =
                isPrimaryButton
                        ? ctaColor(isLight)
                        : surfaceForTier(Math.max(tier, 2), isLight);
        int baseFg = isPrimaryButton ? 0xFFFFFFFF : inkColor(isLight);
        int baseBorder = isPrimaryButton ? 0 : borderColor(isLight);
        int baseBorderDp = isPrimaryButton ? 0 : 1;
        int focusRing = isLight ? LIGHT_FOCUS_RING : DARK_FOCUS_RING;
        int errorColor = statusErrorColor(isLight);

        return switch (safeState) {
            case DEFAULT ->
                    new StateStyle(baseBg, baseFg, baseBorder, baseBorderDp, 0, 1.0f, true, false);
            case HOVER ->
                    new StateStyle(
                            hoverBg,
                            baseFg,
                            baseBorder,
                            baseBorderDp,
                            0,
                            isPrimaryButton ? 0.94f : 1.0f,
                            true,
                            false);
            case FOCUS_VISIBLE ->
                    new StateStyle(baseBg, baseFg, focusRing, 2, focusRing, 1.0f, true, false);
            case ACTIVE ->
                    new StateStyle(hoverBg, baseFg, baseBorder, baseBorderDp, 0, 0.88f, true, false);
            case DISABLED ->
                    new StateStyle(
                            surfaceForTier(tier, isLight),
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
                            surfaceForTier(tier, isLight),
                            mutedColor(isLight),
                            borderColor(isLight),
                            1,
                            0,
                            1.0f,
                            true,
                            false);
            case ERROR ->
                    new StateStyle(
                            surfaceForTier(tier, isLight),
                            errorColor,
                            errorColor,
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

    private static int dpPx(float density, float dp) {
        return Math.round(dp * density);
    }

    private static int minTouchPx(float density) {
        return dpPx(density, CaliberTerminalMotion.FittsHitTargetGuard.ANDROID_MIN_DP);
    }

    private static ProgressBar createSpinner(Context context, float density) {
        ProgressBar pb = new ProgressBar(context, null, android.R.attr.progressBarStyleSmall);
        pb.setIndeterminate(true);
        int sizePx = dpPx(density, 14.0f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(sizePx, sizePx);
        lp.setMarginEnd(dpPx(density, 6.0f));
        pb.setLayoutParams(lp);
        return pb;
    }

    private static void applyContainerState(
            View view, StateStyle style, float density, float radiusDp) {
        int strokePx =
                style.borderWidthDp > 0
                        ? Math.max(1, dpPx(density, style.borderWidthDp))
                        : 0;
        view.setBackground(
                roundedSurface(style.bgArgb, dpPx(density, radiusDp), strokePx, style.borderArgb));
        view.setAlpha(style.alpha);
        view.setEnabled(style.enabled);
    }

    private static TextView createDotView(Context context, int dotColorArgb, float density) {
        TextView dot = new TextView(context);
        dot.setText(CALM_PILL_PREFIX.trim());
        dot.setTextColor(dotColorArgb);
        dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.0f);
        dot.setIncludeFontPadding(false);
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(dpPx(density, 4.0f));
        dot.setLayoutParams(lp);
        return dot;
    }

    /** [1/12] Builds a 48dp CaliberSquircleBadge with tabular/slashed-zero numerals. */
    public static LinearLayout createSquircleBadge(
            Context context, String label, boolean isLight, ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_SQUIRCLE_BADGE, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        LinearLayout badge = new LinearLayout(context);
        badge.setOrientation(LinearLayout.HORIZONTAL);
        badge.setGravity(Gravity.CENTER);
        badge.setMinimumWidth(minPx);
        badge.setMinimumHeight(minPx);
        badge.setPadding(dpPx(density, 10), dpPx(density, 6), dpPx(density, 10), dpPx(density, 6));
        applyContainerState(badge, style, density, 12.0f);

        if (style.showSpinner) {
            badge.addView(createSpinner(context, density));
        }
        TextView tv = new TextView(context);
        tv.setText(label != null ? label : "");
        tv.setTextColor(style.fgArgb);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.0f);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        applyTabularZero(tv);
        badge.addView(tv);
        return badge;
    }

    /** [2/12] Builds a 48dp Fitts-compliant button; primary CTAs use flat fill (2dp ring on focus). */
    public static LinearLayout createActionButton(
            Context context,
            String verbObjectLabel,
            boolean primary,
            int containerPrimaryCtaCount,
            boolean isLight,
            ComponentState state) {
        if (primary) {
            if (containerPrimaryCtaCount
                    != CaliberTerminalMotion.HicksProgressiveDisclosure.PRIMARY_CTA_MAX) {
                throw new IllegalArgumentException(
                        "Hick's Law violation: primary button requires containerPrimaryCtaCount="
                                + CaliberTerminalMotion.HicksProgressiveDisclosure.PRIMARY_CTA_MAX
                                + ", got "
                                + containerPrimaryCtaCount);
            }
        } else {
            CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
                    containerPrimaryCtaCount);
        }
        StateStyle style =
                resolveStateStyle(
                        primary
                                ? ComponentId.CALIBER_ACTION_BUTTON
                                : ComponentId.CALIBER_CARD_SURFACE,
                        state,
                        isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        LinearLayout btn = new LinearLayout(context);
        btn.setOrientation(LinearLayout.HORIZONTAL);
        btn.setGravity(Gravity.CENTER);
        btn.setMinimumWidth(minPx);
        btn.setMinimumHeight(minPx);
        btn.setPadding(dpPx(density, 16), dpPx(density, 10), dpPx(density, 16), dpPx(density, 10));
        applyContainerState(btn, style, density, 12.0f);
        btn.setClickable(style.enabled);
        btn.setFocusable(style.enabled);
        btn.setContentDescription(verbObjectLabel != null ? verbObjectLabel : "");

        if (style.showSpinner) {
            btn.addView(createSpinner(context, density));
        }
        TextView tv = new TextView(context);
        tv.setText(verbObjectLabel != null ? verbObjectLabel : "");
        tv.setTextColor(style.fgArgb);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.0f);
        tv.setGravity(Gravity.CENTER);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        btn.addView(tv);
        return btn;
    }

    /** [3/12] Builds a 48dp-minimum calm neutral pill with semantic color on the dot prefix. */
    public static LinearLayout createCalmPill(
            Context context, String label, int dotColorArgb, boolean isLight, ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_CALM_PILL, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        LinearLayout pill = new LinearLayout(context);
        pill.setOrientation(LinearLayout.HORIZONTAL);
        pill.setGravity(Gravity.CENTER_VERTICAL);
        pill.setMinimumWidth(minPx);
        pill.setMinimumHeight(minPx);
        pill.setPadding(dpPx(density, 10), dpPx(density, 6), dpPx(density, 10), dpPx(density, 6));
        applyContainerState(pill, style, density, 16.0f);

        if (style.showSpinner) {
            pill.addView(createSpinner(context, density));
        } else {
            pill.addView(createDotView(context, dotColorArgb, density));
        }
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

    /** [4/12] Builds a concentric tonal card surface applying {@code style.bgArgb} and Hick's guard. */
    public static LinearLayout createCardSurface(
            Context context,
            int tier,
            int innerRadiusDp,
            int paddingDp,
            int containerPrimaryCtaCount,
            boolean isLight,
            ComponentState state) {
        return createCardSurface(
                context,
                tier,
                innerRadiusDp,
                paddingDp,
                containerPrimaryCtaCount,
                isLight,
                state,
                true);
    }

    private static LinearLayout createCardSurface(
            Context context,
            int tier,
            int innerRadiusDp,
            int paddingDp,
            int containerPrimaryCtaCount,
            boolean isLight,
            ComponentState state,
            boolean showCardSpinner) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
                containerPrimaryCtaCount);
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_CARD_SURFACE, state, isLight, tier);
        float density = context.getResources().getDisplayMetrics().density;
        int outerRadiusDp = concentricOuterRadiusDp(innerRadiusDp, paddingDp);
        int padPx = dpPx(density, Math.max(0, paddingDp));
        LinearLayout card = new LinearLayout(context);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(padPx, padPx, padPx, padPx);
        applyContainerState(card, style, density, outerRadiusDp);
        if (showCardSpinner && style.showSpinner) {
            card.addView(createSpinner(context, density));
        }
        return card;
    }

    /** [5/12] Builds a modal sheet container with explicit 48dp close button and Hick's guard. */
    public static LinearLayout createSharedModalSheet(
            Context context,
            String title,
            int containerPrimaryCtaCount,
            boolean isLight,
            ComponentState state,
            View.OnClickListener onClose) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
                containerPrimaryCtaCount);
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_SHARED_MODAL_SHEET, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        String safeTitle = title != null ? title : "";

        LinearLayout sheet = new LinearLayout(context);
        sheet.setOrientation(LinearLayout.VERTICAL);
        int pad = dpPx(density, 16);
        sheet.setPadding(pad, pad, pad, pad);
        applyContainerState(sheet, style, density, 16.0f);

        LinearLayout header = new LinearLayout(context);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        if (style.showSpinner) {
            header.addView(createSpinner(context, density));
        }
        TextView titleTv = new TextView(context);
        titleTv.setText(safeTitle);
        titleTv.setTextColor(state == ComponentState.ERROR ? style.fgArgb : inkColor(isLight));
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.0f);
        titleTv.setSingleLine(true);
        titleTv.setEllipsize(TextUtils.TruncateAt.END);
        header.addView(
                titleTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f));

        TextView closeBtn = new TextView(context);
        closeBtn.setText("\u2715");
        closeBtn.setTextColor(mutedColor(isLight));
        closeBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.0f);
        closeBtn.setGravity(Gravity.CENTER);
        closeBtn.setMinimumWidth(minPx);
        closeBtn.setMinimumHeight(minPx);
        closeBtn.setClickable(style.enabled);
        closeBtn.setFocusable(style.enabled);
        closeBtn.setEnabled(style.enabled);
        closeBtn.setContentDescription("Close " + safeTitle);
        closeBtn.setOnClickListener(onClose);
        header.addView(closeBtn, new LinearLayout.LayoutParams(minPx, minPx));

        sheet.addView(
                header,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        return sheet;
    }

    /** [6/12] Builds a 48dp segmented switch with bounds-guarded selection and accessibility state. */
    public static LinearLayout createSegmentedSwitch(
            Context context,
            List<String> options,
            int selectedIndex,
            boolean isLight,
            ComponentState state,
            OnSegmentSelectedListener listener) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_SEGMENTED_SWITCH, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);

        LinearLayout track = new LinearLayout(context);
        track.setOrientation(LinearLayout.HORIZONTAL);
        track.setGravity(Gravity.CENTER_VERTICAL);
        int pad = dpPx(density, 4);
        track.setPadding(pad, pad, pad, pad);
        applyContainerState(track, style, density, 12.0f);

        if (style.showSpinner) {
            track.addView(createSpinner(context, density));
        }
        int count = options != null ? options.size() : 0;
        int safeSelected = (count > 0 && selectedIndex >= 0 && selectedIndex < count) ? selectedIndex : 0;
        for (int i = 0; i < count; i++) {
            final int idx = i;
            String label = options.get(i) != null ? options.get(i) : "";
            boolean isSelected = (idx == safeSelected);
            TextView seg = new TextView(context);
            seg.setText(label);
            seg.setTextColor(isSelected ? inkColor(isLight) : mutedColor(isLight));
            seg.setTypeface(Typeface.DEFAULT, isSelected ? Typeface.BOLD : Typeface.NORMAL);
            seg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.0f);
            seg.setGravity(Gravity.CENTER);
            seg.setSingleLine(true);
            seg.setEllipsize(TextUtils.TruncateAt.END);
            seg.setMinimumWidth(minPx);
            seg.setMinimumHeight(minPx);
            seg.setSelected(isSelected);
            seg.setEnabled(style.enabled);
            seg.setClickable(style.enabled);
            seg.setFocusable(style.enabled);
            seg.setContentDescription(label + (isSelected ? ", selected" : ""));
            if (isSelected) {
                seg.setBackground(
                        roundedSurface(surfaceForTier(2, isLight), dpPx(density, 8), 0, 0));
            }
            if (listener != null) {
                seg.setOnClickListener(v -> listener.onSegmentSelected(idx));
            }
            track.addView(seg, new LinearLayout.LayoutParams(0, minPx, 1.0f));
        }
        return track;
    }

    /** [7/12] Builds a calm neutral status indicator pill carrying semantic hue on the dot. */
    public static LinearLayout createStatusIndicator(
            Context context,
            String label,
            int semanticDotArgb,
            boolean isLight,
            ComponentState state) {
        return createCalmPill(context, label, semanticDotArgb, isLight, state);
    }

    /** [8/12] Builds a disclosure panel with 48dp toggle header, Hick's guard, and reduced-motion support. */
    public static LinearLayout createDisclosurePanel(
            Context context,
            String label,
            int containerPrimaryCtaCount,
            boolean isLight,
            ComponentState state,
            View content) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
                containerPrimaryCtaCount);
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_DISCLOSURE_PANEL, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        String safeLabel = label != null ? label : "";

        LinearLayout panel =
                createCardSurface(context, 1, 8, 12, containerPrimaryCtaCount, isLight, state, false);
        LinearLayout header = new LinearLayout(context);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setMinimumWidth(minPx);
        header.setMinimumHeight(minPx);
        header.setEnabled(style.enabled);
        header.setClickable(style.enabled);
        header.setFocusable(style.enabled);
        header.setContentDescription(safeLabel);

        if (style.showSpinner) {
            header.addView(createSpinner(context, density));
        }
        TextView labelTv = new TextView(context);
        labelTv.setText(safeLabel);
        labelTv.setTextColor(style.fgArgb);
        labelTv.setTypeface(Typeface.DEFAULT_BOLD);
        labelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.0f);
        labelTv.setSingleLine(true);
        labelTv.setEllipsize(TextUtils.TruncateAt.END);
        header.addView(
                labelTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f));

        TextView chevron = new TextView(context);
        chevron.setText("+");
        chevron.setTextColor(mutedColor(isLight));
        chevron.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.0f);
        chevron.setGravity(Gravity.CENTER);
        chevron.setMinimumWidth(minPx);
        chevron.setMinimumHeight(minPx);
        header.addView(chevron);
        panel.addView(
                header,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        if (content != null) {
            content.setVisibility(View.GONE);
            LinearLayout.LayoutParams contentLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            contentLp.topMargin = dpPx(density, 8);
            panel.addView(content, contentLp);

            header.setOnClickListener(
                    v -> {
                        boolean expanding = content.getVisibility() != View.VISIBLE;
                        boolean reduced = CaliberTerminalMotion.isReducedMotionEnabled(context);
                        chevron.setText(expanding ? "-" : "+");
                        if (expanding) {
                            content.setVisibility(View.VISIBLE);
                            CaliberTerminalMotion.MaskedDirectionalReveal.apply(
                                    content,
                                    CaliberTerminalMotion.MaskedDirectionalReveal.Direction.UP,
                                    density,
                                    reduced);
                        } else {
                            content.animate().cancel();
                            content.setVisibility(View.GONE);
                        }
                    });
        }
        return panel;
    }

    /** [9/12] Builds a 48dp-minimum calm toast banner with trimmed dot prefix. */
    public static LinearLayout createToastBanner(
            Context context, String message, int dotColorArgb, boolean isLight, ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_TOAST_BANNER, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);

        LinearLayout toast = new LinearLayout(context);
        toast.setOrientation(LinearLayout.HORIZONTAL);
        toast.setGravity(Gravity.CENTER_VERTICAL);
        toast.setMinimumWidth(minPx);
        toast.setMinimumHeight(minPx);
        toast.setPadding(dpPx(density, 12), dpPx(density, 10), dpPx(density, 12), dpPx(density, 10));
        applyContainerState(toast, style, density, 12.0f);

        if (style.showSpinner) {
            toast.addView(createSpinner(context, density));
        } else {
            toast.addView(createDotView(context, dotColorArgb, density));
        }
        TextView msgTv = new TextView(context);
        msgTv.setText(message != null ? message : "");
        msgTv.setTextColor(state == ComponentState.ERROR ? style.fgArgb : inkColor(isLight));
        msgTv.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        msgTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.0f);
        msgTv.setMaxLines(2);
        msgTv.setEllipsize(TextUtils.TruncateAt.END);
        toast.addView(
                msgTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f));
        return toast;
    }

    /** [10/12] Builds a 0ms-navigation search/command bar with persistent label and tabular count. */
    public static LinearLayout createSearchCommandBar(
            Context context, String label, int resultCount, boolean isLight, ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_SEARCH_COMMAND_BAR, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        String safeLabel = label != null ? label : "";

        LinearLayout root = new LinearLayout(context);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setAlpha(style.alpha);
        root.setEnabled(style.enabled);

        LinearLayout topRow = new LinearLayout(context);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView labelTv = new TextView(context);
        labelTv.setText(safeLabel);
        labelTv.setTextColor(mutedColor(isLight));
        labelTv.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        labelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        topRow.addView(
                labelTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f));

        if (style.showSpinner) {
            topRow.addView(createSpinner(context, density));
        }
        TextView countTv = new TextView(context);
        countTv.setText(Integer.toString(Math.max(0, resultCount)));
        countTv.setTextColor(mutedColor(isLight));
        countTv.setTypeface(Typeface.DEFAULT_BOLD);
        countTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        applyTabularZero(countTv);
        topRow.addView(countTv);
        root.addView(
                topRow,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        EditText input = new EditText(context);
        input.setSingleLine(true);
        input.setHint("Type to filter");
        input.setContentDescription(safeLabel);
        input.setTextColor(style.fgArgb);
        input.setHintTextColor(mutedColor(isLight));
        input.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.0f);
        input.setMinimumWidth(minPx);
        input.setMinimumHeight(minPx);
        input.setPadding(dpPx(density, 12), dpPx(density, 8), dpPx(density, 12), dpPx(density, 8));
        applyContainerState(input, style, density, 12.0f);
        input.setAlpha(1.0f);
        LinearLayout.LayoutParams inputLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        inputLp.topMargin = dpPx(density, 4);
        root.addView(input, inputLp);
        return root;
    }

    /** [11/12] Builds a CaliberMetricTile with persistent label and right-aligned tabular/slashed-zero value. */
    public static LinearLayout createMetricTile(
            Context context,
            String label,
            String numericValue,
            boolean isLight,
            ComponentState state) {
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_METRIC_TILE, state, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = minTouchPx(density);
        LinearLayout tile = new LinearLayout(context);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setMinimumWidth(minPx);
        tile.setMinimumHeight(minPx);
        tile.setPadding(dpPx(density, 12), dpPx(density, 10), dpPx(density, 12), dpPx(density, 10));
        applyContainerState(tile, style, density, 12.0f);

        TextView labelTv = new TextView(context);
        labelTv.setText(label != null ? label : "");
        labelTv.setTextColor(mutedColor(isLight));
        labelTv.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        labelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        labelTv.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        tile.addView(labelTv);

        LinearLayout valRow = new LinearLayout(context);
        valRow.setOrientation(LinearLayout.HORIZONTAL);
        valRow.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        if (style.showSpinner) {
            valRow.addView(createSpinner(context, density));
        }
        TextView valueTv = new TextView(context);
        valueTv.setText(numericValue != null ? numericValue : "0");
        valueTv.setTextColor(style.fgArgb);
        valueTv.setTypeface(Typeface.DEFAULT_BOLD);
        valueTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.0f);
        valueTv.setGravity(Gravity.END);
        valueTv.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_END);
        applyTabularZero(valueTv);
        valRow.addView(valueTv);
        tile.addView(
                valRow,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        return tile;
    }

    /** [12/12] Builds an empty/error state card forwarding {@code state} and enforcing Hick's guard. */
    public static LinearLayout createEmptyErrorState(
            Context context,
            String title,
            String message,
            String ctaLabel,
            int containerPrimaryCtaCount,
            boolean isError,
            boolean isLight,
            ComponentState state,
            View.OnClickListener onAction) {
        boolean hasPrimaryCta = ctaLabel != null && !ctaLabel.isEmpty();
        if (hasPrimaryCta) {
            if (containerPrimaryCtaCount
                    != CaliberTerminalMotion.HicksProgressiveDisclosure.PRIMARY_CTA_MAX) {
                throw new IllegalArgumentException(
                        "Hick's Law violation: primary CTA requires containerPrimaryCtaCount="
                                + CaliberTerminalMotion.HicksProgressiveDisclosure.PRIMARY_CTA_MAX
                                + ", got "
                                + containerPrimaryCtaCount);
            }
        } else {
            CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
                    containerPrimaryCtaCount);
        }
        ComponentState effectiveState =
                state != null ? state : (isError ? ComponentState.ERROR : ComponentState.EMPTY);
        StateStyle style =
                resolveStateStyle(ComponentId.CALIBER_EMPTY_ERROR_STATE, effectiveState, isLight);
        float density = context.getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        int pad = dpPx(density, 20);
        box.setPadding(pad, pad, pad, pad);
        applyContainerState(box, style, density, 16.0f);

        if (style.showSpinner) {
            box.addView(createSpinner(context, density));
        }
        TextView titleTv = new TextView(context);
        titleTv.setText(title != null ? title : "");
        titleTv.setTextColor(
                effectiveState == ComponentState.ERROR ? style.fgArgb : inkColor(isLight));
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
        msgLp.topMargin = dpPx(density, 6);
        box.addView(msgTv, msgLp);

        if (ctaLabel != null && !ctaLabel.isEmpty()) {
            LinearLayout cta =
                    createActionButton(
                            context,
                            ctaLabel,
                            true,
                            containerPrimaryCtaCount,
                            isLight,
                            effectiveState);
            cta.setAlpha(1.0f);
            cta.setOnClickListener(onAction);
            LinearLayout.LayoutParams ctaLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            ctaLp.topMargin = dpPx(density, 14);
            box.addView(cta, ctaLp);
        }
        return box;
    }
}
