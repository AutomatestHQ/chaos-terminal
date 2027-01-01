package io.shafthq.chaosterm.android;

import android.app.Dialog;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.text.Editable;
import android.text.InputType;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction;
import io.shafthq.chaosterm.android.caliber.CaliberPullToRefreshLayout;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Spacious 296dp Vertical Session Tabs Drawer & Pinned Side-by-Side Rail.
 * Uses keyed in-place {@link SessionCardHolder} view diffing (zero {@code removeAllViews()} churn)
 * with revision-cached CWD/preview strings so active touch gestures ({@code ACTION_DOWN -> ACTION_UP})
 * and 250ms background polls stay allocation-minimal, plus an auto-collapsing quick filter
 * ({@code >= 4} sessions) and instant {@code Needs Input} jump chip.
 */
public final class VerticalTabDrawerView extends FrameLayout {

    public static final int RAIL_WIDTH_DP = 296;
    static final float DRAWER_TITLE_TEXT_SP = 14f;
    static final float LOCAL_TRIGGER_TEXT_SP = 12.5f;
    static final float HOST_ROW_TEXT_SP = 11f;
    static final int HOST_ROW_STATUS_DOT_DP = 6;
    public static final float ACTIVE_CONTENT_ALPHA = 1.0f;
    public static final float INACTIVE_TITLE_ALPHA = 0.60f;
    public static final float INACTIVE_META_ALPHA = 0.80f;
    public static final float INACTIVE_BADGE_ALPHA = 0.86f;
    private static final int MIN_SCRIM_WIDTH_DP = 56;
    private static final int QUICK_FILTER_MIN_SESSIONS = 4;

    private static final Pattern REDUNDANT_UUID_SUFFIX =
            Pattern.compile("(?<=\\S)-[0-9a-fA-F]{8}(?=\\b|\\s|·|$)");

    private static final String DECORATIVE_EDGE_CHARS =
            "─━│┃┌┐└┘├┤┬┴┼═║╔╗╚╝╭╮╯╰•·▪▸▶❯$>";

    private static final String[] TUI_CHROME_PATTERNS = {
        "esc to cancel",
        "press esc",
        "ctrl+c",
        "ctrl+d",
        "shift+tab",
        "tab to ",
        "enter to ",
        "? for shortcuts",
        "accept edits",
        "plan mode",
        "bypass permissions",
        "tokens",
        "context left",
        "ready on ",
        "↑/↓",
        "type a message",
        "send a message"
    };

    public interface Callback {
        void onSelectSession(String sessionId);

        void onQuickNewTerminal();

        default void onNewLocalTerminal() {}

        default void onSelectHostProfile(ServerProfileStore.HostProfile profile) {}

        void onCustomNewTerminalDialog();

        void onStopSessionRequested(TerminalSessionModel session);

        default void onSessionActionsRequested(TerminalSessionModel session) {
            onStopSessionRequested(session);
        }

        default void onRenameSessionRequested(TerminalSessionModel session) {}

        default void onDrawerOpened() {}

        default void onDrawerOpenStateChanged(boolean overlayOpen) {}

        default void onRefreshSessionsAndFleetRequested(
                Runnable onSuccess, Consumer<String> onError) {
            if (onSuccess != null) {
                onSuccess.run();
            }
        }
    }

    private static final class SessionCardHolder {
        final String sessionId;
        final LinearLayout cardOuter;
        final GradientDrawable cardBg;
        final GradientDrawable accentBg;
        final GradientDrawable dotBg;
        final GradientDrawable badgeBg;
        final TextView titleView;
        final TextView stateBadge;
        final TextView cwdView;
        final TextView previewView;
        final ImageView moreBtn;

        TerminalSessionModel boundSession;
        String lastRawDisplayTitle;
        String lastDefaultTitle;
        String lastTitle;
        String lastStateLabel;
        String lastRawCwd;
        String lastCwd;
        long lastBufferRevision = -1L;
        boolean lastPreviewRunning = false;
        int lastPreviewExitCode = Integer.MIN_VALUE;
        String lastPreview;
        boolean lastRunning;
        boolean lastNeedsInput;
        boolean lastWorking;
        boolean lastTaskFinished;
        int lastActiveSubs = -1;
        String lastActivityState;
        boolean lastSelected;
        boolean lastUnread;
        boolean initialized = false;

        SessionCardHolder(
                String sessionId,
                LinearLayout cardOuter,
                GradientDrawable cardBg,
                GradientDrawable accentBg,
                GradientDrawable dotBg,
                GradientDrawable badgeBg,
                TextView titleView,
                TextView stateBadge,
                TextView cwdView,
                TextView previewView,
                ImageView moreBtn) {
            this.sessionId = sessionId;
            this.cardOuter = cardOuter;
            this.cardBg = cardBg;
            this.accentBg = accentBg;
            this.dotBg = dotBg;
            this.badgeBg = badgeBg;
            this.titleView = titleView;
            this.stateBadge = stateBadge;
            this.cwdView = cwdView;
            this.previewView = previewView;
            this.moreBtn = moreBtn;
        }
    }

    private final Callback callback;
    private final View scrimView;
    private final LinearLayout railWrapper;
    private final LinearLayout railPanel;
    private final GradientDrawable railBg;
    private final TextView headerTitleView;
    private final LinearLayout cardsContainer;
    private final TextView closeDrawerBtn;
    private final TextView newTermBtnView;
    private final GradientDrawable newTermBtnBg;
    private final TextView newLocalBtnView;
    private final GradientDrawable newLocalBtnBg;
    private final LinearLayout hostsGroupContainer;
    private final LinearLayout hostsToggleRow;
    private final View hostsStatusDotView;
    private final GradientDrawable hostsStatusDotBg;
    private final TextView hostsSubtitleView;
    private final TextView hostsToggleLabel;
    private final ScrollView hostsExpandedScroll;
    private final LinearLayout hostsExpandedList;
    private final TextView needsInputJumpChip;
    private final GradientDrawable needsInputJumpBg;
    private final LinearLayout filterBarRow;
    private final GradientDrawable filterBarBg;
    private final EditText filterInputView;
    private final TextView filterClearBtn;
    private final View horizontalDivider;
    private final View rightBorderView;
    private final CaliberAsyncAction.Controller syncActionController;
    private final CaliberAsyncAction.TriggerViewHolder headerRefreshTrigger;
    private final CaliberAsyncAction.TriggerViewHolder fleetSyncTrigger;
    private final TextView syncFreshnessView;
    private final CaliberAsyncAction.ErrorRetryBannerHolder syncErrorBanner;
    private final CaliberPullToRefreshLayout pullToRefreshLayout;

    private ThemePalette theme = ThemePalette.DARK;
    private Consumer<Dialog> dialogShower = Dialog::show;
    private final LinkedHashMap<String, SessionCardHolder> cardHolders = new LinkedHashMap<>();
    private final HashSet<String> reusableLiveIds = new HashSet<>();
    private TextView emptyHintView;
    private String lastEmptyHintText = null;
    private int lastNeedsInputCount = -1;
    private String lastCountText = "0";
    private boolean hostsExpanded = false;
    private boolean lastRenderedHostsExpanded = false;
    private ThemePalette lastHostsTheme = null;
    private Map<String, List<ServerProfileStore.HostProfile>> lastGroupedHosts =
            Collections.emptyMap();
    private String lastActiveProfileId = "";
    private String filterQuery = "";
    private boolean suppressFilterWatcher = false;
    private List<TerminalSessionModel> sessions = Collections.emptyList();
    private String lastSelectedSessionId = null;
    private Set<String> lastUnreadIds = Collections.emptySet();
    private Map<String, String> lastCustomNames = Collections.emptyMap();
    private boolean pinnedMode = false;
    private boolean drawerOpen = false;

    public VerticalTabDrawerView(Context context, Callback callback) {
        super(context);
        this.callback = callback;

        scrimView = new View(context);
        scrimView.setBackgroundColor(theme.scrim);
        scrimView.setContentDescription("Close session drawer");
        scrimView.setOnClickListener(v -> closeDrawer());
        addView(
                scrimView,
                new LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));

        railPanel = new LinearLayout(context);
        railPanel.setOrientation(LinearLayout.VERTICAL);
        railPanel.setClickable(true);
        railPanel.setFocusable(true);
        railBg = new GradientDrawable();
        railBg.setColor(theme.bgCarbon);
        railPanel.setBackground(railBg);

        LinearLayout headerRow = new LinearLayout(context);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        headerRow.setPadding(dp(12), dp(8), dp(2), dp(6));
        CaliberTerminalMotion.ConfirmPulse.disableClipping(headerRow);

        ImageView drawerBrandIcon = new ImageView(context);
        drawerBrandIcon.setImageResource(R.drawable.ic_brand_caliber_tile);
        drawerBrandIcon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        drawerBrandIcon.setContentDescription("ChaosTerminal emblem");
        LinearLayout.LayoutParams drawerBrandLp =
                new LinearLayout.LayoutParams(dp(20), dp(20));
        drawerBrandLp.setMarginEnd(dp(4));
        headerRow.addView(drawerBrandIcon, drawerBrandLp);

        headerTitleView = new TextView(context);
        headerTitleView.setText(formatHeaderTitle(lastCountText));
        headerTitleView.setTextColor(theme.textMuted);
        headerTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        headerTitleView.setLetterSpacing(0.02f);
        headerTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        headerTitleView.setMinWidth(0);
        headerTitleView.setSingleLine(true);
        headerTitleView.setEllipsize(TextUtils.TruncateAt.END);
        headerRow.addView(
                headerTitleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        needsInputJumpChip = new TextView(context);
        needsInputJumpChip.setText(formatNeedsInputChipLabel(1));
        needsInputJumpChip.setTextColor(theme.amber);
        needsInputJumpChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        needsInputJumpChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        needsInputJumpChip.setSingleLine(true);
        needsInputJumpChip.setEllipsize(TextUtils.TruncateAt.END);
        needsInputJumpChip.setMaxWidth(dp(104));
        needsInputJumpChip.setGravity(Gravity.CENTER);
        needsInputJumpChip.setMinHeight(dp(48));
        needsInputJumpChip.setMinimumHeight(dp(48));
        needsInputJumpChip.setPadding(dp(6), dp(3), dp(6), dp(3));
        needsInputJumpChip.setVisibility(View.GONE);
        needsInputJumpBg = new GradientDrawable();
        needsInputJumpBg.setColor(theme.amberTint);
        needsInputJumpBg.setCornerRadius(dp(9));
        needsInputJumpBg.setStroke(dp(1), theme.border);
        needsInputJumpChip.setBackground(needsInputJumpBg);
        needsInputJumpChip.setOnClickListener(v -> jumpToNextNeedsInputSession());
        LinearLayout.LayoutParams jumpChipLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        jumpChipLp.setMarginEnd(dp(2));
        headerRow.addView(needsInputJumpChip, jumpChipLp);

        syncActionController = new CaliberAsyncAction.Controller();
        headerRefreshTrigger =
                CaliberAsyncAction.createQuietSecondaryTrigger(
                        context,
                        "\u21BB",
                        "",
                        "\u2713",
                        CaliberAsyncAction.RETRY_LABEL,
                        "Refresh sessions and fleet hosts",
                        theme.isLight,
                        syncActionController);
        headerRefreshTrigger.root.setOnClickListener(v -> triggerSessionsAndFleetSync());
        headerRow.addView(
                headerRefreshTrigger.root,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, dp(48)));

        closeDrawerBtn = new TextView(context);
        closeDrawerBtn.setText("✕");
        closeDrawerBtn.setTextColor(theme.textMuted);
        closeDrawerBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeDrawerBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        closeDrawerBtn.setGravity(Gravity.CENTER);
        closeDrawerBtn.setMinWidth(dp(48));
        closeDrawerBtn.setMinimumWidth(dp(48));
        closeDrawerBtn.setMinHeight(dp(48));
        closeDrawerBtn.setMinimumHeight(dp(48));
        closeDrawerBtn.setContentDescription("Close session drawer");
        closeDrawerBtn.setClickable(true);
        closeDrawerBtn.setFocusable(true);
        closeDrawerBtn.setOnClickListener(v -> closeDrawer());
        headerRow.addView(
                closeDrawerBtn,
                new LinearLayout.LayoutParams(dp(48), dp(48)));
        applyHeaderChromeForFontScale(null);
        railPanel.addView(headerRow);

        LinearLayout actionRow = new LinearLayout(context);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams actionRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
        actionRowLp.setMargins(dp(12), dp(2), dp(12), dp(10));

        newTermBtnView = new TextView(context);
        newTermBtnView.setText("+ New Terminal");
        newTermBtnView.setTextColor(theme.textPrimary);
        newTermBtnView.setTypeface(Typeface.DEFAULT_BOLD);
        newTermBtnView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        newTermBtnView.setGravity(Gravity.CENTER);
        newTermBtnView.setMinHeight(dp(48));
        newTermBtnView.setMinimumHeight(dp(48));
        newTermBtnView.setSingleLine(true);
        newTermBtnView.setEllipsize(TextUtils.TruncateAt.END);
        newTermBtnView.setPadding(dp(12), dp(8), dp(12), dp(8));
        newTermBtnView.setContentDescription("New terminal, long press for custom options");
        newTermBtnBg = new GradientDrawable();
        newTermBtnBg.setColor(theme.bgElevated);
        newTermBtnBg.setCornerRadius(dp(12));
        newTermBtnBg.setStroke(dp(1), theme.border);
        newTermBtnView.setBackground(newTermBtnBg);
        newTermBtnView.setOnClickListener(
                v -> {
                    callback.onQuickNewTerminal();
                    if (!pinnedMode) {
                        closeDrawer();
                    }
                });
        newTermBtnView.setOnLongClickListener(
                v -> {
                    callback.onCustomNewTerminalDialog();
                    return true;
                });
        LinearLayout.LayoutParams newTermLp =
                new LinearLayout.LayoutParams(0, dp(48), 1f);
        newTermLp.setMarginEnd(dp(8));
        actionRow.addView(newTermBtnView, newTermLp);

        newLocalBtnView = new TextView(context);
        newLocalBtnView.setText("+ Local");
        newLocalBtnView.setTextColor(theme.accentCyan);
        newLocalBtnView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        newLocalBtnView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        newLocalBtnView.setGravity(Gravity.CENTER);
        newLocalBtnView.setMinHeight(dp(48));
        newLocalBtnView.setMinimumHeight(dp(48));
        newLocalBtnView.setMinWidth(dp(82));
        newLocalBtnView.setMinimumWidth(dp(82));
        newLocalBtnView.setSingleLine(true);
        newLocalBtnView.setPadding(dp(10), dp(8), dp(10), dp(8));
        newLocalBtnView.setContentDescription("Open local device terminal (LOCAL)");
        newLocalBtnBg = new GradientDrawable();
        newLocalBtnBg.setColor(theme.bgElevated);
        newLocalBtnBg.setCornerRadius(dp(12));
        newLocalBtnBg.setStroke(dp(1), theme.border);
        newLocalBtnView.setBackground(newLocalBtnBg);
        newLocalBtnView.setOnClickListener(
                v -> {
                    callback.onNewLocalTerminal();
                    if (!pinnedMode) {
                        closeDrawer();
                    }
                });
        actionRow.addView(
                newLocalBtnView,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48)));
        railPanel.addView(actionRow, actionRowLp);

        hostsGroupContainer = new LinearLayout(context);
        hostsGroupContainer.setOrientation(LinearLayout.VERTICAL);
        hostsGroupContainer.setPadding(dp(12), 0, dp(12), dp(4));
        hostsGroupContainer.setVisibility(View.GONE);

        hostsToggleRow = new LinearLayout(context);
        hostsToggleRow.setOrientation(LinearLayout.HORIZONTAL);
        hostsToggleRow.setGravity(Gravity.CENTER_VERTICAL);
        hostsToggleRow.setPadding(dp(4), dp(2), dp(4), dp(2));
        CaliberTerminalMotion.ConfirmPulse.disableClipping(hostsToggleRow);

        hostsStatusDotView = new View(context);
        hostsStatusDotBg = new GradientDrawable();
        hostsStatusDotBg.setShape(GradientDrawable.OVAL);
        hostsStatusDotBg.setColor(resolveFleetStatusDotColor(null, theme));
        hostsStatusDotView.setBackground(hostsStatusDotBg);
        LinearLayout.LayoutParams statusDotLp = new LinearLayout.LayoutParams(dp(6), dp(6));
        statusDotLp.setMarginEnd(dp(6));
        hostsToggleRow.addView(hostsStatusDotView, statusDotLp);

        hostsSubtitleView = new TextView(context);
        hostsSubtitleView.setText(formatCollapsedHostSubtitle(null));
        hostsSubtitleView.setTextColor(theme.textMuted);
        hostsSubtitleView.setTypeface(Typeface.MONOSPACE);
        hostsSubtitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        hostsSubtitleView.setSingleLine(true);
        hostsSubtitleView.setEllipsize(TextUtils.TruncateAt.END);
        hostsToggleRow.addView(
                hostsSubtitleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        hostsToggleLabel = new TextView(context);
        hostsToggleLabel.setText(formatHostsToggleLabel(false));
        hostsToggleLabel.setTextColor(theme.textMuted);
        hostsToggleLabel.setTypeface(Typeface.DEFAULT_BOLD);
        hostsToggleLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        hostsToggleLabel.setSingleLine(true);
        hostsToggleLabel.setVisibility(View.GONE);
        LinearLayout.LayoutParams toggleLabelLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        toggleLabelLp.setMarginStart(dp(8));
        hostsToggleRow.addView(hostsToggleLabel, toggleLabelLp);

        fleetSyncTrigger =
                CaliberAsyncAction.createQuietSecondaryTrigger(
                        context,
                        "\u21BB Sync",
                        "Sync",
                        "Sync fleet hosts",
                        theme.isLight,
                        syncActionController);
        fleetSyncTrigger.root.setVisibility(View.GONE);
        fleetSyncTrigger.root.setOnClickListener(v -> triggerSessionsAndFleetSync());
        hostsToggleRow.addView(
                fleetSyncTrigger.root,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, dp(48)));
        applyHeaderChromeForFontScale(null);

        hostsGroupContainer.addView(
                hostsToggleRow,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        final int maxHostsExpandedHeightPx = dp(156);
        hostsExpandedScroll =
                new ScrollView(context) {
                    @Override
                    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
                        int cappedSpec =
                                MeasureSpec.makeMeasureSpec(
                                        maxHostsExpandedHeightPx, MeasureSpec.AT_MOST);
                        int parentMode = MeasureSpec.getMode(heightMeasureSpec);
                        int parentSize = MeasureSpec.getSize(heightMeasureSpec);
                        int effectiveSpec =
                                (parentMode != MeasureSpec.UNSPECIFIED
                                                && parentSize > 0
                                                && parentSize < maxHostsExpandedHeightPx)
                                        ? MeasureSpec.makeMeasureSpec(
                                                parentSize, MeasureSpec.AT_MOST)
                                        : cappedSpec;
                        super.onMeasure(widthMeasureSpec, effectiveSpec);
                    }
                };
        hostsExpandedScroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        hostsExpandedScroll.setVisibility(View.GONE);

        hostsExpandedList = new LinearLayout(context);
        hostsExpandedList.setOrientation(LinearLayout.VERTICAL);
        hostsExpandedScroll.addView(
                hostsExpandedList,
                new LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        hostsGroupContainer.addView(
                hostsExpandedScroll,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        railPanel.addView(
                hostsGroupContainer,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        syncFreshnessView = new TextView(context);
        syncFreshnessView.setTextColor(theme.textMuted);
        syncFreshnessView.setTypeface(Typeface.MONOSPACE);
        syncFreshnessView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        syncFreshnessView.setSingleLine(true);
        syncFreshnessView.setEllipsize(TextUtils.TruncateAt.END);
        syncFreshnessView.setPadding(dp(16), 0, dp(16), dp(4));
        syncFreshnessView.setVisibility(View.GONE);
        CaliberTerminalComponents.applyTabularZero(syncFreshnessView);
        railPanel.addView(
                syncFreshnessView,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        syncErrorBanner =
                CaliberAsyncAction.createErrorRetryBanner(
                        context, theme.isLight, v -> triggerSessionsAndFleetSync());
        LinearLayout.LayoutParams errBannerLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        errBannerLp.setMargins(dp(12), 0, dp(12), dp(6));
        railPanel.addView(syncErrorBanner.root, errBannerLp);

        // Auto-collapsing quick filter row (visible only when >= 4 sessions exist)
        filterBarRow = new LinearLayout(context);
        filterBarRow.setOrientation(LinearLayout.HORIZONTAL);
        filterBarRow.setGravity(Gravity.CENTER_VERTICAL);
        filterBarRow.setPadding(dp(10), 0, dp(6), 0);
        filterBarRow.setMinimumHeight(dp(48));
        filterBarRow.setVisibility(View.GONE);
        filterBarBg = new GradientDrawable();
        filterBarBg.setColor(theme.bgElevated);
        filterBarBg.setCornerRadius(dp(10));
        filterBarBg.setStroke(dp(1), theme.border);
        filterBarRow.setBackground(filterBarBg);

        filterInputView = new EditText(context);
        filterInputView.setHint("Filter title, command, or path…");
        filterInputView.setHintTextColor(theme.textMuted);
        filterInputView.setTextColor(theme.textPrimary);
        filterInputView.setTypeface(Typeface.MONOSPACE);
        filterInputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        filterInputView.setSingleLine(true);
        filterInputView.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        filterInputView.setImeOptions(EditorInfo.IME_ACTION_SEARCH | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        filterInputView.setBackground(null);
        filterInputView.setMinHeight(dp(48));
        filterInputView.setMinimumHeight(dp(48));
        filterInputView.setPadding(dp(2), dp(6), dp(4), dp(6));
        filterBarRow.addView(
                filterInputView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        filterClearBtn = new TextView(context);
        filterClearBtn.setText("✕");
        filterClearBtn.setTextColor(theme.textMuted);
        filterClearBtn.setTypeface(Typeface.DEFAULT_BOLD);
        filterClearBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        filterClearBtn.setGravity(Gravity.CENTER);
        filterClearBtn.setMinWidth(dp(48));
        filterClearBtn.setMinimumWidth(dp(48));
        filterClearBtn.setMinHeight(dp(48));
        filterClearBtn.setMinimumHeight(dp(48));
        filterClearBtn.setContentDescription("Clear session filter");
        filterClearBtn.setVisibility(View.GONE);
        filterClearBtn.setOnClickListener(
                v -> {
                    filterInputView.setText("");
                });
        filterBarRow.addView(
                filterClearBtn,
                new LinearLayout.LayoutParams(dp(48), dp(48)));

        filterInputView.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        if (suppressFilterWatcher) {
                            return;
                        }
                        String nextQuery =
                                (s == null) ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                        int nextClearVis = nextQuery.isEmpty() ? View.GONE : View.VISIBLE;
                        if (filterClearBtn.getVisibility() != nextClearVis) {
                            filterClearBtn.setVisibility(nextClearVis);
                        }
                        if (!Objects.equals(filterQuery, nextQuery)) {
                            filterQuery = nextQuery;
                            renderSessions(
                                    sessions,
                                    lastSelectedSessionId,
                                    lastUnreadIds,
                                    lastCustomNames);
                        }
                    }
                });

        LinearLayout.LayoutParams filterLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        filterLp.setMargins(dp(12), 0, dp(12), dp(10));
        railPanel.addView(filterBarRow, filterLp);

        horizontalDivider = new View(context);
        horizontalDivider.setBackgroundColor(theme.divider);
        railPanel.addView(
                horizontalDivider,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        ScrollView scrollView = new ScrollView(context);
        scrollView.setFillViewport(true);
        cardsContainer = new LinearLayout(context);
        cardsContainer.setOrientation(LinearLayout.VERTICAL);
        cardsContainer.setPadding(dp(10), dp(10), dp(10), dp(16));
        scrollView.addView(
                cardsContainer,
                new LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        pullToRefreshLayout = new CaliberPullToRefreshLayout(context);
        pullToRefreshLayout.applyTheme(theme.isLight);
        pullToRefreshLayout.setScrollableContent(scrollView);
        pullToRefreshLayout.setOnRefreshListener(this::triggerSessionsAndFleetSync);
        bindSyncActionListener();
        railPanel.addView(
                pullToRefreshLayout,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        railWrapper = new LinearLayout(context);
        railWrapper.setOrientation(LinearLayout.HORIZONTAL);
        railWrapper.addView(
                railPanel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        rightBorderView = new View(context);
        rightBorderView.setBackgroundColor(theme.divider);
        railWrapper.addView(
                rightBorderView,
                new LinearLayout.LayoutParams(dp(1), ViewGroup.LayoutParams.MATCH_PARENT));

        addView(
                railWrapper,
                new LayoutParams(
                        computeOverlayRailWidthPx(0),
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        Gravity.START));

        applyVisibilityMode(false);
    }

    public void setDialogShower(Consumer<Dialog> shower) {
        this.dialogShower = (shower != null) ? shower : Dialog::show;
    }

    private void jumpToNextNeedsInputSession() {
        if (sessions.isEmpty()) {
            return;
        }
        int startIdx = 0;
        if (lastSelectedSessionId != null) {
            for (int i = 0; i < sessions.size(); i++) {
                if (lastSelectedSessionId.equals(sessions.get(i).sessionId())) {
                    startIdx = (i + 1) % sessions.size();
                    break;
                }
            }
        }
        for (int offset = 0; offset < sessions.size(); offset++) {
            TerminalSessionModel candidate = sessions.get((startIdx + offset) % sessions.size());
            if (candidate.needsInput()) {
                callback.onSelectSession(candidate.sessionId());
                if (!pinnedMode) {
                    closeDrawer();
                }
                return;
            }
        }
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int measuredWidth = MeasureSpec.getSize(widthMeasureSpec);
        int targetRailWidth =
                pinnedMode ? dp(RAIL_WIDTH_DP) : computeOverlayRailWidthPx(measuredWidth);
        ViewGroup.LayoutParams lp = railWrapper.getLayoutParams();
        if (lp != null && lp.width != targetRailWidth) {
            lp.width = targetRailWidth;
            railWrapper.setLayoutParams(lp);
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec);
    }

    private int computeOverlayRailWidthPx(int containerWidthPx) {
        int maxRailPx = dp(RAIL_WIDTH_DP);
        int viewportPx =
                (containerWidthPx > 0)
                        ? containerWidthPx
                        : getResources().getDisplayMetrics().widthPixels;
        if (viewportPx <= 0) {
            return maxRailPx;
        }
        int maxAllowedPx = viewportPx - dp(MIN_SCRIM_WIDTH_DP);
        if (maxAllowedPx <= 0) {
            return maxRailPx;
        }
        return Math.min(maxRailPx, maxAllowedPx);
    }

    public void setPinnedMode(boolean pinned) {
        if (this.pinnedMode == pinned) {
            return;
        }
        this.pinnedMode = pinned;
        if (pinned) {
            this.drawerOpen = true;
        }
        applyVisibilityMode(false);
        callback.onDrawerOpenStateChanged(isOverlayDrawerOpen());
        if (pinned) {
            callback.onDrawerOpened();
        }
    }

    public boolean isPinnedMode() {
        return pinnedMode;
    }

    public boolean isDrawerOpen() {
        return pinnedMode || drawerOpen;
    }

    public boolean isOverlayDrawerOpen() {
        return !pinnedMode && drawerOpen;
    }

    public void toggleDrawer() {
        if (pinnedMode) {
            return;
        }
        if (drawerOpen) {
            closeDrawer();
        } else {
            openDrawer();
        }
    }

    public void openDrawer() {
        if (pinnedMode || drawerOpen) {
            return;
        }
        drawerOpen = true;
        callback.onDrawerOpened();
        callback.onDrawerOpenStateChanged(true);
        applyVisibilityMode(true);
    }

    public void closeDrawer() {
        if (pinnedMode || !drawerOpen) {
            return;
        }
        drawerOpen = false;
        callback.onDrawerOpenStateChanged(false);
        applyVisibilityMode(true);
    }

    public void applyTheme(ThemePalette nextPalette) {
        ThemePalette next = (nextPalette != null) ? nextPalette : ThemePalette.DARK;
        this.theme = next;
        scrimView.setBackgroundColor(next.scrim);
        railBg.setColor(next.bgCarbon);
        headerTitleView.setTextColor(next.textMuted);
        needsInputJumpChip.setTextColor(next.amber);
        applyHeaderChromeForFontScale(null);
        needsInputJumpBg.setColor(next.amberTint);
        needsInputJumpBg.setStroke(dp(1), next.border);
        closeDrawerBtn.setTextColor(next.textMuted);
        newTermBtnView.setTextColor(next.textPrimary);
        newTermBtnBg.setColor(next.bgElevated);
        newTermBtnBg.setStroke(dp(1), next.border);
        newLocalBtnView.setTextColor(next.accentCyan);
        newLocalBtnBg.setColor(next.bgElevated);
        newLocalBtnBg.setStroke(dp(1), next.border);
        hostsSubtitleView.setTextColor(next.textMuted);
        hostsStatusDotBg.setColor(
                resolveFleetStatusDotColor(
                        resolveActiveHostProfile(lastGroupedHosts, lastActiveProfileId), next));
        hostsToggleLabel.setTextColor(next.textMuted);
        filterBarBg.setColor(next.bgElevated);
        filterBarBg.setStroke(dp(1), next.border);
        filterInputView.setTextColor(next.textPrimary);
        filterInputView.setHintTextColor(next.textMuted);
        filterClearBtn.setTextColor(next.textMuted);
        horizontalDivider.setBackgroundColor(next.divider);
        rightBorderView.setBackgroundColor(next.divider);
        if (headerRefreshTrigger != null) {
            headerRefreshTrigger.applyTheme(next.isLight);
        }
        if (fleetSyncTrigger != null) {
            fleetSyncTrigger.applyTheme(next.isLight);
        }
        syncFreshnessView.setTextColor(next.textMuted);
        syncErrorBanner.applyTheme(next.isLight);
        pullToRefreshLayout.applyTheme(next.isLight);
        if (hostsGroupContainer.getVisibility() == View.VISIBLE) {
            renderHostProfiles(lastGroupedHosts, lastActiveProfileId);
        }
        if (emptyHintView != null) {
            emptyHintView.setTextColor(next.textMuted);
        }
        float density = getResources().getDisplayMetrics().density;
        for (SessionCardHolder holder : cardHolders.values()) {
            holder.titleView.setTextColor(next.textPrimary);
            holder.cwdView.setTextColor(next.textMuted);
            holder.moreBtn.setImageDrawable(
                    TerminalVectorIcons.createMoreVertDrawable(density, next.textMuted));
            holder.initialized = false;
        }
        if (!this.sessions.isEmpty()) {
            renderSessions(
                    this.sessions,
                    this.lastSelectedSessionId,
                    this.lastUnreadIds,
                    this.lastCustomNames);
        }
    }

    public void renderSessions(List<TerminalSessionModel> sessionList, String selectedSessionId) {
        renderSessions(sessionList, selectedSessionId, Collections.emptySet());
    }

    public void renderSessions(
            List<TerminalSessionModel> sessionList,
            String selectedSessionId,
            Set<String> unreadSessionIds) {
        renderSessions(
                sessionList,
                selectedSessionId,
                unreadSessionIds,
                SessionNameStore.loadAll(getContext()));
    }

    public void renderSessions(
            List<TerminalSessionModel> sessionList,
            String selectedSessionId,
            Set<String> unreadSessionIds,
            Map<String, String> customSessionNames) {
        this.sessions = (sessionList == null) ? Collections.emptyList() : sessionList;
        this.lastSelectedSessionId = selectedSessionId;
        Set<String> safeUnread =
                (unreadSessionIds == null) ? Collections.emptySet() : unreadSessionIds;
        this.lastUnreadIds = safeUnread;
        Map<String, String> safeCustomNames =
                (customSessionNames == null) ? Collections.emptyMap() : customSessionNames;
        this.lastCustomNames = safeCustomNames;

        int totalCount = this.sessions.size();
        boolean showFilterBar = totalCount >= QUICK_FILTER_MIN_SESSIONS;
        if (showFilterBar) {
            if (filterBarRow.getVisibility() != View.VISIBLE) {
                filterBarRow.setVisibility(View.VISIBLE);
            }
        } else {
            if (filterBarRow.getVisibility() != View.GONE) {
                filterBarRow.setVisibility(View.GONE);
            }
            if (!filterQuery.isEmpty()) {
                filterQuery = "";
                suppressFilterWatcher = true;
                try {
                    filterInputView.setText("");
                    filterClearBtn.setVisibility(View.GONE);
                } finally {
                    suppressFilterWatcher = false;
                }
            }
        }

        int needsInputCount = 0;
        List<TerminalSessionModel> visibleSessions;
        if (!showFilterBar || filterQuery.isEmpty()) {
            visibleSessions = this.sessions;
            for (int i = 0; i < totalCount; i++) {
                if (this.sessions.get(i).needsInput()) {
                    needsInputCount++;
                }
            }
        } else {
            visibleSessions = new ArrayList<>(totalCount);
            for (int i = 0; i < totalCount; i++) {
                TerminalSessionModel s = this.sessions.get(i);
                if (s.needsInput()) {
                    needsInputCount++;
                }
                if (matchesFilterQuery(s, safeCustomNames, filterQuery)) {
                    visibleSessions.add(s);
                }
            }
        }

        if (needsInputCount > 0) {
            if (lastNeedsInputCount != needsInputCount) {
                lastNeedsInputCount = needsInputCount;
                needsInputJumpChip.setText(formatNeedsInputChipLabel(needsInputCount));
            }
            if (needsInputJumpChip.getVisibility() != View.VISIBLE) {
                needsInputJumpChip.setVisibility(View.VISIBLE);
            }
        } else if (needsInputJumpChip.getVisibility() != View.GONE) {
            needsInputJumpChip.setVisibility(View.GONE);
        }

        String nextCount =
                (showFilterBar && !filterQuery.isEmpty())
                        ? (visibleSessions.size() + "/" + totalCount)
                        : Integer.toString(totalCount);
        if (!Objects.equals(this.lastCountText, nextCount)) {
            this.lastCountText = nextCount;
            headerTitleView.setText(formatHeaderTitle(nextCount));
        }

        Context ctx = getContext();

        if (visibleSessions.isEmpty()) {
            if (!cardHolders.isEmpty()) {
                for (SessionCardHolder holder : cardHolders.values()) {
                    cardsContainer.removeView(holder.cardOuter);
                }
                cardHolders.clear();
            }
            if (emptyHintView == null) {
                emptyHintView = new TextView(ctx);
                emptyHintView.setTextColor(theme.textMuted);
                emptyHintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
                emptyHintView.setGravity(Gravity.CENTER);
                emptyHintView.setPadding(dp(12), dp(24), dp(12), dp(24));
            }
            String emptyText =
                    totalCount == 0
                            ? "No active sessions.\nTap + New Terminal or + Local above."
                            : "No sessions match filter.";
            if (!Objects.equals(lastEmptyHintText, emptyText)) {
                lastEmptyHintText = emptyText;
                emptyHintView.setText(emptyText);
            }
            if (emptyHintView.getParent() != cardsContainer) {
                cardsContainer.addView(emptyHintView);
            }
            return;
        }

        if (emptyHintView != null && emptyHintView.getParent() == cardsContainer) {
            cardsContainer.removeView(emptyHintView);
        }

        reusableLiveIds.clear();
        try {
            for (int i = 0; i < visibleSessions.size(); i++) {
                reusableLiveIds.add(visibleSessions.get(i).sessionId());
            }

            Iterator<Map.Entry<String, SessionCardHolder>> it = cardHolders.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, SessionCardHolder> entry = it.next();
                if (!reusableLiveIds.contains(entry.getKey())) {
                    cardsContainer.removeView(entry.getValue().cardOuter);
                    it.remove();
                }
            }
        } finally {
            reusableLiveIds.clear();
        }

        for (int i = 0; i < visibleSessions.size(); i++) {
            TerminalSessionModel session = visibleSessions.get(i);
            String sid = session.sessionId();
            boolean selected = selectedSessionId != null && selectedSessionId.equals(sid);
            boolean unread = !selected && safeUnread.contains(sid);
            SessionCardHolder holder = cardHolders.get(sid);
            if (holder == null) {
                holder = createSessionCardHolder(ctx, sid);
                cardHolders.put(sid, holder);
                cardsContainer.addView(
                        holder.cardOuter, Math.min(i, cardsContainer.getChildCount()));
            } else if (i < cardsContainer.getChildCount()
                    && cardsContainer.getChildAt(i) != holder.cardOuter) {
                cardsContainer.removeView(holder.cardOuter);
                cardsContainer.addView(
                        holder.cardOuter, Math.min(i, cardsContainer.getChildCount()));
            }
            bindSessionCardHolder(holder, session, selected, unread, safeCustomNames);
        }
    }

    private static boolean matchesFilterQuery(
            TerminalSessionModel session,
            Map<String, String> customNames,
            String lowerQuery) {
        if (lowerQuery == null || lowerQuery.isEmpty()) {
            return true;
        }
        String custom = (customNames != null) ? customNames.get(session.sessionId()) : null;
        if (custom != null && custom.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String disp = session.displayTitle();
        if (disp != null && disp.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String cmd = session.activeCommand();
        if (cmd != null && cmd.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String cwd = session.cwd();
        return cwd != null && cwd.toLowerCase(Locale.ROOT).contains(lowerQuery);
    }

    static String stripRedundantUuidSuffix(String rawTitle) {
        if (rawTitle == null || rawTitle.isEmpty()) {
            return "Terminal";
        }
        String cleaned = REDUNDANT_UUID_SUFFIX.matcher(rawTitle).replaceAll("").trim();
        return cleaned.isEmpty() ? rawTitle : cleaned;
    }

    /**
     * Compacts a working directory path for sidebar display by replacing {@code /home/<user>}
     * with {@code ~} and shortening paths deeper than 2 segments to {@code .../seg1/seg2}.
     */
    public static String compactPath(String rawCwd) {
        if (rawCwd == null) {
            return "~";
        }
        String trimmed = rawCwd.trim();
        if (trimmed.isEmpty()) {
            return "~";
        }
        while (trimmed.length() > 1 && trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.startsWith("/home/")) {
            int nextSlash = trimmed.indexOf('/', 6);
            if (nextSlash < 0) {
                trimmed = "~";
            } else {
                trimmed = "~" + trimmed.substring(nextSlash);
            }
        }
        if ("~".equals(trimmed) || "/".equals(trimmed)) {
            return trimmed;
        }
        String[] rawParts = trimmed.split("/");
        List<String> parts = new ArrayList<>(rawParts.length);
        for (int i = 0; i < rawParts.length; i++) {
            if (!rawParts[i].isEmpty()) {
                parts.add(rawParts[i]);
            }
        }
        if (parts.size() <= 2) {
            return trimmed;
        }
        return ".../" + parts.get(parts.size() - 2) + "/" + parts.get(parts.size() - 1);
    }

    /**
     * Filters out noisy TUI chrome, box-drawing borders, and boilerplate footers so sidebar
     * session cards stay calm and 2-line when no meaningful terminal preview is present.
     */
    public static String sanitizePreviewLine(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() < 3) {
            return "";
        }

        int start = 0;
        int end = trimmed.length();
        while (start < end && isDecorativeEdgeChar(trimmed.charAt(start))) {
            start++;
        }
        while (end > start && isDecorativeEdgeChar(trimmed.charAt(end - 1))) {
            end--;
        }
        String cleaned = trimmed.substring(start, end).trim();
        if (cleaned.length() < 3) {
            return "";
        }

        String lower = cleaned.toLowerCase(Locale.ROOT);
        for (int i = 0; i < TUI_CHROME_PATTERNS.length; i++) {
            if (lower.contains(TUI_CHROME_PATTERNS[i])) {
                return "";
            }
        }

        int symbolCount = 0;
        for (int i = 0; i < cleaned.length(); i++) {
            char ch = cleaned.charAt(i);
            if (!Character.isLetterOrDigit(ch) && !Character.isWhitespace(ch)) {
                symbolCount++;
            }
        }
        if (symbolCount * 10 > cleaned.length() * 4) {
            return "";
        }
        return TerminalAgentStateDetector.redactSecretsIfPresent(cleaned);
    }

    private static boolean isDecorativeEdgeChar(char ch) {
        return Character.isWhitespace(ch) || DECORATIVE_EDGE_CHARS.indexOf(ch) >= 0;
    }

    private void showSessionActionsDialog(TerminalSessionModel session) {
        if (session == null) {
            return;
        }
        callback.onSessionActionsRequested(session);
    }

    private SessionCardHolder createSessionCardHolder(Context ctx, final String sessionId) {
        LinearLayout cardOuter = new LinearLayout(ctx);
        cardOuter.setOrientation(LinearLayout.HORIZONTAL);
        cardOuter.setGravity(Gravity.CENTER_VERTICAL);
        cardOuter.setMinimumHeight(dp(64));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(12));
        cardOuter.setBackground(cardBg);

        View accentBar = new View(ctx);
        GradientDrawable accentBg = new GradientDrawable();
        accentBg.setCornerRadius(dp(2));
        accentBar.setBackground(accentBg);
        LinearLayout.LayoutParams accentLp =
                new LinearLayout.LayoutParams(dp(2), ViewGroup.LayoutParams.MATCH_PARENT);
        accentLp.setMargins(dp(4), dp(10), dp(8), dp(10));
        cardOuter.addView(accentBar, accentLp);

        LinearLayout metaCol = new LinearLayout(ctx);
        metaCol.setOrientation(LinearLayout.VERTICAL);
        metaCol.setPadding(0, dp(10), dp(4), dp(10));

        // Row 1: Single status/unread dot + full-width title
        LinearLayout titleRow = new LinearLayout(ctx);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);

        View statusDot = new View(ctx);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        statusDot.setBackground(dotBg);
        statusDot.setVisibility(View.GONE);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(7), dp(7));
        dotLp.setMarginEnd(dp(8));
        titleRow.addView(statusDot, dotLp);

        TextView titleView = new TextView(ctx);
        titleView.setTextColor(theme.textPrimary);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        titleRow.addView(
                titleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        metaCol.addView(titleRow);

        // Row 2: Compact state pill + compact path
        LinearLayout metaRow = new LinearLayout(ctx);
        metaRow.setOrientation(LinearLayout.HORIZONTAL);
        metaRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams metaRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        metaRowLp.topMargin = dp(5);

        TextView stateBadge = new TextView(ctx);
        stateBadge.setTextColor(theme.statusRunningFg());
        stateBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        stateBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        stateBadge.setSingleLine(true);
        stateBadge.setPadding(dp(6), dp(1), dp(6), dp(1));
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(theme.bgElevated);
        badgeBg.setCornerRadius(dp(6));
        badgeBg.setStroke(dp(1), theme.divider);
        stateBadge.setBackground(badgeBg);
        LinearLayout.LayoutParams badgeLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeLp.setMarginEnd(dp(8));
        metaRow.addView(stateBadge, badgeLp);

        TextView cwdView = new TextView(ctx);
        cwdView.setTextColor(theme.textMuted);
        cwdView.setTypeface(Typeface.MONOSPACE);
        cwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        cwdView.setSingleLine(true);
        cwdView.setEllipsize(TextUtils.TruncateAt.START);
        metaRow.addView(
                cwdView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        metaCol.addView(metaRow, metaRowLp);

        // Row 3: Sanitized preview (hidden when empty/chrome)
        TextView previewView = new TextView(ctx);
        previewView.setTypeface(Typeface.MONOSPACE);
        previewView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewView.setSingleLine(true);
        previewView.setEllipsize(TextUtils.TruncateAt.END);
        previewView.setVisibility(View.GONE);
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        prevLp.topMargin = dp(4);
        metaCol.addView(previewView, prevLp);

        cardOuter.addView(
                metaCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        // Right overflow button (48dp x 48dp)
        float density = ctx.getResources().getDisplayMetrics().density;
        ImageView moreBtn = new ImageView(ctx);
        moreBtn.setImageDrawable(
                TerminalVectorIcons.createMoreVertDrawable(density, theme.textMuted));
        moreBtn.setScaleType(ImageView.ScaleType.CENTER);
        moreBtn.setMinimumWidth(dp(48));
        moreBtn.setMinimumHeight(dp(48));
        moreBtn.setClickable(true);
        moreBtn.setFocusable(true);
        cardOuter.addView(
                moreBtn,
                new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout.LayoutParams cardLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin = dp(8);
        cardOuter.setLayoutParams(cardLp);

        final SessionCardHolder holder =
                new SessionCardHolder(
                        sessionId,
                        cardOuter,
                        cardBg,
                        accentBg,
                        dotBg,
                        badgeBg,
                        titleView,
                        stateBadge,
                        cwdView,
                        previewView,
                        moreBtn);

        moreBtn.setOnClickListener(
                v -> {
                    if (holder.boundSession != null) {
                        showSessionActionsDialog(holder.boundSession);
                    }
                });
        cardOuter.setOnClickListener(
                v -> {
                    callback.onSelectSession(sessionId);
                    if (!pinnedMode) {
                        closeDrawer();
                    }
                });
        cardOuter.setOnLongClickListener(
                v -> {
                    if (holder.boundSession != null) {
                        v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                        showSessionActionsDialog(holder.boundSession);
                        return true;
                    }
                    return false;
                });
        return holder;
    }

    static boolean shouldRecomputeDefaultTitle(
            boolean initialized,
            String cachedDefaultTitle,
            String cachedRawDisplayTitle,
            String nextRawDisplayTitle) {
        return !initialized
                || cachedDefaultTitle == null
                || !Objects.equals(cachedRawDisplayTitle, nextRawDisplayTitle);
    }

    private void bindSessionCardHolder(
            SessionCardHolder holder,
            TerminalSessionModel session,
            boolean selected,
            boolean unread,
            Map<String, String> customSessionNames) {
        holder.boundSession = session;
        String customName =
                (customSessionNames != null) ? customSessionNames.get(session.sessionId()) : null;
        boolean hasCustom = customName != null && !customName.isEmpty();
        String title;
        if (hasCustom) {
            title = customName;
        } else {
            String rawDisplayTitle = session.displayTitle();
            if (shouldRecomputeDefaultTitle(
                    holder.initialized,
                    holder.lastDefaultTitle,
                    holder.lastRawDisplayTitle,
                    rawDisplayTitle)) {
                holder.lastDefaultTitle = stripRedundantUuidSuffix(rawDisplayTitle);
                holder.lastRawDisplayTitle = rawDisplayTitle;
            }
            title = holder.lastDefaultTitle;
        }

        String actState = session.activityState();
        boolean running = session.running();
        boolean needsInput = session.needsInput();
        boolean working = session.isWorking();
        boolean taskFinished = session.isTaskFinished();
        int activeSubs = session.cachedActiveSubagentCount();

        boolean stateLabelInputsChanged =
                !holder.initialized
                        || holder.lastStateLabel == null
                        || holder.lastNeedsInput != needsInput
                        || holder.lastWorking != working
                        || holder.lastTaskFinished != taskFinished
                        || holder.lastRunning != running
                        || holder.lastActiveSubs != activeSubs
                        || holder.lastUnread != unread
                        || holder.lastSelected != selected;
        String stateLabel = holder.lastStateLabel;
        int badgeTextColor = 0;
        int badgeStrokeColor = 0;
        int badgeFillColor = 0;
        if (stateLabelInputsChanged) {
            String subSuffix =
                    activeSubs > 0
                            ? (" · " + activeSubs + (activeSubs == 1 ? " subagent" : " subagents"))
                            : "";
            String unreadSuffix = (unread && !selected) ? " \u00B7 new" : "";
            if (needsInput) {
                stateLabel = "\u25B2 Input needed" + subSuffix;
                badgeTextColor = theme.amber;
                badgeStrokeColor = theme.red;
                badgeFillColor = theme.amberTint;
            } else if (working) {
                stateLabel = "\u25CF Running" + subSuffix + unreadSuffix;
                badgeTextColor = theme.statusRunningFg();
                badgeStrokeColor = theme.statusRunningStroke();
                badgeFillColor = theme.rawCyanTint;
            } else if (taskFinished) {
                stateLabel = "\u2713 Done" + unreadSuffix;
                badgeTextColor = theme.emerald;
                badgeStrokeColor = theme.emerald;
                badgeFillColor = theme.emeraldTint;
            } else if (!running) {
                stateLabel = "\u25CB Exited" + unreadSuffix;
                badgeTextColor = theme.textMuted;
                badgeStrokeColor = theme.divider;
                badgeFillColor = theme.bgElevated;
            } else {
                stateLabel = "\u25CB Idle" + unreadSuffix;
                badgeTextColor = theme.textMuted;
                badgeStrokeColor = theme.divider;
                badgeFillColor = theme.bgElevated;
            }
            holder.lastNeedsInput = needsInput;
            holder.lastWorking = working;
            holder.lastTaskFinished = taskFinished;
            holder.lastActiveSubs = activeSubs;
        }

        String rawCwd = session.cwd();
        String cwd;
        if (holder.initialized
                && holder.lastCwd != null
                && Objects.equals(holder.lastRawCwd, rawCwd)) {
            cwd = holder.lastCwd;
        } else {
            cwd = compactPath(rawCwd);
            holder.lastRawCwd = rawCwd;
        }

        long bufRevision = session.buffer().outputRevision();
        int exitCode = session.exitCode();
        String preview;
        if (holder.initialized
                && holder.lastPreview != null
                && holder.lastBufferRevision == bufRevision
                && holder.lastPreviewRunning == running
                && holder.lastPreviewExitCode == exitCode) {
            preview = holder.lastPreview;
        } else {
            preview = sanitizePreviewLine(session.previewLine());
            holder.lastBufferRevision = bufRevision;
            holder.lastPreviewRunning = running;
            holder.lastPreviewExitCode = exitCode;
        }

        boolean stateVisualChanged =
                !holder.initialized
                        || holder.lastSelected != selected
                        || holder.lastUnread != unread
                        || holder.lastRunning != running
                        || !Objects.equals(holder.lastActivityState, actState);
        if (stateVisualChanged) {
            int cardFill = selected ? theme.bgElevated : theme.bgVoid;
            holder.cardBg.setColor(cardFill);

            int strokeWidthPx = dp(1);
            int strokeColor = selected ? theme.border : theme.divider;
            holder.cardBg.setStroke(strokeWidthPx, strokeColor);

            int accentColor = selected ? theme.jumpPillFill : 0x00000000;
            holder.accentBg.setColor(accentColor);

            float titleAlpha = selected ? ACTIVE_CONTENT_ALPHA : INACTIVE_TITLE_ALPHA;
            float metaAlpha = selected ? ACTIVE_CONTENT_ALPHA : INACTIVE_META_ALPHA;
            float badgeAlpha =
                    (selected || needsInput) ? ACTIVE_CONTENT_ALPHA : INACTIVE_BADGE_ALPHA;
            holder.titleView.setAlpha(titleAlpha);
            holder.cwdView.setAlpha(metaAlpha);
            holder.previewView.setAlpha(metaAlpha);
            holder.stateBadge.setAlpha(badgeAlpha);
            holder.moreBtn.setAlpha(metaAlpha);

            int dotColor =
                    needsInput
                            ? theme.amber
                            : (unread
                                    ? theme.red
                                    : (working
                                            ? theme.statusRunningDot()
                                            : (taskFinished ? theme.emerald : theme.textMuted)));
            holder.dotBg.setColor(dotColor);

            holder.previewView.setTextColor(theme.textMuted);

            holder.lastSelected = selected;
            holder.lastUnread = unread;
            holder.lastRunning = running;
            holder.lastActivityState = actState;
        }
        if (!holder.initialized
                || !Objects.equals(holder.lastTitle, title)
                || stateVisualChanged
                || !Objects.equals(holder.lastStateLabel, stateLabel)) {
            holder.titleView.setText(title);
            holder.cardOuter.setContentDescription(
                    "Session "
                            + title
                            + (selected ? ", active session" : ", inactive session")
                            + ", "
                            + stateLabel
                            + ". Long press for session actions");
            holder.moreBtn.setContentDescription("Session options for " + title);
            holder.lastTitle = title;
        }
        if (stateLabelInputsChanged) {
            if (working && !needsInput && stateLabel.startsWith("\u25CF")) {
                SpannableString spanned = new SpannableString(stateLabel);
                spanned.setSpan(
                        new ForegroundColorSpan(theme.statusRunningDot()),
                        0,
                        1,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                holder.stateBadge.setText(spanned);
            } else {
                holder.stateBadge.setText(stateLabel);
            }
            holder.stateBadge.setTextColor(badgeTextColor);
            holder.badgeBg.setColor(badgeFillColor);
            holder.badgeBg.setStroke(dp(1), badgeStrokeColor);
            holder.lastStateLabel = stateLabel;
        }
        if (!holder.initialized || !Objects.equals(holder.lastCwd, cwd)) {
            holder.cwdView.setText(cwd);
            holder.lastCwd = cwd;
        }
        if (!holder.initialized || !Objects.equals(holder.lastPreview, preview)) {
            if (preview.isEmpty()) {
                holder.previewView.setVisibility(View.GONE);
            } else {
                holder.previewView.setText(preview);
                holder.previewView.setVisibility(View.VISIBLE);
            }
            holder.lastPreview = preview;
        }
        holder.initialized = true;
    }

    static boolean shouldKeepDrawerGoneAfterCloseAnimation(boolean pinned, boolean open) {
        return !pinned && !open;
    }

    private void syncParentCompatibleLayoutParams(int desiredWidth, int desiredHeight) {
        android.view.ViewParent parent = getParent();
        ViewGroup.LayoutParams existing = getLayoutParams();
        boolean useLinearLp =
                (parent instanceof LinearLayout)
                        || (parent == null && pinnedMode);
        boolean useFrameLp =
                (parent instanceof FrameLayout)
                        || (parent == null && !pinnedMode);
        if (useLinearLp) {
            if (existing instanceof LinearLayout.LayoutParams
                    && existing.width == desiredWidth
                    && existing.height == desiredHeight) {
                return;
            }
            setLayoutParams(new LinearLayout.LayoutParams(desiredWidth, desiredHeight));
        } else if (useFrameLp) {
            if (existing instanceof FrameLayout.LayoutParams
                    && existing.width == desiredWidth
                    && existing.height == desiredHeight) {
                return;
            }
            setLayoutParams(new FrameLayout.LayoutParams(desiredWidth, desiredHeight));
        } else {
            if (existing != null
                    && existing.width == desiredWidth
                    && existing.height == desiredHeight) {
                return;
            }
            setLayoutParams(new ViewGroup.LayoutParams(desiredWidth, desiredHeight));
        }
    }

    private void applyVisibilityMode(boolean animate) {
        // P0-AND-04: Cancel any in-flight scrim/rail animations up front, match parent's runtime
        // ViewGroup LayoutParams class (skipping setLayoutParams when dimensions already match),
        // and re-verify (!pinnedMode && !drawerOpen) inside close withEndAction.
        scrimView.animate().cancel();
        railWrapper.animate().cancel();
        closeDrawerBtn.setVisibility(pinnedMode ? View.GONE : View.VISIBLE);
        if (pinnedMode) {
            int pinnedPx = dp(RAIL_WIDTH_DP);
            syncParentCompatibleLayoutParams(pinnedPx, ViewGroup.LayoutParams.MATCH_PARENT);
            ViewGroup.LayoutParams wrapperLp = railWrapper.getLayoutParams();
            if (wrapperLp != null && wrapperLp.width != pinnedPx) {
                wrapperLp.width = pinnedPx;
                railWrapper.setLayoutParams(wrapperLp);
            }
            scrimView.setVisibility(View.GONE);
            setVisibility(View.VISIBLE);
            railWrapper.setTranslationX(0f);
            return;
        }

        int overlayWidthPx = computeOverlayRailWidthPx(getWidth());
        ViewGroup.LayoutParams wrapperLp = railWrapper.getLayoutParams();
        if (wrapperLp != null && wrapperLp.width != overlayWidthPx) {
            wrapperLp.width = overlayWidthPx;
            railWrapper.setLayoutParams(wrapperLp);
        }
        syncParentCompatibleLayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT);
        float hiddenTx = -overlayWidthPx;
        if (drawerOpen) {
            setVisibility(View.VISIBLE);
            scrimView.setVisibility(View.VISIBLE);
            if (animate) {
                scrimView.setAlpha(0f);
                scrimView.animate().alpha(1f).setDuration(180L).start();
                railWrapper.setTranslationX(hiddenTx);
                railWrapper.animate().translationX(0f).setDuration(180L).start();
            } else {
                scrimView.setAlpha(1f);
                railWrapper.setTranslationX(0f);
            }
        } else {
            if (animate && getVisibility() == View.VISIBLE) {
                scrimView.animate().alpha(0f).setDuration(160L).start();
                railWrapper
                        .animate()
                        .translationX(hiddenTx)
                        .setDuration(160L)
                        .withEndAction(
                                () -> {
                                    if (shouldKeepDrawerGoneAfterCloseAnimation(
                                            pinnedMode, drawerOpen)) {
                                        if (hostsExpanded) {
                                            hostsExpanded = false;
                                            renderHostProfiles(
                                                    lastGroupedHosts, lastActiveProfileId);
                                        }
                                        setVisibility(View.GONE);
                                    }
                                })
                        .start();
            } else {
                if (hostsExpanded) {
                    hostsExpanded = false;
                    renderHostProfiles(lastGroupedHosts, lastActiveProfileId);
                }
                setVisibility(View.GONE);
            }
        }
    }

    static String formatHeaderTitle(String countText) {
        String safe = (countText == null || countText.trim().isEmpty()) ? "0" : countText.trim();
        return "SESSIONS · " + safe;
    }

    static String formatNeedsInputChipLabel(int needsInputCount) {
        int safe = Math.max(1, needsInputCount);
        return "⚡ " + safe + " Input";
    }

    static int resolveFleetStatusDotColor(
            ServerProfileStore.HostProfile activeProfile, ThemePalette palette) {
        ThemePalette pal = (palette != null) ? palette : ThemePalette.DARK;
        if (activeProfile == null) {
            return pal.statusRunningDot();
        }
        return activeProfile.online() ? pal.emerald : pal.textMuted;
    }

    static int resolveHostRowPillFillColor(ThemePalette palette) {
        ThemePalette pal = (palette != null) ? palette : ThemePalette.DARK;
        return pal.bgElevated;
    }

    static int resolveHostRowFocusBorderColor(ThemePalette palette) {
        ThemePalette pal = (palette != null) ? palette : ThemePalette.DARK;
        return pal.border;
    }

    static String formatCollapsedHostSubtitle(ServerProfileStore.HostProfile activeProfile) {
        if (activeProfile == null) {
            return "LOCAL · This device";
        }
        if (ServerProfileStore.OS_ANDROID.equals(activeProfile.osFamily())) {
            return "ANDROID · " + activeProfile.displayName();
        }
        return "LOCAL · " + activeProfile.displayName();
    }

    static String formatHostDetail(ServerProfileStore.HostProfile profile) {
        if (profile == null) {
            return "";
        }
        return profile.lanHost().isEmpty()
                ? profile.displayName()
                : (profile.displayName() + ", " + profile.lanHost());
    }

    static String formatExpandedHostRowLabel(
            ServerProfileStore.HostProfile profile, boolean active) {
        return formatExpandedHostRowLabel(profile, active, 0L);
    }

    static String formatExpandedHostRowLabel(
            ServerProfileStore.HostProfile profile, boolean active, long nowEpochMs) {
        if (profile == null) {
            return "";
        }
        String stalenessSuffix = "";
        if (nowEpochMs > 0L && profile.lastSeenEpochMs() > 0L) {
            boolean showAge =
                    !profile.online()
                            || (nowEpochMs - profile.lastSeenEpochMs()) >= 60_000L;
            if (showAge) {
                String age =
                        CaliberAsyncAction.formatRelativeStalenessAge(
                                profile.lastSeenEpochMs(), nowEpochMs);
                if (!age.isEmpty()) {
                    stalenessSuffix = " \u00B7 " + age;
                }
            }
        }
        if (profile.ephemeralFleetPeer()) {
            String prefix = (active || profile.online()) ? "● " : "○ ";
            String badge = profile.transportState().badgeLabel();
            String shizukuSuffix = profile.shizukuReady() ? " · Shizuku" : "";
            return prefix + profile.displayName() + " · " + badge + shizukuSuffix + stalenessSuffix;
        }
        String prefix = active ? "● " : "○ ";
        String base =
                profile.lanHost().isEmpty()
                        ? (prefix + profile.displayName())
                        : (prefix + profile.displayName() + " · " + profile.lanHost());
        return (!profile.online() && !stalenessSuffix.isEmpty())
                ? (base + " · Offline" + stalenessSuffix)
                : base;
    }

    static String formatHostsToggleLabel(boolean expanded) {
        return expanded ? "Hosts ▾" : "Hosts ▸";
    }

    static ServerProfileStore.HostProfile resolveActiveHostProfile(
            Map<String, List<ServerProfileStore.HostProfile>> groupedByOs,
            String activeProfileId) {
        if (groupedByOs == null || groupedByOs.isEmpty()) {
            return null;
        }
        ServerProfileStore.HostProfile first = null;
        for (List<ServerProfileStore.HostProfile> list : groupedByOs.values()) {
            if (list == null) {
                continue;
            }
            for (ServerProfileStore.HostProfile profile : list) {
                if (profile == null) {
                    continue;
                }
                if (first == null) {
                    first = profile;
                }
                if (activeProfileId != null && activeProfileId.equals(profile.profileId())) {
                    return profile;
                }
            }
        }
        return first;
    }

    static boolean sameGroupedHostEntries(
            Map<String, List<ServerProfileStore.HostProfile>> a,
            Map<String, List<ServerProfileStore.HostProfile>> b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null || a.size() != b.size()) {
            return false;
        }
        Iterator<Map.Entry<String, List<ServerProfileStore.HostProfile>>> itA =
                a.entrySet().iterator();
        Iterator<Map.Entry<String, List<ServerProfileStore.HostProfile>>> itB =
                b.entrySet().iterator();
        while (itA.hasNext() && itB.hasNext()) {
            Map.Entry<String, List<ServerProfileStore.HostProfile>> ea = itA.next();
            Map.Entry<String, List<ServerProfileStore.HostProfile>> eb = itB.next();
            if (!Objects.equals(ea.getKey(), eb.getKey())
                    || !Objects.equals(ea.getValue(), eb.getValue())) {
                return false;
            }
        }
        return !itA.hasNext() && !itB.hasNext();
    }

    public void renderHostProfiles(
            Map<String, List<ServerProfileStore.HostProfile>> groupedByOs,
            String activeProfileId) {
        if (hostsGroupContainer == null) {
            return;
        }
        Map<String, List<ServerProfileStore.HostProfile>> sanitized = new LinkedHashMap<>();
        if (groupedByOs != null) {
            for (Map.Entry<String, List<ServerProfileStore.HostProfile>> entry :
                    groupedByOs.entrySet()) {
                List<ServerProfileStore.HostProfile> list = entry.getValue();
                if (entry.getKey() == null || list == null || list.isEmpty()) {
                    continue;
                }
                List<ServerProfileStore.HostProfile> cleanList = new ArrayList<>(list.size());
                for (ServerProfileStore.HostProfile profile : list) {
                    if (profile != null) {
                        cleanList.add(profile);
                    }
                }
                if (!cleanList.isEmpty()) {
                    sanitized.put(entry.getKey(), Collections.unmodifiableList(cleanList));
                }
            }
        }
        Map<String, List<ServerProfileStore.HostProfile>> nextGrouped =
                sanitized.isEmpty()
                        ? Collections.emptyMap()
                        : Collections.unmodifiableMap(sanitized);
        String nextActiveProfileId = (activeProfileId == null) ? "" : activeProfileId;
        if (!hostsExpanded
                && !lastRenderedHostsExpanded
                && lastHostsTheme == theme
                && hostsGroupContainer.getVisibility() == View.VISIBLE
                && Objects.equals(lastActiveProfileId, nextActiveProfileId)
                && sameGroupedHostEntries(lastGroupedHosts, nextGrouped)) {
            if (hostsExpandedList.getChildCount() > 0) {
                hostsExpandedList.removeAllViews();
            }
            if (hostsExpandedScroll.getVisibility() != View.GONE) {
                hostsExpandedScroll.setVisibility(View.GONE);
            }
            return;
        }
        lastGroupedHosts = nextGrouped;
        lastActiveProfileId = nextActiveProfileId;
        lastHostsTheme = theme;
        lastRenderedHostsExpanded = hostsExpanded;

        ServerProfileStore.HostProfile activeProfile =
                resolveActiveHostProfile(lastGroupedHosts, lastActiveProfileId);
        boolean hasRemote = activeProfile != null;
        if (hostsGroupContainer.getVisibility() != View.VISIBLE) {
            hostsGroupContainer.setVisibility(View.VISIBLE);
        }
        hostsSubtitleView.setText(formatCollapsedHostSubtitle(activeProfile));
        hostsSubtitleView.setTextColor(theme.textMuted);
        hostsStatusDotBg.setColor(resolveFleetStatusDotColor(activeProfile, theme));
        if (hostsExpandedList.getChildCount() > 0) {
            hostsExpandedList.removeAllViews();
        }

        if (!hasRemote) {
            hostsExpanded = false;
            lastRenderedHostsExpanded = false;
            if (hostsToggleLabel.getVisibility() != View.GONE) {
                hostsToggleLabel.setVisibility(View.GONE);
            }
            if (fleetSyncTrigger.root.getVisibility() != View.GONE) {
                fleetSyncTrigger.root.setVisibility(View.GONE);
            }
            hostsToggleRow.setMinimumHeight(0);
            hostsToggleRow.setClickable(false);
            hostsToggleRow.setFocusable(false);
            hostsToggleRow.setOnClickListener(null);
            hostsToggleRow.setContentDescription("Local device session mode");
            if (hostsExpandedScroll.getVisibility() != View.GONE) {
                hostsExpandedScroll.setVisibility(View.GONE);
            }
            return;
        }

        if (hostsToggleLabel.getVisibility() != View.VISIBLE) {
            hostsToggleLabel.setVisibility(View.VISIBLE);
        }
        int fleetSyncVis = hostsExpanded ? View.VISIBLE : View.GONE;
        if (fleetSyncTrigger.root.getVisibility() != fleetSyncVis) {
            fleetSyncTrigger.root.setVisibility(fleetSyncVis);
        }
        hostsToggleLabel.setText(formatHostsToggleLabel(hostsExpanded));
        hostsToggleLabel.setTextColor(theme.textMuted);
        hostsToggleRow.setMinimumHeight(dp(48));
        hostsToggleRow.setClickable(true);
        hostsToggleRow.setFocusable(true);
        hostsToggleRow.setContentDescription(
                "Active host: "
                        + formatHostDetail(activeProfile)
                        + (hostsExpanded ? ". Collapse host list" : ". Expand host list"));
        hostsToggleRow.setOnClickListener(
                v -> {
                    hostsExpanded = !hostsExpanded;
                    renderHostProfiles(lastGroupedHosts, lastActiveProfileId);
                });

        if (!hostsExpanded) {
            if (hostsExpandedScroll.getVisibility() != View.GONE) {
                hostsExpandedScroll.setVisibility(View.GONE);
            }
            return;
        }

        if (hostsExpandedScroll.getVisibility() != View.VISIBLE) {
            hostsExpandedScroll.setVisibility(View.VISIBLE);
        }
        long renderNowEpochMs = System.currentTimeMillis();
        for (Map.Entry<String, List<ServerProfileStore.HostProfile>> entry :
                lastGroupedHosts.entrySet()) {
            TextView osHeader = new TextView(getContext());
            osHeader.setText(entry.getKey().toUpperCase(Locale.ROOT));
            osHeader.setTextColor(theme.textMuted);
            osHeader.setTypeface(Typeface.DEFAULT_BOLD);
            osHeader.setLetterSpacing(0.08f);
            osHeader.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            osHeader.setPadding(dp(4), dp(4), dp(4), dp(2));
            hostsExpandedList.addView(osHeader);

            for (final ServerProfileStore.HostProfile profile : entry.getValue()) {
                boolean active = activeProfile.profileId().equals(profile.profileId());
                LinearLayout hostRowContainer = new LinearLayout(getContext());
                hostRowContainer.setOrientation(LinearLayout.HORIZONTAL);
                hostRowContainer.setGravity(Gravity.CENTER_VERTICAL);
                hostRowContainer.setMinimumHeight(dp(48));
                hostRowContainer.setPadding(dp(10), dp(6), dp(10), dp(6));
                hostRowContainer.setFocusable(true);
                hostRowContainer.setClickable(true);

                GradientDrawable focusedBg = new GradientDrawable();
                focusedBg.setColor(resolveHostRowPillFillColor(theme));
                focusedBg.setCornerRadius(dp(8));
                focusedBg.setStroke(dp(1), resolveHostRowFocusBorderColor(theme));

                GradientDrawable normalBg = new GradientDrawable();
                normalBg.setColor(resolveHostRowPillFillColor(theme));
                normalBg.setCornerRadius(dp(8));
                if (active) {
                    normalBg.setStroke(dp(1), resolveHostRowFocusBorderColor(theme));
                }

                StateListDrawable rowBg = new StateListDrawable();
                rowBg.addState(new int[] {android.R.attr.state_focused}, focusedBg);
                rowBg.addState(new int[] {android.R.attr.state_pressed}, focusedBg);
                rowBg.addState(new int[] {}, normalBg);
                hostRowContainer.setBackground(rowBg);

                View dotView = new View(getContext());
                GradientDrawable dotBg = new GradientDrawable();
                dotBg.setShape(GradientDrawable.OVAL);
                dotBg.setColor(resolveFleetStatusDotColor(profile, theme));
                dotView.setBackground(dotBg);
                LinearLayout.LayoutParams dotLp =
                        new LinearLayout.LayoutParams(
                                dp(HOST_ROW_STATUS_DOT_DP), dp(HOST_ROW_STATUS_DOT_DP));
                dotLp.setMarginEnd(dp(8));
                hostRowContainer.addView(dotView, dotLp);

                TextView hostRow = new TextView(getContext());
                hostRow.setText(formatExpandedHostRowLabel(profile, active, renderNowEpochMs));
                CaliberTerminalComponents.applyTabularZero(hostRow);
                hostRow.setTextColor(active ? theme.textPrimary : theme.textMuted);
                hostRow.setTypeface(Typeface.MONOSPACE, active ? Typeface.BOLD : Typeface.NORMAL);
                hostRow.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
                hostRow.setSingleLine(true);
                hostRow.setEllipsize(TextUtils.TruncateAt.END);
                hostRowContainer.addView(
                        hostRow,
                        new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                hostRowContainer.setContentDescription(
                        formatHostDetail(profile) + (active ? ", active host" : ""));
                hostRowContainer.setOnClickListener(
                        v -> {
                            hostsExpanded = false;
                            renderHostProfiles(lastGroupedHosts, lastActiveProfileId);
                            callback.onSelectHostProfile(profile);
                            if (!pinnedMode) {
                                closeDrawer();
                            }
                        });
                LinearLayout.LayoutParams lp =
                        new LinearLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
                lp.bottomMargin = dp(4);
                hostsExpandedList.addView(hostRowContainer, lp);
            }
        }
    }

    interface HeaderTriggerFontScaleTarget {
        void onHeaderFontScaleChanged(float fontScale, float cappedHeaderDp);
    }

    interface FleetTriggerFontScaleTarget {
        void onFleetFontScaleChanged(float fontScale);
    }

    static float normalizeFontScale(float rawFontScale) {
        return rawFontScale > 0f && !Float.isNaN(rawFontScale) && !Float.isInfinite(rawFontScale)
                ? rawFontScale
                : 1.0f;
    }

    static float dispatchHeaderChromeFontScale(
            float rawFontScale,
            HeaderTriggerFontScaleTarget headerTarget,
            FleetTriggerFontScaleTarget fleetTarget) {
        float fontScale = normalizeFontScale(rawFontScale);
        float cappedHeaderDp = TerminalUiKit.cappedTopBarBadgeTextDp(11f, fontScale, 11.5f);
        if (headerTarget != null) {
            headerTarget.onHeaderFontScaleChanged(fontScale, cappedHeaderDp);
        }
        if (fleetTarget != null) {
            fleetTarget.onFleetFontScaleChanged(fontScale);
        }
        return cappedHeaderDp;
    }

    void applyHeaderChromeForFontScale(Configuration cfg) {
        Configuration effectiveCfg =
                cfg != null
                        ? cfg
                        : (getResources() != null ? getResources().getConfiguration() : null);
        final float fontScale =
                normalizeFontScale(effectiveCfg != null ? effectiveCfg.fontScale : 1.0f);
        final float cappedHeaderDp =
                TerminalUiKit.cappedTopBarBadgeTextDp(11f, fontScale, 11.5f);
        dispatchHeaderChromeFontScale(
                fontScale,
                headerRefreshTrigger != null
                        ? (scale, capDp) -> {
                            headerRefreshTrigger.onFontScaleChanged(fontScale, cappedHeaderDp);
                        }
                        : null,
                fleetSyncTrigger != null
                        ? scale -> {
                            fleetSyncTrigger.onFontScaleChanged(fontScale);
                        }
                        : null);
        if (headerTitleView != null) {
            headerTitleView.setTextSize(TypedValue.COMPLEX_UNIT_DIP, cappedHeaderDp);
        }
        if (needsInputJumpChip != null) {
            needsInputJumpChip.setTextSize(TypedValue.COMPLEX_UNIT_DIP, cappedHeaderDp);
        }
    }

    private void renderSyncSnapshot(
            CaliberAsyncAction.Snapshot snap, CaliberAsyncAction.HapticKind haptic) {
        if (headerRefreshTrigger != null) {
            headerRefreshTrigger.render(snap, haptic);
        }
        if (fleetSyncTrigger != null) {
            fleetSyncTrigger.render(snap, null);
        }
        if (pullToRefreshLayout != null) {
            pullToRefreshLayout.renderAsyncSnapshot(snap);
        }
        if (syncErrorBanner != null) {
            if (snap.phase == CaliberAsyncAction.Phase.ERROR) {
                syncErrorBanner.showError(snap.redactedError);
            } else {
                syncErrorBanner.hide();
            }
        }
        if (syncFreshnessView != null
                && snap.freshnessText != null
                && !snap.freshnessText.isEmpty()) {
            syncFreshnessView.setText(snap.freshnessText);
            if (syncFreshnessView.getVisibility() != View.VISIBLE) {
                syncFreshnessView.setVisibility(View.VISIBLE);
            }
        }
    }

    private void bindSyncActionListener() {
        syncActionController.setListener(this::renderSyncSnapshot);
        renderSyncSnapshot(syncActionController.snapshot(), null);
    }

    public void triggerSessionsAndFleetSync() {
        syncActionController.setReducedMotion(
                CaliberTerminalMotion.isReducedMotionEnabled(getContext()));
        final long token = syncActionController.tryStart(dp(48));
        if (token == 0L) {
            pullToRefreshLayout.renderAsyncSnapshot(syncActionController.snapshot());
            return;
        }
        callback.onRefreshSessionsAndFleetRequested(
                () -> syncActionController.completeSuccess(token),
                err -> syncActionController.completeError(token, err));
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        syncActionController.attach();
        bindSyncActionListener();
    }

    @Override
    protected void onDetachedFromWindow() {
        super.onDetachedFromWindow();
        syncActionController.detach();
        if (headerRefreshTrigger != null) {
            headerRefreshTrigger.detach();
        }
        if (fleetSyncTrigger != null) {
            fleetSyncTrigger.detach();
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
