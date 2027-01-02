package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Outline;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.text.Editable;
import android.text.InputType;
import android.text.Selection;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.util.TypedValue;
import android.view.ActionMode;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.view.ViewOutlineProvider;
import android.view.WindowInsetsController;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import io.shafthq.chaosterm.core.PasteSanitizer;
import io.shafthq.chaosterm.core.TerminalKeyEncoder;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Two-Zone Chained Modifier Remote Key Dock, 23-key {@code Fn} tray, {@code ⚡ Raw}/{@code ⏎ Line}
 * composer, hardware/IME key encoder, command history, and per-session monotonic FIFO wire
 * scheduler controller.
 */
final class TerminalKeyDockController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        String activeSessionId();

        boolean recalculateViewportOnUserInput();

        void onUserPromptSubmitted();

        void onQuickNewTerminal();

        void onPasteToTerminalRequested(String pasteText);

        default boolean onBinaryClipboardPasteIfPresent(boolean preferComposerInsertion) { return false; }

        default boolean onRichImeCommitContent(android.view.inputmethod.InputContentInfo info, int flags) { return false; }

        default android.view.ContentInfo onReceiveRichContent(android.view.ContentInfo payload) { return payload; }

        default void onPickFilesToPasteRequested() {}

        default List<PendingAttachmentTrayState.PendingAttachment> activeSessionAttachments() {
            return Collections.emptyList();
        }

        default boolean hasUploadingAttachmentsForActiveSession() {
            return false;
        }

        default PendingAttachmentTrayState.SendBatch consumeReadyAttachmentsForSend(
                String sessionId, String rawDraft) {
            return new PendingAttachmentTrayState.SendBatch(
                    rawDraft == null ? "" : rawDraft, Collections.emptyList(), 0);
        }

        default Bitmap cachedAttachmentThumbnail(String attachmentId) {
            return null;
        }

        default void requestAttachmentThumbnail(PendingAttachmentTrayState.PendingAttachment item) {}

        default void removeAttachment(String attachmentId) {}

        default boolean retryAttachmentUpload(String attachmentId) {
            return false;
        }

        default void loadAttachmentPreview(
                PendingAttachmentTrayState.PendingAttachment item,
                AndroidRichFilePasteController.PreviewCallback callback) {}

        default void sendSingleAttachmentNow(String attachmentId) {}

        default void showTrackedModalDialog(Dialog dialog) {
            showTrackedModalDialog(dialog, null);
        }

        default void showTrackedModalDialog(Dialog dialog, Runnable onDismiss) {
            if (dialog != null) {
                if (onDismiss != null) {
                    dialog.setOnDismissListener(d -> onDismiss.run());
                }
                dialog.show();
            }
        }

        default boolean mouseCaptureActive() {
            return false;
        }

        default boolean selectTextBypassEnabled() {
            return false;
        }

        default void setSelectTextBypassEnabled(boolean enabled) {}

        default boolean onVoicePttTouch(MotionEvent event) {
            return false;
        }

        default void onEmergencyStopRequested() {}

        default void onComposerCaretActiveChanged(boolean active) {}
    }

    static final int PRIMARY_STRIP_FADING_EDGE_DP = 8;
    static final int PRIMARY_STRIP_END_PADDING_DP = 12;

    /** Returns {@code 1f} only when more scrollable chips exist beyond the edge, else {@code 0f}. */
    static float computeFadingEdgeStrength(boolean canScrollInDirection) {
        return canScrollInDirection ? 1f : 0f;
    }

    /**
     * Ensures at most one active primary cursor on screen: the line-composer caret is shown only
     * when focused in line mode with either the IME open or non-empty draft text.
     */
    static boolean shouldShowComposerCaret(
            boolean rawInputMode, boolean imeVisible, boolean hasDraftText, boolean hasFocus) {
        if (rawInputMode || !hasFocus) {
            return false;
        }
        return imeVisible || hasDraftText;
    }

    static final int MAX_COMMAND_HISTORY =
            TerminalSessionDiskCache.MAX_COMMAND_HISTORY_ENTRIES;
    static final int MAX_COMMAND_HISTORY_ENTRY_CHARS =
            TerminalSessionDiskCache.MAX_COMMAND_HISTORY_ENTRY_CHARS;
    static final int MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES = 16 * 1024;
    private static final long WIRE_CHUNK_INTER_FRAME_GAP_MS = 12L;
    private static final float HISTORY_ARROW_DIM_ALPHA = 0.38f;
    static final int MAX_COMMAND_ECHO_SUMMARY_CHARS = 160;
    private static final long COMMAND_ECHO_AUTO_FADE_MS = 2_500L;
    private static final long KEY_REPEAT_INITIAL_DELAY_MS = 400L;
    private static final long KEY_REPEAT_INTERVAL_MS = 55L;
    static final long SIGWINCH_SETTLE_DELAY_MS = 70L;
    static final long LINE_SUBMIT_CR_DELAY_MS = 45L;

    static final String PREFS_WORKSPACE_MIGRATIONS = "chaosterm_workspace_migrations";
    static final String PREF_MIGRATED_DEFAULT_LINE_COMPOSER_V401 =
            "migrated_default_line_composer_v401";
    static final int LINE_COMPOSER_MAX_LINES = 5;
    static final int LINE_COMPOSER_MULTILINE_INPUT_TYPE =
            InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
    static final int LINE_COMPOSER_IME_OPTIONS =
            EditorInfo.IME_ACTION_NONE
                    | EditorInfo.IME_FLAG_NO_ENTER_ACTION
                    | EditorInfo.IME_FLAG_NO_EXTRACT_UI
                    | EditorInfo.IME_FLAG_NO_FULLSCREEN;

    enum EnterKeyDisposition {
        INSERT_COMPOSER_NEWLINE,
        DISPATCH_RAW_PTY_ENTER
    }

    /**
     * Enforces {@code ⏎ Line} multiline composer mode ({@code rawInputMode = false}) by default
     * and performs a one-time v4.0.1 migration for installs upgrading in place from v4.0.0 that
     * previously persisted {@code rawInputMode = true}.
     */
    static boolean resolveStartupRawInputModeWithV401Migration(
            boolean persistedDefaultRawMode,
            boolean alreadyMigratedV401,
            Runnable onPerformOneTimeMigration) {
        if (!alreadyMigratedV401) {
            if (onPerformOneTimeMigration != null) {
                onPerformOneTimeMigration.run();
            }
            return false;
        }
        return persistedDefaultRawMode;
    }

    /**
     * Classifies soft/hardware {@code Enter} key behavior: in {@code ⏎ Line} composer mode without
     * Ctrl/Alt chords, {@code Enter} strictly inserts {@code '\n'} into {@code commandEditText}
     * and never submits the prompt (only clicking the Send button submits).
     */
    static EnterKeyDisposition classifyEnterKeyDisposition(
            boolean isRawInputMode, ModifierStateMachine.Chord effectiveChord) {
        ModifierStateMachine.Chord eff =
                (effectiveChord == null) ? ModifierStateMachine.Chord.NONE : effectiveChord;
        if (isRawInputMode || eff.ctrlOrAltActive()) {
            return EnterKeyDisposition.DISPATCH_RAW_PTY_ENTER;
        }
        return EnterKeyDisposition.INSERT_COMPOSER_NEWLINE;
    }

    /**
     * Builds the outbound wire frame sequence when clicking the explicit Send button in
     * {@code ⏎ Line} composer mode: bare {@code "\r"} when empty/newline-only, unwrapped single-line
     * payload + {@code "\r"} when single-line, or real-newline multi-line payload (wrapped in
     * DECSET 2004 {@code \033[200~...\033[201~} when {@code bracketedPasteForMultiLine} is active)
     * followed by one delayed submit {@code "\r"}.
     */
    static List<String> buildLineComposerSendWireFrames(String rawComposerDraft) {
        return buildLineComposerSendWireFrames(rawComposerDraft, false);
    }

    static List<String> buildLineComposerSendWireFrames(
            String rawComposerDraft, boolean bracketedPasteForMultiLine) {
        return TerminalKeyWireSupport.buildLineComposerSendWireFrames(
                rawComposerDraft, bracketedPasteForMultiLine);
    }

    private static final String STATE_RAW_INPUT_MODE = "chaosterm_state_raw_input_mode";
    private static final String STATE_FN_TRAY_EXPANDED = "chaosterm_state_fn_tray_expanded";
    private static final String STATE_COMPOSER_DRAFT = "chaosterm_state_composer_draft";
    private static final String STATE_COMMAND_HISTORY = "chaosterm_state_command_history";
    private static final String STATE_HISTORY_CURSOR = "chaosterm_state_history_cursor";
    private static final String STATE_SAVED_UNSENT_DRAFT = "chaosterm_state_saved_unsent_draft";

    /**
     * Pure-Java command-history cursor & unsent-draft state machine for {@code ⏎ Line} mode.
     * Preserves any unsent live composer draft when stepping upward into older commands and
     * restores it verbatim when stepping downward past the newest history entry.
     */
    static final class CommandHistoryNavigator {

        record RecallStep(boolean changed, String editorText) {}

        private final List<String> commandHistory = new ArrayList<>();
        private int historyCursor = 0;
        private String savedUnsentDraftBeforeHistory = "";

        int size() {
            return commandHistory.size();
        }

        boolean isEmpty() {
            return commandHistory.isEmpty();
        }

        int historyCursor() {
            return historyCursor;
        }

        String savedUnsentDraftBeforeHistory() {
            return savedUnsentDraftBeforeHistory;
        }

        List<String> entriesSnapshot() {
            if (commandHistory.isEmpty()) {
                return Collections.emptyList();
            }
            return Collections.unmodifiableList(new ArrayList<>(commandHistory));
        }

        boolean shouldDimUp() {
            return commandHistory.isEmpty() || historyCursor == 0;
        }

        boolean shouldDimDown() {
            return commandHistory.isEmpty()
                    || historyCursor < 0
                    || historyCursor >= commandHistory.size();
        }

        RecallStep recall(int delta, String currentDraft) {
            String safeCurrent = (currentDraft != null) ? currentDraft : "";
            if (commandHistory.isEmpty() || delta == 0) {
                return new RecallStep(false, safeCurrent);
            }
            boolean atLiveBottomDraft =
                    (historyCursor < 0 || historyCursor >= commandHistory.size());
            int baseCursor = atLiveBottomDraft ? commandHistory.size() : historyCursor;
            if (delta < 0) {
                if (atLiveBottomDraft) {
                    savedUnsentDraftBeforeHistory = safeCurrent;
                }
                int next = Math.max(0, baseCursor + delta);
                if (!atLiveBottomDraft && next == historyCursor) {
                    return new RecallStep(false, safeCurrent);
                }
                historyCursor = next;
                return new RecallStep(true, commandHistory.get(historyCursor));
            }
            if (atLiveBottomDraft) {
                historyCursor = commandHistory.size();
                return new RecallStep(false, safeCurrent);
            }
            int next = baseCursor + delta;
            if (next >= commandHistory.size()) {
                historyCursor = commandHistory.size();
                String restored =
                        (savedUnsentDraftBeforeHistory != null)
                                ? savedUnsentDraftBeforeHistory
                                : "";
                return new RecallStep(true, restored);
            }
            historyCursor = next;
            return new RecallStep(true, commandHistory.get(historyCursor));
        }

        boolean recordSubmittedCommand(String rawOrCleanCommand) {
            String cleanText = TerminalKeyEncoder.normalizeComposerDraft(rawOrCleanCommand);
            boolean listMutated = false;
            if (!cleanText.isEmpty() && cleanText.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
                if (commandHistory.isEmpty()
                        || !cleanText.equals(commandHistory.get(commandHistory.size() - 1))) {
                    commandHistory.add(cleanText);
                    while (commandHistory.size() > MAX_COMMAND_HISTORY) {
                        commandHistory.remove(0);
                    }
                    listMutated = true;
                }
            }
            savedUnsentDraftBeforeHistory = "";
            historyCursor = commandHistory.size();
            return listMutated;
        }

        void resetUnsentDraftAndCursorToBottom() {
            savedUnsentDraftBeforeHistory = "";
            historyCursor = commandHistory.size();
        }

        void restoreState(
                Collection<String> entries, int restoredCursor, String restoredUnsentDraft) {
            List<String> sanitized =
                    TerminalSessionDiskCache.sanitizeCommandHistoryEntries(entries);
            commandHistory.clear();
            commandHistory.addAll(sanitized);
            if (restoredCursor < 0 || restoredCursor >= commandHistory.size()) {
                historyCursor = commandHistory.size();
            } else {
                historyCursor = restoredCursor;
            }
            if (restoredUnsentDraft != null
                    && restoredUnsentDraft.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
                savedUnsentDraftBeforeHistory = restoredUnsentDraft;
            } else {
                savedUnsentDraftBeforeHistory = "";
            }
        }
    }

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final Handler mainHandler;
    private final HostCallbacks host;
    private final TerminalSessionDiskCache diskCache;

    private final ModifierStateMachine modMachine =
            new ModifierStateMachine(SystemClock::uptimeMillis);

    // ADV2-KEY-02: Per-session monotonic FIFO wire scheduler + instant Ctrl+C abort queue
    private final Map<String, Long> nextWireSendUptimeBySession = new HashMap<>();
    private final Map<String, List<Runnable>> pendingWireTasksBySession = new HashMap<>();
    private final Set<String> uploadingAttachmentIds = new HashSet<>();

    private final CommandHistoryNavigator historyNavigator = new CommandHistoryNavigator();

    private boolean rawInputMode = false;
    private boolean suppressAutoFocusOnRawModeChange = false;
    private boolean fnTrayExpanded = false;
    private boolean imeVisible = false;
    private boolean lastHadDraftText = false;
    private boolean lastHasAttachments = false;
    private boolean composerLayoutInitialized = false;
    private boolean lastTwoRowLine = false;
    private boolean lastRawLayoutMode = false;
    private boolean lastExpandHeaderRow = false;
    private boolean lastIsLocalSession;
    private boolean lastImeSuppressCompose = false;
    private boolean suppressRawWatcher = false;

    private Runnable activeRepeatRunnable = null;
    private View activeRepeatView = null;
    private int consumedDownKeyCode = KeyEvent.KEYCODE_UNKNOWN;
    private boolean keyDownStartedWithLineDraft = false;

    private LinearLayout composerDockLayout;
    private View composerDockTopBorder;
    private HorizontalScrollView primaryKeyStripScroll;
    private LinearLayout primaryKeyStripRow;
    private View primaryStripDivider;
    private HorizontalScrollView specialKeysTrayScroll;
    private final List<View> trayVerticalDividers = new ArrayList<>(2);
    private ImageView backspaceIconKeyBtn;
    private ImageView imeToggleBtn;
    private TextView fnTrayToggleBtn;
    private GradientDrawable fnTrayToggleBg;
    private TextView ctrlModBtn;
    private GradientDrawable ctrlModBg;
    private TextView altModBtn;
    private GradientDrawable altModBg;
    private TextView shiftModBtn;
    private GradientDrawable shiftModBg;
    private TextView selectTextChipBtn;
    private GradientDrawable selectTextChipBg;

    private LinearLayout chatBubbleContainer;
    private LinearLayout composerActionHeaderRow;
    private View composerHeaderSpacer;
    private HorizontalScrollView composerAttachmentTrayScroll;
    private LinearLayout composerAttachmentTrayRow;
    private LinearLayout composerInputRow;
    private int lastComposerScreenWidthDp = TerminalUiKit.COMPACT_COMPOSER_SINGLE_ROW_MIN_DP - 1;
    private GradientDrawable chatBubbleBg;
    private ImageView inputModeToggleChip;
    private GradientDrawable inputModeToggleBg;
    private RawTerminalEditText commandEditText;
    private ImageView linePasteBtn;
    private TextView lineAttachBtn;
    private LinearLayout lineHistoryStackLayout;
    private TextView lineHistoryUpBtn;
    private TextView lineHistoryDownBtn;
    private ImageView sendButton;
    private LinearLayout rawModeControlsRow;
    private TextView rawLiveStatusView;
    private ImageView rawKbChip;
    private ImageView rawPasteChip;
    private TextView rawAttachChip;
    private TextView rawEnterChip;

    private LinearLayout armedChordHudRow;
    private TextView armedChordHudLabel;
    private TextView armedChordSummonImeBtn;
    private TextView armedChordClearBtn;
    private TextView lastCommandEchoChip;
    private final Runnable hideEchoChipRunnable = this::fadeOutCommandEchoChip;

    TerminalKeyDockController(
            Activity activity,
            MtlsWsClient wsClient,
            Handler mainHandler,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.mainHandler = mainHandler;
        this.host = host;
        this.diskCache = TerminalSessionDiskCache.resolveForContext(activity);
        if (this.diskCache != null) {
            this.historyNavigator.restoreState(this.diskCache.loadCommandHistory(), -1, "");
        }
        this.modMachine.setListener(this::onModifiersStateChanged);
    }

    boolean isRawInputMode() {
        return rawInputMode;
    }

    RawTerminalEditText commandEditText() {
        return commandEditText;
    }

    void rebindActiveSession(String sessionId) {
        if (commandEditText != null) {
            commandEditText.bindSessionId(sessionId);
        }
    }

    TextView lastCommandEchoChip() {
        return lastCommandEchoChip;
    }

    LinearLayout armedChordHudRow() {
        return armedChordHudRow;
    }

    void clearLatchedModifiersOnly() {
        modMachine.clearLatchedOnly();
    }

    void clearAllModifiers() {
        modMachine.clearAll();
    }

    void onStopCleanup() {
        cancelActiveKeyRepeat();
        keyDownStartedWithLineDraft = false;
        modMachine.clearAll();
    }

    void onDestroyCleanup() {
        clearAllPendingSessionWireTasks();
        cancelActiveKeyRepeat();
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        }
    }

    void saveInstanceState(Bundle outState) {
        if (outState == null) {
            return;
        }
        outState.putBoolean(STATE_RAW_INPUT_MODE, rawInputMode);
        outState.putBoolean(STATE_FN_TRAY_EXPANDED, fnTrayExpanded);
        if (!rawInputMode && commandEditText != null && commandEditText.getText() != null) {
            String draft = commandEditText.getText().toString();
            if (!draft.isEmpty() && draft.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
                outState.putString(STATE_COMPOSER_DRAFT, draft);
            }
        }
        // Omit full command history (up to 400 KiB UTF-16) from Binder saved-state Parcel;
        // restoreInstanceState() reloads history from diskCache to avoid TransactionTooLargeException.
        if (!historyNavigator.isEmpty()) {
            outState.putInt(STATE_HISTORY_CURSOR, historyNavigator.historyCursor());
        }
        String savedUnsent = historyNavigator.savedUnsentDraftBeforeHistory();
        if (savedUnsent != null
                && !savedUnsent.isEmpty()
                && savedUnsent.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
            outState.putString(STATE_SAVED_UNSENT_DRAFT, savedUnsent);
        }
    }

    void restoreInstanceState(Bundle savedInstanceState, boolean defaultRawMode) {
        boolean targetRaw = defaultRawMode;
        boolean targetFn = false;
        String savedDraft = null;
        if (savedInstanceState != null) {
            targetRaw = savedInstanceState.getBoolean(STATE_RAW_INPUT_MODE, defaultRawMode);
            targetFn = savedInstanceState.getBoolean(STATE_FN_TRAY_EXPANDED, false);
            savedDraft = savedInstanceState.getString(STATE_COMPOSER_DRAFT, null);
            ArrayList<String> bundledHistory =
                    savedInstanceState.getStringArrayList(STATE_COMMAND_HISTORY);
            String bundledUnsent =
                    savedInstanceState.getString(STATE_SAVED_UNSENT_DRAFT, "");
            if (bundledHistory != null && !bundledHistory.isEmpty()) {
                int bundledCursor =
                        savedInstanceState.getInt(STATE_HISTORY_CURSOR, bundledHistory.size());
                historyNavigator.restoreState(bundledHistory, bundledCursor, bundledUnsent);
            } else {
                List<String> loadedHistory =
                        historyNavigator.isEmpty() && diskCache != null
                                ? diskCache.loadCommandHistory()
                                : historyNavigator.entriesSnapshot();
                int bundledCursor = savedInstanceState.getInt(STATE_HISTORY_CURSOR, -1);
                historyNavigator.restoreState(loadedHistory, bundledCursor, bundledUnsent);
            }
        } else if (diskCache != null && historyNavigator.isEmpty()) {
            historyNavigator.restoreState(diskCache.loadCommandHistory(), -1, "");
        }
        setRawInputModeWithoutFocus(targetRaw);
        setFnTrayExpanded(targetFn);
        if (!targetRaw && savedDraft != null && !savedDraft.isEmpty() && commandEditText != null) {
            commandEditText.setText(savedDraft);
            commandEditText.setSelection(savedDraft.length());
        }
        syncHistoryButtonsUi();
    }

    LinearLayout buildArmedChordHudOverlay() {
        ThemePalette pal = host.currentPalette();
        armedChordHudRow = new LinearLayout(activity);
        armedChordHudRow.setOrientation(LinearLayout.HORIZONTAL);
        armedChordHudRow.setGravity(Gravity.CENTER_VERTICAL);
        armedChordHudRow.setPadding(dp(10), dp(2), dp(6), dp(2));
        armedChordHudRow.setElevation(dp(8));
        armedChordHudRow.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder));
        armedChordHudRow.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        armedChordHudRow.setVisibility(View.GONE);

        armedChordHudLabel = new TextView(activity);
        armedChordHudLabel.setTextColor(pal.accentCyan);
        armedChordHudLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordHudLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        armedChordHudLabel.setSingleLine(true);
        armedChordHudLabel.setEllipsize(TextUtils.TruncateAt.END);
        armedChordHudRow.addView(
                armedChordHudLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        armedChordSummonImeBtn = new TextView(activity);
        armedChordSummonImeBtn.setText("Keys");
        armedChordSummonImeBtn.setTextColor(pal.accentCyan);
        armedChordSummonImeBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordSummonImeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        armedChordSummonImeBtn.setGravity(Gravity.CENTER);
        armedChordSummonImeBtn.setSingleLine(true);
        armedChordSummonImeBtn.setMinWidth(dp(64));
        armedChordSummonImeBtn.setMinimumWidth(dp(64));
        armedChordSummonImeBtn.setMinHeight(dp(48));
        armedChordSummonImeBtn.setMinimumHeight(dp(48));
        armedChordSummonImeBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
        armedChordSummonImeBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(10), dp(1), pal.modOffBorder));
        TerminalUiKit.applyPressedRipple(armedChordSummonImeBtn, pal, dp(10));
        armedChordSummonImeBtn.setContentDescription(
                "Show soft keyboard to complete armed key chord");
        armedChordSummonImeBtn.setVisibility(View.GONE);
        armedChordSummonImeBtn.setOnClickListener(v -> focusAndShowSoftKeyboard());
        LinearLayout.LayoutParams keysLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        keysLp.setMarginEnd(dp(4));
        armedChordHudRow.addView(armedChordSummonImeBtn, keysLp);

        armedChordClearBtn = new TextView(activity);
        armedChordClearBtn.setText("✕ Clear");
        armedChordClearBtn.setTextColor(pal.textPrimary);
        armedChordClearBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordClearBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        armedChordClearBtn.setGravity(Gravity.CENTER);
        armedChordClearBtn.setSingleLine(true);
        armedChordClearBtn.setMinWidth(dp(64));
        armedChordClearBtn.setMinimumWidth(dp(64));
        armedChordClearBtn.setMinHeight(dp(48));
        armedChordClearBtn.setMinimumHeight(dp(48));
        armedChordClearBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        TerminalUiKit.applyPressedRipple(armedChordClearBtn, pal, dp(10));
        armedChordClearBtn.setContentDescription("Clear all armed modifiers");
        armedChordClearBtn.setOnClickListener(v -> modMachine.clearAll());
        armedChordHudRow.addView(armedChordClearBtn);

        return armedChordHudRow;
    }

    TextView buildLastCommandEchoChipOverlay() {
        ThemePalette pal = host.currentPalette();
        lastCommandEchoChip = new TextView(activity);
        lastCommandEchoChip.setTextColor(pal.textPrimary);
        lastCommandEchoChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        lastCommandEchoChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        lastCommandEchoChip.setGravity(Gravity.CENTER_VERTICAL);
        lastCommandEchoChip.setSingleLine(true);
        lastCommandEchoChip.setEllipsize(TextUtils.TruncateAt.END);
        lastCommandEchoChip.setMinHeight(dp(48));
        lastCommandEchoChip.setMinimumHeight(dp(48));
        lastCommandEchoChip.setPadding(dp(12), dp(6), dp(12), dp(6));
        lastCommandEchoChip.setElevation(dp(7));
        lastCommandEchoChip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder));
        TerminalUiKit.applyPressedRipple(lastCommandEchoChip, pal, dp(12));
        lastCommandEchoChip.setContentDescription("Last sent command. Tap to dismiss");
        lastCommandEchoChip.setVisibility(View.GONE);
        lastCommandEchoChip.setOnClickListener(v -> dismissCommandEchoChipImmediate());
        return lastCommandEchoChip;
    }

    View buildComposerDock() {
        ThemePalette pal = host.currentPalette();
        composerDockLayout = new LinearLayout(activity);
        composerDockLayout.setOrientation(LinearLayout.VERTICAL);
        composerDockLayout.setBackgroundColor(pal.bgCarbon);
        composerDockLayout.setPadding(dp(8), dp(2), dp(8), dp(8));

        composerDockTopBorder = new View(activity);
        composerDockTopBorder.setBackgroundColor(pal.divider);
        composerDockLayout.addView(
                composerDockTopBorder,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        specialKeysTrayScroll = buildSpecialKeysTray();
        composerDockLayout.addView(specialKeysTrayScroll);

        composerDockLayout.addView(buildPrimaryRemoteKeyStrip());

        chatBubbleContainer = new LinearLayout(activity);
        chatBubbleContainer.setOrientation(LinearLayout.VERTICAL);
        chatBubbleContainer.setBaselineAligned(false);
        chatBubbleContainer.setGravity(Gravity.CENTER_VERTICAL);
        chatBubbleContainer.setPadding(dp(8), dp(4), dp(8), dp(4));
        chatBubbleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.modOffBorder);
        chatBubbleContainer.setBackground(chatBubbleBg);

        composerActionHeaderRow = new LinearLayout(activity);
        composerActionHeaderRow.setOrientation(LinearLayout.HORIZONTAL);
        composerActionHeaderRow.setBaselineAligned(false);
        composerActionHeaderRow.setGravity(Gravity.CENTER_VERTICAL);
        composerActionHeaderRow.setVisibility(View.GONE);
        composerHeaderSpacer = new View(activity);
        composerActionHeaderRow.addView(
                composerHeaderSpacer, new LinearLayout.LayoutParams(0, 1, 1f));

        composerAttachmentTrayScroll = new HorizontalScrollView(activity);
        composerAttachmentTrayScroll.setHorizontalScrollBarEnabled(false);
        composerAttachmentTrayScroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        composerAttachmentTrayScroll.setPadding(dp(6), dp(4), dp(6), dp(4));
        composerAttachmentTrayScroll.setClipToPadding(false);
        composerAttachmentTrayScroll.setVisibility(View.GONE);
        composerAttachmentTrayRow = new LinearLayout(activity);
        composerAttachmentTrayRow.setOrientation(LinearLayout.HORIZONTAL);
        composerAttachmentTrayRow.setGravity(Gravity.CENTER_VERTICAL);
        CaliberTerminalMotion.ConfirmPulse.disableClipping(composerAttachmentTrayRow);
        composerAttachmentTrayScroll.addView(
                composerAttachmentTrayRow,
                new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        composerInputRow = new LinearLayout(activity);
        composerInputRow.setOrientation(LinearLayout.HORIZONTAL);
        composerInputRow.setBaselineAligned(false);
        composerInputRow.setGravity(Gravity.CENTER_VERTICAL);

        chatBubbleContainer.addView(
                composerActionHeaderRow,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        chatBubbleContainer.addView(
                composerAttachmentTrayScroll,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        chatBubbleContainer.addView(
                composerInputRow,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        float density = activity.getResources().getDisplayMetrics().density;
        inputModeToggleChip = new ImageView(activity);
        inputModeToggleChip.setScaleType(ImageView.ScaleType.CENTER);
        inputModeToggleChip.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        inputModeToggleChip.setMinimumWidth(dp(56));
        inputModeToggleChip.setClickable(true);
        inputModeToggleChip.setFocusable(true);
        int modePillVInset = dp(8);
        inputModeToggleBg = TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.modOffBorder);
        inputModeToggleChip.setBackground(
                new InsetDrawable(inputModeToggleBg, 0, modePillVInset, 0, modePillVInset));
        TerminalUiKit.applyPressedRipple(inputModeToggleChip, pal, dp(16), 0, modePillVInset);
        inputModeToggleChip.setPadding(dp(12), modePillVInset, dp(12), modePillVInset);
        inputModeToggleChip.setImageDrawable(
                TerminalVectorIcons.createComposerModeDrawable(density, pal.textPrimary, false));
        inputModeToggleChip.setContentDescription(
                "Input mode: Line buffered. Tap to switch to live Raw terminal mode");
        inputModeToggleChip.setOnClickListener(v -> toggleRawInputMode());

        commandEditText =
                new RawTerminalEditText(
                        activity,
                        new RawTerminalEditText.ImeInterceptorCallback() {
                            @Override
                            public boolean onClipboardBinaryPasteIfPresent() {
                                return host.onBinaryClipboardPasteIfPresent(!rawInputMode);
                            }

                            @Override
                            public boolean onRichImeCommitContent(
                                    android.view.inputmethod.InputContentInfo info, int flags) {
                                return host.onRichImeCommitContent(info, flags);
                            }

                            @Override
                            public android.view.ContentInfo onReceiveRichContent(
                                    android.view.ContentInfo payload) {
                                return host.onReceiveRichContent(payload);
                            }
                            @Override
                            public boolean isRawModeActive() {
                                return rawInputMode;
                            }

                            @Override
                            public ModifierStateMachine.Chord peekChord() {
                                return modMachine.peekChord();
                            }

                            @Override
                            public ModifierStateMachine.Chord consumeChordForKeyDispatch() {
                                return consumeActiveModifierChord();
                            }

                            @Override
                            public void clearLatchedModifiers() {
                                modMachine.clearLatchedOnly();
                            }

                            @Override
                            public boolean isDecckm() {
                                return activeDecckm();
                            }

                            @Override
                            public boolean isBracketedPaste() {
                                return activeBracketedPaste();
                            }

                            @Override
                            public int kittyFlags() {
                                return activeKittyFlags();
                            }

                            @Override
                            public void dispatchRawWire(String wireSeq) {
                                dispatchRawWireToPty(wireSeq);
                            }

                            @Override
                            public void onPasteRequest(String pasteText) {
                                host.onPasteToTerminalRequested(pasteText);
                            }

                            @Override
                            public boolean onKeyEvent(KeyEvent event) {
                                return handleHardwareOrImeKeyEvent(event);
                            }
                        });
        commandEditText.setHint(R.string.composer_hint);
        commandEditText.setHintTextColor(pal.textMuted);
        commandEditText.setTextColor(pal.textPrimary);
        commandEditText.setSingleLine(false);
        commandEditText.setInputType(LINE_COMPOSER_MULTILINE_INPUT_TYPE);
        commandEditText.setImeOptions(LINE_COMPOSER_IME_OPTIONS);
        commandEditText.setTypeface(Typeface.MONOSPACE);
        commandEditText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        commandEditText.setBackground(null);
        commandEditText.setHorizontallyScrolling(false);
        commandEditText.setVerticalScrollBarEnabled(true);
        commandEditText.setScrollBarStyle(View.SCROLLBARS_INSIDE_INSET);
        commandEditText.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        commandEditText.setMinLines(1);
        commandEditText.setMaxLines(LINE_COMPOSER_MAX_LINES);
        commandEditText.setMinHeight(dp(48));
        commandEditText.setMinimumHeight(dp(48));
        commandEditText.setFocusable(true);
        commandEditText.setFocusableInTouchMode(true);
        commandEditText.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        commandEditText.setPadding(dp(8), dp(8), dp(6), dp(8));
        commandEditText.setOnTouchListener(
                (v, event) -> {
                    if (!rawInputMode
                            && v.getParent() != null
                            && (commandEditText.getLineCount() > LINE_COMPOSER_MAX_LINES
                                    || commandEditText.canScrollVertically(-1)
                                    || commandEditText.canScrollVertically(1))) {
                        v.getParent().requestDisallowInterceptTouchEvent(true);
                        int masked = event.getActionMasked();
                        if (masked == MotionEvent.ACTION_UP
                                || masked == MotionEvent.ACTION_CANCEL) {
                            v.getParent().requestDisallowInterceptTouchEvent(false);
                        }
                    }
                    return false;
                });
        commandEditText.setOnEditorActionListener(
                (v, actionId, event) -> {
                    if (!rawInputMode) {
                        if (event == null || event.getAction() == KeyEvent.ACTION_DOWN) {
                            if (modMachine.peekChord().shift()) {
                                consumeActiveModifierChord();
                            }
                            insertTextIntoLineComposer("\n");
                        }
                        return true;
                    }
                    return false;
                });

        commandEditText.setOnFocusChangeListener(
                (v, hasFocus) -> {
                    syncComposerBubbleStroke();
                    syncComposerCaretVisibility();
                    syncComposerResponsiveLayout(lastComposerScreenWidthDp);
                });

        commandEditText.setOnKeyListener(
                (v, keyCode, event) -> handleHardwareOrImeKeyEvent(event));

        commandEditText.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(
                            CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        if (!rawInputMode) {
                            boolean hasDraft = s != null && s.length() > 0;
                            syncComposerCaretVisibility();
                            if (hasDraft != lastHadDraftText) {
                                syncComposerResponsiveLayout(lastComposerScreenWidthDp);
                            }
                            return;
                        }
                        if (suppressRawWatcher || s == null || s.length() == 0) {
                            return;
                        }
                        String residual = s.toString();
                        suppressRawWatcher = true;
                        s.clear();
                        suppressRawWatcher = false;
                        if (Character.codePointCount(residual, 0, residual.length()) == 1) {
                            int cp = Character.codePointAt(residual, 0);
                            ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                            String wire =
                                    (cp == '\n' || cp == '\r')
                                            ? TerminalKeyEncoder.encodeSpecialKey(
                                                    SpecialKey.ENTER,
                                                    chord,
                                                    activeDecckm(),
                                                    activeKittyFlags())
                                            : TerminalKeyEncoder.encodeCodePoint(
                                                    cp, chord, activeKittyFlags());
                            dispatchRawWireToPty(wire);
                        } else if (!modMachine.hasAnyActive()
                                && RawTerminalEditText.isSingleEmojiCluster(residual)) {
                            dispatchRawWireToPty(residual);
                        } else {
                            modMachine.clearLatchedOnly();
                            host.onPasteToTerminalRequested(residual);
                        }
                    }
                });

        LinearLayout.LayoutParams cmdLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        cmdLp.gravity = Gravity.BOTTOM;
        composerInputRow.addView(commandEditText, cmdLp);

        linePasteBtn = new ImageView(activity);
        linePasteBtn.setScaleType(ImageView.ScaleType.CENTER);
        linePasteBtn.setImageDrawable(
                TerminalVectorIcons.createClipboardPasteDrawable(density, pal.textPrimary));
        int pasteW = dp(TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP);
        int targetH = dp(TerminalUiKit.MIN_TOUCH_TARGET_DP);
        linePasteBtn.setMinimumWidth(pasteW);
        linePasteBtn.setMinimumHeight(targetH);
        TerminalUiKit.applyPressedRipple(linePasteBtn, pal, dp(12));
        linePasteBtn.setClickable(true);
        linePasteBtn.setFocusable(true);
        linePasteBtn.setContentDescription("Paste into text box or Paste and Send");
        linePasteBtn.setOnClickListener(
                v -> {
                    if (host.onBinaryClipboardPasteIfPresent(hasNonEmptyComposerDraft())) {
                        v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                        return;
                    }
                    String clipText = readAllClipboardPlainText(activity);
                    if (clipText.isEmpty() || RawTerminalEditText.sanitizeLineComposerPasteText(clipText).isEmpty()) {
                        v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                        host.onPickFilesToPasteRequested();
                        return;
                    }
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    host.onPasteToTerminalRequested(clipText);
                });
        linePasteBtn.setOnLongClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    if (!host.onBinaryClipboardPasteIfPresent(true)) {
                        host.onPickFilesToPasteRequested();
                    }
                    return true;
                });

        lineAttachBtn = new TextView(activity);
        lineAttachBtn.setText("\uD83D\uDCCE");
        lineAttachBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        lineAttachBtn.setTextColor(pal.textPrimary);
        lineAttachBtn.setGravity(Gravity.CENTER);
        lineAttachBtn.setSingleLine(true);
        lineAttachBtn.setPadding(dp(6), 0, dp(6), 0);
        lineAttachBtn.setMinWidth(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        lineAttachBtn.setMinimumWidth(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        lineAttachBtn.setMinimumHeight(targetH);
        TerminalUiKit.applyPressedRipple(lineAttachBtn, pal, dp(12));
        lineAttachBtn.setClickable(true);
        lineAttachBtn.setFocusable(true);
        lineAttachBtn.setContentDescription("Attach files to session");
        lineAttachBtn.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    host.onPickFilesToPasteRequested();
                });
        lineAttachBtn.setOnLongClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    showFileAttachmentOptionsDialog();
                    return true;
                });

        lineHistoryStackLayout = new LinearLayout(activity);
        lineHistoryStackLayout.setOrientation(LinearLayout.HORIZONTAL);
        lineHistoryStackLayout.setGravity(Gravity.CENTER);
        int histPillInset = dp(6);
        lineHistoryStackLayout.setBackground(
                new InsetDrawable(
                        TerminalUiKit.roundedSurface(pal.bgCarbon, dp(14), dp(1), pal.border),
                        0,
                        histPillInset,
                        0,
                        histPillInset));
        int histW = dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP);
        int histH = dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP);
        lineHistoryUpBtn =
                createHistoryStackArrowButton(
                        pal, "↑", "Recall previous command in history", -1);
        lineHistoryDownBtn =
                createHistoryStackArrowButton(
                        pal, "↓", "Recall next command in history", +1);
        lineHistoryStackLayout.addView(
                lineHistoryUpBtn, new LinearLayout.LayoutParams(histW, histH));
        lineHistoryStackLayout.addView(
                lineHistoryDownBtn, new LinearLayout.LayoutParams(histW, histH));
        syncHistoryButtonsUi();

        sendButton = new ImageView(activity);
        sendButton.setScaleType(ImageView.ScaleType.CENTER);
        sendButton.setMinimumWidth(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        sendButton.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        sendButton.setClickable(true);
        sendButton.setFocusable(true);
        sendButton.setContentDescription("Send command to ChaosTerminal");
        GradientDrawable sendCircle = new GradientDrawable();
        sendCircle.setShape(GradientDrawable.OVAL);
        sendCircle.setSize(dp(44), dp(44));
        sendCircle.setColor(pal.jumpPillFill);
        sendCircle.setStroke(0, 0);
        sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
        TerminalUiKit.applyPressedRipple(sendButton, pal, -1, dp(2), dp(2));
        sendButton.setImageDrawable(
                TerminalVectorIcons.createSendArrowDrawable(density, 0xFFFFFFFF));
        sendButton.setOnClickListener(v -> dispatchComposerCommand());

        LinearLayout.LayoutParams sendLp =
                new LinearLayout.LayoutParams(
                        dp(TerminalUiKit.MIN_TOUCH_TARGET_DP),
                        dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        sendLp.gravity = Gravity.BOTTOM;
        sendLp.setMarginStart(dp(2));
        composerInputRow.addView(sendButton, sendLp);

        rawModeControlsRow = new LinearLayout(activity);
        rawModeControlsRow.setOrientation(LinearLayout.HORIZONTAL);
        rawModeControlsRow.setGravity(Gravity.CENTER_VERTICAL);
        rawModeControlsRow.setVisibility(View.GONE);

        rawLiveStatusView = new TextView(activity);
        rawLiveStatusView.setText("• Live");
        rawLiveStatusView.setTextColor(pal.accentCyan);
        rawLiveStatusView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rawLiveStatusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        rawLiveStatusView.setSingleLine(true);
        rawLiveStatusView.setEllipsize(TextUtils.TruncateAt.END);
        rawLiveStatusView.setGravity(Gravity.CENTER_VERTICAL);
        rawLiveStatusView.setMinHeight(dp(48));
        rawLiveStatusView.setMinimumHeight(dp(48));
        rawLiveStatusView.setPadding(dp(8), 0, dp(4), 0);
        rawLiveStatusView.setContentDescription("Raw mode active, tap to focus soft keyboard");
        rawLiveStatusView.setOnClickListener(v -> focusAndShowSoftKeyboard());
        rawModeControlsRow.addView(
                rawLiveStatusView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        rawKbChip =
                createCompactRawIconChip(
                        TerminalVectorIcons.createKeyboardDrawable(
                                density, pal.textPrimary, imeVisible),
                        "Toggle soft keyboard in raw mode");
        rawKbChip.setOnClickListener(v -> toggleSoftKeyboard());
        TerminalUiKit.addSpacedBarButton(rawModeControlsRow, rawKbChip);

        rawPasteChip =
                createCompactRawIconChip(
                        TerminalVectorIcons.createClipboardPasteDrawable(density, pal.textPrimary),
                        "Paste clipboard to terminal");
        rawPasteChip.setOnClickListener(
                v -> {
                    if (host.onBinaryClipboardPasteIfPresent(false)) {
                        return;
                    }
                    String clipText = readAllClipboardPlainText(activity);
                    if (clipText.isEmpty()) {
                        host.onPickFilesToPasteRequested();
                        return;
                    }
                    host.onPasteToTerminalRequested(clipText);
                });
        rawPasteChip.setOnLongClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    host.onPickFilesToPasteRequested();
                    return true;
                });
        TerminalUiKit.addSpacedBarButton(rawModeControlsRow, rawPasteChip);

        rawAttachChip = createCompactRawActionChip("\uD83D\uDCCE", "Attach files to session");
        rawAttachChip.setTextColor(pal.textPrimary);
        rawAttachChip.setMinimumWidth(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        rawAttachChip.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        rawAttachChip.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    host.onPickFilesToPasteRequested();
                });
        rawAttachChip.setOnLongClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    showFileAttachmentOptionsDialog();
                    return true;
                });
        TerminalUiKit.addSpacedBarButton(rawModeControlsRow, rawAttachChip);

        rawEnterChip = createCompactRawActionChip("⏎ Enter", "Send Enter key to terminal");
        rawEnterChip.setTextColor(pal.accentCyan);
        rawEnterChip.setOnClickListener(
                v -> {
                    ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                    dispatchRawWireToPty(
                            TerminalKeyEncoder.encodeSpecialKey(
                                    SpecialKey.ENTER, chord, activeDecckm(), activeKittyFlags()));
                });
        rawModeControlsRow.addView(rawEnterChip);

        LinearLayout.LayoutParams rawRowLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rawRowLp.gravity = Gravity.BOTTOM;
        composerInputRow.addView(rawModeControlsRow, rawRowLp);

        syncComposerResponsiveLayout(activity.getResources().getConfiguration().screenWidthDp);

        composerDockLayout.addView(chatBubbleContainer);
        return composerDockLayout;
    }

    private LinearLayout buildPrimaryRemoteKeyStrip() {
        ThemePalette pal = host.currentPalette();
        LinearLayout strip = new LinearLayout(activity);
        strip.setOrientation(LinearLayout.HORIZONTAL);
        strip.setGravity(Gravity.CENTER_VERTICAL);
        strip.setMinimumHeight(dp(52));
        strip.setPadding(0, dp(2), 0, dp(4));

        imeToggleBtn =
                TerminalUiKit.createToolbarIconKeyButton(
                        activity,
                        pal,
                        TerminalVectorIcons.createKeyboardDrawable(
                                activity.getResources().getDisplayMetrics().density,
                                pal.textPrimary,
                                imeVisible),
                        dp(48),
                        "Show soft keyboard");
        imeToggleBtn.setOnClickListener(v -> toggleSoftKeyboard());
        LinearLayout.LayoutParams imeLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        imeLp.setMarginEnd(dp(4));
        strip.addView(imeToggleBtn, imeLp);

        // Center Scrollable Primary Keys (expands to full-width flex row on >= 640dp desktop/landscape)
        primaryKeyStripScroll =
                new HorizontalScrollView(activity) {
                    @Override
                    protected float getLeftFadingEdgeStrength() {
                        return computeFadingEdgeStrength(canScrollHorizontally(-1));
                    }

                    @Override
                    protected float getRightFadingEdgeStrength() {
                        return computeFadingEdgeStrength(canScrollHorizontally(1));
                    }

                    @Override
                    protected void onScrollChanged(int l, int t, int oldl, int oldt) {
                        super.onScrollChanged(l, t, oldl, oldt);
                        invalidate();
                    }
                };
        primaryKeyStripScroll.setHorizontalScrollBarEnabled(false);
        primaryKeyStripScroll.setHorizontalFadingEdgeEnabled(true);
        primaryKeyStripScroll.setFadingEdgeLength(dp(PRIMARY_STRIP_FADING_EDGE_DP));
        primaryKeyStripScroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        primaryKeyStripScroll.setBackgroundColor(0x00000000);
        primaryKeyStripScroll.setFillViewport(true);
        primaryKeyStripScroll.setClipChildren(true);
        primaryKeyStripScroll.setClipToPadding(false);
        primaryKeyStripScroll.setPadding(
                dp(PRIMARY_STRIP_END_PADDING_DP), 0, dp(PRIMARY_STRIP_END_PADDING_DP), 0);
        primaryKeyStripRow = new LinearLayout(activity);
        primaryKeyStripRow.setOrientation(LinearLayout.HORIZONTAL);
        primaryKeyStripRow.setGravity(Gravity.CENTER_VERTICAL);

        addSpecialKeyChip(primaryKeyStripRow, "Esc", dp(48), "Escape key", SpecialKey.ESCAPE, false);
        addSpecialKeyChip(primaryKeyStripRow, "Tab", dp(48), "Tab key", SpecialKey.TAB, false);

        ctrlModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        ctrlModBtn =
                createModifierKeyButton(
                        "Ctrl", dp(54), ModifierStateMachine.Modifier.CTRL, ctrlModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, ctrlModBtn);

        altModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        altModBtn =
                createModifierKeyButton(
                        "Alt", dp(52), ModifierStateMachine.Modifier.ALT, altModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, altModBtn);

        shiftModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        shiftModBtn =
                createModifierKeyButton(
                        "Shift", dp(58), ModifierStateMachine.Modifier.SHIFT, shiftModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, shiftModBtn);

        selectTextChipBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        selectTextChipBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "Select", dp(64), "Select text instead of sending mouse events");
        selectTextChipBtn.setBackground(selectTextChipBg);
        selectTextChipBtn.setVisibility(View.GONE);
        selectTextChipBtn.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    host.setSelectTextBypassEnabled(!host.selectTextBypassEnabled());
                    refreshSelectTextChip();
                });
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, selectTextChipBtn);

        addSpecialKeyChip(primaryKeyStripRow, "←", dp(48), "Left arrow", SpecialKey.LEFT, true);
        addSpecialKeyChip(primaryKeyStripRow, "↓", dp(48), "Down arrow", SpecialKey.DOWN, true);
        addSpecialKeyChip(primaryKeyStripRow, "↑", dp(48), "Up arrow", SpecialKey.UP, true);
        addSpecialKeyChip(primaryKeyStripRow, "→", dp(48), "Right arrow", SpecialKey.RIGHT, true);
        addSpecialKeyChip(primaryKeyStripRow, "⌫", dp(48), "Backspace", SpecialKey.BACKSPACE, true);

        primaryKeyStripScroll.addView(primaryKeyStripRow);
        strip.addView(
                primaryKeyStripScroll,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        primaryStripDivider = new View(activity);
        primaryStripDivider.setBackgroundColor(pal.divider);
        LinearLayout.LayoutParams stripDivLp = new LinearLayout.LayoutParams(dp(1), dp(24));
        stripDivLp.gravity = Gravity.CENTER_VERTICAL;
        stripDivLp.setMarginStart(dp(4));
        stripDivLp.setMarginEnd(dp(2));
        strip.addView(primaryStripDivider, stripDivLp);

        fnTrayToggleBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity,
                        pal,
                        "Fn •••",
                        dp(52),
                        "Special and function keys tray, Collapsed");
        TerminalUiKit.applyViewStateDescription(fnTrayToggleBtn, "Collapsed");
        fnTrayToggleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        fnTrayToggleBtn.setBackground(fnTrayToggleBg);
        fnTrayToggleBtn.setOnClickListener(v -> setFnTrayExpanded(!fnTrayExpanded));
        LinearLayout.LayoutParams fnLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        fnLp.setMarginStart(dp(6));
        strip.addView(fnTrayToggleBtn, fnLp);

        return strip;
    }

    void updatePrimaryKeyStripFlexWeights(Configuration cfg) {
        if (cfg != null && cfg.screenWidthDp > 0) {
            syncComposerResponsiveLayout(cfg.screenWidthDp);
        }
        if (primaryKeyStripRow == null) {
            return;
        }
        boolean wideFlex =
                cfg != null && cfg.screenWidthDp >= TerminalUiKit.WIDE_RAIL_BREAKPOINT_DP;
        int childCount = primaryKeyStripRow.getChildCount();
        for (int i = 0; i < childCount; i++) {
            View child = primaryKeyStripRow.getChildAt(i);
            ViewGroup.LayoutParams rawLp = child.getLayoutParams();
            if (rawLp instanceof LinearLayout.LayoutParams lp) {
                lp.width = wideFlex ? 0 : ViewGroup.LayoutParams.WRAP_CONTENT;
                lp.weight = wideFlex ? 1f : 0f;
                child.setLayoutParams(lp);
            }
        }
    }

    private void syncComposerResponsiveLayout(int screenWidthDp) {
        if (screenWidthDp > 0) {
            lastComposerScreenWidthDp = screenWidthDp;
        }
        if (composerActionHeaderRow == null
                || composerInputRow == null
                || inputModeToggleChip == null
                || linePasteBtn == null
                || lineAttachBtn == null
                || lineHistoryStackLayout == null
                || sendButton == null
                || rawModeControlsRow == null) {
            return;
        }
        boolean twoRowLine =
                !rawInputMode && TerminalUiKit.useTwoRowLineComposer(lastComposerScreenWidthDp);
        boolean hasDraftText = hasNonEmptyComposerDraft();
        boolean hasAttachments = !host.activeSessionAttachments().isEmpty();
        boolean isLocalSession = LocalDeviceShellSession.isLocalSessionId(host.activeSessionId());
        boolean expandHeaderRow =
                twoRowLine && (imeVisible || hasDraftText || hasAttachments || isLocalSession);
        if (composerLayoutInitialized
                && lastTwoRowLine == twoRowLine
                && lastRawLayoutMode == rawInputMode
                && lastExpandHeaderRow == expandHeaderRow
                && lastHasAttachments == hasAttachments
                && lastIsLocalSession == isLocalSession) {
            lastHadDraftText = hasDraftText;
            return;
        }
        composerLayoutInitialized = true;
        lastHadDraftText = hasDraftText;
        lastHasAttachments = hasAttachments;
        lastTwoRowLine = twoRowLine;
        lastRawLayoutMode = rawInputMode;
        lastExpandHeaderRow = expandHeaderRow;
        lastIsLocalSession = isLocalSession;
        int targetH = dp(TerminalUiKit.MIN_TOUCH_TARGET_DP);
        int pasteW = dp(TerminalUiKit.COMPOSER_LINE_PASTE_WIDTH_DP);
        int histW = dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP) * 2;
        int histH = dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP);
        int gravity = twoRowLine ? Gravity.CENTER_VERTICAL : Gravity.BOTTOM;

        LinearLayout.LayoutParams modeLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, targetH);
        modeLp.gravity = gravity;
        LinearLayout.LayoutParams attachLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, targetH);
        attachLp.gravity = gravity;
        LinearLayout.LayoutParams pasteLp = new LinearLayout.LayoutParams(pasteW, targetH);
        pasteLp.gravity = gravity;
        LinearLayout.LayoutParams histLp = new LinearLayout.LayoutParams(histW, histH);
        histLp.gravity = gravity;

        if (twoRowLine) {
            moveViewToParent(inputModeToggleChip, composerActionHeaderRow, 0, modeLp);
            moveViewToParent(lineAttachBtn, composerActionHeaderRow, 2, attachLp);
            moveViewToParent(linePasteBtn, composerActionHeaderRow, 3, pasteLp);
            if (lineHistoryStackLayout.getParent() != composerActionHeaderRow) {
                cancelActiveKeyRepeat();
            }
            moveViewToParent(lineHistoryStackLayout, composerActionHeaderRow, 4, histLp);
            composerActionHeaderRow.setVisibility(expandHeaderRow ? View.VISIBLE : View.GONE);
        } else {
            moveViewToParent(inputModeToggleChip, composerInputRow, 0, modeLp);
            moveViewToParent(lineAttachBtn, composerInputRow, 2, attachLp);
            moveViewToParent(linePasteBtn, composerInputRow, 3, pasteLp);
            if (lineHistoryStackLayout.getParent() != composerInputRow) {
                cancelActiveKeyRepeat();
            }
            moveViewToParent(lineHistoryStackLayout, composerInputRow, 4, histLp);
            composerActionHeaderRow.setVisibility(View.GONE);
        }

        if (rawInputMode) {
            cancelActiveKeyRepeat();
            lineAttachBtn.setVisibility(View.GONE);
            linePasteBtn.setVisibility(View.GONE);
            lineHistoryStackLayout.setVisibility(View.GONE);
            sendButton.setVisibility(View.GONE);
            rawModeControlsRow.setVisibility(View.VISIBLE);
        } else {
            rawModeControlsRow.setVisibility(View.GONE);
            lineAttachBtn.setVisibility(View.VISIBLE);
            linePasteBtn.setVisibility(View.VISIBLE);
            lineHistoryStackLayout.setVisibility(View.VISIBLE);
            sendButton.setVisibility(View.VISIBLE);
        }
    }

    static String normalizeTargetMode(String raw) {
        return FilePasteWireProtocol.TARGET_CWD.equals(raw)
                ? FilePasteWireProtocol.TARGET_CWD
                : FilePasteWireProtocol.TARGET_STAGE;
    }

    private void showFileAttachmentOptionsDialog() {
        if (activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        SharedPreferences prefs =
                activity.getSharedPreferences(AndroidRichFilePasteController.PREFS, Context.MODE_PRIVATE);
        String curMode = normalizeTargetMode(
                prefs.getString(AndroidRichFilePasteController.PREF_MODE, FilePasteWireProtocol.TARGET_STAGE));
        String curFmt = FilePasteWireProtocol.normalizeInjectFormat(
                prefs.getString(AndroidRichFilePasteController.PREF_INJECT_FORMAT, FilePasteWireProtocol.FORMAT_SHELL_PATH));
        String curQuality = AndroidRichFilePasteController.normalizeImageQuality(
                prefs.getString(AndroidRichFilePasteController.PREF_IMAGE_QUALITY, AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL));
        final String[] labels = new String[] {
            "Destination: Staging cache" + (FilePasteWireProtocol.TARGET_STAGE.equals(curMode) ? " [active]" : ""),
            "Destination: Session CWD" + (FilePasteWireProtocol.TARGET_CWD.equals(curMode) ? " [active]" : ""),
            "Injection: Shell path" + (FilePasteWireProtocol.FORMAT_SHELL_PATH.equals(curFmt) ? " [active]" : ""),
            "Injection: @path (Agent CLI)" + (FilePasteWireProtocol.FORMAT_AGENT_AT_PATH.equals(curFmt) ? " [active]" : ""),
            "Injection: Stage only" + (FilePasteWireProtocol.FORMAT_STAGE_ONLY.equals(curFmt) ? " [active]" : ""),
            "Image Quality: Original Quality" + (AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL.equals(curQuality) ? " [active]" : ""),
            "Image Quality: Cellular Fast (>2 MB)" + (AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST.equals(curQuality) ? " [active]" : "")
        };
        ThemePalette pal = host.currentPalette();
        int dialogTheme =
                pal.isLight
                        ? android.R.style.Theme_Material_Light_Dialog_Alert
                        : android.R.style.Theme_Material_Dialog_Alert;
        final AlertDialog[] dialogRef = new AlertDialog[1];
        LinearLayout header =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        "Session File Attachment Options",
                        pal.textPrimary,
                        pal.textPrimary,
                        TextUtils.TruncateAt.END,
                        "Close attachment options",
                        v -> {
                            if (dialogRef[0] != null) {
                                dialogRef[0].dismiss();
                            }
                        });
        header.setPadding(dp(20), dp(10), dp(8), dp(4));
        AlertDialog dialog = new AlertDialog.Builder(activity, dialogTheme)
                .setCustomTitle(header)
                .setItems(labels, (d, which) -> {
                    SharedPreferences.Editor ed = prefs.edit();
                    switch (which) {
                        case 0 -> ed.putString(AndroidRichFilePasteController.PREF_MODE, FilePasteWireProtocol.TARGET_STAGE);
                        case 1 -> ed.putString(AndroidRichFilePasteController.PREF_MODE, FilePasteWireProtocol.TARGET_CWD);
                        case 2 -> ed.putString(AndroidRichFilePasteController.PREF_INJECT_FORMAT, FilePasteWireProtocol.FORMAT_SHELL_PATH);
                        case 3 -> ed.putString(AndroidRichFilePasteController.PREF_INJECT_FORMAT, FilePasteWireProtocol.FORMAT_AGENT_AT_PATH);
                        case 4 -> ed.putString(AndroidRichFilePasteController.PREF_INJECT_FORMAT, FilePasteWireProtocol.FORMAT_STAGE_ONLY);
                        case 5 -> ed.putString(AndroidRichFilePasteController.PREF_IMAGE_QUALITY, AndroidRichFilePasteController.IMAGE_QUALITY_ORIGINAL);
                        case 6 -> ed.putString(AndroidRichFilePasteController.PREF_IMAGE_QUALITY, AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST);
                        default -> { return; }
                    }
                    ed.apply();
                })
                .setNegativeButton("Close", null)
                .create();
        dialogRef[0] = dialog;
        host.showTrackedModalDialog(dialog);
    }

    private static void moveViewToParent(
            View child, LinearLayout target, int index, LinearLayout.LayoutParams lp) {
        if (child.getParent() == target && target.indexOfChild(child) == index) {
            child.setLayoutParams(lp);
            return;
        }
        if (child.getParent() instanceof ViewGroup oldParent) {
            oldParent.removeView(child);
        }
        target.addView(child, Math.min(index, target.getChildCount()), lp);
    }

    private HorizontalScrollView buildSpecialKeysTray() {
        HorizontalScrollView scroll = new HorizontalScrollView(activity);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setVisibility(View.GONE);

        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(0, dp(4), 0, dp(2));

        addSpecialKeyChip(row, "Ins", dp(48), "Insert key", SpecialKey.INSERT, false);
        addSpecialKeyChip(row, "Del", dp(48), "Delete key", SpecialKey.DELETE, true);
        addSpecialKeyChip(row, "Home", dp(52), "Home key", SpecialKey.HOME, false);
        addSpecialKeyChip(row, "End", dp(48), "End key", SpecialKey.END, false);
        addSpecialKeyChip(row, "PgUp", dp(52), "Page Up key", SpecialKey.PAGE_UP, false);
        addSpecialKeyChip(row, "PgDn", dp(52), "Page Down key", SpecialKey.PAGE_DOWN, false);

        addTrayVerticalDivider(row);

        addSymbolKeyChip(row, "␣", ' ', "Space key");
        addSymbolKeyChip(row, "/", '/', "Slash key");
        addSymbolKeyChip(row, "-", '-', "Hyphen key");
        addSymbolKeyChip(row, "|", '|', "Pipe key");
        addSymbolKeyChip(row, "~", '~', "Tilde key");

        addTrayVerticalDivider(row);

        SpecialKey[] fKeys = {
            SpecialKey.F1, SpecialKey.F2, SpecialKey.F3, SpecialKey.F4,
            SpecialKey.F5, SpecialKey.F6, SpecialKey.F7, SpecialKey.F8,
            SpecialKey.F9, SpecialKey.F10, SpecialKey.F11, SpecialKey.F12
        };
        for (int i = 0; i < fKeys.length; i++) {
            String label = "F" + (i + 1);
            addSpecialKeyChip(row, label, dp(48), label + " function key", fKeys[i], false);
        }

        addTrayVerticalDivider(row);
        addCompanionActionChips(row);

        scroll.addView(row);
        return scroll;
    }

    private void addCompanionActionChips(LinearLayout row) {
        ThemePalette pal = host.currentPalette();
        TextView pttChip =
                TerminalUiKit.createToolbarKeyButton(
                        activity,
                        pal,
                        "PTT",
                        dp(56),
                        "Hold for voice push-to-talk");
        pttChip.setOnTouchListener(
                (v, event) -> {
                    if (event == null) {
                        v.setPressed(false);
                        return false;
                    }
                    boolean handled = host.onVoicePttTouch(event);
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        if (handled) {
                            v.setPressed(true);
                            v.drawableHotspotChanged(event.getX(), event.getY());
                        } else {
                            v.setPressed(false);
                        }
                    } else if (action == MotionEvent.ACTION_MOVE && handled) {
                        v.drawableHotspotChanged(event.getX(), event.getY());
                    } else if (action == MotionEvent.ACTION_UP
                            || action == MotionEvent.ACTION_CANCEL) {
                        v.setPressed(false);
                    }
                    return handled;
                });
        TerminalUiKit.addSpacedBarButton(row, pttChip);

        TextView stopChip =
                TerminalUiKit.createToolbarKeyButton(
                        activity,
                        pal,
                        "STOP",
                        dp(60),
                        "Out-of-band emergency stop");
        stopChip.setTextColor(pal.red);
        PhysicalTouchApprovalGuard.apply(stopChip);
        stopChip.setOnTouchListener(
                (v, event) -> {
                    if (!PhysicalTouchApprovalGuard.accept(event)) {
                        return true;
                    }
                    return false;
                });
        stopChip.setOnClickListener(v -> host.onEmergencyStopRequested());
        TerminalUiKit.addSpacedBarButton(row, stopChip);
    }

    private void addTrayVerticalDivider(LinearLayout row) {
        View div = new View(activity);
        div.setBackgroundColor(host.currentPalette().border);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(1), dp(28));
        lp.setMargins(dp(4), 0, dp(8), 0);
        row.addView(div, lp);
        trayVerticalDividers.add(div);
    }

    private ImageView createCompactRawIconChip(Drawable icon, String contentDesc) {
        ThemePalette pal = host.currentPalette();
        ImageView btn = new ImageView(activity);
        btn.setImageDrawable(icon);
        btn.setScaleType(ImageView.ScaleType.CENTER);
        btn.setMinimumWidth(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setPadding(dp(10), dp(4), dp(10), dp(4));
        btn.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
        TerminalUiKit.applyPressedRipple(btn, pal, dp(16));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    private TextView createCompactRawActionChip(String label, String contentDesc) {
        ThemePalette pal = host.currentPalette();
        TextView btn = new TextView(activity);
        btn.setText(label);
        btn.setTextColor(pal.textPrimary);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setMinWidth(dp(48));
        btn.setMinimumWidth(dp(48));
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setPadding(dp(10), dp(4), dp(10), dp(4));
        btn.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
        TerminalUiKit.applyPressedRipple(btn, pal, dp(16));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    ModifierStateMachine.Chord consumeActiveModifierChord() {
        return modMachine.consumeForKeyDispatch();
    }

    void ensureEditorFocusedForModifierChord() {
        if (commandEditText != null && !commandEditText.hasFocus()) {
            commandEditText.requestFocus();
        }
    }

    private TextView createModifierKeyButton(
            final String baseName,
            int minWidthPx,
            final ModifierStateMachine.Modifier mod,
            GradientDrawable bg) {
        ThemePalette pal = host.currentPalette();
        final TextView btn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, baseName, minWidthPx, baseName + " modifier, Off");
        btn.setBackground(bg);
        applyModifierAccessibilityState(btn, baseName, ModifierStateMachine.State.OFF);

        final boolean[] longPressConsumed = new boolean[] {false};
        final boolean[] gestureCancelled = new boolean[] {false};
        final boolean[] touchUpHandled = new boolean[] {false};
        final Runnable longPressLockTask =
                () -> {
                    if (gestureCancelled[0]) {
                        return;
                    }
                    longPressConsumed[0] = true;
                    ensureEditorFocusedForModifierChord();
                    modMachine.onLongPress(mod);
                    btn.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                };

        btn.setOnTouchListener(
                (v, event) -> {
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        longPressConsumed[0] = false;
                        gestureCancelled[0] = false;
                        touchUpHandled[0] = false;
                        v.setPressed(true);
                        v.drawableHotspotChanged(event.getX(), event.getY());
                        v.postDelayed(
                                longPressLockTask,
                                ModifierStateMachine.LONG_PRESS_LOCK_THRESHOLD_MS);
                        return true;
                    } else if (action == MotionEvent.ACTION_MOVE) {
                        int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
                        if (event.getX() < -slop
                                || event.getX() > v.getWidth() + slop
                                || event.getY() < -slop
                                || event.getY() > v.getHeight() + slop) {
                            gestureCancelled[0] = true;
                            v.setPressed(false);
                            v.removeCallbacks(longPressLockTask);
                        } else if (!gestureCancelled[0]) {
                            v.drawableHotspotChanged(event.getX(), event.getY());
                        }
                        return true;
                    } else if (action == MotionEvent.ACTION_UP) {
                        v.setPressed(false);
                        v.removeCallbacks(longPressLockTask);
                        if (!longPressConsumed[0] && !gestureCancelled[0]) {
                            touchUpHandled[0] = true;
                            ensureEditorFocusedForModifierChord();
                            ModifierStateMachine.State next = modMachine.onTap(mod);
                            v.performHapticFeedback(
                                    next == ModifierStateMachine.State.LOCKED
                                            ? HapticFeedbackConstants.LONG_PRESS
                                            : HapticFeedbackConstants.KEYBOARD_TAP);
                            v.performClick();
                        }
                        return true;
                    } else if (action == MotionEvent.ACTION_CANCEL) {
                        gestureCancelled[0] = true;
                        v.setPressed(false);
                        v.removeCallbacks(longPressLockTask);
                        return true;
                    }
                    return false;
                });

        btn.setOnClickListener(
                v -> {
                    if (touchUpHandled[0]) {
                        touchUpHandled[0] = false;
                        return;
                    }
                    ensureEditorFocusedForModifierChord();
                    modMachine.onTap(mod);
                });

        return btn;
    }

    private void addSpecialKeyChip(
            LinearLayout row,
            String label,
            int minWidthPx,
            String contentDesc,
            final SpecialKey key,
            boolean repeatable) {
        ThemePalette pal = host.currentPalette();
        final View btn;
        if (key == SpecialKey.BACKSPACE) {
            ImageView iconBtn =
                    TerminalUiKit.createToolbarIconKeyButton(
                            activity,
                            pal,
                            TerminalVectorIcons.createBackspaceDrawable(
                                    activity.getResources().getDisplayMetrics().density,
                                    pal.textPrimary),
                            minWidthPx,
                            contentDesc);
            this.backspaceIconKeyBtn = iconBtn;
            btn = iconBtn;
        } else {
            btn =
                    TerminalUiKit.createToolbarKeyButton(
                            activity, pal, label, minWidthPx, contentDesc);
        }

        if (!repeatable) {
            btn.setOnClickListener(
                    v -> {
                        v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                        ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                        dispatchRawWireToPty(
                                TerminalKeyEncoder.encodeSpecialKey(
                                        key, chord, activeDecckm(), activeKittyFlags()));
                    });
        } else {
            final float[] downXY = new float[2];
            final boolean[] repeatFired = new boolean[] {false};
            final boolean[] gestureCancelled = new boolean[] {false};
            final boolean[] handledByTouch = new boolean[] {false};

            btn.setOnTouchListener(
                    (v, event) -> {
                        int action = event.getActionMasked();
                        if (action == MotionEvent.ACTION_DOWN) {
                            // ADV1-KEY-01: Do NOT emit keystroke on ACTION_DOWN inside HorizontalScrollView!
                            cancelActiveKeyRepeat();
                            handledByTouch[0] = true;
                            downXY[0] = event.getX();
                            downXY[1] = event.getY();
                            repeatFired[0] = false;
                            gestureCancelled[0] = false;
                            v.setPressed(true);
                            v.drawableHotspotChanged(event.getX(), event.getY());
                            activeRepeatView = v;
                            activeRepeatRunnable =
                                    new Runnable() {
                                        @Override
                                        public void run() {
                                            if (activeRepeatView != v || gestureCancelled[0]) {
                                                return;
                                            }
                                            // ADV2-KEY-06: Consume LATCHED modifiers on first repeat tick only;
                                            // use peekChord() on subsequent ticks so LOCKED repeats while LATCHED is one-shot.
                                            final ModifierStateMachine.Chord tickChord;
                                            if (!repeatFired[0]) {
                                                repeatFired[0] = true;
                                                if (v.getParent() != null) {
                                                    v.getParent()
                                                            .requestDisallowInterceptTouchEvent(
                                                                    true);
                                                }
                                                tickChord = consumeActiveModifierChord();
                                            } else {
                                                tickChord = modMachine.peekChord();
                                            }
                                            v.performHapticFeedback(
                                                    HapticFeedbackConstants.CLOCK_TICK);
                                            dispatchRawWireToPty(
                                                    TerminalKeyEncoder.encodeSpecialKey(
                                                            key,
                                                            tickChord,
                                                            activeDecckm(),
                                                            activeKittyFlags()));
                                            v.postDelayed(this, KEY_REPEAT_INTERVAL_MS);
                                        }
                                    };
                            v.postDelayed(activeRepeatRunnable, KEY_REPEAT_INITIAL_DELAY_MS);
                            return true;
                        } else if (action == MotionEvent.ACTION_MOVE) {
                            if (!repeatFired[0] && !gestureCancelled[0]) {
                                int touchSlop =
                                        ViewConfiguration.get(activity).getScaledTouchSlop();
                                if (Math.abs(event.getX() - downXY[0]) > touchSlop
                                        || Math.abs(event.getY() - downXY[1]) > touchSlop) {
                                    gestureCancelled[0] = true;
                                    v.setPressed(false);
                                    cancelActiveKeyRepeat();
                                }
                            }
                            if (!gestureCancelled[0]) {
                                v.drawableHotspotChanged(event.getX(), event.getY());
                            }
                            return true;
                        } else if (action == MotionEvent.ACTION_CANCEL) {
                            v.setPressed(false);
                            cancelActiveKeyRepeat();
                            gestureCancelled[0] = true;
                            return true;
                        } else if (action == MotionEvent.ACTION_UP) {
                            v.setPressed(false);
                            cancelActiveKeyRepeat();
                            if (repeatFired[0]) {
                                v.performClick();
                            } else if (!gestureCancelled[0]) {
                                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                                ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                                dispatchRawWireToPty(
                                        TerminalKeyEncoder.encodeSpecialKey(
                                                key, chord, activeDecckm(), activeKittyFlags()));
                                v.performClick();
                            }
                            return true;
                        }
                        return false;
                    });

            btn.setOnClickListener(
                    v -> {
                        if (handledByTouch[0]) {
                            handledByTouch[0] = false;
                            return;
                        }
                        ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                        dispatchRawWireToPty(
                                TerminalKeyEncoder.encodeSpecialKey(
                                        key, chord, activeDecckm(), activeKittyFlags()));
                    });
        }
        TerminalUiKit.addSpacedBarButton(row, btn);
    }

    private void addSymbolKeyChip(
            LinearLayout row, String label, final int codePoint, String contentDesc) {
        TextView btn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, host.currentPalette(), label, dp(48), contentDesc);
        btn.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                    dispatchRawWireToPty(
                            TerminalKeyEncoder.encodeCodePoint(
                                    codePoint, chord, activeKittyFlags()));
                });
        TerminalUiKit.addSpacedBarButton(row, btn);
    }

    void cancelActiveKeyRepeat() {
        if (activeRepeatView != null && activeRepeatRunnable != null) {
            activeRepeatView.removeCallbacks(activeRepeatRunnable);
        }
        activeRepeatRunnable = null;
        activeRepeatView = null;
    }

    private static int activeControlFill(ThemePalette pal) {
        return pal.isLight ? pal.deepIonTint : pal.rawCyanTint;
    }

    void refreshSelectTextChip() {
        if (selectTextChipBtn == null || selectTextChipBg == null) {
            return;
        }
        boolean mouseOn = host.mouseCaptureActive();
        boolean bypass = host.selectTextBypassEnabled();
        selectTextChipBtn.setVisibility(mouseOn ? View.VISIBLE : View.GONE);
        if (!mouseOn && bypass) {
            host.setSelectTextBypassEnabled(false);
            bypass = false;
        }
        ThemePalette pal = host.currentPalette();
        selectTextChipBtn.setText(bypass ? "Select on" : "Select");
        selectTextChipBtn.setTextColor(bypass ? pal.accentCyan : pal.textPrimary);
        selectTextChipBg.setColor(bypass ? activeControlFill(pal) : pal.bgElevated);
        selectTextChipBg.setStroke(bypass ? Math.max(2, dp(2)) : dp(1), pal.modOffBorder);
        selectTextChipBtn.setContentDescription(
                bypass
                        ? "Select text is on; touch drag copies instead of sending mouse events"
                        : "Select text instead of sending mouse events");
    }

    void setFnTrayExpanded(boolean expanded) {
        this.fnTrayExpanded = expanded;
        ThemePalette pal = host.currentPalette();
        if (specialKeysTrayScroll != null) {
            specialKeysTrayScroll.setVisibility(expanded ? View.VISIBLE : View.GONE);
        }
        if (fnTrayToggleBtn != null && fnTrayToggleBg != null) {
            fnTrayToggleBtn.setText(expanded ? "Fn ▴" : "Fn •••");
            fnTrayToggleBtn.setTextColor(expanded ? pal.accentCyan : pal.textPrimary);
            fnTrayToggleBg.setColor(expanded ? activeControlFill(pal) : pal.bgElevated);
            fnTrayToggleBg.setStroke(
                    expanded ? Math.max(2, dp(2)) : dp(1),
                    pal.modOffBorder);
            String stateWord = expanded ? "Expanded" : "Collapsed";
            fnTrayToggleBtn.setContentDescription(
                    "Special and function keys tray, " + stateWord);
            TerminalUiKit.applyViewStateDescription(fnTrayToggleBtn, stateWord);
        }
    }

    void syncComposerBubbleStroke() {
        if (chatBubbleBg == null || host == null) {
            return;
        }
        ThemePalette curPal = host.currentPalette();
        boolean activeVisualFocus =
                imeVisible && commandEditText != null && commandEditText.hasFocus();
        chatBubbleBg.setStroke(
                activeVisualFocus ? Math.max(2, dp(2)) : dp(1),
                activeVisualFocus
                        ? (rawInputMode ? curPal.accentCyan : curPal.modOffBorder)
                        : curPal.modOffBorder);
    }

    private boolean lastComposerCaretActive = false;

    boolean isComposerCaretActive() {
        return lastComposerCaretActive;
    }

    void syncComposerCaretVisibility() {
        if (commandEditText == null) {
            return;
        }
        Editable ed = commandEditText.getText();
        boolean hasDraftText = ed != null && ed.length() > 0;
        boolean hasFocus = commandEditText.hasFocus();
        boolean active =
                shouldShowComposerCaret(rawInputMode, imeVisible, hasDraftText, hasFocus);
        commandEditText.setCursorVisible(active);
        if (active != lastComposerCaretActive) {
            lastComposerCaretActive = active;
            if (host != null) {
                host.onComposerCaretActiveChanged(active);
            }
        }
    }

    void updateImeToggleUi(boolean visible) {
        this.imeVisible = visible;
        syncComposerBubbleStroke();
        syncComposerCaretVisibility();
        syncComposerResponsiveLayout(lastComposerScreenWidthDp);
        ThemePalette pal = host.currentPalette();
        float density = activity.getResources().getDisplayMetrics().density;
        if (imeToggleBtn != null) {
            imeToggleBtn.setImageDrawable(
                    TerminalVectorIcons.createKeyboardDrawable(density, pal.textPrimary, visible));
            imeToggleBtn.setContentDescription(
                    visible ? "Hide soft keyboard" : "Show soft keyboard");
        }
        if (rawKbChip != null) {
            rawKbChip.setImageDrawable(
                    TerminalVectorIcons.createKeyboardDrawable(density, pal.textPrimary, visible));
            rawKbChip.setContentDescription(
                    visible ? "Hide soft keyboard in raw mode" : "Show soft keyboard in raw mode");
        }
        if (armedChordSummonImeBtn != null) {
            armedChordSummonImeBtn.setVisibility(
                    (!visible && modMachine.hasAnyActive()) ? View.VISIBLE : View.GONE);
        }
    }

    private void onModifiersStateChanged(
            ModifierStateMachine.State ctrl,
            ModifierStateMachine.State alt,
            ModifierStateMachine.State shift) {
        styleModifierChip(ctrlModBtn, ctrlModBg, "Ctrl", ctrl);
        styleModifierChip(altModBtn, altModBg, "Alt", alt);
        styleModifierChip(shiftModBtn, shiftModBg, "Shift", shift);

        if (armedChordHudRow != null && armedChordHudLabel != null) {
            if (modMachine.hasAnyActive()) {
                String hudText = modMachine.formatArmedHudLabel();
                armedChordHudLabel.setText(hudText);
                armedChordHudRow.setContentDescription(
                        TerminalKeyWireSupport.formatSpokenArmedChordDescription(ctrl, alt, shift));
                if (armedChordSummonImeBtn != null) {
                    armedChordSummonImeBtn.setVisibility(
                            !imeVisible ? View.VISIBLE : View.GONE);
                }
                armedChordHudRow.setVisibility(View.VISIBLE);
            } else {
                if (armedChordSummonImeBtn != null) {
                    armedChordSummonImeBtn.setVisibility(View.GONE);
                }
                armedChordHudRow.setVisibility(View.GONE);
            }
        }

        syncImeInputTypeForModeAndModifiers();
    }

    private void styleModifierChip(
            TextView btn,
            GradientDrawable bg,
            String baseLabel,
            ModifierStateMachine.State state) {
        if (btn == null || bg == null) {
            return;
        }
        ThemePalette pal = host.currentPalette();
        switch (state) {
            case OFF -> {
                btn.setText(baseLabel);
                btn.setTextColor(pal.textPrimary);
                bg.setColor(pal.bgElevated);
                bg.setStroke(dp(1), pal.modOffBorder);
            }
            case LATCHED -> {
                btn.setText(baseLabel + " •");
                btn.setTextColor(pal.accentCyan);
                bg.setColor(activeControlFill(pal));
                bg.setStroke(Math.max(2, dp(2)), pal.modOffBorder);
            }
            case LOCKED -> {
                btn.setText(baseLabel + " 🔒");
                btn.setTextColor(pal.isLight ? 0xFFFFFFFF : pal.bgVoid);
                bg.setColor(pal.accentCyan);
                bg.setStroke(0, 0);
            }
        }
        applyModifierAccessibilityState(btn, baseLabel, state);
    }

    private void applyModifierAccessibilityState(
            TextView btn, String baseLabel, ModifierStateMachine.State state) {
        String stateDesc =
                switch (state) {
                    case OFF -> "Off";
                    case LATCHED -> "Latched for next key, double-tap or long-press to lock";
                    case LOCKED -> "Locked sticky, tap to turn off";
                };
        btn.setContentDescription(baseLabel + " modifier, " + stateDesc);
        TerminalUiKit.applyViewStateDescription(btn, stateDesc);
    }

    private void syncImeInputTypeForModeAndModifiers() {
        if (commandEditText == null) {
            return;
        }
        boolean shouldSuppressCompose = rawInputMode || modMachine.hasAnyActive();
        if (shouldSuppressCompose == lastImeSuppressCompose) {
            return;
        }
        lastImeSuppressCompose = shouldSuppressCompose;

        Editable editable = commandEditText.getText();
        int selStart = editable != null ? Selection.getSelectionStart(editable) : -1;
        int selEnd = editable != null ? Selection.getSelectionEnd(editable) : -1;

        suppressRawWatcher = true;
        if (shouldSuppressCompose) {
            commandEditText.capturePreArmComposingWord();
        } else {
            commandEditText.clearPreArmComposingWord();
        }
        if (editable != null) {
            BaseInputConnection.removeComposingSpans(editable);
        }
        int targetInputType =
                shouldSuppressCompose
                        ? (InputType.TYPE_CLASS_TEXT
                                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                                | (rawInputMode ? 0 : InputType.TYPE_TEXT_FLAG_MULTI_LINE))
                        : LINE_COMPOSER_MULTILINE_INPUT_TYPE;
        int targetImeOptions =
                rawInputMode
                        ? (EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_FLAG_NO_FULLSCREEN)
                        : LINE_COMPOSER_IME_OPTIONS;

        int prevInputType = commandEditText.getInputType();
        int prevImeOptions = commandEditText.getImeOptions();
        commandEditText.setImeOptions(targetImeOptions);
        if (prevInputType != targetInputType) {
            commandEditText.setInputType(targetInputType);
            commandEditText.setImeOptions(targetImeOptions);
        } else if (prevImeOptions != targetImeOptions) {
            InputMethodManager imm =
                    (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null && commandEditText.hasFocus()) {
                imm.restartInput(commandEditText);
            }
        } else {
            InputMethodManager imm =
                    (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null && commandEditText.hasFocus()) {
                imm.restartInput(commandEditText);
            }
        }
        commandEditText.setTypeface(Typeface.MONOSPACE);
        if (!rawInputMode) {
            commandEditText.setHorizontallyScrolling(false);
            commandEditText.setVerticalScrollBarEnabled(true);
            commandEditText.setMinLines(1);
            commandEditText.setMaxLines(LINE_COMPOSER_MAX_LINES);
            commandEditText.setMinHeight(dp(48));
            commandEditText.setMinimumHeight(dp(48));
        }

        Editable after = commandEditText.getText();
        if (after != null
                && selStart >= 0
                && selEnd >= 0
                && selStart <= after.length()
                && selEnd <= after.length()) {
            Selection.setSelection(after, selStart, selEnd);
        }
        suppressRawWatcher = false;
    }

    boolean interceptActivityKeyEvent(
            KeyEvent event,
            ActionMode activeActionMode,
            View terminalListView,
            PredicateSuperKeyDispatch superDispatch) {
        int kc = event.getKeyCode();
        // ADV2-KEY-07: Let Esc dismiss active text-selection ActionMode instead of leaking to PTY
        if (activeActionMode != null && kc == KeyEvent.KEYCODE_ESCAPE) {
            if (superDispatch.dispatch(event)) {
                return true;
            }
            if (event.getAction() == KeyEvent.ACTION_UP) {
                activeActionMode.finish();
            }
            return true;
        }
        if (kc != KeyEvent.KEYCODE_BACK
                && kc != KeyEvent.KEYCODE_VOLUME_UP
                && kc != KeyEvent.KEYCODE_VOLUME_DOWN
                && kc != KeyEvent.KEYCODE_VOLUME_MUTE) {
            View focused = activity.getCurrentFocus();
            boolean otherEditorFocused =
                    (focused instanceof EditText) && (focused != commandEditText);
            boolean nonTerminalControlFocused =
                    focused != null
                            && focused != commandEditText
                            && focused != terminalListView
                            && !(focused instanceof EditText);
            boolean delegateToFocusedControl =
                    nonTerminalControlFocused
                            && !modMachine.hasAnyActive()
                            && !event.isCtrlPressed()
                            && !event.isAltPressed()
                            && !event.isMetaPressed()
                            && TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(kc);
            if (!otherEditorFocused && !delegateToFocusedControl) {
                if (handleHardwareOrImeKeyEvent(event)) {
                    return true;
                }
                if (!rawInputMode
                        && commandEditText != null
                        && focused != commandEditText
                        && event.getAction() == KeyEvent.ACTION_DOWN
                        && !TerminalKeyWireSupport.isPureModifierKeyCode(kc)
                        && TerminalKeyWireSupport.resolveUnshiftedCodePoint(event) > 0) {
                    commandEditText.requestFocus();
                }
            }
        }
        return false;
    }

    interface PredicateSuperKeyDispatch {
        boolean dispatch(KeyEvent event);
    }

    /**
     * Stage 3 of the 4-stage pipeline: unifies external hardware keyboard {@link KeyEvent} meta
     * state (including {@code Meta/Super}, {@code Caps Lock}, and locale KCM layouts) with
     * {@link ModifierStateMachine} across both {@code ⚡ Raw} and {@code ⏎ Line} modes.
     */
    boolean handleHardwareOrImeKeyEvent(KeyEvent event) {
        if (event == null) {
            return false;
        }
        int keyCode = event.getKeyCode();
        if (TerminalKeyWireSupport.isPureModifierKeyCode(keyCode)) {
            return false;
        }
        int action = event.getAction();
        if (action == KeyEvent.ACTION_UP) {
            if (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL) {
                keyDownStartedWithLineDraft = false;
            }
            if (keyCode == consumedDownKeyCode) {
                consumedDownKeyCode = KeyEvent.KEYCODE_UNKNOWN;
                return true;
            }
            return false;
        }
        if (action != KeyEvent.ACTION_DOWN) {
            return false;
        }

        boolean hasLineDraft =
                commandEditText != null
                        && commandEditText.getText() != null
                        && commandEditText.getText().length() > 0;
        if (event.getRepeatCount() == 0
                && (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL)) {
            keyDownStartedWithLineDraft = !rawInputMode && hasLineDraft;
        }

        ModifierStateMachine.Chord dockChord = modMachine.peekChord();
        ModifierStateMachine.Chord effective =
                dockChord.mergeWithHardware(
                        event.isCtrlPressed(),
                        event.isAltPressed() || event.isMetaPressed(),
                        event.isShiftPressed());

        SpecialKey special = TerminalKeyWireSupport.mapKeyCodeToSpecialKey(keyCode);
        if (special != null) {
            if (special == SpecialKey.ENTER
                    && classifyEnterKeyDisposition(rawInputMode, effective)
                            == EnterKeyDisposition.INSERT_COMPOSER_NEWLINE) {
                if (dockChord.shift()) {
                    consumeActiveModifierChord();
                }
                consumedDownKeyCode = keyCode;
                ensureEditorFocusedForModifierChord();
                insertTextIntoLineComposer("\n");
                return true;
            }
            if (!rawInputMode && !effective.anyActive()) {
                // ADV2-KEY-06: Stop held hardware Backspace/Delete cleanly at empty composer
                if (special == SpecialKey.BACKSPACE || special == SpecialKey.DELETE) {
                    if (hasLineDraft) {
                        return false;
                    }
                    if (event.getRepeatCount() > 0 && keyDownStartedWithLineDraft) {
                        consumedDownKeyCode = keyCode;
                        return true;
                    }
                }
                if (hasLineDraft
                        && (special == SpecialKey.LEFT
                                || special == SpecialKey.RIGHT
                                || special == SpecialKey.UP
                                || special == SpecialKey.DOWN
                                || special == SpecialKey.HOME
                                || special == SpecialKey.END)) {
                    return false;
                }
            }
            consumeActiveModifierChord();
            String wire =
                    TerminalKeyEncoder.encodeSpecialKey(
                            special, effective, activeDecckm(), activeKittyFlags());
            consumedDownKeyCode = keyCode;
            dispatchRawWireToPty(wire);
            return true;
        }

        // ADV2-KEY-07: Preserve hardware Caps Lock and non-US QWERTZ/AZERTY layouts in ⚡ Raw mode
        if (rawInputMode && !effective.ctrlOrAltActive() && !dockChord.shift()) {
            int naturalCp = event.getUnicodeChar();
            if (naturalCp > 0 && (naturalCp & KeyCharacterMap.COMBINING_ACCENT) == 0) {
                consumeActiveModifierChord();
                int kitty = activeKittyFlags();
                String wire;
                if (kitty == 0) {
                    wire = new String(Character.toChars(naturalCp));
                } else {
                    int kittyCp =
                            effective.shift()
                                    ? TerminalKeyWireSupport.resolveUnshiftedCodePoint(event)
                                    : naturalCp;
                    wire =
                            kittyCp > 0
                                    ? TerminalKeyEncoder.encodeCodePoint(kittyCp, effective, kitty)
                                    : new String(Character.toChars(naturalCp));
                }
                consumedDownKeyCode = keyCode;
                dispatchRawWireToPty(wire);
                return true;
            }
        }

        if (rawInputMode || effective.ctrlOrAltActive()) {
            int baseCp = TerminalKeyWireSupport.resolveUnshiftedCodePoint(event);
            if (baseCp > 0) {
                consumeActiveModifierChord();
                String wire =
                        TerminalKeyEncoder.encodeCodePoint(baseCp, effective, activeKittyFlags());
                consumedDownKeyCode = keyCode;
                dispatchRawWireToPty(wire);
                return true;
            }
        }

        if (!rawInputMode && !effective.ctrlOrAltActive() && dockChord.shift()) {
            int baseCp = TerminalKeyWireSupport.resolveUnshiftedCodePoint(event);
            if (baseCp > 0) {
                int shiftedCp = TerminalKeyEncoder.applyUsQwertyShift(baseCp);
                consumeActiveModifierChord();
                consumedDownKeyCode = keyCode;
                insertTextIntoLineComposer(new String(Character.toChars(shiftedCp)));
                return true;
            }
        }

        return false;
    }

    private boolean isActiveSessionInAltScreen() {
        String sid = host.activeSessionId();
        TerminalSessionModel session =
                (wsClient != null && sid != null) ? wsClient.getSession(sid) : null;
        return session != null && session.isInAltScreen();
    }

    boolean activeDecckm() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return active != null && active.buffer().applicationCursorKeys();
    }

    boolean activeBracketedPaste() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return shouldUseBracketedPasteForSession(active, false);
    }

    int activeKittyFlags() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return active != null ? active.buffer().kittyKeyboardFlags() : 0;
    }

    static boolean matchesBracketedCapableShellOrAgent(String activeCommand, String shell) {
        return TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(activeCommand, shell);
    }

    static boolean shouldUseBracketedPasteForSession(
            TerminalSessionModel s, boolean multiLineOrLarge) {
        return TerminalKeyWireSupport.shouldUseBracketedPasteForSession(s, multiLineOrLarge);
    }

    static long computePostPayloadCrDelayMs(int utf8Bytes) {
        return TerminalKeyWireSupport.computePostPayloadCrDelayMs(
                utf8Bytes,
                MtlsWsClient.MAX_SESSION_INPUT_CHUNK_UTF8_BYTES,
                LINE_SUBMIT_CR_DELAY_MS);
    }

    void toggleSoftKeyboard() {
        if (imeVisible) {
            hideSoftKeyboard();
        } else {
            focusAndShowSoftKeyboard();
        }
    }

    void focusAndShowSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        Runnable summon =
                () -> {
                    if (activity.isFinishing()
                            || activity.isDestroyed()
                            || commandEditText == null) {
                        return;
                    }
                    commandEditText.requestFocus();
                    InputMethodManager imm =
                            (InputMethodManager)
                                    activity.getSystemService(Context.INPUT_METHOD_SERVICE);
                    if (imm != null) {
                        imm.showSoftInput(commandEditText, 0);
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        WindowInsetsController wic = commandEditText.getWindowInsetsController();
                        if (wic != null) {
                            wic.show(android.view.WindowInsets.Type.ime());
                        }
                    }
                };
        if (commandEditText.isLayoutRequested() || !commandEditText.isLaidOut()) {
            commandEditText.post(summon);
        } else {
            summon.run();
        }
    }

    void hideSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        InputMethodManager imm =
                (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(commandEditText.getWindowToken(), 0);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController wic = commandEditText.getWindowInsetsController();
            if (wic != null) {
                wic.hide(android.view.WindowInsets.Type.ime());
            }
        }
    }

    private static boolean isInterruptWireSequence(String wire) {
        return TerminalKeyWireSupport.isInterruptWireSequence(wire);
    }

    private void trackPendingSessionWireTask(String sid, Runnable task) {
        List<Runnable> tasks =
                pendingWireTasksBySession.computeIfAbsent(sid, k -> new ArrayList<>(4));
        tasks.add(task);
    }

    private void removePendingSessionWireTask(String sid, Runnable task) {
        List<Runnable> tasks = pendingWireTasksBySession.get(sid);
        if (tasks != null) {
            tasks.remove(task);
            if (tasks.isEmpty()) {
                pendingWireTasksBySession.remove(sid);
            }
        }
    }

    void cancelPendingSessionWireTasks(String sid) {
        if (sid == null) {
            return;
        }
        List<Runnable> tasks = pendingWireTasksBySession.remove(sid);
        if (tasks != null) {
            for (int i = 0, n = tasks.size(); i < n; i++) {
                mainHandler.removeCallbacks(tasks.get(i));
            }
        }
        nextWireSendUptimeBySession.remove(sid);
    }

    void clearAllPendingSessionWireTasks() {
        for (List<Runnable> tasks : pendingWireTasksBySession.values()) {
            if (tasks != null) {
                for (int i = 0, n = tasks.size(); i < n; i++) {
                    mainHandler.removeCallbacks(tasks.get(i));
                }
            }
        }
        pendingWireTasksBySession.clear();
        nextWireSendUptimeBySession.clear();
    }

    /**
     * ADV2-KEY-02: Enqueues outbound PTY wire data on a monotonic per-session timeline so rapid
     * submits or raw keys never overtake in-flight {@code 70ms} SIGWINCH settle or {@code 45ms} CR
     * tasks, while {@code Ctrl+C} ({@code isInterrupt == true}) aborts pending delayed tasks at once.
     */
    void enqueueOrderedSessionInput(
            final String sid,
            final String wire,
            long minDelayFromNowMs,
            boolean isInterrupt) {
        enqueueOrderedSessionInput(sid, wire, minDelayFromNowMs, 0L, isInterrupt);
    }

    void enqueueOrderedSessionInput(
            final String sid,
            final String wire,
            long minDelayFromNowMs,
            long minGapAfterPrevMs,
            boolean isInterrupt) {
        if (wsClient == null || sid == null || sid.isEmpty() || wire == null || wire.isEmpty()) {
            return;
        }
        long now = SystemClock.uptimeMillis();
        if (isInterrupt) {
            cancelPendingSessionWireTasks(sid);
        }
        long prevScheduled = nextWireSendUptimeBySession.getOrDefault(sid, 0L);
        long prevFloor = prevScheduled > 0L ? (prevScheduled + minGapAfterPrevMs) : 0L;
        long targetUptime = Math.max(now + Math.max(0L, minDelayFromNowMs), prevFloor);
        nextWireSendUptimeBySession.put(sid, targetUptime);
        if (targetUptime <= now && !pendingWireTasksBySession.containsKey(sid)) {
            wsClient.sendInput(sid, wire);
        } else {
            final Runnable task =
                    new Runnable() {
                        @Override
                        public void run() {
                            removePendingSessionWireTask(sid, this);
                            if (wsClient != null) {
                                wsClient.sendInput(sid, wire);
                            }
                        }
                    };
            trackPendingSessionWireTask(sid, task);
            mainHandler.postAtTime(task, targetUptime);
        }
    }

    void dispatchComposerCommand() {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        if (rawInputMode) {
            boolean sentResize = host.recalculateViewportOnUserInput();
            ModifierStateMachine.Chord chord = consumeActiveModifierChord();
            final String enterWire =
                    TerminalKeyEncoder.encodeSpecialKey(
                            SpecialKey.ENTER, chord, activeDecckm(), activeKittyFlags());
            boolean isInterrupt = isInterruptWireSequence(enterWire);
            if (!isInterrupt && !isActiveSessionInAltScreen()) {
                host.onUserPromptSubmitted();
            }
            enqueueOrderedSessionInput(
                    sid,
                    enterWire,
                    (!isInterrupt && sentResize) ? SIGWINCH_SETTLE_DELAY_MS : 0L,
                    isInterrupt);
            return;
        }

        String rawDraft =
                (commandEditText != null && commandEditText.getText() != null)
                        ? commandEditText.getText().toString()
                        : "";
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        if (host.hasUploadingAttachmentsForActiveSession()) {
            Toast.makeText(
                            activity,
                            "Uploading attachment(s)… wait for ✓ before sending",
                            Toast.LENGTH_SHORT)
                    .show();
            return;
        }
        PendingAttachmentTrayState.SendBatch batch =
                host.consumeReadyAttachmentsForSend(sid, rawDraft);
        if (!batch.consumedItems().isEmpty()) {
            dispatchApprovedLineComposerDraft(sid, batch.composedDraft(), activeSession);
            return;
        }
        if (batch.skippedStageOnlyCount() > 0
                && TerminalKeyEncoder.normalizeComposerDraft(rawDraft).trim().isEmpty()) {
            Toast.makeText(
                            activity,
                            "Staged attachment(s) kept on server (Stage only mode)",
                            Toast.LENGTH_SHORT)
                    .show();
            return;
        }
        dispatchApprovedLineComposerDraft(sid, rawDraft, activeSession);
    }

    void dispatchSingleAttachmentNow(String sid, String formattedShellArg) {
        if (sid == null
                || sid.isEmpty()
                || formattedShellArg == null
                || formattedShellArg.trim().isEmpty()) {
            return;
        }
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean useBp = shouldUseBracketedPasteForSession(activeSession, true);
        List<String> wireFrames =
                buildLineComposerSendWireFrames(formattedShellArg.trim(), useBp);
        if (wireFrames.isEmpty()) {
            return;
        }
        boolean sentResize = host.recalculateViewportOnUserInput();
        if (!isActiveSessionInAltScreen()) {
            host.onUserPromptSubmitted();
        }
        if (wireFrames.size() == 1) {
            enqueueOrderedSessionInput(
                    sid, wireFrames.get(0), sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            return;
        }
        enqueueChunkedWirePayloadAndSubmitCr(sid, wireFrames.get(0), wireFrames.get(1), sentResize);
    }

    private void dispatchApprovedLineComposerDraft(
            String sid, String rawDraft, TerminalSessionModel activeSession) {
        final boolean useBpForMultiLine = shouldUseBracketedPasteForSession(activeSession, true);
        List<String> wireFrames = buildLineComposerSendWireFrames(rawDraft, useBpForMultiLine);
        if (wireFrames.isEmpty()) {
            clearComposerDraftQuietlyIfPresent();
            return;
        }
        if (wireFrames.size() == 1) {
            boolean sentResize = host.recalculateViewportOnUserInput();
            clearComposerDraftQuietlyIfPresent();
            historyNavigator.resetUnsentDraftAndCursorToBottom();
            syncHistoryButtonsUi();
            if (!isActiveSessionInAltScreen()) {
                host.onUserPromptSubmitted();
            }
            enqueueOrderedSessionInput(
                    sid, wireFrames.get(0), sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            return;
        }

        final String wirePayload = wireFrames.get(0);
        final String submitCr = wireFrames.get(1);
        final String historyDraft = TerminalKeyEncoder.normalizeComposerDraft(rawDraft);
        recordCommandHistoryIfBounded(historyDraft);
        showSessionScopedCommandEcho(historyDraft);
        clearComposerDraftQuietlyIfPresent();
        final boolean sentWireResize = host.recalculateViewportOnUserInput();
        if (!isActiveSessionInAltScreen()) {
            host.onUserPromptSubmitted();
        }
        enqueueChunkedWirePayloadAndSubmitCr(sid, wirePayload, submitCr, sentWireResize);
    }

    static List<String> splitWirePayloadIntoSafeChunks(String wirePayload, int maxChunkUtf8Bytes) {
        return TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks(
                wirePayload, maxChunkUtf8Bytes);
    }

    private void enqueueChunkedWirePayloadAndSubmitCr(
            final String sid,
            final String wirePayload,
            final String submitCr,
            final boolean sentWireResize) {
        final int totalUtf8Bytes = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        final List<String> chunks =
                splitWirePayloadIntoSafeChunks(wirePayload, MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES);
        final long baseDelayMs = sentWireResize ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        long cumulativeDelayMs = baseDelayMs;
        for (int i = 0, n = chunks.size(); i < n; i++) {
            long interGapMs = (i == 0) ? 0L : WIRE_CHUNK_INTER_FRAME_GAP_MS;
            cumulativeDelayMs += interGapMs;
            enqueueOrderedSessionInput(sid, chunks.get(i), cumulativeDelayMs, interGapMs, false);
        }
        final long submitCrDelayMs = computePostPayloadCrDelayMs(totalUtf8Bytes);
        enqueueOrderedSessionInput(
                sid, submitCr, cumulativeDelayMs + submitCrDelayMs, submitCrDelayMs, false);
    }

    static String readAllClipboardPlainText(Context context) {
        if (context == null) {
            return "";
        }
        try {
            ClipboardManager cm =
                    (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null || !cm.hasPrimaryClip()) {
                return "";
            }
            ClipData clip = cm.getPrimaryClip();
            if (clip == null || clip.getItemCount() <= 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            boolean appendedItem = false;
            for (int i = 0, n = clip.getItemCount(); i < n; i++) {
                try {
                    ClipData.Item item = clip.getItemAt(i);
                    if (item == null) {
                        continue;
                    }
                    CharSequence coerced = item.coerceToText(context);
                    if (coerced != null && coerced.length() > 0) {
                        if (appendedItem) {
                            sb.append('\n');
                        }
                        sb.append(coerced);
                        appendedItem = true;
                    }
                } catch (RuntimeException ignoredItemEx) {
                    // Preserve earlier readable clip items when a later item denies URI access.
                }
            }
            return sb.toString();
        } catch (RuntimeException ignoredClipboardAccessEx) {
            return "";
        }
    }

    static String combineDraftAndClipboardForPasteAndSend(
            String existingDraft, String clipboardPayload) {
        return TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend(
                existingDraft, clipboardPayload);
    }

    boolean hasNonEmptyComposerDraft() {
        String draft = currentComposerDraftText();
        return !draft.isEmpty() && !TerminalKeyEncoder.normalizeComposerDraft(draft).isEmpty();
    }

    String currentComposerDraftText() {
        if (rawInputMode || commandEditText == null || commandEditText.getText() == null) {
            return "";
        }
        return commandEditText.getText().toString();
    }

    void insertOrAppendIntoLineComposer(String textToInsert, boolean focusAndShowIme) {
        if (commandEditText == null) {
            return;
        }
        String clean = RawTerminalEditText.sanitizeLineComposerPasteText(textToInsert);
        if (rawInputMode) {
            setRawInputMode(false);
        }
        if (!clean.isEmpty()) {
            commandEditText.resetVirtualComposingState();
            commandEditText.clearPreArmComposingWord();
            modMachine.clearLatchedOnly();
            Editable ed = commandEditText.getText();
            if (ed == null) {
                commandEditText.setText(clean);
                if (commandEditText.getText() != null) {
                    Selection.setSelection(
                            commandEditText.getText(), commandEditText.getText().length());
                }
            } else {
                BaseInputConnection.removeComposingSpans(ed);
                int[] bounds =
                        RawTerminalEditText.resolveLinePasteReplaceBounds(
                                ed.length(),
                                Selection.getSelectionStart(ed),
                                Selection.getSelectionEnd(ed));
                ed.replace(bounds[0], bounds[1], clean);
                int nextCursor = Math.min(ed.length(), bounds[0] + clean.length());
                Selection.setSelection(ed, nextCursor);
            }
        }
        if (focusAndShowIme) {
            focusAndShowSoftKeyboard();
        }
    }

    void pasteAndSendCombinedWithComposerDraft(String clipboardText) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        String combined =
                combineDraftAndClipboardForPasteAndSend(currentComposerDraftText(), clipboardText);
        List<String> wireFrames =
                buildLineComposerSendWireFrames(
                        combined, shouldUseBracketedPasteForSession(activeSession, true));
        clearComposerDraftQuietlyIfPresent();
        historyNavigator.resetUnsentDraftAndCursorToBottom();
        syncHistoryButtonsUi();
        if (wireFrames.isEmpty()) {
            return;
        }
        if (wireFrames.size() == 1) {
            boolean sentResize = host.recalculateViewportOnUserInput();
            if (!isActiveSessionInAltScreen()) {
                host.onUserPromptSubmitted();
            }
            enqueueOrderedSessionInput(
                    sid, wireFrames.get(0), sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            return;
        }
        String cleanCombined = TerminalKeyEncoder.normalizeComposerDraft(combined);
        recordCommandHistoryIfBounded(cleanCombined);
        showSessionScopedCommandEcho(cleanCombined);
        final boolean sentWireResize = host.recalculateViewportOnUserInput();
        if (!isActiveSessionInAltScreen()) {
            host.onUserPromptSubmitted();
        }
        enqueueChunkedWirePayloadAndSubmitCr(
                sid, wireFrames.get(0), wireFrames.get(1), sentWireResize);
    }

    void dispatchRawWireSequenceToActiveSession(String wireSeq) {
        dispatchRawWireToPty(wireSeq);
    }

    boolean dispatchRawWireSequenceToSession(String targetSessionId, String wireSeq) {
        if (targetSessionId == null || targetSessionId.isEmpty() || wireSeq == null || wireSeq.isEmpty()) {
            return false;
        }
        TerminalSessionModel target = wsClient != null ? wsClient.getSession(targetSessionId) : null;
        if (target == null || !target.running() || !wsClient.canSendOrBufferInput()) {
            return false;
        }
        boolean isInterrupt = isInterruptWireSequence(wireSeq);
        boolean isActive = targetSessionId.equals(host.activeSessionId());
        if (isActive && commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        boolean sentResize = isActive && host.recalculateViewportOnUserInput();
        if (!isInterrupt
                && isActive
                && !isActiveSessionInAltScreen()
                && ("\r".equals(wireSeq) || "\n".equals(wireSeq) || "\u001B[13u".equals(wireSeq))) {
            host.onUserPromptSubmitted();
        }
        long minDelayMs = (!isInterrupt && sentResize) ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(targetSessionId, wireSeq, minDelayMs, isInterrupt);
        return true;
    }

    void submitLineReplyToActiveSession(String replyText) {
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
            return;
        }
        submitLineReplyToSession(activeSessionId, replyText);
    }

    boolean submitLineReplyToSession(String targetSessionId, String replyText) {
        if (targetSessionId == null || targetSessionId.isEmpty()) {
            return false;
        }
        TerminalSessionModel target = wsClient != null ? wsClient.getSession(targetSessionId) : null;
        if (target == null || !target.running() || !wsClient.canSendOrBufferInput()) {
            return false;
        }
        List<String> wireFrames =
                buildLineComposerSendWireFrames(
                        replyText, shouldUseBracketedPasteForSession(target, true));
        if (wireFrames.isEmpty()) {
            return false;
        }
        boolean isActive = targetSessionId.equals(host.activeSessionId());
        if (wireFrames.size() == 1) {
            boolean sentResize = isActive && host.recalculateViewportOnUserInput();
            if (isActive && !isActiveSessionInAltScreen()) {
                host.onUserPromptSubmitted();
            }
            enqueueOrderedSessionInput(
                    targetSessionId,
                    wireFrames.get(0),
                    sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L,
                    false);
            return true;
        }
        String cleanReply = TerminalKeyEncoder.normalizeComposerDraft(replyText);
        if (isActive) {
            showSessionScopedCommandEcho(cleanReply);
        }
        final boolean sentWireResize = isActive && host.recalculateViewportOnUserInput();
        if (isActive && !isActiveSessionInAltScreen()) {
            host.onUserPromptSubmitted();
        }
        enqueueChunkedWirePayloadAndSubmitCr(
                targetSessionId, wireFrames.get(0), wireFrames.get(1), sentWireResize);
        return true;
    }

    void submitPasteAndEnterToPty(final String normalizedClip) {
        if (!rawInputMode && hasNonEmptyComposerDraft()) {
            pasteAndSendCombinedWithComposerDraft(normalizedClip);
            return;
        }
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        String cleanText = TerminalKeyEncoder.normalizeComposerDraft(normalizedClip);
        clearComposerDraftQuietlyIfPresent();
        if (cleanText.isEmpty()) {
            historyNavigator.resetUnsentDraftAndCursorToBottom();
            syncHistoryButtonsUi();
            boolean sentResize = host.recalculateViewportOnUserInput();
            if (!isActiveSessionInAltScreen()) {
                host.onUserPromptSubmitted();
            }
            enqueueOrderedSessionInput(
                    sid, "\r", sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            return;
        }

        recordCommandHistoryIfBounded(cleanText);
        showSessionScopedCommandEcho(cleanText);

        final boolean sentWireResize = host.recalculateViewportOnUserInput();
        if (!isActiveSessionInAltScreen()) {
            host.onUserPromptSubmitted();
        }
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean useBp = shouldUseBracketedPasteForSession(activeSession, true);
        final String wirePayload =
                PasteSanitizer.encodePasteForAgent(
                        cleanText,
                        useBp,
                        activeSession == null
                                ? io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind.NONE
                                : activeSession.resolvedAgentKind());
        enqueueChunkedWirePayloadAndSubmitCr(sid, wirePayload, "\r", sentWireResize);
    }

    void clearComposerDraftQuietlyIfPresent() {
        if (commandEditText == null) {
            return;
        }
        commandEditText.resetVirtualComposingState();
        commandEditText.clearPreArmComposingWord();
        Editable ed = commandEditText.getText();
        if (ed != null && ed.length() > 0) {
            suppressRawWatcher = true;
            BaseInputConnection.removeComposingSpans(ed);
            ed.clear();
            suppressRawWatcher = false;
        }
    }

    void insertTextIntoLineComposer(String text) {
        if (commandEditText == null || text == null) {
            return;
        }
        Editable ed = commandEditText.getText();
        if (ed == null) {
            commandEditText.setText(text);
            commandEditText.setSelection(text.length());
            return;
        }
        int start = Math.max(0, Selection.getSelectionStart(ed));
        int end = Math.max(start, Selection.getSelectionEnd(ed));
        ed.replace(start, end, text);
    }

    void recordCommandHistoryIfBounded(String cleanText) {
        boolean mutated = historyNavigator.recordSubmittedCommand(cleanText);
        if (mutated && diskCache != null) {
            diskCache.saveCommandHistoryAsync(historyNavigator.entriesSnapshot());
        }
        syncHistoryButtonsUi();
    }

    static String formatCommandEchoSummary(String commandText) {
        return TerminalKeyWireSupport.formatCommandEchoSummary(
                commandText, MAX_COMMAND_ECHO_SUMMARY_CHARS);
    }

    void showSessionScopedCommandEcho(String commandText) {
        if (lastCommandEchoChip == null || commandText == null) {
            return;
        }
        lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        lastCommandEchoChip.animate().cancel();
        lastCommandEchoChip.setAlpha(1f);
        String singleLineSummary = formatCommandEchoSummary(commandText);
        lastCommandEchoChip.setText("❯ " + singleLineSummary);
        lastCommandEchoChip.setContentDescription(
                "Last sent command: " + singleLineSummary + ". Tap to dismiss");
        lastCommandEchoChip.setVisibility(View.VISIBLE);
        lastCommandEchoChip.postDelayed(hideEchoChipRunnable, COMMAND_ECHO_AUTO_FADE_MS);
    }

    private void fadeOutCommandEchoChip() {
        if (lastCommandEchoChip == null || lastCommandEchoChip.getVisibility() != View.VISIBLE) {
            return;
        }
        lastCommandEchoChip
                .animate()
                .alpha(0f)
                .setDuration(150L)
                .withEndAction(
                        () -> {
                            lastCommandEchoChip.setVisibility(View.GONE);
                            lastCommandEchoChip.setAlpha(1f);
                        })
                .start();
    }

    void dismissCommandEchoChipImmediate() {
        if (lastCommandEchoChip == null) {
            return;
        }
        lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        lastCommandEchoChip.animate().cancel();
        lastCommandEchoChip.setAlpha(1f);
        lastCommandEchoChip.setVisibility(View.GONE);
    }

    void toggleRawInputMode() {
        setRawInputMode(!rawInputMode);
    }

    void setRawInputModeWithoutFocus(boolean nextRaw) {
        boolean prev = suppressAutoFocusOnRawModeChange;
        suppressAutoFocusOnRawModeChange = true;
        try {
            setRawInputMode(nextRaw);
        } finally {
            suppressAutoFocusOnRawModeChange = prev;
        }
    }

    void setRawInputMode(boolean nextRaw) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        this.rawInputMode = nextRaw;
        this.keyDownStartedWithLineDraft = false;
        ThemePalette pal = host.currentPalette();
        if (commandEditText == null
                || inputModeToggleChip == null
                || inputModeToggleBg == null
                || chatBubbleBg == null) {
            return;
        }
        if (rawInputMode) {
            suppressRawWatcher = true;
            commandEditText.clearPreArmComposingWord();
            if (commandEditText.getText() != null) {
                BaseInputConnection.removeComposingSpans(commandEditText.getText());
                commandEditText.getText().clear();
            }
            suppressRawWatcher = false;

            inputModeToggleChip.setImageDrawable(
                    TerminalVectorIcons.createComposerModeDrawable(
                            activity.getResources().getDisplayMetrics().density,
                            pal.accentCyan,
                            true));
            inputModeToggleBg.setColor(activeControlFill(pal));
            inputModeToggleBg.setStroke(Math.max(2, dp(2)), pal.modOffBorder);
            inputModeToggleChip.setContentDescription(
                    "Input mode: Live Raw terminal streaming. Tap to switch to buffered Line mode");

            int rawPx = Math.max(2, dp(2));
            commandEditText.setVisibility(View.VISIBLE);
            commandEditText.setAlpha(0.02f);
            commandEditText.setVerticalScrollBarEnabled(false);
            commandEditText.setMinLines(0);
            commandEditText.setMinHeight(rawPx);
            commandEditText.setMinimumHeight(rawPx);
            commandEditText.setPadding(0, 0, 0, 0);
            commandEditText.setCursorVisible(false);
            commandEditText.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            commandEditText.setLayoutParams(new LinearLayout.LayoutParams(rawPx, rawPx, 0f));
            if (!suppressAutoFocusOnRawModeChange) {
                commandEditText.requestFocus();
            }

            syncComposerResponsiveLayout(lastComposerScreenWidthDp);
            syncComposerBubbleStroke();
        } else {
            inputModeToggleChip.setImageDrawable(
                    TerminalVectorIcons.createComposerModeDrawable(
                            activity.getResources().getDisplayMetrics().density,
                            pal.textPrimary,
                            false));
            inputModeToggleBg.setColor(pal.bgCarbon);
            inputModeToggleBg.setStroke(dp(1), pal.modOffBorder);
            inputModeToggleChip.setContentDescription(
                    "Input mode: Line buffered. Tap to switch to live Raw terminal mode");

            commandEditText.setSingleLine(false);
            commandEditText.setInputType(LINE_COMPOSER_MULTILINE_INPUT_TYPE);
            commandEditText.setImeOptions(LINE_COMPOSER_IME_OPTIONS);
            commandEditText.setTypeface(Typeface.MONOSPACE);
            commandEditText.setHorizontallyScrolling(false);
            commandEditText.setVerticalScrollBarEnabled(true);
            commandEditText.setVisibility(View.VISIBLE);
            commandEditText.setAlpha(1f);
            commandEditText.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
            commandEditText.setMinLines(1);
            commandEditText.setMaxLines(LINE_COMPOSER_MAX_LINES);
            commandEditText.setMinHeight(dp(48));
            commandEditText.setMinimumHeight(dp(48));
            commandEditText.setPadding(dp(8), dp(8), dp(6), dp(8));
            LinearLayout.LayoutParams lineCmdLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lineCmdLp.gravity = Gravity.BOTTOM;
            commandEditText.setLayoutParams(lineCmdLp);
            if (!suppressAutoFocusOnRawModeChange) {
                commandEditText.requestFocus();
            }

            syncComposerResponsiveLayout(lastComposerScreenWidthDp);
            syncHistoryButtonsUi();
            syncComposerBubbleStroke();
        }

        syncComposerCaretVisibility();
        lastImeSuppressCompose = !(rawInputMode || modMachine.hasAnyActive());
        syncImeInputTypeForModeAndModifiers();
        refreshAttachmentTrayUi();
    }

    void refreshAttachmentTrayUi() {
        if (composerAttachmentTrayScroll == null || composerAttachmentTrayRow == null) {
            return;
        }
        ThemePalette pal = host.currentPalette();
        List<PendingAttachmentTrayState.PendingAttachment> items = host.activeSessionAttachments();
        int count = items.size();
        if (lineAttachBtn != null) {
            if (count > 0) {
                lineAttachBtn.setText("\uD83D\uDCCE " + count);
                lineAttachBtn.setTextColor(pal.accentCyan);
                lineAttachBtn.setContentDescription(
                        "Attach files to session, " + count + " attached");
            } else {
                lineAttachBtn.setText("\uD83D\uDCCE");
                lineAttachBtn.setTextColor(pal.textPrimary);
                lineAttachBtn.setContentDescription("Attach files to session");
            }
        }
        boolean isLocalSession = LocalDeviceShellSession.isLocalSessionId(host.activeSessionId());
        if (lastHasAttachments != (count > 0) || lastIsLocalSession != isLocalSession) {
            syncComposerCaretVisibility();
            syncComposerResponsiveLayout(lastComposerScreenWidthDp);
        }
        composerAttachmentTrayRow.removeAllViews();
        if (count == 0) {
            uploadingAttachmentIds.clear();
        } else {
            Set<String> activeIds = new HashSet<>(count);
            for (PendingAttachmentTrayState.PendingAttachment att : items) {
                activeIds.add(att.id());
            }
            uploadingAttachmentIds.retainAll(activeIds);
        }
        if (rawInputMode || count == 0) {
            if (rawInputMode && count > 0) {
                for (PendingAttachmentTrayState.PendingAttachment att : items) {
                    if (att.status() != PendingAttachmentTrayState.Status.UPLOADING) {
                        uploadingAttachmentIds.remove(att.id());
                    } else {
                        uploadingAttachmentIds.add(att.id());
                    }
                }
            }
            composerAttachmentTrayScroll.setVisibility(View.GONE);
            return;
        }
        boolean reducedMotion = CaliberTerminalMotion.isReducedMotionEnabled(activity);
        composerAttachmentTrayScroll.setVisibility(View.VISIBLE);
        for (int i = 0; i < count; i++) {
            PendingAttachmentTrayState.PendingAttachment att = items.get(i);
            boolean pulseReady = shouldTriggerAttachmentConfirmPulse(uploadingAttachmentIds, att);
            View chip = buildAttachmentChipView(att, pal);
            LinearLayout.LayoutParams lp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i < count - 1) {
                lp.setMarginEnd(dp(6));
            }
            composerAttachmentTrayRow.addView(chip, lp);
            if (pulseReady) {
                CaliberTerminalMotion.ConfirmPulse.apply(chip, reducedMotion);
            }
        }
    }

    static boolean shouldTriggerAttachmentConfirmPulse(
            Set<String> trackedUploadingIds, PendingAttachmentTrayState.PendingAttachment att) {
        if (trackedUploadingIds == null || att == null || att.id() == null || att.id().isEmpty()) {
            return false;
        }
        if (att.status() == PendingAttachmentTrayState.Status.UPLOADING) {
            trackedUploadingIds.add(att.id());
            return false;
        }
        if (att.status() == PendingAttachmentTrayState.Status.READY) {
            return trackedUploadingIds.remove(att.id());
        }
        trackedUploadingIds.remove(att.id());
        return false;
    }

    private Drawable buildAttachmentChipBackground(ThemePalette pal) {
        StateListDrawable sld = new StateListDrawable();
        Drawable focusedSurface =
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(2), pal.border);
        Drawable defaultSurface =
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        sld.addState(new int[] {android.R.attr.state_focused}, focusedSurface);
        sld.addState(new int[] {android.R.attr.state_pressed}, focusedSurface);
        sld.addState(new int[0], defaultSurface);
        return sld;
    }

    private View buildAttachmentChipView(
            PendingAttachmentTrayState.PendingAttachment att, ThemePalette pal) {
        int statusColor =
                switch (att.status()) {
                    case READY -> pal.emerald;
                    case FAILED -> pal.red;
                    case UPLOADING -> pal.accentCyan;
                };
        LinearLayout chip = new LinearLayout(activity);
        chip.setOrientation(LinearLayout.HORIZONTAL);
        chip.setGravity(Gravity.CENTER_VERTICAL);
        chip.setMinimumHeight(dp(TerminalUiKit.MIN_TOUCH_TARGET_DP));
        chip.setPadding(dp(6), dp(4), dp(2), dp(4));
        chip.setBackground(buildAttachmentChipBackground(pal));
        TerminalUiKit.applyPressedRipple(chip, pal, dp(12));
        chip.setClickable(true);
        chip.setFocusable(true);
        chip.setContentDescription(
                att.displayName()
                        + ", "
                        + attachmentStatusLabel(att)
                        + (att.status() == PendingAttachmentTrayState.Status.FAILED
                                        && !att.localUriString().isEmpty()
                                ? ". Tap to retry or preview"
                                : ". Tap to preview"));
        chip.setOnClickListener(v -> showAttachmentPreviewDialog(att));

        int thumbSize = dp(36);
        boolean isImg =
                PendingAttachmentTrayState.isImageAttachment(att.mimeType(), att.displayName());
        Bitmap thumb = isImg ? host.cachedAttachmentThumbnail(att.id()) : null;
        if (thumb != null) {
            ImageView iv = new ImageView(activity);
            iv.setScaleType(ImageView.ScaleType.CENTER_CROP);
            iv.setImageBitmap(thumb);
            final int radiusPx = dp(8);
            iv.setOutlineProvider(
                    new ViewOutlineProvider() {
                        @Override
                        public void getOutline(View view, Outline outline) {
                            outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), radiusPx);
                        }
                    });
            iv.setClipToOutline(true);
            chip.addView(iv, new LinearLayout.LayoutParams(thumbSize, thumbSize));
        } else {
            if (isImg) {
                host.requestAttachmentThumbnail(att);
            }
            TextView badge = new TextView(activity);
            badge.setText(
                    PendingAttachmentTrayState.badgeLabelFor(att.mimeType(), att.displayName()));
            badge.setTextColor(pal.accentCyan);
            badge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            badge.setSingleLine(true);
            badge.setEllipsize(TextUtils.TruncateAt.END);
            badge.setIncludeFontPadding(false);
            badge.setMinWidth(thumbSize);
            badge.setPadding(dp(4), 0, dp(4), 0);
            badge.setGravity(Gravity.CENTER);
            badge.setBackground(
                    TerminalUiKit.roundedSurface(pal.deepIonTint, dp(8), dp(1), pal.border));
            chip.addView(
                    badge,
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT, thumbSize));
        }

        LinearLayout metaCol = new LinearLayout(activity);
        metaCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams metaLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        metaLp.setMarginStart(dp(8));
        chip.addView(metaCol, metaLp);

        TextView nameView = new TextView(activity);
        nameView.setText(att.displayName());
        nameView.setTextColor(pal.textPrimary);
        nameView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        nameView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        nameView.setSingleLine(true);
        nameView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        nameView.setMaxWidth(dp(148));
        metaCol.addView(nameView);

        String sizeStr = PendingAttachmentTrayState.formatBytes(att.sizeBytes());
        String statusStr = attachmentStatusLabel(att);
        String combined = sizeStr + " · " + statusStr;
        SpannableString sub = new SpannableString(combined);
        sub.setSpan(
                new ForegroundColorSpan(pal.textMuted),
                0,
                sizeStr.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        sub.setSpan(
                new ForegroundColorSpan(statusColor),
                combined.length() - statusStr.length(),
                combined.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        LinearLayout subRow = new LinearLayout(activity);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        subRow.setGravity(Gravity.CENTER_VERTICAL);

        View statusDot = new View(activity);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(statusColor);
        statusDot.setBackground(dotBg);
        statusDot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        int dotPx = dp(6);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotPx, dotPx);
        dotLp.setMarginEnd(dp(4));
        subRow.addView(statusDot, dotLp);

        TextView subView = new TextView(activity);
        subView.setText(sub);
        subView.setTextColor(pal.textMuted);
        subView.setTypeface(Typeface.MONOSPACE);
        subView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        TerminalUiKit.applyCaliberTabularZero(subView);
        subView.setSingleLine(true);
        subView.setEllipsize(TextUtils.TruncateAt.END);
        subView.setMaxWidth(dp(148));
        subRow.addView(subView);
        metaCol.addView(subRow);

        TextView removeBtn = new TextView(activity);
        removeBtn.setText("✕");
        removeBtn.setTextColor(pal.textMuted);
        removeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        removeBtn.setGravity(Gravity.CENTER);
        int rmTouchPx = dp(TerminalUiKit.MIN_TOUCH_TARGET_DP);
        removeBtn.setMinWidth(rmTouchPx);
        removeBtn.setMinimumWidth(rmTouchPx);
        removeBtn.setMinHeight(rmTouchPx);
        removeBtn.setMinimumHeight(rmTouchPx);
        TerminalUiKit.applyPressedRipple(removeBtn, pal, dp(12));
        removeBtn.setClickable(true);
        removeBtn.setFocusable(true);
        removeBtn.setContentDescription("Remove " + att.displayName());
        removeBtn.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    host.removeAttachment(att.id());
                });
        LinearLayout.LayoutParams rmLp = new LinearLayout.LayoutParams(rmTouchPx, rmTouchPx);
        rmLp.setMarginStart(dp(4));
        chip.addView(removeBtn, rmLp);
        return chip;
    }

    static String attachmentStatusLabel(PendingAttachmentTrayState.PendingAttachment att) {
        return switch (att.status()) {
            case UPLOADING -> (att.verifying()
                            || att.progressPct() >= PendingAttachmentTrayState.VERIFYING_PROGRESS_PCT)
                    ? "Verifying\u2026 99%"
                    : "\u2191 " + att.progressPct() + "%";
            case READY -> att.stageOnly() ? "\u2713 Staged" : "\u2713 Ready";
            case FAILED -> "\u2715 Failed";
        };
    }

    private void showAttachmentPreviewDialog(PendingAttachmentTrayState.PendingAttachment att) {
        if (att == null || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        ThemePalette pal = host.currentPalette();
        int dialogTheme =
                pal.isLight
                        ? android.R.style.Theme_Material_Light_Dialog_Alert
                        : android.R.style.Theme_Material_Dialog_Alert;
        ScrollView sv = new ScrollView(activity);
        LinearLayout body = new LinearLayout(activity);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        body.setPadding(dp(16), dp(12), dp(16), dp(12));
        sv.addView(body);

        LinearLayout previewBox = new LinearLayout(activity);
        previewBox.setOrientation(LinearLayout.VERTICAL);
        previewBox.setGravity(Gravity.CENTER_HORIZONTAL);
        body.addView(
                previewBox,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        final ImageView[] boundPreviewIv = new ImageView[1];
        boolean isImg =
                PendingAttachmentTrayState.isImageAttachment(att.mimeType(), att.displayName());
        boolean isText =
                PendingAttachmentTrayState.isTextPreviewable(att.mimeType(), att.displayName());
        TextView loadingView = new TextView(activity);
        loadingView.setTextColor(pal.textMuted);
        loadingView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        loadingView.setGravity(Gravity.CENTER);
        loadingView.setPadding(dp(8), dp(12), dp(8), dp(12));
        if (isImg) {
            Bitmap cached = host.cachedAttachmentThumbnail(att.id());
            if (cached != null) {
                ImageView iv = createPreviewImageView(cached);
                boundPreviewIv[0] = iv;
                previewBox.addView(iv);
            }
            loadingView.setText("Loading full preview…");
            previewBox.addView(loadingView);
        } else if (isText) {
            loadingView.setText("Loading text snippet…");
            previewBox.addView(loadingView);
        } else {
            loadingView.setText(
                    PendingAttachmentTrayState.badgeLabelFor(att.mimeType(), att.displayName())
                            + " · No inline preview for "
                            + att.mimeType());
            previewBox.addView(loadingView);
        }

        StringBuilder meta = new StringBuilder();
        meta.append("File: ").append(att.displayName());
        meta.append("\nType: ").append(att.mimeType());
        meta.append("\nSize: ").append(PendingAttachmentTrayState.formatBytes(att.sizeBytes()));
        meta.append("\nStatus: ").append(attachmentStatusLabel(att));
        if (!att.errorCode().isEmpty()) {
            meta.append(" (").append(att.errorCode()).append(')');
        }
        if (att.fellBackFromCwd()) {
            meta.append("\nNote: Saved in staging cache (CWD unavailable)");
        }
        if (!att.remotePath().isEmpty()) {
            meta.append("\nRemote: ").append(att.remotePath());
        }
        TextView metaView = new TextView(activity);
        metaView.setText(meta.toString());
        metaView.setTextColor(pal.textPrimary);
        metaView.setTypeface(Typeface.MONOSPACE);
        metaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        metaView.setTextIsSelectable(true);
        LinearLayout.LayoutParams metaLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        metaLp.topMargin = dp(12);
        body.addView(metaView, metaLp);

        final AlertDialog[] dialogRef = new AlertDialog[1];
        LinearLayout header =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        att.displayName(),
                        pal.textPrimary,
                        pal.textMuted,
                        TextUtils.TruncateAt.MIDDLE,
                        "Close attachment preview",
                        v -> {
                            if (dialogRef[0] != null) {
                                dialogRef[0].dismiss();
                            }
                        });
        header.setBackgroundColor(pal.bgElevated);
        header.setPadding(dp(20), dp(10), dp(8), dp(4));
        AlertDialog.Builder builder =
                new AlertDialog.Builder(activity, dialogTheme)
                        .setCustomTitle(header)
                        .setView(sv)
                        .setNeutralButton("Remove", (d, w) -> host.removeAttachment(att.id()))
                        .setNegativeButton("Close", null);
        if (att.isSendable()) {
            builder.setPositiveButton(
                    "Send Now", (d, w) -> host.sendSingleAttachmentNow(att.id()));
        } else if (att.status() == PendingAttachmentTrayState.Status.FAILED
                && !att.localUriString().isEmpty()) {
            builder.setPositiveButton(
                    "Retry Upload", (d, w) -> host.retryAttachmentUpload(att.id()));
        }
        AlertDialog dialog = builder.create();
        dialogRef[0] = dialog;
        final boolean[] dismissed = new boolean[] {false};
        host.showTrackedModalDialog(
                dialog,
                () -> {
                    dismissed[0] = true;
                    if (boundPreviewIv[0] != null) {
                        boundPreviewIv[0].setImageDrawable(null);
                        boundPreviewIv[0] = null;
                    }
                });

        if (isImg || isText) {
            host.loadAttachmentPreview(
                    att,
                    res -> {
                        if (dismissed[0]
                                || activity.isFinishing()
                                || activity.isDestroyed()
                                || res == null) {
                            return;
                        }
                        previewBox.removeAllViews();
                        if (res.bitmap() != null) {
                            ImageView iv = createPreviewImageView(res.bitmap());
                            boundPreviewIv[0] = iv;
                            previewBox.addView(iv);
                        }
                        if (res.textSnippet() != null) {
                            TextView tv = new TextView(activity);
                            tv.setText(res.textSnippet());
                            tv.setTextColor(pal.textPrimary);
                            tv.setTypeface(Typeface.MONOSPACE);
                            tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
                            tv.setBackground(
                                    TerminalUiKit.roundedSurface(
                                            pal.bgElevated, dp(8), dp(1), pal.border));
                            tv.setPadding(dp(10), dp(10), dp(10), dp(10));
                            tv.setTextIsSelectable(true);
                            previewBox.addView(
                                    tv,
                                    new LinearLayout.LayoutParams(
                                            ViewGroup.LayoutParams.MATCH_PARENT,
                                            ViewGroup.LayoutParams.WRAP_CONTENT));
                        }
                        if (res.note() != null && !res.note().isEmpty()) {
                            TextView noteView = new TextView(activity);
                            noteView.setText(res.note());
                            noteView.setTextColor(pal.textMuted);
                            noteView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
                            noteView.setPadding(0, dp(6), 0, 0);
                            previewBox.addView(noteView);
                        }
                    });
        }
    }

    private ImageView createPreviewImageView(Bitmap bitmap) {
        ImageView iv = new ImageView(activity);
        iv.setImageBitmap(bitmap);
        iv.setAdjustViewBounds(true);
        iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
        iv.setMaxHeight(dp(320));
        iv.setLayoutParams(
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return iv;
    }

    void dispatchRawWireToPty(final String wireSeq) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        if (wireSeq == null || wireSeq.isEmpty()) {
            return;
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            return;
        }
        final String sid = activeSessionId;
        boolean isInterrupt = isInterruptWireSequence(wireSeq);
        boolean sentResize = host.recalculateViewportOnUserInput();
        if (!isInterrupt
                && !isActiveSessionInAltScreen()
                && ("\r".equals(wireSeq) || "\n".equals(wireSeq) || "\u001B[13u".equals(wireSeq))) {
            host.onUserPromptSubmitted();
        }
        long minDelayMs = (!isInterrupt && sentResize) ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wireSeq, minDelayMs, isInterrupt);
    }

    private TextView createHistoryStackArrowButton(
            ThemePalette pal, String symbol, String contentDesc, final int delta) {
        TextView btn = new TextView(activity);
        btn.setText(symbol);
        btn.setTextColor(pal.textMuted);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setIncludeFontPadding(false);
        btn.setPadding(0, 0, 0, 0);
        btn.setMinWidth(dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP));
        btn.setMinimumWidth(dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_WIDTH_DP));
        btn.setMinHeight(dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP));
        btn.setMinimumHeight(dp(TerminalUiKit.COMPOSER_HISTORY_BUTTON_HEIGHT_DP));
        TerminalUiKit.applyPressedRipple(btn, pal, dp(12), 0, dp(6));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setContentDescription(contentDesc);

        final float[] downXY = new float[2];
        final boolean[] repeatFired = new boolean[] {false};
        final boolean[] gestureCancelled = new boolean[] {false};
        final boolean[] handledByTouch = new boolean[] {false};

        btn.setOnTouchListener(
                (v, event) -> {
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        cancelActiveKeyRepeat();
                        handledByTouch[0] = true;
                        downXY[0] = event.getX();
                        downXY[1] = event.getY();
                        repeatFired[0] = false;
                        gestureCancelled[0] = false;
                        v.setPressed(true);
                        v.drawableHotspotChanged(event.getX(), event.getY());
                        activeRepeatView = v;
                        activeRepeatRunnable =
                                new Runnable() {
                                    @Override
                                    public void run() {
                                        if (activeRepeatView != v || gestureCancelled[0]) {
                                            return;
                                        }
                                        if (!repeatFired[0]) {
                                            repeatFired[0] = true;
                                            if (v.getParent() != null) {
                                                v.getParent()
                                                        .requestDisallowInterceptTouchEvent(true);
                                            }
                                        }
                                        v.performHapticFeedback(
                                                HapticFeedbackConstants.CLOCK_TICK);
                                        recallCommandHistory(delta);
                                        v.postDelayed(this, KEY_REPEAT_INTERVAL_MS);
                                    }
                                };
                        v.postDelayed(activeRepeatRunnable, KEY_REPEAT_INITIAL_DELAY_MS);
                        return true;
                    } else if (action == MotionEvent.ACTION_MOVE) {
                        if (!repeatFired[0] && !gestureCancelled[0]) {
                            int touchSlop =
                                    ViewConfiguration.get(activity).getScaledTouchSlop();
                            if (Math.abs(event.getX() - downXY[0]) > touchSlop
                                    || Math.abs(event.getY() - downXY[1]) > touchSlop) {
                                gestureCancelled[0] = true;
                                v.setPressed(false);
                                cancelActiveKeyRepeat();
                            }
                        }
                        if (!gestureCancelled[0]) {
                            v.drawableHotspotChanged(event.getX(), event.getY());
                        }
                        return true;
                    } else if (action == MotionEvent.ACTION_CANCEL) {
                        v.setPressed(false);
                        cancelActiveKeyRepeat();
                        gestureCancelled[0] = true;
                        return true;
                    } else if (action == MotionEvent.ACTION_UP) {
                        v.setPressed(false);
                        cancelActiveKeyRepeat();
                        if (repeatFired[0]) {
                            v.performClick();
                        } else if (!gestureCancelled[0]) {
                            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                            recallCommandHistory(delta);
                            v.performClick();
                        }
                        return true;
                    }
                    return false;
                });

        btn.setOnClickListener(
                v -> {
                    if (handledByTouch[0]) {
                        handledByTouch[0] = false;
                        return;
                    }
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    recallCommandHistory(delta);
                });
        return btn;
    }

    void syncHistoryButtonsUi() {
        ThemePalette pal = host != null ? host.currentPalette() : null;
        boolean dimUp = historyNavigator.shouldDimUp();
        boolean dimDown = historyNavigator.shouldDimDown();
        if (lineHistoryUpBtn != null) {
            if (pal != null) {
                lineHistoryUpBtn.setTextColor(dimUp ? pal.textMuted : pal.textPrimary);
            }
            lineHistoryUpBtn.setAlpha(dimUp ? HISTORY_ARROW_DIM_ALPHA : 1.0f);
        }
        if (lineHistoryDownBtn != null) {
            if (pal != null) {
                lineHistoryDownBtn.setTextColor(dimDown ? pal.textMuted : pal.textPrimary);
            }
            lineHistoryDownBtn.setAlpha(dimDown ? HISTORY_ARROW_DIM_ALPHA : 1.0f);
        }
    }

    private void recallCommandHistory(int delta) {
        if (rawInputMode) {
            dispatchRawWireToPty(delta < 0 ? "\u001B[A" : "\u001B[B");
            return;
        }
        if (commandEditText == null) {
            return;
        }
        String currentDraft =
                commandEditText.getText() != null ? commandEditText.getText().toString() : "";
        CommandHistoryNavigator.RecallStep step = historyNavigator.recall(delta, currentDraft);
        if (step.changed()) {
            String nextText = step.editorText();
            commandEditText.setText(nextText);
            if (commandEditText.getText() != null) {
                Selection.setSelection(commandEditText.getText(), commandEditText.getText().length());
            }
        }
        syncHistoryButtonsUi();
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null) {
            return;
        }
        if (composerDockLayout != null) {
            composerDockLayout.setBackgroundColor(pal.bgCarbon);
        }
        if (composerDockTopBorder != null) {
            composerDockTopBorder.setBackgroundColor(pal.divider);
        }
        if (primaryStripDivider != null) {
            primaryStripDivider.setBackgroundColor(pal.divider);
        }
        float density = activity.getResources().getDisplayMetrics().density;
        if (imeToggleBtn != null) {
            imeToggleBtn.setImageDrawable(
                    TerminalVectorIcons.createKeyboardDrawable(
                            density, pal.textPrimary, imeVisible));
            Drawable imeBg = imeToggleBtn.getBackground();
            if (imeBg instanceof GradientDrawable gd) {
                gd.setColor(pal.bgElevated);
                gd.setStroke(dp(1), pal.border);
            }
            TerminalUiKit.applyPressedRipple(imeToggleBtn, pal, dp(12));
        }
        restyleKeyStripContainer(primaryKeyStripRow, pal);
        if (specialKeysTrayScroll != null && specialKeysTrayScroll.getChildCount() > 0) {
            restyleKeyStripContainer(specialKeysTrayScroll.getChildAt(0), pal);
        }
        for (View div : trayVerticalDividers) {
            div.setBackgroundColor(pal.border);
        }
        if (backspaceIconKeyBtn != null) {
            backspaceIconKeyBtn.setImageDrawable(
                    TerminalVectorIcons.createBackspaceDrawable(
                            activity.getResources().getDisplayMetrics().density,
                            pal.textPrimary));
            Drawable bg = backspaceIconKeyBtn.getBackground();
            if (bg instanceof GradientDrawable gd) {
                gd.setColor(pal.bgElevated);
                gd.setStroke(dp(1), pal.border);
            }
            TerminalUiKit.applyPressedRipple(backspaceIconKeyBtn, pal, dp(12));
        }
        if (fnTrayToggleBtn != null && fnTrayToggleBg != null) {
            fnTrayToggleBtn.setTextColor(fnTrayExpanded ? pal.accentCyan : pal.textPrimary);
            fnTrayToggleBg.setColor(fnTrayExpanded ? activeControlFill(pal) : pal.bgElevated);
            fnTrayToggleBg.setStroke(
                    fnTrayExpanded ? Math.max(2, dp(2)) : dp(1),
                    pal.modOffBorder);
            TerminalUiKit.applyPressedRipple(fnTrayToggleBtn, pal, dp(12));
        }
        TerminalUiKit.applyPressedRipple(ctrlModBtn, pal, dp(12));
        TerminalUiKit.applyPressedRipple(altModBtn, pal, dp(12));
        TerminalUiKit.applyPressedRipple(shiftModBtn, pal, dp(12));
        TerminalUiKit.applyPressedRipple(selectTextChipBtn, pal, dp(12));
        if (chatBubbleBg != null) {
            chatBubbleBg.setColor(pal.bgElevated);
            syncComposerBubbleStroke();
        }
        if (inputModeToggleChip != null && inputModeToggleBg != null) {
            inputModeToggleChip.setImageDrawable(
                    TerminalVectorIcons.createComposerModeDrawable(
                            density,
                            rawInputMode ? pal.accentCyan : pal.textPrimary,
                            rawInputMode));
            inputModeToggleBg.setColor(rawInputMode ? activeControlFill(pal) : pal.bgCarbon);
            inputModeToggleBg.setStroke(
                    rawInputMode ? Math.max(2, dp(2)) : dp(1),
                    pal.modOffBorder);
            TerminalUiKit.applyPressedRipple(inputModeToggleChip, pal, dp(16), 0, dp(8));
        }
        if (commandEditText != null) {
            commandEditText.setTextColor(pal.textPrimary);
            commandEditText.setHintTextColor(pal.textMuted);
        }
        if (lineAttachBtn != null) {
            TerminalUiKit.applyPressedRipple(lineAttachBtn, pal, dp(12));
            refreshAttachmentTrayUi();
        }
        if (linePasteBtn != null) {
            linePasteBtn.setImageDrawable(
                    TerminalVectorIcons.createClipboardPasteDrawable(density, pal.textPrimary));
            TerminalUiKit.applyPressedRipple(linePasteBtn, pal, dp(12));
        }
        TerminalUiKit.applyPressedRipple(lineHistoryUpBtn, pal, dp(12), 0, dp(6));
        TerminalUiKit.applyPressedRipple(lineHistoryDownBtn, pal, dp(12), 0, dp(6));
        syncHistoryButtonsUi();
        if (lineHistoryStackLayout != null && pal != null) {
            int histPillInset = dp(6);
            lineHistoryStackLayout.setBackground(
                    new InsetDrawable(
                            TerminalUiKit.roundedSurface(pal.bgCarbon, dp(14), dp(1), pal.border),
                            0,
                            histPillInset,
                            0,
                            histPillInset));
        }
        if (sendButton != null) {
            GradientDrawable sendCircle = new GradientDrawable();
            sendCircle.setShape(GradientDrawable.OVAL);
            sendCircle.setSize(dp(44), dp(44));
            sendCircle.setColor(pal.jumpPillFill);
            sendCircle.setStroke(0, 0);
            sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
            TerminalUiKit.applyPressedRipple(sendButton, pal, -1, dp(2), dp(2));
            sendButton.setImageDrawable(
                    TerminalVectorIcons.createSendArrowDrawable(density, 0xFFFFFFFF));
        }
        if (rawLiveStatusView != null) {
            rawLiveStatusView.setTextColor(pal.accentCyan);
        }
        restyleRawIconChip(
                rawKbChip,
                pal,
                TerminalVectorIcons.createKeyboardDrawable(density, pal.textPrimary, imeVisible));
        restyleRawIconChip(
                rawPasteChip,
                pal,
                TerminalVectorIcons.createClipboardPasteDrawable(density, pal.textPrimary));
        restyleRawChip(rawAttachChip, pal, pal.textPrimary);
        restyleRawChip(rawEnterChip, pal, pal.accentCyan);
        if (armedChordHudRow != null) {
            armedChordHudRow.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder));
        }
        if (armedChordHudLabel != null) {
            armedChordHudLabel.setTextColor(pal.accentCyan);
        }
        if (armedChordSummonImeBtn != null) {
            armedChordSummonImeBtn.setTextColor(pal.accentCyan);
            armedChordSummonImeBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(10), dp(1), pal.modOffBorder));
            TerminalUiKit.applyPressedRipple(armedChordSummonImeBtn, pal, dp(10));
        }
        if (armedChordClearBtn != null) {
            armedChordClearBtn.setTextColor(pal.textPrimary);
            TerminalUiKit.applyPressedRipple(armedChordClearBtn, pal, dp(10));
        }
        refreshSelectTextChip();
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.setTextColor(pal.textPrimary);
            lastCommandEchoChip.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder));
            TerminalUiKit.applyPressedRipple(lastCommandEchoChip, pal, dp(12));
        }
        onModifiersStateChanged(
                modMachine.stateOf(ModifierStateMachine.Modifier.CTRL),
                modMachine.stateOf(ModifierStateMachine.Modifier.ALT),
                modMachine.stateOf(ModifierStateMachine.Modifier.SHIFT));
    }

    private void restyleRawIconChip(ImageView chip, ThemePalette pal, Drawable icon) {
        if (chip == null) {
            return;
        }
        chip.setImageDrawable(icon);
        chip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
        TerminalUiKit.applyPressedRipple(chip, pal, dp(16));
    }

    private void restyleRawChip(TextView chip, ThemePalette pal, int fg) {
        if (chip == null) {
            return;
        }
        chip.setTextColor(fg);
        chip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
        TerminalUiKit.applyPressedRipple(chip, pal, dp(16));
    }

    private void restyleKeyButton(TextView tv, ThemePalette pal) {
        if (tv == null) {
            return;
        }
        tv.setTextColor(pal.textPrimary);
        Drawable bg = tv.getBackground();
        if (bg instanceof GradientDrawable gd) {
            gd.setColor(pal.bgElevated);
            gd.setStroke(dp(1), pal.border);
        }
        TerminalUiKit.applyPressedRipple(tv, pal, dp(12));
    }

    private void restyleKeyStripContainer(View view, ThemePalette pal) {
        if (!(view instanceof ViewGroup group)) {
            return;
        }
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child == ctrlModBtn
                    || child == altModBtn
                    || child == shiftModBtn
                    || child == fnTrayToggleBtn
                    || child == backspaceIconKeyBtn
                    || child == selectTextChipBtn) {
                continue;
            }
            if (child instanceof TextView tv) {
                restyleKeyButton(tv, pal);
            } else if (child instanceof ViewGroup nested) {
                restyleKeyStripContainer(nested, pal);
            }
        }
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
