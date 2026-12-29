package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.TerminalCopyFormatter;
import io.shafthq.chaosterm.core.PasteSanitizer;
import io.shafthq.chaosterm.core.TerminalKeyEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Smart-token context sheet, unbroken multi-line copy sheet, paste preview sheet, session rename
 * dialog (synced via {@code SESSION_RENAME}), custom spawn/stop dialogs, and inline zero-SIGWINCH
 * {@code Find in Scrollback} HUD controller.
 */
final class TerminalCopySheetController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        String activeSessionId();

        boolean isHeadedSpawnMode();

        void showTrackedDialog(Dialog dialog);

        void closeDrawerIfOverlay();

        void onSessionTitleChanged();

        void persistWorkspaceSnapshotNow();

        default void onTopHudChildVisibilityChanged() {}

        default void onQuestionAnswerDispatched(String sessionId) {}

        default void recordMobileSessionSpawnRequest(String title, boolean headed, int cols, int rows) {}
    }

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final TerminalWatchController watchController;
    private final TerminalSessionAdapter terminalAdapter;
    private final ViewportScrollAndZoomController viewportController;
    private final TerminalKeyDockController keyDockController;
    private final HostCallbacks host;

    private LinearLayout findHudBar;
    private GradientDrawable findHudBg;
    private EditText findInputView;
    private TextView findCountView;
    private TextView findPrevBtn;
    private TextView findNextBtn;
    private TextView findCloseBtn;
    private final List<Integer> findMatchIndices = new ArrayList<>();
    private int activeFindMatchPos = -1;
    private String activeFindQuery = "";

    TerminalCopySheetController(
            Activity activity,
            MtlsWsClient wsClient,
            TerminalWatchController watchController,
            TerminalSessionAdapter terminalAdapter,
            ViewportScrollAndZoomController viewportController,
            TerminalKeyDockController keyDockController,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.watchController = watchController;
        this.terminalAdapter = terminalAdapter;
        this.viewportController = viewportController;
        this.keyDockController = keyDockController;
        this.host = host;
    }

    LinearLayout buildFindInScrollbackHudBar() {
        ThemePalette pal = host.currentPalette();
        findHudBar = new LinearLayout(activity);
        findHudBar.setOrientation(LinearLayout.HORIZONTAL);
        findHudBar.setGravity(Gravity.CENTER_VERTICAL);
        findHudBar.setPadding(dp(10), dp(3), dp(6), dp(3));
        findHudBar.setElevation(dp(8));
        findHudBg = TerminalUiKit.roundedSurface(pal.bgCarbon, dp(12), dp(1), pal.accentCyan);
        findHudBar.setBackground(findHudBg);
        findHudBar.setVisibility(View.GONE);

        findInputView = new EditText(activity);
        findInputView.setHint("Find in scrollback…");
        findInputView.setHintTextColor(pal.textMuted);
        findInputView.setTextColor(pal.textPrimary);
        findInputView.setTypeface(Typeface.MONOSPACE);
        findInputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        findInputView.setSingleLine(true);
        findInputView.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        findInputView.setImeOptions(
                EditorInfo.IME_ACTION_SEARCH | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        findInputView.setBackground(null);
        findInputView.setPadding(dp(4), dp(6), dp(4), dp(6));
        findHudBar.addView(
                findInputView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        findCountView = new TextView(activity);
        findCountView.setText("0/0");
        findCountView.setTextColor(pal.accentCyan);
        findCountView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        findCountView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        findCountView.setPadding(dp(6), 0, dp(6), 0);
        findHudBar.addView(findCountView);

        findPrevBtn = createCompactFindHudBtn("▲", "Previous search match");
        findPrevBtn.setOnClickListener(v -> stepFindMatch(-1));
        findHudBar.addView(findPrevBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        findNextBtn = createCompactFindHudBtn("▼", "Next search match");
        findNextBtn.setOnClickListener(v -> stepFindMatch(+1));
        findHudBar.addView(findNextBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        findCloseBtn = createCompactFindHudBtn("✕", "Close scrollback search");
        findCloseBtn.setOnClickListener(v -> closeFindInScrollback());
        findHudBar.addView(findCloseBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        findInputView.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(
                            CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        activeFindQuery =
                                (s == null) ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                        recomputeFindMatches(true);
                    }
                });
        findInputView.setOnEditorActionListener(
                (v, actionId, event) -> {
                    stepFindMatch(+1);
                    return true;
                });

        return findHudBar;
    }

    private TextView createCompactFindHudBtn(String symbol, String desc) {
        TextView btn = new TextView(activity);
        btn.setText(symbol);
        btn.setTextColor(host.currentPalette().textPrimary);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        btn.setGravity(Gravity.CENTER);
        btn.setContentDescription(desc);
        return btn;
    }

    void openFindInScrollback() {
        if (findHudBar == null || findInputView == null) {
            return;
        }
        findHudBar.setVisibility(View.VISIBLE);
        host.onTopHudChildVisibilityChanged();
        recomputeFindMatches(!activeFindQuery.isEmpty());
        findInputView.requestFocus();
        findInputView.selectAll();
        InputMethodManager imm =
                (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.showSoftInput(findInputView, 0);
        }
    }

    void closeFindInScrollback() {
        if (findHudBar == null) {
            return;
        }
        findHudBar.setVisibility(View.GONE);
        host.onTopHudChildVisibilityChanged();
        findMatchIndices.clear();
        activeFindMatchPos = -1;
        keyDockController.ensureEditorFocusedForModifierChord();
    }

    boolean isFindInScrollbackOpen() {
        return findHudBar != null && findHudBar.getVisibility() == View.VISIBLE;
    }

    void refreshFindMatchesOnOutputIfOpen() {
        if (isFindInScrollbackOpen() && !activeFindQuery.isEmpty()) {
            recomputeFindMatches(false);
        }
    }

    private void recomputeFindMatches(boolean scrollToLatestMatch) {
        findMatchIndices.clear();
        if (activeFindQuery.isEmpty()) {
            activeFindMatchPos = -1;
            if (findCountView != null) {
                findCountView.setText("0/0");
            }
            return;
        }
        int total = terminalAdapter.getCount();
        for (int i = 0; i < total; i++) {
            StyledLine sl = terminalAdapter.getItem(i);
            String plain = (sl != null && sl.plainText() != null) ? sl.plainText() : "";
            if (!plain.isEmpty() && plain.toLowerCase(Locale.ROOT).contains(activeFindQuery)) {
                findMatchIndices.add(i);
            }
        }
        if (findMatchIndices.isEmpty()) {
            activeFindMatchPos = -1;
            if (findCountView != null) {
                findCountView.setText("0/0");
            }
            return;
        }
        if (scrollToLatestMatch
                || activeFindMatchPos < 0
                || activeFindMatchPos >= findMatchIndices.size()) {
            activeFindMatchPos = findMatchIndices.size() - 1;
        }
        if (findCountView != null) {
            findCountView.setText((activeFindMatchPos + 1) + "/" + findMatchIndices.size());
        }
        if (scrollToLatestMatch) {
            viewportController.scrollToSearchMatchLine(findMatchIndices.get(activeFindMatchPos));
        }
    }

    private void stepFindMatch(int delta) {
        if (findMatchIndices.isEmpty()) {
            recomputeFindMatches(true);
            return;
        }
        int n = findMatchIndices.size();
        activeFindMatchPos = ((activeFindMatchPos + delta) % n + n) % n;
        if (findCountView != null) {
            findCountView.setText((activeFindMatchPos + 1) + "/" + n);
        }
        viewportController.scrollToSearchMatchLine(findMatchIndices.get(activeFindMatchPos));
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null || findHudBar == null) {
            return;
        }
        findHudBg.setColor(pal.bgCarbon);
        findHudBg.setStroke(dp(1), pal.accentCyan);
        findInputView.setTextColor(pal.textPrimary);
        findInputView.setHintTextColor(pal.textMuted);
        findCountView.setTextColor(pal.accentCyan);
        findPrevBtn.setTextColor(pal.textPrimary);
        findNextBtn.setTextColor(pal.textPrimary);
        findCloseBtn.setTextColor(pal.textMuted);
    }

    static final class ViewportAlignedSnapshot {
        final String sessionId;
        final List<StyledLine> lines;
        final int resolvedAnchor;

        ViewportAlignedSnapshot(String sessionId, List<StyledLine> lines, int resolvedAnchor) {
            this.sessionId = sessionId;
            this.lines = (lines != null) ? lines : Collections.emptyList();
            this.resolvedAnchor = resolvedAnchor;
        }

        int totalCount() {
            return lines.size();
        }

        String plainText() {
            StringBuilder sb = new StringBuilder(lines.size() * 48);
            for (int i = 0; i < lines.size(); i++) {
                if (i > 0) {
                    sb.append('\n');
                }
                StyledLine sl = lines.get(i);
                sb.append(sl != null && sl.plainText() != null ? sl.plainText() : "");
            }
            return sb.toString();
        }
    }

    private static final Pattern ANSI_CSI_RE =
            Pattern.compile("(?:\u001B\\[|\u009B)[0-?]*[ -/]*[@-~]");
    private static final Pattern ANSI_OSC_RE =
            Pattern.compile("\u001B\\][^\u0007\u001B]*(?:\u0007|\u001B\\\\)");

    static String normalizeAnchorMatchText(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String noAnsi = ANSI_OSC_RE.matcher(ANSI_CSI_RE.matcher(raw).replaceAll("")).replaceAll("");
        StringBuilder sb = new StringBuilder(noAnsi.length());
        for (int i = 0, n = noAnsi.length(); i < n; i++) {
            char ch = noAnsi.charAt(i);
            if ((ch >= 0x20 && ch != 0x7F && !(ch >= 0x80 && ch <= 0x9F)) || ch == '\t') {
                sb.append(ch);
            }
        }
        return sb.toString().trim();
    }

    static int reanchorByExpectedText(
            List<StyledLine> lines, int candidateIndex, String expectedAnchorText) {
        if (lines == null || lines.isEmpty()) {
            return -1;
        }
        int clamped = Math.max(0, Math.min(candidateIndex, lines.size() - 1));
        String target = normalizeAnchorMatchText(expectedAnchorText);
        if (target.isEmpty()) {
            return clamped;
        }
        StyledLine atLine = lines.get(clamped);
        String atClamped =
                normalizeAnchorMatchText(atLine != null ? atLine.plainText() : null);
        if (target.equals(atClamped)) {
            return clamped;
        }
        int maxRadius = Math.min(128, lines.size());
        for (int delta = 1; delta <= maxRadius; delta++) {
            int up = clamped - delta;
            if (up >= 0) {
                StyledLine upLine = lines.get(up);
                if (target.equals(
                        normalizeAnchorMatchText(upLine != null ? upLine.plainText() : null))) {
                    return up;
                }
            }
            int down = clamped + delta;
            if (down < lines.size()) {
                StyledLine downLine = lines.get(down);
                if (target.equals(
                        normalizeAnchorMatchText(downLine != null ? downLine.plainText() : null))) {
                    return down;
                }
            }
        }
        return clamped;
    }

    static ViewportAlignedSnapshot resolveAlignedSnapshot(
            String activeSessionId,
            String committedSessionId,
            List<StyledLine> committedLines,
            List<StyledLine> liveFallbackLines,
            String expectedAnchorText,
            int anchorPosition) {
        List<StyledLine> sourceLines = null;
        if (activeSessionId != null
                && activeSessionId.equals(committedSessionId)
                && committedLines != null
                && !committedLines.isEmpty()) {
            sourceLines = committedLines;
        }
        if (sourceLines == null) {
            sourceLines = (liveFallbackLines != null) ? liveFallbackLines : Collections.emptyList();
        }
        int resolved =
                (anchorPosition >= 0 && !sourceLines.isEmpty())
                        ? reanchorByExpectedText(sourceLines, anchorPosition, expectedAnchorText)
                        : -1;
        return new ViewportAlignedSnapshot(activeSessionId, sourceLines, resolved);
    }

    static int[] resolveInitialMultiLineRange(
            List<StyledLine> lines,
            int resolvedAnchor,
            int termCols,
            boolean scrolledUpWithVisibleChildren,
            int firstVisiblePos,
            int lastVisiblePos) {
        if (lines == null || lines.isEmpty()) {
            return new int[] {0, 0};
        }
        int totalCount = lines.size();
        if (resolvedAnchor < 0 && scrolledUpWithVisibleChildren) {
            int first = Math.max(0, Math.min(totalCount - 1, firstVisiblePos));
            int last = Math.max(first, Math.min(totalCount - 1, lastVisiblePos));
            return new int[] {first, last};
        }
        int initialAnchor = resolvedAnchor;
        if (initialAnchor < 0 || initialAnchor >= totalCount) {
            initialAnchor = totalCount - 1;
            for (int i = totalCount - 1; i >= 0; i--) {
                StyledLine sl = lines.get(i);
                if (sl != null && sl.plainText() != null && !sl.plainText().trim().isEmpty()) {
                    initialAnchor = i;
                    break;
                }
            }
        }
        return TerminalLineCopyHelper.findWrappedBlockRange(lines, initialAnchor, termCols);
    }

    static String primaryCtaLabelForMode(TerminalCopyFormatter.Mode mode) {
        if (mode == TerminalCopyFormatter.Mode.SMART_MULTILINE) {
            return "📋 Copy smart multiline";
        }
        if (mode == TerminalCopyFormatter.Mode.PRESERVE_LINE_BREAKS) {
            return "📋 Copy preserving line breaks";
        }
        return "📋 Copy without line breaks";
    }

    private ViewportAlignedSnapshot captureViewportAlignedSnapshot(
            TerminalSessionModel active, String expectedAnchorText, int anchorPosition) {
        if (active == null) {
            return new ViewportAlignedSnapshot(null, Collections.emptyList(), -1);
        }
        String committedSid = terminalAdapter != null ? terminalAdapter.committedSessionId() : null;
        List<StyledLine> committed =
                (terminalAdapter != null)
                        ? terminalAdapter.snapshotCommittedLines()
                        : Collections.emptyList();
        return resolveAlignedSnapshot(
                active.sessionId(),
                committedSid,
                committed,
                active.snapshotDisplayLines(),
                expectedAnchorText,
                anchorPosition);
    }

    @android.annotation.SuppressLint("ClickableViewAccessibility")
    private static void installNestedScrollTouchGuard(View scrollableView) {
        scrollableView.setOnTouchListener(
                (v, event) -> {
                    android.view.ViewParent parent = v.getParent();
                    if (parent != null) {
                        int action = event.getActionMasked();
                        if (action == android.view.MotionEvent.ACTION_DOWN
                                || action == android.view.MotionEvent.ACTION_MOVE) {
                            boolean canScroll =
                                    v.canScrollVertically(-1) || v.canScrollVertically(1);
                            parent.requestDisallowInterceptTouchEvent(canScroll);
                        } else if (action == android.view.MotionEvent.ACTION_UP
                                || action == android.view.MotionEvent.ACTION_CANCEL) {
                            parent.requestDisallowInterceptTouchEvent(false);
                        }
                    }
                    return false;
                });
    }

    void showQuantumContextSheet(final StyledLine line, final int anchorPosition) {
        final String rawLineText = (line != null && line.plainText() != null) ? line.plainText() : "";
        final String trimmedLine = TerminalLineCopyHelper.stripTrailingWhitespace(rawLineText);
        final ThemePalette pal = host.currentPalette();
        final TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        final ViewportAlignedSnapshot preCaptured =
                active != null
                        ? captureViewportAlignedSnapshot(active, rawLineText, anchorPosition)
                        : null;

        final Dialog sheet = new Dialog(activity);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(20));
        card.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        LinearLayout header = new LinearLayout(activity);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(activity);
        title.setText("TERMINAL CONTEXT & TOKENS");
        title.setTextColor(pal.textMuted);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLetterSpacing(0.06f);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        header.addView(
                title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close context menu");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        TerminalUiKit.applyPressedRipple(closeBtn, pal, dp(12));
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(header);

        List<String> extractedTokens = TerminalKeyEncoder.extractActionableTokens(rawLineText);
        if (extractedTokens != null && !extractedTokens.isEmpty()) {
            TextView tokenSectionLabel = new TextView(activity);
            tokenSectionLabel.setText("Detected Tokens");
            tokenSectionLabel.setTextColor(pal.accentCyan);
            tokenSectionLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tokenSectionLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            TerminalUiKit.addTopMarginView(card, tokenSectionLabel, dp(4));

            HorizontalScrollView tokenScroll = new HorizontalScrollView(activity);
            tokenScroll.setHorizontalScrollBarEnabled(false);
            LinearLayout tokenRow = new LinearLayout(activity);
            tokenRow.setOrientation(LinearLayout.HORIZONTAL);
            tokenRow.setGravity(Gravity.CENTER_VERTICAL);
            tokenRow.setPadding(0, dp(6), 0, dp(6));

            boolean rawMode = keyDockController.isRawInputMode();
            int limit = Math.min(extractedTokens.size(), 6);
            for (int i = 0; i < limit; i++) {
                final String tok = extractedTokens.get(i);
                String displayTok = tok.length() > 22 ? (tok.substring(0, 19) + "…") : tok;

                TextView copyTokChip =
                        TerminalUiKit.createToolbarKeyButton(
                                activity, pal, "📋 " + displayTok, dp(64), "Copy token " + tok);
                copyTokChip.setTextColor(pal.accentCyan);
                copyTokChip.setBackground(
                        TerminalUiKit.roundedSurface(
                                pal.bgElevated, dp(14), dp(1), pal.accentCyan));
                copyTokChip.setOnClickListener(
                        v -> {
                            TerminalUiKit.copySensitiveToClipboard(
                                    activity, "ChaosTerminal Token", tok);
                            sheet.dismiss();
                        });
                TerminalUiKit.addSpacedBarButton(tokenRow, copyTokChip);

                String actionVerb = rawMode ? "⏎ Send " : "⏎ Insert ";
                TextView sendTokChip =
                        TerminalUiKit.createToolbarKeyButton(
                                activity,
                                pal,
                                actionVerb + displayTok,
                                dp(68),
                                (rawMode ? "Send token " : "Insert token ") + tok);
                sendTokChip.setTextColor(pal.textPrimary);
                sendTokChip.setBackground(
                        TerminalUiKit.roundedSurface(
                                pal.deepIonTint, dp(14), dp(1), pal.accentBlue));
                sendTokChip.setOnClickListener(
                        v -> {
                            sheet.dismiss();
                            insertOrSendToken(tok);
                        });
                TerminalUiKit.addSpacedBarButton(tokenRow, sendTokChip);
            }
            tokenScroll.addView(tokenRow);
            card.addView(tokenScroll);
        }

        addContextSheetActionRow(
                card,
                pal,
                "🔍  Find in Scrollback",
                "Search & jump across local terminal buffer rows",
                () -> {
                    sheet.dismiss();
                    openFindInScrollback();
                });

        addContextSheetActionRow(
                card,
                pal,
                "📋  Copy without line breaks",
                "Auto-unwrap command block, strip TUI gutters & trailing \\",
                () -> {
                    TerminalSessionModel cur =
                            wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                    ViewportAlignedSnapshot snap =
                            (preCaptured != null
                                            && cur != null
                                            && Objects.equals(cur.sessionId(), preCaptured.sessionId))
                                    ? preCaptured
                                    : captureViewportAlignedSnapshot(cur, rawLineText, anchorPosition);
                    int cols = (cur != null && cur.buffer().cols() > 0) ? cur.buffer().cols() : 80;
                    String formatted;
                    if (snap.totalCount() > 0) {
                        int safeAnchor =
                                (snap.resolvedAnchor >= 0 && snap.resolvedAnchor < snap.totalCount())
                                        ? snap.resolvedAnchor
                                        : (snap.totalCount() - 1);
                        int[] blk =
                                TerminalCopyFormatter.findCommandBlockRange(snap.lines, safeAnchor, cols);
                        formatted =
                                TerminalCopyFormatter.formatLines(
                                        snap.lines,
                                        blk[0],
                                        blk[1],
                                        cols,
                                        TerminalCopyFormatter.Mode.SINGLE_LINE);
                    } else {
                        formatted =
                                TerminalCopyFormatter.format(
                                        rawLineText, TerminalCopyFormatter.Mode.SINGLE_LINE);
                    }
                    TerminalUiKit.copyToClipboard(
                            activity, "ChaosTerminal Unbroken Copy", formatted);
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "✂️  Copy Multiple Lines (Shell-Aware)",
                "Select range · Copy without line breaks / Smart multiline / Preserve",
                () -> {
                    sheet.dismiss();
                    showMultiLineCopySheet(anchorPosition, rawLineText, preCaptured);
                });

        addContextSheetActionRow(
                card,
                pal,
                "📋  Copy Selected Line",
                trimmedLine.isEmpty() ? "(empty line)" : trimmedLine,
                () -> {
                    TerminalUiKit.copyToClipboard(activity, "ChaosTerminal Line", trimmedLine);
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "🔒  Copy Line as Sensitive (Secret/OTP)",
                "Marks clip sensitive (API 33+) & honors auto-clear",
                () -> {
                    TerminalUiKit.copySensitiveToClipboard(
                            activity, "ChaosTerminal Sensitive Line", trimmedLine);
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "🖥  Copy Visible Screen",
                "Current visible terminal viewport rows",
                () -> {
                    TerminalUiKit.copyToClipboard(
                            activity, "ChaosTerminal Screen", snapshotVisibleScreenText());
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "Copy Last Command Output",
                "OSC 133 C to D slice of the last finished command",
                () -> {
                    TerminalSessionModel cur =
                            wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                    String output =
                            cur != null
                                    ? TerminalCopyFormatter.copyLastCommandOutput(cur.buffer())
                                    : "";
                    if (output == null || output.trim().isEmpty()) {
                        Toast.makeText(
                                        activity,
                                        "No finished command output yet",
                                        Toast.LENGTH_SHORT)
                                .show();
                    } else {
                        TerminalUiKit.copyToClipboard(
                                activity, "ChaosTerminal Last Command", output);
                    }
                    sheet.dismiss();
                });

        int totalLines =
                preCaptured != null
                        ? preCaptured.totalCount()
                        : (terminalAdapter != null ? terminalAdapter.getCount() : 0);
        addContextSheetActionRow(
                card,
                pal,
                "📜  Copy Full Scrollback (" + totalLines + " lines)",
                "Entire local ANSI ring buffer plain text",
                () -> {
                    TerminalSessionModel cur =
                            wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                    if (cur != null) {
                        String transcript =
                                (preCaptured != null
                                                && Objects.equals(cur.sessionId(), preCaptured.sessionId))
                                        ? preCaptured.plainText()
                                        : cur.buffer().snapshotPlainText();
                        TerminalUiKit.copyToClipboard(
                                activity, "ChaosTerminal Transcript", transcript);
                    }
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "📥  Paste to Terminal",
                TerminalKeyDockController.shouldUseBracketedPasteForSession(active, true)
                        ? "Bracketed paste (?2004h) active • preview & submit guard"
                        : "Multi-line & destructive command preview guard",
                () -> {
                    sheet.dismiss();
                    handlePasteToTerminalRequest(TerminalUiKit.readPrimaryClipboardText(activity));
                });

        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        host.showTrackedDialog(sheet);
    }

    private void addContextSheetActionRow(
            LinearLayout parent,
            ThemePalette pal,
            String primaryLabel,
            String subLabel,
            Runnable onClick) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        row.setBackground(TerminalUiKit.roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        row.setContentDescription(primaryLabel);
        row.setOnClickListener(v -> onClick.run());

        TextView mainTv = new TextView(activity);
        mainTv.setText(primaryLabel);
        mainTv.setTextColor(pal.textPrimary);
        mainTv.setTypeface(Typeface.DEFAULT_BOLD);
        mainTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        mainTv.setSingleLine(true);
        mainTv.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(mainTv);

        if (subLabel != null && !subLabel.isEmpty()) {
            TextView subTv = new TextView(activity);
            subTv.setText(subLabel);
            subTv.setTextColor(pal.textMuted);
            subTv.setTypeface(Typeface.MONOSPACE);
            subTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            subTv.setSingleLine(true);
            subTv.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(subTv);
        }

        TerminalUiKit.addTopMarginView(parent, row, dp(8));
    }

    private String snapshotVisibleScreenText() {
        ListView lv = viewportController.terminalListView();
        if (lv == null || terminalAdapter == null || terminalAdapter.getCount() == 0) {
            return "";
        }
        int first = Math.max(0, lv.getFirstVisiblePosition());
        int last = Math.min(terminalAdapter.getCount() - 1, lv.getLastVisiblePosition());
        if (last < first) {
            last = terminalAdapter.getCount() - 1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = first; i <= last; i++) {
            StyledLine item = terminalAdapter.getItem(i);
            if (item != null && item.plainText() != null) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(TerminalLineCopyHelper.stripTrailingWhitespace(item.plainText()));
            }
        }
        return sb.toString();
    }

    private void insertOrSendToken(String token) {
        if (token == null || token.isEmpty()) {
            return;
        }
        if (keyDockController.isRawInputMode()) {
            keyDockController.dispatchRawWireToPty(
                    PasteSanitizer.encodePasteForAgent(
                            token,
                            keyDockController.activeBracketedPaste(),
                            TerminalAgentStateDetector.AgentKind.NONE));
        } else {
            keyDockController.insertTextIntoLineComposer(token);
            keyDockController.focusAndShowSoftKeyboard();
        }
    }

    private static boolean containsRiskyPastePattern(String text) {
        for (int i = 0, n = text.length(); i < n; i++) {
            char ch = text.charAt(i);
            if ((ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')
                    || ch == 0x7F
                    || (ch >= 0x80 && ch <= 0x9F)) {
                return true;
            }
        }
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("rm -rf")
                || lower.contains("sudo ")
                || lower.contains("sudo\t")
                || lower.contains("sudo\n")
                || lower.contains("mkfs")
                || lower.contains("dd if=");
    }

    void handlePasteToTerminalRequest(final String clipText) {
        if (clipText == null || clipText.isEmpty()) {
            Toast.makeText(activity, "Clipboard is empty", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!keyDockController.isRawInputMode()) {
            // In ⏎ Line insert mode, always present non-destructive Paste into Text Box vs
            // Append-Aware Paste & Send so existing text-box drafts are never overwritten or lost.
            showPastePreviewSheet(clipText);
            return;
        }
        boolean multiLineOrLargeOrRisky =
                PasteSanitizer.requiresPasteConfirmation(clipText)
                        || clipText.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD
                        || containsRiskyPastePattern(clipText);
        if (!multiLineOrLargeOrRisky) {
            TerminalSessionModel active =
                    wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
            boolean bp =
                    TerminalKeyDockController.shouldUseBracketedPasteForSession(
                            active, clipText.indexOf('\t') >= 0);
            keyDockController.dispatchRawWireToPty(
                    PasteSanitizer.encodePasteForAgent(
                            clipText,
                            bp,
                            active == null
                                    ? TerminalAgentStateDetector.AgentKind.NONE
                                    : active.resolvedAgentKind()));
            return;
        }
        showPastePreviewSheet(clipText);
    }

    void showPastePreviewSheet(final String clipText) {
        ThemePalette pal = host.currentPalette();
        final Dialog previewDialog = new Dialog(activity);
        previewDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(20));
        card.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        final String normalizedClip = clipText.replace("\r\n", "\n").replace('\r', '\n');
        int lineCount = Math.max(1, RawTerminalEditText.countLines(normalizedClip));
        int utf8Bytes = normalizedClip.getBytes(StandardCharsets.UTF_8).length;
        String sizeLabel =
                (utf8Bytes < 1024)
                        ? (utf8Bytes + " B")
                        : String.format(Locale.US, "%.1f KB", utf8Bytes / 1024.0);
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        final boolean bpActive =
                TerminalKeyDockController.shouldUseBracketedPasteForSession(active, true);

        LinearLayout headerRow = new LinearLayout(activity);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView header = new TextView(activity);
        header.setText(
                "PASTE PREVIEW ("
                        + lineCount
                        + (lineCount == 1 ? " line • " : " lines • ")
                        + sizeLabel
                        + " • "
                        + (bpActive ? "Bracketed ?2004h)" : "Raw Stream)"));
        header.setTextColor(pal.accentCyan);
        header.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        header.setMaxLines(2);
        header.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams pasteHeaderLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        pasteHeaderLp.setMarginEnd(dp(8));
        headerRow.addView(header, pasteHeaderLp);

        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close paste preview");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeBtn.setClickable(true);
        closeBtn.setFocusable(true);
        TerminalUiKit.applyPressedRipple(closeBtn, pal, dp(12));
        closeBtn.setOnClickListener(v -> previewDialog.dismiss());
        headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(headerRow);

        TextView snippet = new TextView(activity);
        String previewStr =
                TerminalAgentStateDetector.stripControlsPreservingText(normalizedClip, 600);
        snippet.setText(previewStr);
        snippet.setTextColor(pal.textPrimary);
        snippet.setTypeface(Typeface.MONOSPACE);
        snippet.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        int maxSnippetLines =
                (activity.getResources().getConfiguration().screenHeightDp < 520) ? 5 : 8;
        snippet.setMaxLines(maxSnippetLines);
        snippet.setEllipsize(TextUtils.TruncateAt.END);
        snippet.setPadding(dp(12), dp(10), dp(12), dp(10));
        snippet.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        TerminalUiKit.addTopMarginView(card, snippet, dp(10));

        if (containsRiskyPastePattern(normalizedClip)) {
            TextView riskNotice = new TextView(activity);
            riskNotice.setText(
                    "Warning: clipboard matches a potentially destructive or privileged command pattern. Review carefully before sending.");
            riskNotice.setTextColor(pal.amber);
            riskNotice.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            riskNotice.setPadding(dp(12), dp(8), dp(12), dp(8));
            riskNotice.setBackground(
                    TerminalUiKit.roundedSurface(pal.amberTint, dp(10), dp(1), pal.amber));
            TerminalUiKit.addTopMarginView(card, riskNotice, dp(10));
        }

        final boolean lineMode = !keyDockController.isRawInputMode();
        final boolean hasDraft = keyDockController.hasNonEmptyComposerDraft();
        final int draftChars =
                hasDraft ? keyDockController.currentComposerDraftText().length() : 0;

        if (hasDraft) {
            TextView draftNotice = new TextView(activity);
            draftNotice.setText(
                    "Text box currently holds "
                            + draftChars
                            + (draftChars == 1 ? " char" : " chars")
                            + " — Paste & Send appends your clipboard onto your text box and sends both together.");
            draftNotice.setTextColor(pal.accentCyan);
            draftNotice.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            draftNotice.setPadding(dp(12), dp(8), dp(12), dp(8));
            draftNotice.setBackground(
                    TerminalUiKit.roundedSurface(pal.rawCyanTint, dp(10), dp(1), pal.accentCyan));
            TerminalUiKit.addTopMarginView(card, draftNotice, dp(10));
        }

        if (lineMode) {
            if (normalizedClip.length() <= 65_536) {
                TextView pasteIntoBoxBtn =
                        TerminalUiKit.createActionPillButton(
                                activity,
                                hasDraft
                                        ? "📥 Paste into Text Box (Keep Draft)"
                                        : "📥 Paste into Text Box",
                                pal.jumpPillFill,
                                pal.jumpPillText,
                                0);
                pasteIntoBoxBtn.setOnClickListener(
                        v -> {
                            previewDialog.dismiss();
                            keyDockController.insertOrAppendIntoLineComposer(normalizedClip, true);
                        });
                TerminalUiKit.addTopMarginView(card, pasteIntoBoxBtn, dp(14));
            }

            TextView pasteAndSendBtn =
                    TerminalUiKit.createActionPillButton(
                            activity,
                            hasDraft ? "🚀 Append & Send Together (⏎)" : "🚀 Paste & Send (⏎)",
                            pal.emeraldTint,
                            pal.emerald,
                            pal.emerald);
            pasteAndSendBtn.setOnClickListener(
                    v -> {
                        previewDialog.dismiss();
                        keyDockController.pasteAndSendCombinedWithComposerDraft(normalizedClip);
                    });
            TerminalUiKit.addTopMarginView(card, pasteAndSendBtn, dp(8));

            TextView rawPasteNoEnterBtn =
                    TerminalUiKit.createActionPillButton(
                            activity,
                            "Paste Raw to PTY (No Enter)",
                            pal.bgElevated,
                            pal.textPrimary,
                            pal.border);
            rawPasteNoEnterBtn.setOnClickListener(
                    v -> {
                        previewDialog.dismiss();
                        TerminalSessionModel cur =
                                wsClient != null
                                        ? wsClient.getSession(host.activeSessionId())
                                        : null;
                        boolean useBp =
                                TerminalKeyDockController.shouldUseBracketedPasteForSession(
                                        cur, true);
                        keyDockController.dispatchRawWireToPty(
                                PasteSanitizer.encodePasteForAgent(
                                        normalizedClip,
                                        useBp,
                                        cur == null
                                                ? TerminalAgentStateDetector.AgentKind.NONE
                                                : cur.resolvedAgentKind()));
                    });
            TerminalUiKit.addTopMarginView(card, rawPasteNoEnterBtn, dp(8));
        } else {
            TextView pasteAndSubmitBtn =
                    TerminalUiKit.createActionPillButton(
                            activity,
                            hasDraft
                                    ? "Paste & Send Combined with Text Box (⏎)"
                                    : "Paste & Submit to PTY (⏎)",
                            pal.jumpPillFill,
                            pal.jumpPillText,
                            0);
            pasteAndSubmitBtn.setOnClickListener(
                    v -> {
                        previewDialog.dismiss();
                        if (hasDraft) {
                            keyDockController.pasteAndSendCombinedWithComposerDraft(normalizedClip);
                        } else {
                            keyDockController.submitPasteAndEnterToPty(normalizedClip);
                        }
                    });
            TerminalUiKit.addTopMarginView(card, pasteAndSubmitBtn, dp(14));

            TextView pasteOnlyBtn =
                    TerminalUiKit.createActionPillButton(
                            activity,
                            "Paste Only (No Enter)",
                            pal.deepIonTint,
                            pal.textPrimary,
                            pal.accentBlue);
            pasteOnlyBtn.setOnClickListener(
                    v -> {
                        previewDialog.dismiss();
                        TerminalSessionModel cur =
                                wsClient != null
                                        ? wsClient.getSession(host.activeSessionId())
                                        : null;
                        boolean useBp =
                                TerminalKeyDockController.shouldUseBracketedPasteForSession(
                                        cur, true);
                        keyDockController.dispatchRawWireToPty(
                                PasteSanitizer.encodePasteForAgent(
                                        normalizedClip,
                                        useBp,
                                        cur == null
                                                ? TerminalAgentStateDetector.AgentKind.NONE
                                                : cur.resolvedAgentKind()));
                    });
            TerminalUiKit.addTopMarginView(card, pasteOnlyBtn, dp(8));

            if (normalizedClip.length() <= 65_536) {
                TextView stageInComposerBtn =
                        TerminalUiKit.createActionPillButton(
                                activity,
                                "Switch to ⏎ Line & Paste into Text Box",
                                pal.bgElevated,
                                pal.accentCyan,
                                pal.border);
                stageInComposerBtn.setOnClickListener(
                        v -> {
                            previewDialog.dismiss();
                            keyDockController.insertOrAppendIntoLineComposer(normalizedClip, true);
                        });
                TerminalUiKit.addTopMarginView(card, stageInComposerBtn, dp(8));
            }
        }

        TextView cancelBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Cancel", pal.bgCarbon, pal.textMuted, pal.border);
        cancelBtn.setOnClickListener(v -> previewDialog.dismiss());
        TerminalUiKit.addTopMarginView(card, cancelBtn, dp(8));

        previewDialog.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(previewDialog);
        host.showTrackedDialog(previewDialog);
    }

    void showMultiLineCopySheet(final int anchorPosition) {
        showMultiLineCopySheet(anchorPosition, null, null);
    }

    void showMultiLineCopySheet(
            final int anchorPosition,
            final String expectedAnchorText,
            final ViewportAlignedSnapshot preCaptured) {
        if (activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        String activeSid = host.activeSessionId();
        final TerminalSessionModel active =
                (wsClient != null && activeSid != null) ? wsClient.getSession(activeSid) : null;
        final ViewportAlignedSnapshot aligned =
                (preCaptured != null
                                && active != null
                                && Objects.equals(active.sessionId(), preCaptured.sessionId))
                        ? preCaptured
                        : captureViewportAlignedSnapshot(active, expectedAnchorText, anchorPosition);
        final List<StyledLine> snapshot = aligned.lines;
        if (snapshot == null || snapshot.isEmpty()) {
            Toast.makeText(activity, "No terminal lines to copy", Toast.LENGTH_SHORT).show();
            return;
        }
        final int totalCount = aligned.totalCount();
        final int termCols =
                (active != null && active.buffer().cols() > 0) ? active.buffer().cols() : 80;

        ListView hostList = viewportController.terminalListView();
        boolean adapterAligned =
                terminalAdapter != null
                        && Objects.equals(terminalAdapter.committedSessionId(), aligned.sessionId)
                        && terminalAdapter.getCount() == totalCount;
        boolean scrolledUpWithChildren =
                adapterAligned
                        && hostList != null
                        && !viewportController.isListViewAtExactPixelBottom(hostList)
                        && hostList.getChildCount() > 0;
        int visFirst = scrolledUpWithChildren ? hostList.getFirstVisiblePosition() : 0;
        int visLast = scrolledUpWithChildren ? hostList.getLastVisiblePosition() : 0;
        int[] initialRange =
                resolveInitialMultiLineRange(
                        snapshot,
                        aligned.resolvedAnchor,
                        termCols,
                        scrolledUpWithChildren,
                        visFirst,
                        visLast);
        final int[] range = new int[] {initialRange[0], initialRange[1]};
        final TerminalCopyFormatter.Mode[] selectedMode =
                new TerminalCopyFormatter.Mode[] {TerminalCopyFormatter.Mode.SINGLE_LINE};
        final TextView[] copyPrimaryBtnRef = new TextView[1];
        final TextView[] copyWithBreaksBtnRef = new TextView[1];

        final ThemePalette pal = host.currentPalette();
        final Dialog sheet = new Dialog(activity);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(18));
        card.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        LinearLayout header = new LinearLayout(activity);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView titleTv = new TextView(activity);
        titleTv.setText("COPY MULTIPLE LINES");
        titleTv.setTextColor(pal.textPrimary);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setLetterSpacing(0.05f);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        header.addView(
                titleTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final TextView countBadge = new TextView(activity);
        countBadge.setTextColor(pal.accentCyan);
        countBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        countBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        countBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
        countBadge.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        header.addView(
                countBadge,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close multi-line copy");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        TerminalUiKit.applyPressedRipple(closeBtn, pal, dp(12));
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(header);

        TextView hintTv = new TextView(activity);
        hintTv.setText("Tap rows to expand/shrink range · long-press a row to re-anchor");
        hintTv.setTextColor(pal.textMuted);
        hintTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        TerminalUiKit.addTopMarginView(card, hintTv, dp(2));

        LinearLayout rangeControls = new LinearLayout(activity);
        rangeControls.setOrientation(LinearLayout.HORIZONTAL);
        rangeControls.setGravity(Gravity.CENTER_VERTICAL);

        TextView startMinus =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "▲", dp(48), "Expand start line up");
        final TextView rangeLabel = new TextView(activity);
        rangeLabel.setTextColor(pal.textPrimary);
        rangeLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rangeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        rangeLabel.setGravity(Gravity.CENTER);
        rangeLabel.setPadding(dp(6), 0, dp(6), 0);
        TextView endPlus =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "▼", dp(48), "Expand end line down");
        TextView visibleBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "Visible", dp(62), "Select visible viewport lines");
        visibleBtn.setTextColor(pal.accentCyan);

        rangeControls.addView(startMinus);
        rangeControls.addView(
                rangeLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        rangeControls.addView(endPlus);
        LinearLayout.LayoutParams visLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        visLp.setMarginStart(dp(6));
        rangeControls.addView(visibleBtn, visLp);
        TerminalUiKit.addTopMarginView(card, rangeControls, dp(8));

        final ListView pickerList = new ListView(activity);
        pickerList.setDivider(new ColorDrawable(pal.divider));
        pickerList.setDividerHeight(Math.max(1, dp(1)));
        pickerList.setBackground(
                TerminalUiKit.roundedSurface(pal.terminalBg, dp(12), dp(1), pal.border));
        pickerList.setPadding(dp(2), dp(2), dp(2), dp(2));
        pickerList.setClipToPadding(false);

        final BaseAdapter pickerAdapter =
                new BaseAdapter() {
                    @Override
                    public int getCount() {
                        return totalCount;
                    }

                    @Override
                    public Object getItem(int pos) {
                        return snapshot.get(pos);
                    }

                    @Override
                    public long getItemId(int pos) {
                        return pos;
                    }

                    @Override
                    public View getView(int pos, View convertView, ViewGroup parent) {
                        LinearLayout row;
                        TextView checkTv;
                        TextView lineNumTv;
                        TextView lineTextTv;
                        if (convertView instanceof LinearLayout existing) {
                            row = existing;
                            checkTv = (TextView) row.getChildAt(0);
                            lineNumTv = (TextView) row.getChildAt(1);
                            lineTextTv = (TextView) row.getChildAt(2);
                        } else {
                            row = new LinearLayout(activity);
                            row.setOrientation(LinearLayout.HORIZONTAL);
                            row.setGravity(Gravity.CENTER_VERTICAL);
                            row.setPadding(dp(8), dp(6), dp(8), dp(6));
                            row.setMinimumHeight(dp(48));

                            checkTv = new TextView(activity);
                            checkTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                            checkTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
                            checkTv.setPadding(0, 0, dp(6), 0);
                            row.addView(checkTv);

                            lineNumTv = new TextView(activity);
                            lineNumTv.setTypeface(Typeface.MONOSPACE);
                            lineNumTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
                            lineNumTv.setPadding(0, 0, dp(8), 0);
                            row.addView(lineNumTv);

                            lineTextTv = new TextView(activity);
                            lineTextTv.setTypeface(Typeface.MONOSPACE);
                            lineTextTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
                            lineTextTv.setSingleLine(true);
                            lineTextTv.setEllipsize(TextUtils.TruncateAt.END);
                            row.addView(
                                    lineTextTv,
                                    new LinearLayout.LayoutParams(
                                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                        }
                        boolean selected = (pos >= range[0] && pos <= range[1]);
                        row.setBackgroundColor(selected ? pal.deepIonTint : 0x00000000);
                        checkTv.setText(selected ? "☑" : "☐");
                        checkTv.setTextColor(selected ? pal.accentCyan : pal.textMuted);
                        lineNumTv.setText(String.format(Locale.US, "%d", pos + 1));
                        lineNumTv.setTextColor(selected ? pal.accentCyan : pal.textMuted);
                        StyledLine sl = snapshot.get(pos);
                        String txt =
                                (sl != null && sl.plainText() != null)
                                        ? TerminalLineCopyHelper.stripTrailingWhitespace(sl.plainText())
                                        : "";
                        lineTextTv.setText(txt.isEmpty() ? " " : txt);
                        lineTextTv.setTextColor(selected ? pal.textPrimary : pal.terminalFg);
                        return row;
                    }
                };
        pickerList.setAdapter(pickerAdapter);
        installNestedScrollTouchGuard(pickerList);
        LinearLayout.LayoutParams listLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(200));
        listLp.topMargin = dp(8);
        card.addView(pickerList, listLp);

        final TextView stripTogglePill = new TextView(activity);
        stripTogglePill.setTypeface(Typeface.DEFAULT_BOLD);
        stripTogglePill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        stripTogglePill.setPadding(dp(12), dp(9), dp(12), dp(9));
        stripTogglePill.setMinHeight(dp(48));
        stripTogglePill.setMinimumHeight(dp(48));
        stripTogglePill.setGravity(Gravity.CENTER_VERTICAL);
        TerminalUiKit.addTopMarginView(card, stripTogglePill, dp(10));

        final TextView previewHeaderTv = new TextView(activity);
        previewHeaderTv.setTextColor(pal.textMuted);
        previewHeaderTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        previewHeaderTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        TerminalUiKit.addTopMarginView(card, previewHeaderTv, dp(8));

        ScrollView previewScroll = new ScrollView(activity);
        installNestedScrollTouchGuard(previewScroll);
        previewScroll.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        final TextView previewTv = new TextView(activity);
        previewTv.setTextColor(pal.textPrimary);
        previewTv.setTypeface(Typeface.MONOSPACE);
        previewTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewTv.setPadding(dp(10), dp(8), dp(10), dp(8));
        previewScroll.addView(
                previewTv,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(72));
        prevLp.topMargin = dp(4);
        card.addView(previewScroll, prevLp);

        final Runnable refreshCopyUi =
                () -> {
                    int selCount = Math.max(1, range[1] - range[0] + 1);
                    countBadge.setText(selCount + (selCount == 1 ? " line" : " lines"));
                    rangeLabel.setText(
                            "Lines "
                                    + (range[0] + 1)
                                    + " – "
                                    + (range[1] + 1)
                                    + " / "
                                    + totalCount);
                    TerminalCopyFormatter.Mode curMode = selectedMode[0];
                    boolean singleLine = (curMode == TerminalCopyFormatter.Mode.SINGLE_LINE);
                    String modeText =
                            switch (curMode) {
                                case SINGLE_LINE -> "Mode: Copy without line breaks (tap to cycle)";
                                case SMART_MULTILINE -> "Mode: Smart multiline unwrap (tap to cycle)";
                                case PRESERVE_LINE_BREAKS -> "Mode: Preserve line breaks (tap to cycle)";
                            };
                    stripTogglePill.setText(modeText);
                    stripTogglePill.setTextColor(singleLine ? pal.accentCyan : pal.textPrimary);
                    stripTogglePill.setBackground(
                            TerminalUiKit.roundedSurface(
                                    singleLine ? pal.deepIonTint : pal.bgElevated,
                                    dp(12),
                                    dp(1),
                                    singleLine ? pal.accentCyan : pal.border));

                    String joined =
                            TerminalCopyFormatter.formatLines(
                                    snapshot, range[0], range[1], termCols, curMode);
                    int breaks = TerminalLineCopyHelper.countLineBreaks(joined);
                    previewHeaderTv.setText(
                            "LIVE PREVIEW · "
                                    + joined.length()
                                    + " chars · "
                                    + breaks
                                    + (breaks == 1 ? " line break" : " line breaks"));
                    previewTv.setText(joined.isEmpty() ? "(empty selection)" : joined);
                    if (copyPrimaryBtnRef[0] != null) {
                        copyPrimaryBtnRef[0].setText(primaryCtaLabelForMode(curMode));
                    }
                    boolean preserveBreaks =
                            (curMode == TerminalCopyFormatter.Mode.PRESERVE_LINE_BREAKS);
                    if (copyWithBreaksBtnRef[0] != null) {
                        copyWithBreaksBtnRef[0].setVisibility(
                                preserveBreaks ? View.GONE : View.VISIBLE);
                    }
                    pickerAdapter.notifyDataSetChanged();
                };

        pickerList.setOnItemClickListener(
                (parent, view, pos, id) -> {
                    if (pos < range[0]) {
                        range[0] = pos;
                    } else if (pos > range[1]) {
                        range[1] = pos;
                    } else if (pos == range[0] && range[0] < range[1]) {
                        range[0]++;
                    } else if (pos == range[1] && range[1] > range[0]) {
                        range[1]--;
                    } else if (range[0] < range[1]) {
                        int distStart = pos - range[0];
                        int distEnd = range[1] - pos;
                        if (distStart <= distEnd) {
                            range[0] = pos;
                        } else {
                            range[1] = pos;
                        }
                    }
                    refreshCopyUi.run();
                });

        pickerList.setOnItemLongClickListener(
                (parent, view, pos, id) -> {
                    if (view != null) {
                        view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    }
                    range[0] = pos;
                    range[1] = pos;
                    refreshCopyUi.run();
                    return true;
                });

        startMinus.setOnClickListener(
                v -> {
                    if (range[0] > 0) {
                        range[0]--;
                        refreshCopyUi.run();
                        pickerList.smoothScrollToPosition(range[0]);
                    }
                });
        endPlus.setOnClickListener(
                v -> {
                    if (range[1] + 1 < totalCount) {
                        range[1]++;
                        refreshCopyUi.run();
                        pickerList.smoothScrollToPosition(range[1]);
                    }
                });
        visibleBtn.setOnClickListener(
                v -> {
                    ListView lv = viewportController.terminalListView();
                    if (lv != null
                            && terminalAdapter != null
                            && Objects.equals(
                                    terminalAdapter.committedSessionId(), aligned.sessionId)
                            && terminalAdapter.getCount() == totalCount) {
                        int first =
                                Math.max(0, Math.min(totalCount - 1, lv.getFirstVisiblePosition()));
                        int last =
                                Math.max(
                                        first,
                                        Math.min(totalCount - 1, lv.getLastVisiblePosition()));
                        range[0] = first;
                        range[1] = last;
                        refreshCopyUi.run();
                        pickerList.setSelection(range[0]);
                    } else if (lv != null) {
                        Toast.makeText(
                                        activity,
                                        "Viewport updated — reopen copy sheet to sync visible range",
                                        Toast.LENGTH_SHORT)
                                .show();
                    }
                });
        stripTogglePill.setOnClickListener(
                v -> {
                    selectedMode[0] =
                            switch (selectedMode[0]) {
                                case SINGLE_LINE -> TerminalCopyFormatter.Mode.SMART_MULTILINE;
                                case SMART_MULTILINE -> TerminalCopyFormatter.Mode.PRESERVE_LINE_BREAKS;
                                case PRESERVE_LINE_BREAKS -> TerminalCopyFormatter.Mode.SINGLE_LINE;
                            };
                    refreshCopyUi.run();
                });

        LinearLayout actionsRow = new LinearLayout(activity);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        actionsRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView copyUnbrokenBtn = new TextView(activity);
        copyPrimaryBtnRef[0] = copyUnbrokenBtn;
        copyUnbrokenBtn.setText(primaryCtaLabelForMode(selectedMode[0]));
        copyUnbrokenBtn.setTextColor(pal.jumpPillText);
        copyUnbrokenBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyUnbrokenBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        copyUnbrokenBtn.setGravity(Gravity.CENTER);
        copyUnbrokenBtn.setMinHeight(dp(48));
        copyUnbrokenBtn.setMinimumHeight(dp(48));
        copyUnbrokenBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        copyUnbrokenBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.jumpPillFill, dp(14), 0, 0));
        copyUnbrokenBtn.setOnClickListener(
                v -> {
                    String out =
                            TerminalCopyFormatter.formatLines(
                                    snapshot, range[0], range[1], termCols, selectedMode[0]);
                    TerminalUiKit.copyToClipboard(activity, "ChaosTerminal Copy", out);
                    sheet.dismiss();
                });

        TextView copyWithBreaksBtn = new TextView(activity);
        copyWithBreaksBtnRef[0] = copyWithBreaksBtn;
        copyWithBreaksBtn.setText("With Line Breaks");
        copyWithBreaksBtn.setTextColor(pal.textPrimary);
        copyWithBreaksBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyWithBreaksBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        copyWithBreaksBtn.setGravity(Gravity.CENTER);
        copyWithBreaksBtn.setMinHeight(dp(48));
        copyWithBreaksBtn.setMinimumHeight(dp(48));
        copyWithBreaksBtn.setPadding(dp(10), dp(10), dp(10), dp(10));
        copyWithBreaksBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        copyWithBreaksBtn.setOnClickListener(
                v -> {
                    String out =
                            TerminalLineCopyHelper.joinLines(
                                    snapshot,
                                    range[0],
                                    range[1],
                                    termCols,
                                    TerminalLineCopyHelper.CopyMode.PRESERVE_LINE_BREAKS);
                    TerminalUiKit.copyToClipboard(activity, "ChaosTerminal Lines", out);
                    sheet.dismiss();
                });

        LinearLayout.LayoutParams unbrokenLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f);
        actionsRow.addView(copyUnbrokenBtn, unbrokenLp);
        LinearLayout.LayoutParams breaksLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        breaksLp.setMarginStart(dp(8));
        actionsRow.addView(copyWithBreaksBtn, breaksLp);
        TerminalUiKit.addTopMarginView(card, actionsRow, dp(12));

        refreshCopyUi.run();
        pickerList.post(
                () -> {
                    if (sheet.isShowing() && !activity.isFinishing() && !activity.isDestroyed()) {
                        pickerList.setSelectionFromTop(Math.max(0, range[0] - 1), dp(28));
                    }
                });

        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        host.showTrackedDialog(sheet);
    }

    void showRenameChatDialog(final TerminalSessionModel session) {
        if (session == null || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        final ThemePalette pal = host.currentPalette();
        final String sessionId = session.sessionId();
        final String defaultTitle =
                VerticalTabDrawerView.stripRedundantUuidSuffix(session.displayTitle());
        final String currentCustom = SessionNameStore.getCustomName(activity, sessionId);
        final String initialText =
                (currentCustom != null && !currentCustom.isEmpty()) ? currentCustom : defaultTitle;

        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(6));

        TextView defaultMeta = new TextView(activity);
        defaultMeta.setText("Default: " + defaultTitle);
        defaultMeta.setTextColor(pal.textMuted);
        defaultMeta.setTypeface(Typeface.MONOSPACE);
        defaultMeta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        defaultMeta.setSingleLine(true);
        defaultMeta.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(defaultMeta);

        final EditText nameInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Custom session name", initialText);
        nameInput.setSingleLine(true);
        nameInput.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        nameInput.setSelection(0, nameInput.getText().length());
        TerminalUiKit.addTopMarginView(box, nameInput, dp(10));

        final AlertDialog[] renameDialogRef = new AlertDialog[1];
        LinearLayout renameHeader =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        "Rename Session",
                        pal.textPrimary,
                        "Close rename session dialog",
                        v -> {
                            if (renameDialogRef[0] != null) {
                                renameDialogRef[0].dismiss();
                            }
                        });
        renameHeader.setPadding(dp(20), dp(10), dp(8), dp(4));
        if (renameHeader.getChildAt(1) instanceof TextView closeTv) {
            closeTv.setTextColor(pal.textPrimary);
        }
        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setCustomTitle(renameHeader)
                        .setView(box)
                        .setPositiveButton(
                                "Save",
                                (d, w) -> {
                                    String raw =
                                            nameInput.getText() != null
                                                    ? nameInput.getText().toString()
                                                    : "";
                                    String sanitized = SessionNameStore.sanitizeName(raw);
                                    if (sanitized == null || sanitized.equals(defaultTitle)) {
                                        SessionNameStore.clearCustomName(activity, sessionId);
                                        wsClient.sendSessionRename(sessionId, "");
                                        Toast.makeText(
                                                        activity,
                                                        "Session name reset to default",
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                    } else {
                                        SessionNameStore.setCustomName(
                                                activity, sessionId, sanitized);
                                        wsClient.sendSessionRename(sessionId, sanitized);
                                        Toast.makeText(
                                                        activity,
                                                        "Renamed session to \"" + sanitized + "\"",
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                    }
                                    host.onSessionTitleChanged();
                                    if (watchController != null
                                            && watchController.isBackgroundWatchActive()) {
                                        watchController.updateWatchFgsStatus(
                                                watchController.countWorkingSessions(),
                                                watchController.isWatchPinned());
                                    }
                                })
                        .setNeutralButton(
                                "Reset to Default",
                                (d, w) -> {
                                    SessionNameStore.clearCustomName(activity, sessionId);
                                    wsClient.sendSessionRename(sessionId, "");
                                    host.onSessionTitleChanged();
                                    if (watchController != null
                                            && watchController.isBackgroundWatchActive()) {
                                        watchController.updateWatchFgsStatus(
                                                watchController.countWorkingSessions(),
                                                watchController.isWatchPinned());
                                    }
                                    Toast.makeText(
                                                    activity,
                                                    "Session name reset to \""
                                                            + defaultTitle
                                                            + "\"",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        renameDialogRef[0] = dialog;
        host.showTrackedDialog(dialog);
    }

    void showCustomNewTerminalDialog() {
        ThemePalette pal = host.currentPalette();
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText titleInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Session title",
                        "term-" + (wsClient.snapshotSessions().size() + 1));
        final EditText cwdInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Working directory", "~");
        final EditText shellInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Shell executable", "/bin/bash");
        final EditText modeInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Mode (headless or headed)",
                        host.isHeadedSpawnMode() ? "headed" : "headless");

        form.addView(titleInput);
        TerminalUiKit.addTopMarginView(form, cwdInput, dp(8));
        TerminalUiKit.addTopMarginView(form, shellInput, dp(8));
        TerminalUiKit.addTopMarginView(form, modeInput, dp(8));

        final AlertDialog[] spawnDialogRef = new AlertDialog[1];
        LinearLayout spawnHeader =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        "Spawn Custom Chaos Session",
                        pal.textPrimary,
                        "Close custom terminal dialog",
                        v -> {
                            if (spawnDialogRef[0] != null) {
                                spawnDialogRef[0].dismiss();
                            }
                        });
        spawnHeader.setPadding(dp(20), dp(10), dp(8), dp(4));
        if (spawnHeader.getChildAt(1) instanceof TextView closeTv) {
            closeTv.setTextColor(pal.textPrimary);
        }
        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setCustomTitle(spawnHeader)
                        .setView(form)
                        .setPositiveButton(
                                "Spawn",
                                (d, which) -> {
                                    String modeRaw =
                                            modeInput
                                                    .getText()
                                                    .toString()
                                                    .trim()
                                                    .toLowerCase(Locale.ROOT);
                                    boolean spawnHeaded =
                                            modeRaw.startsWith("headed")
                                                    || modeRaw.startsWith("desktop");
                                    int spawnCols =
                                            viewportController.isViewportMeasured()
                                                    ? viewportController.basePhoneCols()
                                                    : 80;
                                    int spawnRows =
                                            viewportController.isViewportMeasured()
                                                    ? viewportController.basePhoneRows()
                                                    : 24;
                                    String reqTitle = titleInput.getText().toString().trim();
                                    host.recordMobileSessionSpawnRequest(
                                            reqTitle, spawnHeaded, spawnCols, spawnRows);
                                    wsClient.startSession(
                                            reqTitle,
                                            cwdInput.getText().toString().trim(),
                                            shellInput.getText().toString().trim(),
                                            "tmux",
                                            spawnHeaded,
                                            spawnCols,
                                            spawnRows);
                                    host.closeDrawerIfOverlay();
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        spawnDialogRef[0] = dialog;
        host.showTrackedDialog(dialog);
    }

    void showStopSessionDialog(final TerminalSessionModel session) {
        if (session == null) {
            return;
        }
        final String sid = session.sessionId();
        if (!session.running()) {
            keyDockController.cancelPendingSessionWireTasks(sid);
            wsClient.removeExitedSessionLocal(sid);
            host.persistWorkspaceSnapshotNow();
            return;
        }
        ThemePalette pal = host.currentPalette();
        final AlertDialog[] stopDialogRef = new AlertDialog[1];
        LinearLayout stopHeader =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        "Stop " + session.title() + "?",
                        pal.textPrimary,
                        "Close stop session dialog",
                        v -> {
                            if (stopDialogRef[0] != null) {
                                stopDialogRef[0].dismiss();
                            }
                        });
        stopHeader.setPadding(dp(20), dp(10), dp(8), dp(4));
        if (stopHeader.getChildAt(1) instanceof TextView closeTv) {
            closeTv.setTextColor(pal.textPrimary);
        }
        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setCustomTitle(stopHeader)
                        .setMessage(
                                "Session is currently running on workstation ("
                                        + session.backend()
                                        + " • "
                                        + session.cwd()
                                        + ").")
                        .setPositiveButton(
                                "Kill Terminal",
                                (d, w) -> {
                                    keyDockController.cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, true);
                                })
                        .setNeutralButton(
                                "Detach Only",
                                (d, w) -> {
                                    keyDockController.cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, false);
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        stopDialogRef[0] = dialog;
        host.showTrackedDialog(dialog);
    }

    // -------------------------------------------------------------------------
    // Full Question + Potential Answers Chooser Sheet (NEEDS_INPUT)
    // -------------------------------------------------------------------------

    void showAgentQuestionChooserSheet(final TerminalSessionModel session) {
        if (session == null || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        final ThemePalette pal = host.currentPalette();
        final Dialog sheet = new Dialog(activity);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(16), dp(18), dp(20));
        card.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.amber));

        String sessionTitle =
                SessionNameStore.resolveDisplayName(
                        activity, session.sessionId(), session.displayTitle());
        final TerminalAgentStateDetector.AgentQuestionPrompt prompt =
                resolveQuestionPromptWithFallback(session);

        LinearLayout headerRow = new LinearLayout(activity);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView header = new TextView(activity);
        header.setText("❓ AGENT QUESTION · " + sessionTitle);
        header.setTextColor(pal.amber);
        header.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        header.setMaxLines(2);
        header.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams qHeaderLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        qHeaderLp.setMarginEnd(dp(8));
        headerRow.addView(header, qHeaderLp);

        TextView closeXBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close agent question");
        closeXBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeXBtn.setClickable(true);
        closeXBtn.setFocusable(true);
        TerminalUiKit.applyPressedRipple(closeXBtn, pal, dp(12));
        closeXBtn.setOnClickListener(v -> sheet.dismiss());
        headerRow.addView(closeXBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(headerRow);

        LinearLayout qCard = new LinearLayout(activity);
        qCard.setOrientation(LinearLayout.VERTICAL);
        qCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        qCard.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));

        TextView qText = new TextView(activity);
        qText.setText(prompt.fullQuestion());
        qText.setTextColor(pal.textPrimary);
        qText.setTypeface(Typeface.MONOSPACE);
        qText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        qText.setTextIsSelectable(true);
        qCard.addView(qText);

        TextView copyQBtn =
                TerminalUiKit.createCompactBannerButton(
                        activity, "Copy Full Question", pal.bgCarbon, pal.accentCyan, pal.border);
        copyQBtn.setOnClickListener(
                v -> TerminalUiKit.copyToClipboard(activity, "Agent Question", prompt.fullQuestion()));
        TerminalUiKit.addTopMarginView(qCard, copyQBtn, dp(8));
        TerminalUiKit.addTopMarginView(card, qCard, dp(10));

        List<TerminalAgentStateDetector.PromptOption> options = prompt.options();
        if (options != null && !options.isEmpty()) {
            TextView optsTitle = new TextView(activity);
            optsTitle.setText("CHOOSE AN ANSWER (1-TAP SEND OR EDIT)");
            optsTitle.setTextColor(pal.accentCyan);
            optsTitle.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            optsTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            TerminalUiKit.addTopMarginView(card, optsTitle, dp(12));

            for (int i = 0; i < options.size(); i++) {
                final TerminalAgentStateDetector.PromptOption opt = options.get(i);
                LinearLayout optRow = new LinearLayout(activity);
                optRow.setOrientation(LinearLayout.HORIZONTAL);
                optRow.setGravity(Gravity.CENTER_VERTICAL);
                optRow.setPadding(dp(12), dp(10), dp(10), dp(10));
                int optStroke = opt.focused() ? pal.accentCyan : pal.accentBlue;
                int optFill = opt.focused() ? pal.rawCyanTint : pal.deepIonTint;
                optRow.setBackground(
                        TerminalUiKit.roundedSurface(optFill, dp(12), dp(1), optStroke));
                optRow.setClickable(true);
                optRow.setFocusable(true);

                LinearLayout optTextCol = new LinearLayout(activity);
                optTextCol.setOrientation(LinearLayout.VERTICAL);

                TextView optLabel = new TextView(activity);
                String numPrefix = opt.number() > 0 ? (opt.number() + ". ") : "▸ ";
                String focusSuffix = opt.focused() ? "  (Selected)" : "";
                optLabel.setText(numPrefix + opt.label() + focusSuffix);
                optLabel.setTextColor(pal.textPrimary);
                optLabel.setTypeface(Typeface.DEFAULT_BOLD);
                optLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
                optTextCol.addView(optLabel);

                if (!opt.description().isEmpty()) {
                    TextView optDesc = new TextView(activity);
                    optDesc.setText(opt.description());
                    optDesc.setTextColor(pal.textMuted);
                    optDesc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
                    TerminalUiKit.addTopMarginView(optTextCol, optDesc, dp(2));
                }

                LinearLayout.LayoutParams colLp =
                        new LinearLayout.LayoutParams(
                                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                colLp.setMarginEnd(dp(8));
                optRow.addView(optTextCol, colLp);

                TextView editOptBtn =
                        TerminalUiKit.createCompactBannerButton(
                                activity, "✎ Edit", pal.bgCarbon, pal.accentCyan, pal.border);
                editOptBtn.setOnClickListener(
                        v -> {
                            sheet.dismiss();
                            String seed =
                                    !opt.wireValue().isEmpty()
                                                    && TerminalAgentStateDetector
                                                            .DISPATCH_LINE_SUBMIT.equals(
                                                                    opt.dispatchMode())
                                            ? opt.wireValue()
                                            : opt.label();
                            keyDockController.insertOrAppendIntoLineComposer(seed, true);
                        });
                optRow.addView(editOptBtn);

                optRow.setOnClickListener(
                        v -> {
                            v.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
                            String mode = opt.dispatchMode() == null ? "" : opt.dispatchMode().trim();
                            if (TerminalAgentStateDetector.REDACTED_AUTH_PROMPT_MSG.equals(
                                    opt.label().trim())) {
                                Toast.makeText(
                                                activity,
                                                "Option was redacted for safety; enter your reply in the text box.",
                                                Toast.LENGTH_SHORT)
                                        .show();
                                return;
                            }
                            final boolean dispatched;
                            if (TerminalAgentStateDetector.DISPATCH_RAW_KEYS.equals(mode)) {
                                if (!TerminalAgentStateDetector.isSafeRawKeySequence(
                                        opt.wireValue())) {
                                    Toast.makeText(
                                                    activity,
                                                    "Blocked unsafe raw key sequence; use Edit or custom reply.",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                    return;
                                }
                                dispatched =
                                        keyDockController.dispatchRawWireSequenceToSession(
                                                session.sessionId(), opt.wireValue());
                            } else if (TerminalAgentStateDetector.DISPATCH_LINE_SUBMIT.equals(mode)
                                    || mode.isEmpty()) {
                                String reply =
                                        opt.wireValue().isEmpty() ? opt.label() : opt.wireValue();
                                if (reply == null || reply.trim().isEmpty()) {
                                    Toast.makeText(
                                                    activity,
                                                    "Option has no reply text; use Edit or custom reply.",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                    return;
                                }
                                if (TerminalAgentStateDetector.REDACTED_AUTH_PROMPT_MSG.equals(
                                        reply.trim())) {
                                    Toast.makeText(
                                                    activity,
                                                    "Option text was redacted for safety; enter your reply in the text box.",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                    return;
                                }
                                dispatched =
                                        keyDockController.submitLineReplyToSession(
                                                session.sessionId(), reply);
                            } else {
                                Toast.makeText(
                                                activity,
                                                "Unsupported option dispatch mode; use Edit or custom reply.",
                                                Toast.LENGTH_SHORT)
                                        .show();
                                return;
                            }
                            if (dispatched) {
                                sheet.dismiss();
                                session.clearQuestionPrompt();
                                host.onQuestionAnswerDispatched(session.sessionId());
                            } else {
                                Toast.makeText(
                                                activity,
                                                "Unable to send right now — check connection or active session",
                                                Toast.LENGTH_SHORT)
                                        .show();
                            }
                            host.onTopHudChildVisibilityChanged();
                        });

                TerminalUiKit.addTopMarginView(card, optRow, dp(8));
            }
        }

        TextView customReplyBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "✍ Write Custom Answer in Text Box",
                        pal.jumpPillFill,
                        pal.jumpPillText,
                        0);
        customReplyBtn.setOnClickListener(
                v -> {
                    sheet.dismiss();
                    keyDockController.insertOrAppendIntoLineComposer("", true);
                });
        TerminalUiKit.addTopMarginView(card, customReplyBtn, dp(12));

        TextView closeBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Close", pal.bgCarbon, pal.textMuted, pal.border);
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        TerminalUiKit.addTopMarginView(card, closeBtn, dp(8));

        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        host.showTrackedDialog(sheet);
    }

    private static TerminalAgentStateDetector.AgentQuestionPrompt
            resolveQuestionPromptWithFallback(TerminalSessionModel session) {
        TerminalAgentStateDetector.AgentQuestionPrompt existing = session.latestQuestionPrompt();
        if (existing != null && !existing.fullQuestion().trim().isEmpty()) {
            return existing;
        }
        List<StyledLine> snap = session.snapshotDisplayLines();
        StringBuilder tail = new StringBuilder();
        if (snap != null && !snap.isEmpty()) {
            List<String> recent = new ArrayList<>(28);
            for (int i = snap.size() - 1; i >= 0 && recent.size() < 24; i--) {
                StyledLine sl = snap.get(i);
                String t = (sl != null && sl.plainText() != null) ? sl.plainText().trim() : "";
                if (!t.isEmpty() && !t.startsWith("? for shortcuts")) {
                    recent.add(t);
                }
            }
            Collections.reverse(recent);
            for (int i = 0; i < recent.size(); i++) {
                if (i > 0) {
                    tail.append('\n');
                }
                tail.append(recent.get(i));
            }
        }
        String q =
                tail.length() > 0
                        ? TerminalAgentStateDetector.sanitizeAndRedact(
                                tail.toString(),
                                TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS)
                        : "Agent is waiting for your input in this terminal session.";
        return new TerminalAgentStateDetector.AgentQuestionPrompt(
                q, TerminalAgentStateDetector.PROMPT_KIND_FREE_TEXT, Collections.emptyList());
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
