package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Rect;
import android.graphics.Region;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.TouchDelegate;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.shafthq.chaosterm.android.caliber.CaliberAsyncAction;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import io.shafthq.chaosterm.core.AgentQuestionBannerStabilizer;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Shared pure-Java UI view builders, workspace chrome views (top bar, status banners, HUD chips,
 * empty/loading cards, responsive split/drawer layout), accessibility helpers, and clipboard
 * utilities for ChaosTerminal (API 29-35, zero XML layout bloat).
 */
final class TerminalUiKit {

    static final int WIDE_RAIL_BREAKPOINT_DP = 640;
    static final int MIN_TOUCH_TARGET_DP = 48;
    static final int TOP_STATE_PILL_VISUAL_HEIGHT_DP = 22;
    static final int TOP_STATE_PILL_VERTICAL_INSET_DP =
            expandTouchTargetInsetPx(TOP_STATE_PILL_VISUAL_HEIGHT_DP, MIN_TOUCH_TARGET_DP);
    static final String PREF_SCREEN_PRIVACY_FLAG_SECURE = "screen_privacy_flag_secure";
    static final boolean DEFAULT_SCREEN_PRIVACY_FLAG_SECURE = false;
    static final String PREF_CLIPBOARD_AUTO_CLEAR_SENSITIVE = "clipboard_auto_clear_sensitive";
    static final boolean DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE = false;
    static final long CLIPBOARD_AUTO_CLEAR_DELAY_MS = 60_000L;
    private static final int CLIPBOARD_SALT_BYTES = 16;
    private static final SecureRandom CLIPBOARD_SALT_RANDOM = new SecureRandom();
    private static final Object CLIPBOARD_CLEAR_LOCK = new Object();
    private static Handler clipboardClearHandler;
    private static Runnable pendingClipboardClearRunnable;
    private static PendingClipboardClear pendingClipboardClear;
    private static long clipboardClearGeneration = 0L;

    private record PendingClipboardClear(
            long deadlineElapsedMs,
            String expectedLabel,
            byte[] expectedSalt,
            String expectedSha256Hex) {}
    static final int COMPACT_COMPOSER_SINGLE_ROW_MIN_DP = 450;
    static final int COMPOSER_LINE_PASTE_WIDTH_DP = MIN_TOUCH_TARGET_DP;
    static final int COMPOSER_HISTORY_BUTTON_WIDTH_DP = MIN_TOUCH_TARGET_DP;
    static final int COMPOSER_HISTORY_BUTTON_HEIGHT_DP = MIN_TOUCH_TARGET_DP;
    // dock(16) + bubble(12) + mode(68) + paste(48) + historyUp(48) + historyDown(48)
    static final int COMPOSER_ACTION_FIXED_ROW_DP = 240;
    // + send(48) + sendMarginStart(2)
    static final int COMPOSER_SINGLE_ROW_FIXED_DP = 290;
    // dock(16) + bubble(12) + send(48) + sendMarginStart(2)
    static final int COMPOSER_TWO_ROW_INPUT_FIXED_DP = 78;
    static final int LARGE_PASTE_CHAR_THRESHOLD = 4_096;
    static final int LARGE_PASTE_LINE_THRESHOLD = 40;
    private static final long FOREGROUND_ALERT_HUD_AUTO_HIDE_MS = 8_000L;
    private static final long FOREGROUND_QUESTION_HUD_AUTO_HIDE_MS = 16_000L;
    static final long PARTIAL_REPLAY_AUTO_DISMISS_MS = 6_000L;
    static final long AGENT_QUESTION_HIDE_DEBOUNCE_MS =
            AgentQuestionBannerStabilizer.VANISH_HYSTERESIS_MS;
    static final long AGENT_QUESTION_APPEAR_DEBOUNCE_MS =
            AgentQuestionBannerStabilizer.APPEAR_DEBOUNCE_MS;
    private static final String DEFAULT_AGENT_QUESTION_TEXT =
            "Agent is asking a question and waiting for your choice.";

    static final class AgentQuestionBannerPolicy {
        enum Action {
            NOOP,
            SHOW_OR_UPDATE,
            HIDE_IMMEDIATE,
            SCHEDULE_DEBOUNCED_HIDE,
            SCHEDULE_DEBOUNCED_SHOW
        }

        record Decision(
                Action action,
                boolean cancelPendingHide,
                boolean textChanged,
                boolean themeChanged,
                String displayText,
                String fingerprint) {
            static final Decision NOOP =
                    new Decision(Action.NOOP, false, false, false, null, null);
        }

        static final long POST_SUBMIT_ALERT_SUPPRESSION_MS = 1_500L;

        private final LongSupplier monotonicClockMs;
        private String dismissedFingerprint = null;
        private String submittedSuppressionFingerprint = null;
        private long submittedSuppressionAtMs = 0L;
        private boolean hasSubmittedSuppressionWindow = false;
        private String currentFingerprint = null;
        private String currentDisplayText = null;
        private boolean visible = false;
        private boolean pendingDebouncedHide = false;
        private boolean pendingAppear = false;
        private int lastBoundThemeKey = Integer.MIN_VALUE;
        private AgentQuestionBannerStabilizer stabilizer = new AgentQuestionBannerStabilizer();
        private String lastPromptText = "";

        AgentQuestionBannerPolicy() {
            this(AgentQuestionBannerPolicy::defaultMonotonicNowMs);
        }

        AgentQuestionBannerPolicy(LongSupplier monotonicClockMs) {
            this.monotonicClockMs =
                    monotonicClockMs != null
                            ? monotonicClockMs
                            : AgentQuestionBannerPolicy::defaultMonotonicNowMs;
        }

        private static long defaultMonotonicNowMs() {
            return System.nanoTime() / 1_000_000L;
        }

        // O(1) memoization tuple checked before invoking sanitizer / regex.
        private boolean memoValid = false;
        private String memoSessionId = null;
        private String memoRawQuestion = null;
        private int memoOptCount = -1;
        private boolean memoShouldOffer = false;
        private int memoPaletteKey = Integer.MIN_VALUE;
        private boolean memoSessionRunning = false;
        private boolean memoSessionWorking = false;
        private String memoDismissedFingerprint = null;
        private String memoSubmittedSuppression = null;
        private String memoCachedFingerprint = null;
        private String memoCleanQuestion = null;

        String dismissedFingerprint() {
            return dismissedFingerprint;
        }

        boolean isVisible() {
            return visible;
        }

        boolean isPendingDebouncedHide() {
            return pendingDebouncedHide;
        }

        record AlertPrompt(String rawQuestion, int optionCount) {}

        static AlertPrompt resolveNeedsInputAlertPrompt(
                String alertQuestion,
                int alertOptCount,
                String alertMessage,
                String activeQuestion,
                int activeOptCount,
                String activePreview) {
            if (alertQuestion != null && !alertQuestion.isEmpty()) {
                return new AlertPrompt(alertQuestion, Math.max(0, alertOptCount));
            }
            if (activeQuestion != null && !activeQuestion.isEmpty()) {
                return new AlertPrompt(activeQuestion, Math.max(0, activeOptCount));
            }
            if (alertMessage != null && !alertMessage.isEmpty()) {
                return new AlertPrompt(alertMessage, 0);
            }
            return new AlertPrompt(activePreview == null ? "" : activePreview, 0);
        }

        static String normalizeQuestion(String rawQuestion, Function<String, String> sanitizer) {
            String safeRaw = rawQuestion == null ? "" : rawQuestion;
            String sanitized = sanitizer != null ? sanitizer.apply(safeRaw) : safeRaw;
            if (sanitized == null) {
                sanitized = "";
            }
            // Android API 29 ICU regex rejects UNICODE_CHARACTER_CLASS inline flag with PatternSyntaxException;
            // explicit [\s\p{Z}\u0085]+ matches ASCII + Unicode separators (incl. NBSP \u00A0) + NEL everywhere.
            String cleanOneLine = sanitized.replaceAll("[\\s\\p{Z}\\u0085]+", " ").trim();
            return cleanOneLine.isEmpty() ? DEFAULT_AGENT_QUESTION_TEXT : cleanOneLine;
        }

        static String buildFingerprint(String sessionId, String cleanOneLine, int optCount) {
            return (sessionId == null ? "" : sessionId)
                    + "|"
                    + cleanOneLine
                    + "|"
                    + Math.max(0, optCount);
        }

        private static String buildDisplayText(String cleanOneLine, int optCount) {
            int safeOpts = Math.max(0, optCount);
            String prefix =
                    safeOpts > 0
                            ? ("❓ Question (" + safeOpts + " options): ")
                            : "❓ Agent Question: ";
            return prefix + cleanOneLine;
        }

        void invalidateMemo() {
            memoValid = false;
            memoCachedFingerprint = null;
            memoCleanQuestion = null;
        }

        void reset() {
            dismissedFingerprint = null;
            submittedSuppressionFingerprint = null;
            submittedSuppressionAtMs = 0L;
            hasSubmittedSuppressionWindow = false;
            currentFingerprint = null;
            currentDisplayText = null;
            visible = false;
            pendingDebouncedHide = false;
            pendingAppear = false;
            lastBoundThemeKey = Integer.MIN_VALUE;
            stabilizer = new AgentQuestionBannerStabilizer();
            lastPromptText = "";
            invalidateMemo();
        }

        boolean onNeedsInputAlert(
                String sessionId,
                String rawQuestion,
                int optCount,
                Function<String, String> sanitizer) {
            return onNeedsInputAlert(
                    sessionId, rawQuestion, optCount, sanitizer, monotonicClockMs.getAsLong());
        }

        boolean onNeedsInputAlert(
                String sessionId,
                String rawQuestion,
                int optCount,
                Function<String, String> sanitizer,
                long nowMs) {
            if (sessionId == null || sessionId.isEmpty()) {
                return false;
            }
            String cleanOneLine = normalizeQuestion(rawQuestion, sanitizer);
            String incomingFp = buildFingerprint(sessionId, cleanOneLine, optCount);
            if (dismissedFingerprint != null && incomingFp.equals(dismissedFingerprint)) {
                return false;
            }
            if (hasSubmittedSuppressionWindow
                    && submittedSuppressionFingerprint != null
                    && incomingFp.equals(submittedSuppressionFingerprint)) {
                long elapsedMs = nowMs - submittedSuppressionAtMs;
                if (elapsedMs >= 0L && elapsedMs < POST_SUBMIT_ALERT_SUPPRESSION_MS) {
                    return false;
                }
            }
            dismissedFingerprint = null;
            submittedSuppressionFingerprint = null;
            submittedSuppressionAtMs = 0L;
            hasSubmittedSuppressionWindow = false;
            invalidateMemo();
            return true;
        }

        boolean onUserDismissed() {
            dismissedFingerprint =
                    currentFingerprint != null ? currentFingerprint : memoCachedFingerprint;
            submittedSuppressionFingerprint = null;
            submittedSuppressionAtMs = 0L;
            hasSubmittedSuppressionWindow = false;
            boolean hadPending = pendingDebouncedHide || pendingAppear;
            pendingDebouncedHide = false;
            pendingAppear = false;
            stabilizer.dismiss(lastPromptText, monotonicClockMs.getAsLong());
            boolean wasVisible = visible;
            visible = false;
            if (memoValid && Objects.equals(memoCachedFingerprint, dismissedFingerprint)) {
                memoDismissedFingerprint = dismissedFingerprint;
                memoSubmittedSuppression = null;
            } else {
                invalidateMemo();
            }
            return hadPending || wasVisible;
        }

        boolean onUserInputSubmitted(String sessionId) {
            return onUserInputSubmitted(sessionId, monotonicClockMs.getAsLong());
        }

        boolean onUserInputSubmitted(String sessionId, long nowMs) {
            if (sessionId != null && !sessionId.isEmpty()) {
                String prefix = sessionId + "|";
                if (dismissedFingerprint != null && dismissedFingerprint.startsWith(prefix)) {
                    dismissedFingerprint = null;
                }
                if (currentFingerprint != null && currentFingerprint.startsWith(prefix)) {
                    submittedSuppressionFingerprint = currentFingerprint;
                    submittedSuppressionAtMs = nowMs;
                    hasSubmittedSuppressionWindow = true;
                } else {
                    submittedSuppressionFingerprint = null;
                    submittedSuppressionAtMs = 0L;
                    hasSubmittedSuppressionWindow = false;
                }
            } else {
                dismissedFingerprint = null;
                submittedSuppressionFingerprint = null;
                submittedSuppressionAtMs = 0L;
                hasSubmittedSuppressionWindow = false;
            }
            boolean hadPending = pendingDebouncedHide || pendingAppear;
            pendingDebouncedHide = false;
            pendingAppear = false;
            stabilizer.dismiss(lastPromptText, nowMs);
            boolean wasVisible = visible;
            visible = false;
            invalidateMemo();
            return hadPending || wasVisible;
        }

        boolean onDebouncedHideTimerFired() {
            if (!pendingDebouncedHide) {
                return false;
            }
            pendingDebouncedHide = false;
            visible = false;
            invalidateMemo();
            return true;
        }

        Decision bind(
                String sessionId,
                boolean sessionRunning,
                boolean sessionWorking,
                boolean shouldOffer,
                String rawQuestion,
                int optCount,
                int paletteKey,
                Function<String, String> sanitizer) {
            int safeOpts = Math.max(0, optCount);
            String safeRaw = rawQuestion == null ? "" : rawQuestion;
            boolean sameSessionAndContent =
                    memoValid
                            && Objects.equals(sessionId, memoSessionId)
                            && Objects.equals(safeRaw, memoRawQuestion)
                            && safeOpts == memoOptCount;

            if (sameSessionAndContent
                    && shouldOffer == memoShouldOffer
                    && paletteKey == memoPaletteKey
                    && sessionRunning == memoSessionRunning
                    && sessionWorking == memoSessionWorking
                    && Objects.equals(dismissedFingerprint, memoDismissedFingerprint)
                    && Objects.equals(
                            submittedSuppressionFingerprint, memoSubmittedSuppression)
                    && !pendingAppear) {
                return Decision.NOOP;
            }

            if (!shouldOffer) {
                boolean sameSession = memoValid && Objects.equals(sessionId, memoSessionId);
                boolean cancelHide = false;
                Action action = Action.NOOP;
                pendingAppear = false;
                if (visible) {
                    if (!sessionRunning) {
                        cancelHide = pendingDebouncedHide;
                        pendingDebouncedHide = false;
                        visible = false;
                        action = Action.HIDE_IMMEDIATE;
                    } else if (sameSession && sessionWorking) {
                        if (!pendingDebouncedHide) {
                            pendingDebouncedHide = true;
                            action = Action.SCHEDULE_DEBOUNCED_HIDE;
                        }
                    } else if (stabilizer.onAbsent(monotonicClockMs.getAsLong())) {
                        if (!pendingDebouncedHide) {
                            pendingDebouncedHide = true;
                            action = Action.SCHEDULE_DEBOUNCED_HIDE;
                        }
                    } else {
                        cancelHide = pendingDebouncedHide;
                        pendingDebouncedHide = false;
                        visible = false;
                        action = Action.HIDE_IMMEDIATE;
                    }
                } else if (pendingDebouncedHide) {
                    if (!sameSession || !sessionRunning || !sessionWorking) {
                        cancelHide = true;
                        pendingDebouncedHide = false;
                        action = Action.HIDE_IMMEDIATE;
                    }
                }
                submittedSuppressionFingerprint = null;
                submittedSuppressionAtMs = 0L;
                hasSubmittedSuppressionWindow = false;
                saveMemo(
                        sessionId,
                        safeRaw,
                        safeOpts,
                        false,
                        paletteKey,
                        sessionRunning,
                        sessionWorking,
                        null,
                        null);
                if (action == Action.NOOP && !cancelHide) {
                    return Decision.NOOP;
                }
                return new Decision(action, cancelHide, false, false, null, null);
            }

            final String cleanOneLine;
            final String fingerprint;
            if (sameSessionAndContent
                    && memoCachedFingerprint != null
                    && memoCleanQuestion != null) {
                cleanOneLine = memoCleanQuestion;
                fingerprint = memoCachedFingerprint;
            } else {
                cleanOneLine = normalizeQuestion(safeRaw, sanitizer);
                fingerprint = buildFingerprint(sessionId, cleanOneLine, safeOpts);
            }

            if (submittedSuppressionFingerprint != null
                    && !fingerprint.equals(submittedSuppressionFingerprint)) {
                submittedSuppressionFingerprint = null;
                submittedSuppressionAtMs = 0L;
                hasSubmittedSuppressionWindow = false;
            }

            if (fingerprint.equals(dismissedFingerprint)
                    || fingerprint.equals(submittedSuppressionFingerprint)) {
                boolean cancelHide = pendingDebouncedHide;
                pendingDebouncedHide = false;
                boolean wasVisible = visible;
                visible = false;
                saveMemo(
                        sessionId,
                        safeRaw,
                        safeOpts,
                        true,
                        paletteKey,
                        sessionRunning,
                        sessionWorking,
                        fingerprint,
                        cleanOneLine);
                if (wasVisible || cancelHide) {
                    return new Decision(
                            Action.HIDE_IMMEDIATE, cancelHide, false, false, null, fingerprint);
                }
                return Decision.NOOP;
            }

            boolean cancelHide = pendingDebouncedHide;
            pendingDebouncedHide = false;
            lastPromptText = cleanOneLine;
            // Policy dismissal and the 1.5s post-submit window are the authority for
            // re-showing. Once those allow the prompt, lift the stabilizer tombstone
            // so a genuine re-ask is not held for the longer redraw-grace window.
            stabilizer.clearTombstone();
            boolean stabilizerVisible = stabilizer.onPrompt(cleanOneLine, monotonicClockMs.getAsLong());
            if (!stabilizerVisible) {
                pendingAppear = true;
                saveMemo(
                        sessionId,
                        safeRaw,
                        safeOpts,
                        true,
                        paletteKey,
                        sessionRunning,
                        sessionWorking,
                        fingerprint,
                        cleanOneLine);
                return new Decision(
                        Action.SCHEDULE_DEBOUNCED_SHOW,
                        cancelHide,
                        false,
                        false,
                        null,
                        fingerprint);
            }
            pendingAppear = false;
            boolean textChanged = !Objects.equals(fingerprint, currentFingerprint);
            boolean themeChanged = (paletteKey != lastBoundThemeKey);
            String displayText =
                    textChanged ? buildDisplayText(cleanOneLine, safeOpts) : currentDisplayText;
            currentDisplayText = displayText;
            currentFingerprint = fingerprint;
            lastBoundThemeKey = paletteKey;
            visible = true;
            saveMemo(
                    sessionId,
                    safeRaw,
                    safeOpts,
                    true,
                    paletteKey,
                    sessionRunning,
                    sessionWorking,
                    fingerprint,
                    cleanOneLine);
            return new Decision(
                    Action.SHOW_OR_UPDATE,
                    cancelHide,
                    textChanged,
                    themeChanged,
                    displayText,
                    fingerprint);
        }

        private void saveMemo(
                String sessionId,
                String rawQuestion,
                int optCount,
                boolean shouldOffer,
                int paletteKey,
                boolean sessionRunning,
                boolean sessionWorking,
                String cachedFingerprint,
                String cleanQuestion) {
            this.memoValid = true;
            this.memoSessionId = sessionId;
            this.memoRawQuestion = rawQuestion;
            this.memoOptCount = optCount;
            this.memoShouldOffer = shouldOffer;
            this.memoPaletteKey = paletteKey;
            this.memoSessionRunning = sessionRunning;
            this.memoSessionWorking = sessionWorking;
            this.memoDismissedFingerprint = this.dismissedFingerprint;
            this.memoSubmittedSuppression = this.submittedSuppressionFingerprint;
            this.memoCachedFingerprint = cachedFingerprint;
            this.memoCleanQuestion = cleanQuestion;
        }
    }

    static int computeQuestionBannerPaletteKey(ThemePalette pal) {
        if (pal == null) {
            return 0;
        }
        int hash = 1;
        hash = 31 * hash + pal.amberTint;
        hash = 31 * hash + pal.amber;
        hash = 31 * hash + pal.textPrimary;
        return hash == 0 ? 1 : hash;
    }

    static int computeTabBadgePaletteKey(ThemePalette pal) {
        if (pal == null) {
            return 0;
        }
        int hash = pal.isLight ? 17 : 31;
        hash = 31 * hash + pal.amber;
        hash = 31 * hash + pal.accentCyan;
        hash = 31 * hash + pal.bgCarbon;
        hash = 31 * hash + pal.accentBlue;
        hash = 31 * hash + pal.textPrimary;
        return hash == 0 ? 1 : hash;
    }

    /**
     * Tracks session-list membership, per-session unread/lifecycle/question flags, and tab badge
     * palette so steady-state PTY frame batches on the active session skip clearing/rebuilding
     * {@code unreadSessionIds}, recounting live sessions, and re-binding tab badge chrome.
     */
    static final class SessionListChromeTracker {
        private static final long FLAG_RUNNING = 1L;
        private static final long FLAG_WORKING = 1L << 1;
        private static final long FLAG_NEEDS_INPUT = 1L << 2;
        private static final long FLAG_TASK_FINISHED = 1L << 3;
        private static final long FLAG_HAS_QUESTION = 1L << 4;
        private static final long FLAG_UNREAD = 1L << 5;

        private boolean valid = false;
        private String lastActiveSessionId = null;
        private int lastPaletteKey = Integer.MIN_VALUE;
        private int lastSize = 0;
        private String[] lastSessionIds = new String[0];
        private long[] lastSessionStates = new long[0];
        private long lastActiveRevision = -1L;

        void invalidate() {
            valid = false;
            lastActiveRevision = -1L;
        }

        void reset() {
            valid = false;
            lastActiveSessionId = null;
            lastPaletteKey = Integer.MIN_VALUE;
            lastSize = 0;
            lastSessionIds = new String[0];
            lastSessionStates = new long[0];
            lastActiveRevision = -1L;
        }

        static long packState(
                boolean running,
                boolean working,
                boolean needsInput,
                boolean taskFinished,
                boolean hasQuestion,
                boolean unread,
                int exitCode) {
            long flags = 0L;
            if (running) flags |= FLAG_RUNNING;
            if (working) flags |= FLAG_WORKING;
            if (needsInput) flags |= FLAG_NEEDS_INPUT;
            if (taskFinished) flags |= FLAG_TASK_FINISHED;
            if (hasQuestion) flags |= FLAG_HAS_QUESTION;
            if (unread) flags |= FLAG_UNREAD;
            return flags | ((long) exitCode << 32);
        }

        boolean needsRebuild(
                List<TerminalSessionModel> sessions,
                String activeSessionId,
                Set<String> alertedUnreadSessionIds,
                Map<String, Long> lastSeenRevisionBySession,
                String foregroundAlertTargetSessionId,
                int paletteKey,
                boolean force) {
            if (force || !valid) {
                return true;
            }
            if (paletteKey != lastPaletteKey
                    || !Objects.equals(activeSessionId, lastActiveSessionId)) {
                return true;
            }
            int size = sessions == null ? 0 : sessions.size();
            if (size != lastSize) {
                return true;
            }
            for (int i = 0; i < size; i++) {
                TerminalSessionModel s = sessions.get(i);
                if (s == null) {
                    return true;
                }
                String sid = s.sessionId();
                if (!Objects.equals(sid, lastSessionIds[i])) {
                    return true;
                }
                boolean working = s.isWorking();
                if (working
                        && (alertedUnreadSessionIds.contains(sid)
                                || sid.equals(foregroundAlertTargetSessionId))) {
                    return true;
                }
                boolean isActive = sid.equals(activeSessionId);
                boolean unread = false;
                if (!isActive) {
                    Long seen = lastSeenRevisionBySession.get(sid);
                    if (seen == null) {
                        return true;
                    }
                    long rev = s.buffer().outputRevision();
                    unread = rev > seen || alertedUnreadSessionIds.contains(sid);
                }
                long packed =
                        packState(
                                s.running(),
                                working,
                                s.needsInput(),
                                s.isTaskFinished(),
                                s.latestQuestionPrompt() != null,
                                unread,
                                s.exitCode());
                if (packed != lastSessionStates[i]) {
                    return true;
                }
            }
            return false;
        }

        void recordRebuilt(
                String[] sessionIds,
                long[] packedStates,
                String activeSessionId,
                int paletteKey,
                long activeRevision) {
            int size;
            if (sessionIds == null && packedStates == null) {
                size = 0;
            } else if (sessionIds == null
                    || packedStates == null
                    || sessionIds.length != packedStates.length) {
                throw new IllegalArgumentException(
                        "sessionIds and packedStates must both be null or have equal length");
            } else {
                size = sessionIds.length;
            }
            if (size == 0) {
                if (lastSessionIds.length != 0) {
                    lastSessionIds = new String[0];
                    lastSessionStates = new long[0];
                }
            } else {
                if (lastSessionIds.length != size) {
                    lastSessionIds = new String[size];
                    lastSessionStates = new long[size];
                }
                System.arraycopy(sessionIds, 0, lastSessionIds, 0, size);
                System.arraycopy(packedStates, 0, lastSessionStates, 0, size);
            }
            this.lastSize = size;
            this.lastActiveSessionId = activeSessionId;
            this.lastPaletteKey = paletteKey;
            this.lastActiveRevision = activeRevision;
            this.valid = true;
        }

        boolean shouldUpdateActiveSeenRevision(long activeRevision) {
            if (activeRevision == lastActiveRevision) {
                return false;
            }
            lastActiveRevision = activeRevision;
            return true;
        }
    }

    private TerminalUiKit() {}

    static int effectiveComposerWidthDp(int screenWidthDp) {
        int safeW = Math.max(0, screenWidthDp);
        if (safeW >= WIDE_RAIL_BREAKPOINT_DP) {
            return Math.max(0, safeW - VerticalTabDrawerView.RAIL_WIDTH_DP);
        }
        return safeW;
    }

    static boolean useTwoRowLineComposer(int screenWidthDp) {
        return effectiveComposerWidthDp(screenWidthDp) < COMPACT_COMPOSER_SINGLE_ROW_MIN_DP;
    }

    static int estimateComposerInputWidthDp(int screenWidthDp) {
        int colW = effectiveComposerWidthDp(screenWidthDp);
        int fixed =
                useTwoRowLineComposer(screenWidthDp)
                        ? COMPOSER_TWO_ROW_INPUT_FIXED_DP
                        : COMPOSER_SINGLE_ROW_FIXED_DP;
        return Math.max(0, colW - fixed);
    }

    static int dp(Context context, int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static int expandTouchTargetInsetPx(int currentSizePx, int minTargetPx) {
        long diff = (long) minTargetPx - Math.max(0, currentSizePx);
        return diff <= 0L ? 0 : (int) ((diff + 1L) / 2L);
    }

    static int[] computeVerticalPairHitBounds(
            int parentHeight,
            int topLeft,
            int topTop,
            int topRight,
            int topBottom,
            int botLeft,
            int botTop,
            int botRight,
            int botBottom,
            int extraVerticalPx) {
        int pad = Math.max(0, extraVerticalPx);
        int maxH = Math.max(0, parentHeight);
        int topT = (int) Math.max(0L, Math.min(maxH, (long) topTop - pad));
        int botB = (int) Math.max(0L, Math.min(maxH, (long) botBottom + pad));
        final int topB;
        final int botT;
        if (topBottom > botTop) {
            int mid = (int) (((long) topBottom + botTop) / 2L);
            topB = Math.max(topT, Math.min(maxH, mid));
            botT = Math.max(topB, Math.min(botB, mid));
        } else {
            topB = Math.max(topT, Math.min(maxH, topBottom));
            botT = Math.max(topB, Math.min(botB, botTop));
        }
        botB = Math.max(botT, botB);
        return new int[] {topLeft, topT, topRight, topB, botLeft, botT, botRight, botB};
    }

    static void installVerticalPairTouchDelegates(
            final ViewGroup ancestor,
            final View topChild,
            final View bottomChild,
            final int extraVerticalPx) {
        if (ancestor == null
                || topChild == null
                || bottomChild == null
                || extraVerticalPx <= 0) {
            return;
        }
        final VerticalPairTouchDelegate delegate =
                new VerticalPairTouchDelegate(ancestor, topChild, bottomChild, extraVerticalPx);
        ancestor.setTouchDelegate(delegate);
        ancestor.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) ->
                        delegate.updateBounds());
        ancestor.post(delegate::updateBounds);
    }

    private static final class VerticalPairTouchDelegate extends TouchDelegate {
        private final ViewGroup ancestor;
        private final View topChild;
        private final View bottomChild;
        private final int extraVerticalPx;
        private final Rect topRect = new Rect();
        private final Rect botRect = new Rect();
        private final Rect appliedTop = new Rect();
        private final Rect appliedBot = new Rect();
        private TouchDelegate topDelegate;
        private TouchDelegate botDelegate;
        private TouchDelegate activeDelegate;
        private View activeChild;

        VerticalPairTouchDelegate(
                ViewGroup ancestor, View topChild, View bottomChild, int extraVerticalPx) {
            super(new Rect(), topChild);
            this.ancestor = ancestor;
            this.topChild = topChild;
            this.bottomChild = bottomChild;
            this.extraVerticalPx = extraVerticalPx;
        }

        void updateBounds() {
            int ancestorH = ancestor.getHeight();
            if (ancestorH <= 0
                    || !measureChildInAncestor(topChild, topRect)
                    || !measureChildInAncestor(bottomChild, botRect)) {
                cancelActiveGesture();
                appliedTop.setEmpty();
                appliedBot.setEmpty();
                topDelegate = null;
                botDelegate = null;
                return;
            }
            int[] expanded =
                    computeVerticalPairHitBounds(
                            ancestorH,
                            topRect.left,
                            topRect.top,
                            topRect.right,
                            topRect.bottom,
                            botRect.left,
                            botRect.top,
                            botRect.right,
                            botRect.bottom,
                            extraVerticalPx);
            topRect.set(expanded[0], expanded[1], expanded[2], expanded[3]);
            botRect.set(expanded[4], expanded[5], expanded[6], expanded[7]);
            if (!topRect.equals(appliedTop) || topDelegate == null) {
                if (activeChild == topChild) {
                    cancelActiveGesture();
                }
                appliedTop.set(topRect);
                topDelegate = new TouchDelegate(new Rect(topRect), topChild);
            }
            if (!botRect.equals(appliedBot) || botDelegate == null) {
                if (activeChild == bottomChild) {
                    cancelActiveGesture();
                }
                appliedBot.set(botRect);
                botDelegate = new TouchDelegate(new Rect(botRect), bottomChild);
            }
        }

        private void cancelActiveGesture() {
            View child = activeChild;
            activeDelegate = null;
            activeChild = null;
            if (child != null) {
                long now = SystemClock.uptimeMillis();
                MotionEvent cancel =
                        MotionEvent.obtain(now, now, MotionEvent.ACTION_CANCEL, -1f, -1f, 0);
                try {
                    child.dispatchTouchEvent(cancel);
                } finally {
                    cancel.recycle();
                }
            }
        }

        private boolean measureChildInAncestor(View child, Rect outRect) {
            if (!child.isShown()
                    || !child.isEnabled()
                    || child.getWidth() <= 0
                    || child.getHeight() <= 0) {
                return false;
            }
            outRect.set(0, 0, child.getWidth(), child.getHeight());
            try {
                ancestor.offsetDescendantRectToMyCoords(child, outRect);
                return true;
            } catch (IllegalArgumentException ignored) {
                return false;
            }
        }

        @Override
        public boolean onTouchEvent(MotionEvent event) {
            int action = event.getActionMasked();
            int x = (int) event.getX();
            int y = (int) event.getY();
            if (action == MotionEvent.ACTION_DOWN) {
                if (activeChild != null) {
                    cancelActiveGesture();
                }
                if (topDelegate != null
                        && topChild.isShown()
                        && topChild.isEnabled()
                        && appliedTop.contains(x, y)) {
                    activeDelegate = topDelegate;
                    activeChild = topChild;
                } else if (botDelegate != null
                        && bottomChild.isShown()
                        && bottomChild.isEnabled()
                        && appliedBot.contains(x, y)) {
                    activeDelegate = botDelegate;
                    activeChild = bottomChild;
                }
            }
            if (activeChild != null && (!activeChild.isShown() || !activeChild.isEnabled())) {
                cancelActiveGesture();
                return false;
            }
            TouchDelegate target = activeDelegate;
            if (target == null) {
                return false;
            }
            boolean handled = target.onTouchEvent(event);
            if (action == MotionEvent.ACTION_UP
                    || action == MotionEvent.ACTION_CANCEL
                    || (action == MotionEvent.ACTION_DOWN && !handled)) {
                activeDelegate = null;
                activeChild = null;
            }
            return handled;
        }

        @Override
        public AccessibilityNodeInfo.TouchDelegateInfo getTouchDelegateInfo() {
            Map<Region, View> map = new HashMap<>(2);
            if (!appliedTop.isEmpty() && topChild.isShown() && topChild.isEnabled()) {
                map.put(new Region(appliedTop), topChild);
            }
            if (!appliedBot.isEmpty() && bottomChild.isShown() && bottomChild.isEnabled()) {
                map.put(new Region(appliedBot), bottomChild);
            }
            if (map.isEmpty()) {
                return super.getTouchDelegateInfo();
            }
            return new AccessibilityNodeInfo.TouchDelegateInfo(map);
        }
    }

    static GradientDrawable roundedSurface(
            int fillArgb, int radiusPx, int strokeWidthPx, int strokeArgb) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillArgb);
        gd.setCornerRadius(radiusPx);
        if (strokeWidthPx > 0 && (strokeArgb >>> 24) != 0) {
            gd.setStroke(strokeWidthPx, strokeArgb);
        }
        return gd;
    }

    static void applyCaliberTabularZero(TextView view) {
        CaliberTerminalComponents.applyTabularZero(view);
    }

    static long caliberMotionDurationMs(
            Context context,
            CaliberTerminalMotion.FrequencyZeroGate.PathKind pathKind,
            long nominalMs) {
        return CaliberTerminalMotion.FrequencyZeroGate.durationMs(
                pathKind, nominalMs, CaliberTerminalMotion.isReducedMotionEnabled(context));
    }

    static void applyPressedRipple(View view, ThemePalette palette, int radiusPx) {
        applyPressedRipple(view, palette, radiusPx, 0, 0);
    }

    static void applyPressedRipple(
            View view, ThemePalette palette, int radiusPx, int horizInsetPx, int vertInsetPx) {
        if (view == null) {
            return;
        }
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        int rippleArgb = pal.isLight ? 0x1F0F172A : 0x26FFFFFF;
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(0xFFFFFFFF);
        if (radiusPx < 0) {
            mask.setShape(GradientDrawable.OVAL);
        } else {
            mask.setCornerRadius(radiusPx);
        }
        Drawable shapedMask =
                (horizInsetPx > 0 || vertInsetPx > 0)
                        ? new InsetDrawable(mask, horizInsetPx, vertInsetPx, horizInsetPx, vertInsetPx)
                        : mask;
        view.setForeground(
                new RippleDrawable(ColorStateList.valueOf(rippleArgb), null, shapedMask));
    }

    static LinearLayout createModalHeaderRow(
            Context context,
            ThemePalette palette,
            String titleText,
            int titleColor,
            String closeContentDesc,
            View.OnClickListener onClose) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        return createModalHeaderRow(
                context,
                pal,
                titleText,
                titleColor,
                pal.textMuted,
                TextUtils.TruncateAt.END,
                closeContentDesc,
                onClose);
    }

    static LinearLayout createModalHeaderRow(
            Context context,
            ThemePalette palette,
            String titleText,
            int titleColor,
            int closeColor,
            TextUtils.TruncateAt titleEllipsize,
            String closeContentDesc,
            View.OnClickListener onClose) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        LinearLayout headerRow = new LinearLayout(context);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(context);
        title.setText(titleText);
        title.setTextColor(titleColor);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        title.setMaxLines(2);
        title.setEllipsize(titleEllipsize != null ? titleEllipsize : TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams titleLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titleLp.setMarginEnd(dp(context, 8));
        headerRow.addView(title, titleLp);

        int btnSize = dp(context, MIN_TOUCH_TARGET_DP);
        TextView closeBtn =
                createTopBarIconButton(context, "✕", closeColor, closeContentDesc);
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        applyPressedRipple(closeBtn, pal, dp(context, 12));
        closeBtn.setOnClickListener(onClose);
        headerRow.addView(closeBtn, new LinearLayout.LayoutParams(btnSize, btnSize));
        return headerRow;
    }

    static void addTopMarginView(LinearLayout parent, View child, int topMarginPx) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topMarginPx;
        parent.addView(child, lp);
    }

    static void addHudChildWithBottomMargin(LinearLayout hud, View child, int bottomMarginPx) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = bottomMarginPx;
        hud.addView(child, lp);
    }

    static void addSpacedBarButton(LinearLayout row, View btn) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        int marginPx =
                Math.max(4, Math.round(4f * btn.getResources().getDisplayMetrics().density));
        lp.setMarginEnd(marginPx);
        row.addView(btn, lp);
    }

    static TextView createTopBarIconButton(
            Context context, String symbol, int color, String contentDesc) {
        int minPx = dp(context, 48);
        TextView btn = new TextView(context);
        btn.setText(symbol);
        btn.setTextColor(color);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setMinWidth(minPx);
        btn.setMinimumWidth(minPx);
        btn.setMinHeight(minPx);
        btn.setMinimumHeight(minPx);
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static TextView createActionPillButton(
            Context context, String text, int fillArgb, int textArgb, int strokeArgb) {
        TextView btn = new TextView(context);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setEllipsize(TextUtils.TruncateAt.END);
        int minH = dp(context, 48);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setPadding(dp(context, 18), dp(context, 10), dp(context, 18), dp(context, 10));
        btn.setContentDescription(text);
        int strokeWidthPx = (strokeArgb >>> 24) == 0 ? 0 : dp(context, 1);
        btn.setBackground(
                roundedSurface(fillArgb, dp(context, 24), strokeWidthPx, strokeArgb));
        return btn;
    }

    static TextView createCompactBannerButton(
            Context context, String text, int fillArgb, int textArgb, int borderArgb) {
        TextView btn = new TextView(context);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        int minH = dp(context, 48);
        int minW = dp(context, 64);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setMinWidth(minW);
        btn.setMinimumWidth(minW);
        btn.setPadding(dp(context, 12), dp(context, 6), dp(context, 12), dp(context, 6));
        btn.setContentDescription(text);
        int strokeWidthPx = (borderArgb >>> 24) == 0 ? 0 : dp(context, 1);
        btn.setBackground(
                roundedSurface(fillArgb, dp(context, 12), strokeWidthPx, borderArgb));
        return btn;
    }

    static TextView createToolbarKeyButton(
            Context context,
            ThemePalette palette,
            String label,
            int minWidthPx,
            String contentDesc) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        TextView btn = new TextView(context);
        btn.setText(label);
        btn.setTextColor(pal.textPrimary);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        int minH = dp(context, 48);
        btn.setMinWidth(minWidthPx);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setPadding(dp(context, 8), dp(context, 6), dp(context, 8), dp(context, 6));
        btn.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        applyPressedRipple(btn, pal, dp(context, 12));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static ImageView createToolbarIconKeyButton(
            Context context,
            ThemePalette palette,
            Drawable icon,
            int minWidthPx,
            String contentDesc) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        ImageView btn = new ImageView(context);
        btn.setImageDrawable(icon);
        btn.setScaleType(ImageView.ScaleType.CENTER);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinimumHeight(dp(context, 48));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setPadding(dp(context, 8), dp(context, 6), dp(context, 8), dp(context, 6));
        btn.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        applyPressedRipple(btn, pal, dp(context, 12));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static EditText createStyledEditText(
            Context context, ThemePalette palette, String hint, String initialValue) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        EditText et = new EditText(context);
        et.setHint(hint);
        et.setText(initialValue);
        et.setHintTextColor(pal.textMuted);
        et.setTextColor(pal.textPrimary);
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        et.setSingleLine(true);
        et.setMinHeight(dp(context, 48));
        et.setPadding(dp(context, 12), dp(context, 10), dp(context, 12), dp(context, 10));
        et.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        return et;
    }

    static ScrollView wrapBottomSheetCardInScrollView(Context context, LinearLayout card) {
        ScrollView scroll = new ScrollView(context);
        scroll.setFillViewport(false);
        scroll.setVerticalScrollBarEnabled(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        scroll.addView(
                card,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        return scroll;
    }

    static void styleBottomSheetWindow(Dialog sheet) {
        Window win = sheet.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
    }

    static AlertDialog.Builder newThemedAlertDialogBuilder(
            Context context, ThemePalette palette) {
        int themeResId =
                (palette != null && palette.isLight)
                        ? android.R.style.Theme_Material_Light_Dialog_Alert
                        : android.R.style.Theme_Material_Dialog_Alert;
        return new AlertDialog.Builder(context, themeResId);
    }

    static boolean loadScreenPrivacyEnabled(Context context) {
        if (context == null) {
            return DEFAULT_SCREEN_PRIVACY_FLAG_SECURE;
        }
        try {
            return ThemePalette.appPrefs(context)
                    .getBoolean(
                            PREF_SCREEN_PRIVACY_FLAG_SECURE, DEFAULT_SCREEN_PRIVACY_FLAG_SECURE);
        } catch (RuntimeException ignored) {
            return DEFAULT_SCREEN_PRIVACY_FLAG_SECURE;
        }
    }

    static void saveScreenPrivacyEnabled(Context context, boolean enabled) {
        if (context == null) {
            return;
        }
        try {
            ThemePalette.appPrefs(context)
                    .edit()
                    .putBoolean(PREF_SCREEN_PRIVACY_FLAG_SECURE, enabled)
                    .apply();
        } catch (RuntimeException ignored) {
        }
    }

    static boolean loadClipboardAutoClearEnabled(Context context) {
        if (context == null) {
            return DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE;
        }
        try {
            return ThemePalette.appPrefs(context)
                    .getBoolean(
                            PREF_CLIPBOARD_AUTO_CLEAR_SENSITIVE,
                            DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE);
        } catch (RuntimeException ignored) {
            return DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE;
        }
    }

    static void saveClipboardAutoClearEnabled(Context context, boolean enabled) {
        if (context == null) {
            return;
        }
        try {
            ThemePalette.appPrefs(context)
                    .edit()
                    .putBoolean(PREF_CLIPBOARD_AUTO_CLEAR_SENSITIVE, enabled)
                    .apply();
        } catch (RuntimeException ignored) {
        }
    }

    static int updateWindowSecureFlag(int currentFlags, boolean enabled) {
        return enabled
                ? (currentFlags | WindowManager.LayoutParams.FLAG_SECURE)
                : (currentFlags & ~WindowManager.LayoutParams.FLAG_SECURE);
    }

    static void applyWindowPrivacy(Window window, boolean enabled) {
        if (window == null) {
            return;
        }
        WindowManager.LayoutParams attrs = window.getAttributes();
        int currentFlags = attrs != null ? attrs.flags : 0;
        int nextFlags = updateWindowSecureFlag(currentFlags, enabled);
        if (nextFlags != currentFlags || attrs == null) {
            window.setFlags(nextFlags, WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    static void applyWindowPrivacy(Window window, Context context) {
        applyWindowPrivacy(window, loadScreenPrivacyEnabled(context));
    }

    static byte[] generateClipboardSalt() {
        byte[] salt = new byte[CLIPBOARD_SALT_BYTES];
        CLIPBOARD_SALT_RANDOM.nextBytes(salt);
        return salt;
    }

    static String sha256HexUtf8(String text) {
        return saltedSha256HexUtf8(null, text);
    }

    static String saltedSha256HexUtf8(byte[] salt, String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            if (salt != null && salt.length > 0) {
                md.update(salt);
                md.update((byte) 0x00);
            }
            byte[] digest = md.digest(text.getBytes(StandardCharsets.UTF_8));
            char[] hex = new char[digest.length * 2];
            final char[] alphabet = "0123456789abcdef".toCharArray();
            for (int i = 0; i < digest.length; i++) {
                int b = digest[i] & 0xFF;
                hex[i * 2] = alphabet[b >>> 4];
                hex[i * 2 + 1] = alphabet[b & 0x0F];
            }
            return new String(hex);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static boolean shouldClearClipboardClip(
            String expectedLabel,
            byte[] expectedSalt,
            String expectedSha256Hex,
            String currentLabel,
            String currentText,
            int itemCount) {
        if (itemCount != 1) {
            return false;
        }
        if (expectedLabel == null || expectedLabel.isEmpty()) {
            return false;
        }
        if (expectedSha256Hex == null || expectedSha256Hex.isEmpty()) {
            return false;
        }
        if (!expectedLabel.equals(currentLabel)) {
            return false;
        }
        if (currentText == null || currentText.isEmpty()) {
            return false;
        }
        String currentSha256Hex = saltedSha256HexUtf8(expectedSalt, currentText);
        return MessageDigest.isEqual(
                expectedSha256Hex.getBytes(StandardCharsets.US_ASCII),
                currentSha256Hex.getBytes(StandardCharsets.US_ASCII));
    }

    static boolean shouldClearClipboardClip(
            String expectedLabel,
            String expectedSha256Hex,
            String currentLabel,
            String currentText,
            int itemCount) {
        return shouldClearClipboardClip(
                expectedLabel, null, expectedSha256Hex, currentLabel, currentText, itemCount);
    }

    static void cancelPendingClipboardAutoClear() {
        synchronized (CLIPBOARD_CLEAR_LOCK) {
            clipboardClearGeneration++;
            if (clipboardClearHandler != null && pendingClipboardClearRunnable != null) {
                clipboardClearHandler.removeCallbacks(pendingClipboardClearRunnable);
            }
            pendingClipboardClearRunnable = null;
            pendingClipboardClear = null;
        }
    }

    static void flushOverdueClipboardAutoClear(Context context) {
        if (context == null) {
            return;
        }
        final PendingClipboardClear pending;
        synchronized (CLIPBOARD_CLEAR_LOCK) {
            pending = pendingClipboardClear;
        }
        if (pending == null || SystemClock.elapsedRealtime() < pending.deadlineElapsedMs()) {
            return;
        }
        if (attemptClearClipboardIfStillMatches(context.getApplicationContext(), pending)) {
            synchronized (CLIPBOARD_CLEAR_LOCK) {
                if (pendingClipboardClear == pending) {
                    if (clipboardClearHandler != null && pendingClipboardClearRunnable != null) {
                        clipboardClearHandler.removeCallbacks(pendingClipboardClearRunnable);
                    }
                    pendingClipboardClearRunnable = null;
                    pendingClipboardClear = null;
                }
            }
        }
    }

    private static void scheduleClipboardAutoClear(
            final Context appCtx,
            final String expectedLabel,
            final byte[] expectedSalt,
            final String expectedSha256Hex) {
        if (appCtx == null || expectedSha256Hex == null || expectedSha256Hex.isEmpty()) {
            return;
        }
        synchronized (CLIPBOARD_CLEAR_LOCK) {
            if (clipboardClearHandler == null) {
                clipboardClearHandler = new Handler(Looper.getMainLooper());
            }
            if (pendingClipboardClearRunnable != null) {
                clipboardClearHandler.removeCallbacks(pendingClipboardClearRunnable);
            }
            final long gen = ++clipboardClearGeneration;
            final PendingClipboardClear pending =
                    new PendingClipboardClear(
                            SystemClock.elapsedRealtime() + CLIPBOARD_AUTO_CLEAR_DELAY_MS,
                            expectedLabel,
                            expectedSalt,
                            expectedSha256Hex);
            pendingClipboardClear = pending;
            Runnable task =
                    () -> {
                        synchronized (CLIPBOARD_CLEAR_LOCK) {
                            if (gen != clipboardClearGeneration
                                    || pendingClipboardClear != pending) {
                                return;
                            }
                            pendingClipboardClearRunnable = null;
                        }
                        if (attemptClearClipboardIfStillMatches(appCtx, pending)) {
                            synchronized (CLIPBOARD_CLEAR_LOCK) {
                                if (pendingClipboardClear == pending) {
                                    pendingClipboardClear = null;
                                }
                            }
                        }
                    };
            pendingClipboardClearRunnable = task;
            clipboardClearHandler.postDelayed(task, CLIPBOARD_AUTO_CLEAR_DELAY_MS);
        }
    }

    private static boolean attemptClearClipboardIfStillMatches(
            Context appCtx, PendingClipboardClear pending) {
        if (appCtx == null || pending == null || !loadClipboardAutoClearEnabled(appCtx)) {
            return true;
        }
        try {
            ClipboardManager cm =
                    (ClipboardManager) appCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) {
                return true;
            }
            ClipData current = cm.getPrimaryClip();
            if (current == null) {
                // On API 29+ unfocused apps may receive null; retain pending record for resume flush.
                return false;
            }
            int itemCount = current.getItemCount();
            if (itemCount != 1) {
                return true;
            }
            ClipData.Item item = current.getItemAt(0);
            if (item == null) {
                return true;
            }
            ClipDescription desc = current.getDescription();
            String currentLabel =
                    (desc != null && desc.getLabel() != null) ? desc.getLabel().toString() : null;
            CharSequence rawItem = item.getText();
            String currentText = rawItem != null ? rawItem.toString() : null;
            if (!shouldClearClipboardClip(
                    pending.expectedLabel(),
                    pending.expectedSalt(),
                    pending.expectedSha256Hex(),
                    currentLabel,
                    currentText,
                    itemCount)) {
                return true;
            }
            cm.clearPrimaryClip();
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static void copyToClipboard(Context context, String label, String value) {
        copyToClipboard(context, label, value, false);
    }

    static void copySensitiveToClipboard(Context context, String label, String value) {
        copyToClipboard(context, label, value, true);
    }

    static void copyToClipboard(Context context, String label, String value, boolean sensitive) {
        if (context == null) {
            return;
        }
        ClipboardManager cm =
                (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            String safeLabel = (label != null && !label.isEmpty()) ? label : "ChaosTerminal";
            String safeValue = value != null ? value : "";
            ClipData clip = ClipData.newPlainText(safeLabel, safeValue);
            if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
            }
            try {
                cm.setPrimaryClip(clip);
            } catch (RuntimeException ex) {
                Toast.makeText(context, "Failed to copy text to clipboard", Toast.LENGTH_SHORT)
                        .show();
                return;
            }
            cancelPendingClipboardAutoClear();
            boolean scheduledClear = false;
            if (sensitive && !safeValue.isEmpty() && loadClipboardAutoClearEnabled(context)) {
                byte[] salt = generateClipboardSalt();
                scheduleClipboardAutoClear(
                        context.getApplicationContext(),
                        safeLabel,
                        salt,
                        saltedSha256HexUtf8(salt, safeValue));
                scheduledClear = true;
            }
            String toastText =
                    scheduledClear
                            ? "Copied sensitive text (auto-clears in 60s when app has focus)"
                            : (sensitive
                                    ? "Copied sensitive text to clipboard"
                                    : "Copied to clipboard");
            Toast.makeText(context, toastText, Toast.LENGTH_SHORT).show();
        }
    }

    static String readPrimaryClipboardText(Context context) {
        return TerminalKeyDockController.readAllClipboardPlainText(context);
    }

    static String extractAndConsumeDeepLinkSessionId(
            Intent intent, TerminalWatchController watchController) {
        if (intent == null) {
            return null;
        }
        String raw = null;
        if (intent.hasExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID)) {
            raw = intent.getStringExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID);
            intent.removeExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID);
        } else if (TerminalWatchController.ACTION_OPEN_WATCHED_SESSION.equals(intent.getAction())) {
            Uri data = intent.getData();
            if (data != null
                    && "chaosterm".equals(data.getScheme())
                    && "session".equals(data.getHost())) {
                raw = data.getLastPathSegment();
            }
        }
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String trimmed = raw.trim();
        if (watchController != null) {
            watchController.dismissAlertForSession(trimmed);
        }
        return trimmed;
    }

    static boolean extractAndConsumeOpenQuestionSheetExtra(Intent intent) {
        if (intent == null || !intent.hasExtra(TerminalWatchController.EXTRA_OPEN_QUESTION_SHEET)) {
            return false;
        }
        boolean open =
                intent.getBooleanExtra(TerminalWatchController.EXTRA_OPEN_QUESTION_SHEET, false);
        intent.removeExtra(TerminalWatchController.EXTRA_OPEN_QUESTION_SHEET);
        return open;
    }

    static String formatTopSessionStatePillText(TerminalSessionModel active) {
        if (active == null) {
            return "Idle";
        }
        int activeSubs = active.cachedActiveSubagentCount();
        int totalSubs = active.cachedSubagents().size();
        if (active.needsInput()) {
            if (activeSubs > 0) {
                return "Needs Input · "
                        + activeSubs
                        + (activeSubs == 1 ? " subagent ▾" : " subagents ▾");
            }
            return "Needs Input ▾";
        }
        if (active.isWorking()) {
            if (activeSubs > 0) {
                return "Running · "
                        + activeSubs
                        + (activeSubs == 1 ? " subagent" : " subagents");
            }
            if (totalSubs > 0) {
                return "Running · "
                        + totalSubs
                        + (totalSubs == 1 ? " subagent" : " subagents");
            }
            return "Running";
        }
        if (active.isTaskFinished()) {
            if (totalSubs > 0) {
                return "Done · "
                        + totalSubs
                        + (totalSubs == 1 ? " subagent" : " subagents");
            }
            return "Done";
        }
        if (!active.running()) {
            return "Exited";
        }
        if (totalSubs > 0) {
            return "Idle · " + totalSubs + (totalSubs == 1 ? " subagent" : " subagents");
        }
        return "Idle";
    }

    static boolean isTopStatePillInteractive(TerminalSessionModel active) {
        return active != null && (active.needsInput() || active.latestQuestionPrompt() != null);
    }

    static String formatTopSubtitleContentDescription(
            String statePillText, String statusNote, boolean interactive) {
        boolean cwdVisible = statusNote != null && !statusNote.isEmpty();
        String base =
                cwdVisible
                        ? ("Session state: " + statePillText + ", " + statusNote)
                        : ("Session state: " + statePillText);
        return interactive ? (base + ", tap to answer") : base;
    }

    static int resolveTopStatePillMaxWidthDp(boolean compact, boolean cwdVisible) {
        if (compact) {
            return cwdVisible ? 72 : 112;
        }
        return cwdVisible ? 150 : 200;
    }

    static boolean shouldUseCompactTopBarChrome(int screenWidthDp, float fontScale) {
        return (screenWidthDp > 0 && screenWidthDp < 390) || fontScale > 1.2f;
    }

    static float cappedTopBarBadgeTextDp(float baseSp, float fontScale, float maxDp) {
        float safeScale = (fontScale > 0f) ? fontScale : 1.0f;
        return Math.min(maxDp, baseSp * safeScale);
    }

    static final class AccessibleButtonFrameLayout extends FrameLayout {
        private final String clickActionLabel;
        private final String longClickActionLabel;

        AccessibleButtonFrameLayout(
                Context context, String clickActionLabel, String longClickActionLabel) {
            super(context);
            this.clickActionLabel = clickActionLabel;
            this.longClickActionLabel = longClickActionLabel;
        }

        @Override
        public CharSequence getAccessibilityClassName() {
            return Button.class.getName();
        }

        @Override
        public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
            super.onInitializeAccessibilityNodeInfo(info);
            if (info == null) {
                return;
            }
            info.setClassName(Button.class.getName());
            if (clickActionLabel != null && !clickActionLabel.isEmpty()) {
                info.addAction(
                        new AccessibilityNodeInfo.AccessibilityAction(
                                AccessibilityNodeInfo.ACTION_CLICK, clickActionLabel));
            }
            if (longClickActionLabel != null && !longClickActionLabel.isEmpty()) {
                info.addAction(
                        new AccessibilityNodeInfo.AccessibilityAction(
                                AccessibilityNodeInfo.ACTION_LONG_CLICK, longClickActionLabel));
            }
        }
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.R)
    private static final class Api30AccessibilityHelper {
        static void setStateDescription(View view, CharSequence stateDescription) {
            view.setStateDescription(stateDescription);
        }
    }

    static void applyViewStateDescription(View view, CharSequence stateDesc) {
        if (view != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30AccessibilityHelper.setStateDescription(view, stateDesc);
        }
    }

    /**
     * Minimalist v3.5.0 Top App Bar, Status Banners (Offline / Error / Partial / Handshake),
     * Foreground Alert HUD chip, Empty / Loading cards, and responsive workspace split container
     * with Light & Dark palette support.
     */
    static final class WorkspaceChromeViews {

        interface ChromeActions {
            void onToggleDrawer();

            void onQuickNewTerminal();

            void onCustomNewTerminal();

            void onRenameActiveSession();

            void onOpenMultiLineCopy();

            void onOpenSettings();

            void onRetryReconnectNow();

            void onSelectAlertedSession(String sessionId);

            default void onSelectAlertedSession(String sessionId, boolean openQuestionSheet) {
                onSelectAlertedSession(sessionId);
            }

            default void onTopStatePillTapped() {}

            default void onOpenActiveQuestionSheet() {}
        }

        private final Activity activity;
        private final ChromeActions actions;

        FrameLayout workspaceOverlayRoot;
        LinearLayout workspaceHorizontalSplit;
        LinearLayout mainTerminalColumn;
        FrameLayout viewportFrame;

        LinearLayout topAppBarLayout;
        View topBarBorderView;
        FrameLayout tabBtnTouch;
        LinearLayout topTitleCol;
        ImageView topCopyBtn;
        ImageView topQuickAddBtn;
        ImageView topSettingsBtn;
        TextView tabCounterSquareText;
        GradientDrawable tabCounterSquareBg;
        View unreadTabDotView;
        GradientDrawable unreadTabDotBg;
        boolean lastAnyUnreadNeedsInput;
        TextView topSessionTitleView;
        LinearLayout topSubtitleRow;
        TextView topSessionStatePillView;
        GradientDrawable topSessionStatePillBg;
        TextView topSessionCwdView;
        private boolean lastTopBarCompact = false;
        private int lastTopStatePillMaxWidthKey = -1;
        private boolean lastTopSubtitleInteractive = false;
        private final View.OnClickListener topSubtitleClickListener;

        TextView foregroundAlertHudChip;
        GradientDrawable foregroundAlertHudBg;
        private String foregroundAlertTargetSessionId = null;
        private boolean foregroundAlertOpenQuestionSheet = false;
        private final Runnable hideForegroundAlertHudRunnable = this::dismissForegroundAlertHudChip;

        LinearLayout agentQuestionBannerView;
        GradientDrawable agentQuestionBannerBg;
        TextView agentQuestionBannerText;
        TextView agentQuestionAnswerBtn;
        TextView agentQuestionDismissBtn;
        private final AgentQuestionBannerPolicy agentQuestionBannerPolicy =
                new AgentQuestionBannerPolicy(SystemClock::uptimeMillis);
        private final Runnable debouncedHideQuestionBannerRunnable =
                () -> {
                    if (agentQuestionBannerPolicy.onDebouncedHideTimerFired()) {
                        applyAgentQuestionBannerVisibility(View.GONE);
                    }
                };
        private TerminalSessionModel lastBannerActive;
        private ThemePalette lastBannerPalette;
        private final Runnable debouncedShowQuestionBannerRunnable =
                () -> bindAgentQuestionBanner(lastBannerActive, lastBannerPalette);
        private boolean headerSlotSyncPosted = false;
        private final Runnable syncHeaderSlotVisibilityRunnable =
                () -> {
                    headerSlotSyncPosted = false;
                    syncHeaderSlotVisibility();
                };

        LinearLayout topHandshakeBannerView;
        TextView topHandshakeBannerText;

        LinearLayout offlineBannerView;
        TextView offlineBannerText;
        TextView offlineRetryBtn;
        CaliberAsyncAction.ExistingButtonBinding offlineRetryAction;
        private long activeOfflineRetryToken = 0L;
        LinearLayout topHudHeaderSlot;
        LinearLayout partialReplayBannerView;
        TextView partialReplayLabel;
        TextView partialReplayDismissBtn;
        private ViewportScrollAndZoomController boundViewportController;
        private boolean partialReplayActiveDesired = false;
        private boolean partialBannerDismissed = false;
        private String activePartialBannerSessionId = null;
        private long activePartialBannerReplayGen = -1L;
        private final java.util.Map<String, Long> dismissedPartialBannerGenBySession =
                new java.util.HashMap<>();
        private final Runnable autoDismissPartialBannerRunnable =
                () -> {
                    markActivePartialBannerDismissed();
                    if (boundViewportController != null) {
                        boundViewportController.suppressNextHeaderHeightResizeForZeroSigwinchPill();
                        boundViewportController.setPartialReplayInlineIndicator(false);
                    }
                    if (partialReplayBannerView != null) {
                        partialReplayBannerView.setVisibility(View.GONE);
                    }
                    syncHeaderSlotVisibility();
                };
        LinearLayout errorBannerView;
        TextView errorBannerText;
        TextView errorDismissBtn;

        LinearLayout emptySessionsCard;
        TextView emptyTitleView;
        TextView emptySubView;
        TextView emptySpawnBtn;
        LinearLayout loadingHandshakeCard;
        TextView loadingHandshakeTitleView;
        TextView loadingHandshakeEndpointText;
        LinearLayout syncSpinnerPill;
        GradientDrawable syncSpinnerPillBg;
        TextView syncSpinnerPillText;

        private String lastRenderedTitle = null;
        private String lastRenderedCwdMeta = null;
        private String lastRenderedTopStatePill = null;

        WorkspaceChromeViews(Activity activity, ChromeActions actions) {
            this.activity = activity;
            this.actions = actions;
            this.topSubtitleClickListener = v -> this.actions.onTopStatePillTapped();
        }

        String foregroundAlertTargetSessionId() {
            return foregroundAlertTargetSessionId;
        }

        private void markActivePartialBannerDismissed() {
            this.partialBannerDismissed = true;
            this.partialReplayActiveDesired = false;
            if (activePartialBannerSessionId != null && !activePartialBannerSessionId.isEmpty()) {
                dismissedPartialBannerGenBySession.put(
                        activePartialBannerSessionId, activePartialBannerReplayGen);
            }
        }

        boolean isPartialBannerDismissed() {
            return partialBannerDismissed;
        }

        boolean isPartialBannerDismissedForSession(String sessionId, long replayGeneration) {
            this.activePartialBannerSessionId = sessionId;
            this.activePartialBannerReplayGen = replayGeneration;
            if (sessionId == null || sessionId.isEmpty()) {
                return partialBannerDismissed;
            }
            Long dismissedGen = dismissedPartialBannerGenBySession.get(sessionId);
            boolean dismissed = dismissedGen != null && dismissedGen.longValue() == replayGeneration;
            this.partialBannerDismissed = dismissed;
            return dismissed;
        }

        void resetPartialBannerDismissed() {
            resetPartialBannerDismissedForSession(activePartialBannerSessionId);
        }

        void resetPartialBannerDismissedForSession(String sessionId) {
            this.partialBannerDismissed = false;
            this.partialReplayActiveDesired = false;
            if (sessionId != null && !sessionId.isEmpty()) {
                dismissedPartialBannerGenBySession.remove(sessionId);
                this.activePartialBannerSessionId = sessionId;
                this.activePartialBannerReplayGen = -1L;
            }
            if (boundViewportController != null) {
                boundViewportController.setPartialReplayInlineIndicator(false);
            }
            if (topHudHeaderSlot != null) {
                topHudHeaderSlot.removeCallbacks(autoDismissPartialBannerRunnable);
            }
            if (partialReplayBannerView != null) {
                partialReplayBannerView.removeCallbacks(autoDismissPartialBannerRunnable);
            }
        }

        private void reconcilePartialReplayAndUltrawideBanners() {
            if (partialReplayBannerView == null) {
                return;
            }
            boolean effectiveShow = partialReplayActiveDesired && !partialBannerDismissed;
            boolean inlineInUltrawide =
                    effectiveShow
                            && boundViewportController != null
                            && boundViewportController.isUltrawideSyncStripVisible();
            if (boundViewportController != null) {
                boundViewportController.setPartialReplayInlineIndicator(effectiveShow);
            }
            int desiredBannerVis =
                    (effectiveShow && !inlineInUltrawide) ? View.VISIBLE : View.GONE;
            if (partialReplayBannerView.getVisibility() != desiredBannerVis) {
                if (boundViewportController != null) {
                    boundViewportController.suppressNextHeaderHeightResizeForZeroSigwinchPill();
                }
                partialReplayBannerView.setVisibility(desiredBannerVis);
            }
            syncHeaderSlotVisibility();
        }

        void syncHeaderSlotVisibility() {
            if (topHudHeaderSlot == null) {
                return;
            }
            boolean anyVis = false;
            for (int i = 0, n = topHudHeaderSlot.getChildCount(); i < n; i++) {
                View c = topHudHeaderSlot.getChildAt(i);
                if (c != null && c.getVisibility() == View.VISIBLE) {
                    anyVis = true;
                    break;
                }
            }
            int desired = anyVis ? View.VISIBLE : View.GONE;
            if (topHudHeaderSlot.getVisibility() != desired) {
                if (topHudHeaderSlot.isInLayout()) {
                    if (!headerSlotSyncPosted) {
                        headerSlotSyncPosted = true;
                        if (!topHudHeaderSlot.post(syncHeaderSlotVisibilityRunnable)) {
                            headerSlotSyncPosted = false;
                        }
                    }
                } else {
                    topHudHeaderSlot.setVisibility(desired);
                }
            }
        }

        void invalidateCachedTitle() {
            this.lastRenderedTitle = null;
        }

        void onDestroyCleanup() {
            headerSlotSyncPosted = false;
            if (foregroundAlertHudChip != null) {
                foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
            }
            if (agentQuestionBannerView != null) {
                agentQuestionBannerView.removeCallbacks(debouncedHideQuestionBannerRunnable);
            }
            if (topHudHeaderSlot != null) {
                topHudHeaderSlot.removeCallbacks(syncHeaderSlotVisibilityRunnable);
                topHudHeaderSlot.removeCallbacks(autoDismissPartialBannerRunnable);
            }
            if (partialReplayBannerView != null) {
                partialReplayBannerView.removeCallbacks(autoDismissPartialBannerRunnable);
            }
            dismissedPartialBannerGenBySession.clear();
        }

        FrameLayout buildAuthenticatedWorkspace(
                ThemePalette pal,
                VerticalTabDrawerView drawer,
                ViewportScrollAndZoomController viewportController,
                TerminalKeyDockController keyDockController,
                TerminalCopySheetController copySheetController) {
            int match = ViewGroup.LayoutParams.MATCH_PARENT;
            workspaceOverlayRoot = new FrameLayout(activity);
            workspaceOverlayRoot.setBackgroundColor(pal.bgVoid);

            workspaceHorizontalSplit = new LinearLayout(activity);
            workspaceHorizontalSplit.setOrientation(LinearLayout.HORIZONTAL);
            workspaceOverlayRoot.addView(
                    workspaceHorizontalSplit, new FrameLayout.LayoutParams(match, match));

            mainTerminalColumn = new LinearLayout(activity);
            mainTerminalColumn.setOrientation(LinearLayout.VERTICAL);
            mainTerminalColumn.setBackgroundColor(pal.bgVoid);
            workspaceHorizontalSplit.addView(
                    mainTerminalColumn, new LinearLayout.LayoutParams(0, match, 1f));

            mainTerminalColumn.addView(buildTopAppBar(pal));
            mainTerminalColumn.addView(
                    buildTopBarDivider(pal), new LinearLayout.LayoutParams(match, d(1)));
            mainTerminalColumn.addView(buildOfflineBanner(pal));
            mainTerminalColumn.addView(buildErrorBanner(pal));
            mainTerminalColumn.addView(
                    buildTopHudHeaderSlot(pal, viewportController, copySheetController),
                    new LinearLayout.LayoutParams(match, ViewGroup.LayoutParams.WRAP_CONTENT));
            mainTerminalColumn.addView(
                    buildTerminalViewportFrame(
                            pal, viewportController, keyDockController),
                    new LinearLayout.LayoutParams(match, 0, 1f));
            mainTerminalColumn.addView(keyDockController.buildComposerDock());

            workspaceOverlayRoot.addView(drawer);
            viewportController.installGestures();
            return workspaceOverlayRoot;
        }

        private LinearLayout buildTopHudHeaderSlot(
                ThemePalette pal,
                ViewportScrollAndZoomController viewportController,
                TerminalCopySheetController copySheetController) {
            int match = ViewGroup.LayoutParams.MATCH_PARENT;
            int wrap = ViewGroup.LayoutParams.WRAP_CONTENT;
            this.boundViewportController = viewportController;
            topHudHeaderSlot = new LinearLayout(activity);
            topHudHeaderSlot.setOrientation(LinearLayout.VERTICAL);
            topHudHeaderSlot.setBackgroundColor(pal.bgCarbon);
            topHudHeaderSlot.setPadding(d(8), d(2), d(8), d(2));
            addHudChildWithBottomMargin(
                    topHudHeaderSlot, copySheetController.buildFindInScrollbackHudBar(), d(2));
            addHudChildWithBottomMargin(topHudHeaderSlot, buildForegroundAlertHudChip(pal), d(2));
            addHudChildWithBottomMargin(topHudHeaderSlot, buildTopHandshakeIndicatorBanner(pal), d(2));
            addHudChildWithBottomMargin(topHudHeaderSlot, buildPartialReplayBanner(pal), d(2));
            topHudHeaderSlot.addView(
                    viewportController.buildUltrawideSyncBanner(),
                    new LinearLayout.LayoutParams(match, wrap));
            viewportController.setOnUltrawideVisibilityChangedCallback(
                    this::reconcilePartialReplayAndUltrawideBanners);
            topHudHeaderSlot.setVisibility(View.GONE);
            return topHudHeaderSlot;
        }

        private FrameLayout buildTerminalViewportFrame(
                ThemePalette pal,
                ViewportScrollAndZoomController viewportController,
                TerminalKeyDockController keyDockController) {
            int match = ViewGroup.LayoutParams.MATCH_PARENT;
            int wrap = ViewGroup.LayoutParams.WRAP_CONTENT;
            viewportFrame = new FrameLayout(activity);
            viewportFrame.setBackgroundColor(pal.terminalBg);
            viewportFrame.addView(
                    viewportController.createTerminalListView(),
                    new FrameLayout.LayoutParams(match, match));

            FrameLayout.LayoutParams emptyLp =
                    new FrameLayout.LayoutParams(wrap, wrap, Gravity.CENTER);
            emptyLp.setMargins(d(24), d(24), d(24), d(24));
            viewportFrame.addView(buildEmptySessionsCard(pal), emptyLp);
            viewportFrame.addView(
                    buildLoadingHandshakeCard(pal),
                    new FrameLayout.LayoutParams(wrap, wrap, Gravity.CENTER));

            // ADV1-UX-02A, ADV2-UX-02 & ADV2-UX-04: Zero-SIGWINCH top overlay stacks Sync pill below banner.
            LinearLayout topViewportOverlay = new LinearLayout(activity);
            topViewportOverlay.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams questionBannerLp =
                    new LinearLayout.LayoutParams(match, wrap);
            questionBannerLp.bottomMargin = d(4);
            topViewportOverlay.addView(buildAgentQuestionBanner(pal), questionBannerLp);
            LinearLayout.LayoutParams syncPillLp = new LinearLayout.LayoutParams(wrap, wrap);
            syncPillLp.gravity = Gravity.END;
            topViewportOverlay.addView(buildSyncSpinnerPill(pal), syncPillLp);
            FrameLayout.LayoutParams topOverlayLp =
                    new FrameLayout.LayoutParams(match, wrap, Gravity.TOP);
            topOverlayLp.setMargins(d(8), d(6), d(8), 0);
            viewportFrame.addView(topViewportOverlay, topOverlayLp);

            LinearLayout bottomHudOverlay = new LinearLayout(activity);
            bottomHudOverlay.setOrientation(LinearLayout.VERTICAL);
            bottomHudOverlay.setPadding(d(8), 0, d(8), d(6));
            TextView echoChip = keyDockController.buildLastCommandEchoChipOverlay();
            addHudChildWithBottomMargin(bottomHudOverlay, echoChip, d(4));
            LinearLayout chordRow = keyDockController.buildArmedChordHudOverlay();
            bottomHudOverlay.addView(chordRow, new LinearLayout.LayoutParams(match, wrap));
            viewportFrame.addView(
                    bottomHudOverlay, new FrameLayout.LayoutParams(match, wrap, Gravity.BOTTOM));

            FrameLayout.LayoutParams jumpLp =
                    new FrameLayout.LayoutParams(wrap, wrap, Gravity.BOTTOM | Gravity.END);
            jumpLp.setMarginEnd(d(12));
            jumpLp.bottomMargin = d(8);
            viewportFrame.addView(viewportController.buildJumpLatestButton(), jumpLp);

            viewportController.bindViewportContainers(
                    viewportFrame, topHudHeaderSlot, bottomHudOverlay, echoChip, chordRow, jumpLp);
            return viewportFrame;
        }

        void updateResponsiveRailPlacement(Configuration cfg, VerticalTabDrawerView drawer) {
            if (drawer == null || workspaceHorizontalSplit == null || workspaceOverlayRoot == null) {
                return;
            }
            boolean wideMode = cfg != null && cfg.screenWidthDp >= WIDE_RAIL_BREAKPOINT_DP;
            ViewGroup currentParent = (ViewGroup) drawer.getParent();
            ViewGroup targetParent = wideMode ? workspaceHorizontalSplit : workspaceOverlayRoot;
            if (currentParent != targetParent) {
                if (currentParent != null) {
                    currentParent.removeView(drawer);
                }
                if (wideMode) {
                    workspaceHorizontalSplit.addView(
                            drawer,
                            0,
                            new LinearLayout.LayoutParams(
                                    d(VerticalTabDrawerView.RAIL_WIDTH_DP),
                                    ViewGroup.LayoutParams.MATCH_PARENT));
                } else {
                    workspaceOverlayRoot.addView(
                            drawer,
                            new FrameLayout.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                    ViewGroup.LayoutParams.MATCH_PARENT));
                }
            }
            drawer.setPinnedMode(wideMode);
        }

        View buildTopAppBar(ThemePalette pal) {
            topAppBarLayout = new LinearLayout(activity);
            topAppBarLayout.setOrientation(LinearLayout.HORIZONTAL);
            topAppBarLayout.setGravity(Gravity.CENTER_VERTICAL);
            topAppBarLayout.setBackgroundColor(pal.bgCarbon);
            topAppBarLayout.setPadding(d(6), d(4), d(6), d(4));
            topAppBarLayout.setMinimumHeight(d(54));

            tabBtnTouch =
                    new AccessibleButtonFrameLayout(
                            activity, "toggle session tab drawer", "open new terminal");
            tabBtnTouch.setMinimumWidth(d(48));
            tabBtnTouch.setMinimumHeight(d(48));
            tabBtnTouch.setContentDescription(
                    "Terminal session tabs. Tap to toggle drawer, long press for new terminal");
            applyViewStateDescription(tabBtnTouch, "0 tabs");
            tabBtnTouch.setOnClickListener(v -> actions.onToggleDrawer());
            tabBtnTouch.setOnLongClickListener(
                    v -> {
                        v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                        actions.onQuickNewTerminal();
                        return true;
                    });

            tabCounterSquareText = new TextView(activity);
            tabCounterSquareText.setText("0");
            applyCaliberTabularZero(tabCounterSquareText);
            tabCounterSquareText.setTextColor(pal.textPrimary);
            tabCounterSquareText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tabCounterSquareText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            tabCounterSquareText.setGravity(Gravity.CENTER);
            tabCounterSquareText.setSingleLine(true);
            tabCounterSquareBg = new GradientDrawable();
            tabCounterSquareBg.setColor(pal.bgElevated);
            tabCounterSquareBg.setCornerRadius(d(7));
            tabCounterSquareBg.setStroke(Math.max(2, d(2)), pal.accentBlue);
            tabCounterSquareText.setBackground(tabCounterSquareBg);
            tabBtnTouch.addView(
                    tabCounterSquareText,
                    new FrameLayout.LayoutParams(d(26), d(26), Gravity.CENTER));

            unreadTabDotView = new View(activity);
            unreadTabDotBg = new GradientDrawable();
            unreadTabDotBg.setShape(GradientDrawable.OVAL);
            unreadTabDotBg.setColor(pal.statusRunningDot());
            unreadTabDotBg.setStroke(Math.max(2, d(1)), pal.bgCarbon);
            unreadTabDotView.setBackground(unreadTabDotBg);
            unreadTabDotView.setVisibility(View.GONE);
            FrameLayout.LayoutParams dotLp =
                    new FrameLayout.LayoutParams(d(9), d(9), Gravity.TOP | Gravity.END);
            dotLp.setMargins(0, d(8), d(8), 0);
            tabBtnTouch.addView(unreadTabDotView, dotLp);
            topAppBarLayout.addView(tabBtnTouch, new LinearLayout.LayoutParams(d(48), d(48)));

            float density = activity.getResources().getDisplayMetrics().density;
            topTitleCol = new LinearLayout(activity);
            topTitleCol.setOrientation(LinearLayout.HORIZONTAL);
            topTitleCol.setGravity(Gravity.CENTER_VERTICAL);
            topTitleCol.setPadding(d(4), d(1), d(6), d(1));

            topSessionTitleView = new TextView(activity);
            topSessionTitleView.setText("ChaosTerminal");
            topSessionTitleView.setTextColor(pal.textPrimary);
            topSessionTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            topSessionTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
            topSessionTitleView.setSingleLine(true);
            topSessionTitleView.setEllipsize(TextUtils.TruncateAt.END);
            topSessionTitleView.setPadding(0, d(2), d(4), d(1));
            topSessionTitleView.setClickable(true);
            topSessionTitleView.setFocusable(true);
            topSessionTitleView.setContentDescription("Active session title. Tap to rename session");
            topSessionTitleView.setOnClickListener(v -> actions.onRenameActiveSession());
            LinearLayout.LayoutParams titleLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            titleLp.gravity = Gravity.CENTER_VERTICAL;
            topTitleCol.addView(topSessionTitleView, titleLp);

            topSubtitleRow = new LinearLayout(activity);
            topSubtitleRow.setOrientation(LinearLayout.HORIZONTAL);
            topSubtitleRow.setGravity(Gravity.CENTER_VERTICAL);
            topSubtitleRow.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));
            topSubtitleRow.setOnClickListener(null);
            topSubtitleRow.setClickable(false);
            topSubtitleRow.setFocusable(false);
            LinearLayout.LayoutParams subtitleRowLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            subtitleRowLp.topMargin = d(1);

            topSessionStatePillView = new TextView(activity);
            topSessionStatePillView.setText("Idle");
            topSessionStatePillView.setTextColor(pal.textMuted);
            topSessionStatePillView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            topSessionStatePillView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            topSessionStatePillView.setSingleLine(true);
            topSessionStatePillView.setEllipsize(TextUtils.TruncateAt.END);
            topSessionStatePillView.setGravity(Gravity.CENTER_VERTICAL);
            topSessionStatePillView.setMinHeight(d(MIN_TOUCH_TARGET_DP));
            topSessionStatePillView.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));
            int pillVInset = d(TOP_STATE_PILL_VERTICAL_INSET_DP);
            topSessionStatePillBg = new GradientDrawable();
            topSessionStatePillBg.setColor(pal.bgElevated);
            topSessionStatePillBg.setCornerRadius(d(7));
            topSessionStatePillBg.setStroke(d(1), pal.divider);
            topSessionStatePillView.setBackground(
                    new InsetDrawable(topSessionStatePillBg, 0, pillVInset, 0, pillVInset));
            topSessionStatePillView.setPadding(d(8), pillVInset, d(8), pillVInset);
            topSessionStatePillView.setClickable(false);
            topSessionStatePillView.setFocusable(false);
            topSessionStatePillView.setImportantForAccessibility(
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            topSessionStatePillView.setVisibility(View.GONE);
            LinearLayout.LayoutParams statePillLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            statePillLp.setMarginEnd(d(6));
            topSubtitleRow.addView(topSessionStatePillView, statePillLp);

            topSessionCwdView = new TextView(activity);
            topSessionCwdView.setTextColor(pal.textMuted);
            topSessionCwdView.setTypeface(Typeface.MONOSPACE);
            topSessionCwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            topSessionCwdView.setSingleLine(true);
            topSessionCwdView.setEllipsize(TextUtils.TruncateAt.END);
            topSessionCwdView.setVisibility(View.GONE);
            topSubtitleRow.addView(
                    topSessionCwdView,
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));
            topTitleCol.addView(topSubtitleRow, subtitleRowLp);
            topAppBarLayout.addView(
                    topTitleCol,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            topCopyBtn = new ImageView(activity);
            topCopyBtn.setScaleType(ImageView.ScaleType.CENTER);
            topCopyBtn.setImageDrawable(
                    TerminalVectorIcons.createCopyDrawable(density, pal.textMuted));
            topCopyBtn.setContentDescription("Copy terminal lines unbroken");
            topCopyBtn.setClickable(true);
            topCopyBtn.setFocusable(true);
            topCopyBtn.setOnClickListener(v -> actions.onOpenMultiLineCopy());
            topAppBarLayout.addView(topCopyBtn, new LinearLayout.LayoutParams(d(48), d(48)));

            topQuickAddBtn = new ImageView(activity);
            topQuickAddBtn.setScaleType(ImageView.ScaleType.CENTER);
            topQuickAddBtn.setImageDrawable(
                    TerminalVectorIcons.createPlusDrawable(density, pal.accentCyan));
            topQuickAddBtn.setContentDescription("New terminal. Long press for custom options");
            topQuickAddBtn.setClickable(true);
            topQuickAddBtn.setFocusable(true);
            topQuickAddBtn.setOnClickListener(v -> actions.onQuickNewTerminal());
            topQuickAddBtn.setOnLongClickListener(
                    v -> {
                        actions.onCustomNewTerminal();
                        return true;
                    });
            topAppBarLayout.addView(topQuickAddBtn, new LinearLayout.LayoutParams(d(48), d(48)));

            topSettingsBtn = new ImageView(activity);
            topSettingsBtn.setScaleType(ImageView.ScaleType.CENTER);
            topSettingsBtn.setImageDrawable(
                    TerminalVectorIcons.createSettingsGearDrawable(density, pal.textMuted));
            topSettingsBtn.setContentDescription("Settings");
            topSettingsBtn.setClickable(true);
            topSettingsBtn.setFocusable(true);
            topSettingsBtn.setOnClickListener(v -> actions.onOpenSettings());
            topAppBarLayout.addView(topSettingsBtn, new LinearLayout.LayoutParams(d(48), d(48)));

            applyResponsiveChrome(activity.getResources().getConfiguration());
            return topAppBarLayout;
        }

        View buildTopBarDivider(ThemePalette pal) {
            topBarBorderView = new View(activity);
            topBarBorderView.setBackgroundColor(pal.divider);
            return topBarBorderView;
        }

        LinearLayout buildOfflineBanner(ThemePalette pal) {
            offlineBannerView = new LinearLayout(activity);
            offlineBannerView.setOrientation(LinearLayout.HORIZONTAL);
            offlineBannerView.setGravity(Gravity.CENTER_VERTICAL);
            offlineBannerView.setBackgroundColor(pal.redTint);
            offlineBannerView.setPadding(d(12), d(4), d(8), d(4));
            offlineBannerView.setVisibility(View.GONE);
            CaliberTerminalMotion.ConfirmPulse.disableClipping(offlineBannerView);

            offlineBannerText = new TextView(activity);
            offlineBannerText.setText("mTLS tunnel offline - reconnecting...");
            offlineBannerText.setTextColor(pal.textPrimary);
            offlineBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            offlineBannerText.setMaxLines(2);
            offlineBannerText.setEllipsize(TextUtils.TruncateAt.END);
            offlineBannerView.addView(
                    offlineBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            offlineRetryBtn =
                    createCompactBannerButton(
                            activity, "Retry Now", pal.jumpPillFill, pal.jumpPillText, 0);
            offlineRetryBtn.setBackground(roundedSurface(pal.jumpPillFill, d(12), 0, 0));
            offlineRetryBtn.setContentDescription("Retry mTLS tunnel connection immediately");
            offlineRetryAction =
                    new CaliberAsyncAction.ExistingButtonBinding(
                            offlineRetryBtn, null, "Retry Now", "Retrying...");
            offlineRetryBtn.setOnClickListener(
                    v -> {
                        long token = offlineRetryAction.tryStart();
                        if (token == 0L) {
                            return;
                        }
                        activeOfflineRetryToken = token;
                        actions.onRetryReconnectNow();
                    });
            offlineBannerView.addView(offlineRetryBtn);
            return offlineBannerView;
        }

        void completeOfflineRetrySuccess() {
            if (offlineRetryAction != null && activeOfflineRetryToken != 0L) {
                long token = activeOfflineRetryToken;
                activeOfflineRetryToken = 0L;
                offlineRetryAction.controller.completeSuccess(token);
            }
        }

        void completeOfflineRetryError(String reason) {
            if (offlineRetryAction != null && activeOfflineRetryToken != 0L) {
                long token = activeOfflineRetryToken;
                activeOfflineRetryToken = 0L;
                offlineRetryAction.controller.completeError(token, reason);
            }
        }

        void resetOfflineRetry() {
            activeOfflineRetryToken = 0L;
            if (offlineRetryAction != null) {
                offlineRetryAction.controller.reset();
            }
        }

        void detachAsyncActions() {
            activeOfflineRetryToken = 0L;
            if (offlineRetryAction != null) {
                offlineRetryAction.detach();
            }
        }

        LinearLayout buildErrorBanner(ThemePalette pal) {
            errorBannerView = new LinearLayout(activity);
            errorBannerView.setOrientation(LinearLayout.HORIZONTAL);
            errorBannerView.setGravity(Gravity.CENTER_VERTICAL);
            errorBannerView.setBackgroundColor(pal.redTint);
            errorBannerView.setPadding(d(12), d(4), d(8), d(4));
            errorBannerView.setVisibility(View.GONE);

            errorBannerText = new TextView(activity);
            errorBannerText.setTextColor(pal.red);
            errorBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            errorBannerText.setMaxLines(2);
            errorBannerText.setEllipsize(TextUtils.TruncateAt.END);
            errorBannerView.addView(
                    errorBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            errorDismissBtn =
                    createCompactBannerButton(
                            activity, "Dismiss", pal.bgElevated, pal.textPrimary, pal.border);
            errorDismissBtn.setContentDescription("Dismiss protocol error banner");
            errorDismissBtn.setOnClickListener(v -> errorBannerView.setVisibility(View.GONE));
            errorBannerView.addView(errorDismissBtn);
            return errorBannerView;
        }

        LinearLayout buildPartialReplayBanner(ThemePalette pal) {
            partialReplayBannerView = new LinearLayout(activity);
            partialReplayBannerView.setOrientation(LinearLayout.HORIZONTAL);
            partialReplayBannerView.setGravity(Gravity.CENTER_VERTICAL);
            partialReplayBannerView.setElevation(d(4));
            partialReplayBannerView.setBackground(
                    roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border));
            partialReplayBannerView.setMinimumHeight(d(28));
            partialReplayBannerView.setPadding(d(10), 0, d(6), 0);
            partialReplayBannerView.setVisibility(View.GONE);

            partialReplayLabel = new TextView(activity);
            partialReplayLabel.setText("⚡ Replayed latest scrollback tail");
            partialReplayLabel.setTextColor(pal.accentCyan);
            partialReplayLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            partialReplayLabel.setSingleLine(true);
            partialReplayLabel.setEllipsize(TextUtils.TruncateAt.END);
            partialReplayBannerView.addView(
                    partialReplayLabel,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            partialReplayDismissBtn =
                    createCompactBannerButton(
                            activity, "Got it", pal.bgElevated, pal.textMuted, pal.border);
            partialReplayDismissBtn.setMinHeight(d(MIN_TOUCH_TARGET_DP));
            partialReplayDismissBtn.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));
            partialReplayDismissBtn.setBackground(
                    new InsetDrawable(
                            roundedSurface(pal.bgElevated, d(10), d(1), pal.border),
                            0,
                            d(9),
                            0,
                            d(9)));
            partialReplayDismissBtn.setPadding(d(8), d(9), d(8), d(9));
            partialReplayDismissBtn.setContentDescription("Dismiss partial scrollback banner");
            partialReplayDismissBtn.setOnClickListener(
                    v -> {
                        markActivePartialBannerDismissed();
                        if (boundViewportController != null) {
                            boundViewportController.suppressNextHeaderHeightResizeForZeroSigwinchPill();
                            boundViewportController.setPartialReplayInlineIndicator(false);
                        }
                        if (topHudHeaderSlot != null) {
                            topHudHeaderSlot.removeCallbacks(autoDismissPartialBannerRunnable);
                        }
                        partialReplayBannerView.removeCallbacks(autoDismissPartialBannerRunnable);
                        partialReplayBannerView.setVisibility(View.GONE);
                        syncHeaderSlotVisibility();
                    });
            partialReplayBannerView.addView(partialReplayDismissBtn);
            return partialReplayBannerView;
        }

        LinearLayout buildAgentQuestionBanner(ThemePalette pal) {
            agentQuestionBannerView = new LinearLayout(activity);
            agentQuestionBannerView.setOrientation(LinearLayout.HORIZONTAL);
            agentQuestionBannerView.setGravity(Gravity.CENTER_VERTICAL);
            agentQuestionBannerView.setPadding(d(10), d(6), d(8), d(6));
            agentQuestionBannerView.setElevation(d(7));
            agentQuestionBannerBg =
                    roundedSurface(pal.amberTint, d(12), Math.max(2, d(1)), pal.amber);
            agentQuestionBannerView.setBackground(agentQuestionBannerBg);
            agentQuestionBannerView.setClickable(true);
            agentQuestionBannerView.setFocusable(true);
            agentQuestionBannerView.setOnClickListener(v -> actions.onOpenActiveQuestionSheet());
            agentQuestionBannerView.setVisibility(View.GONE);

            agentQuestionBannerText = new TextView(activity);
            agentQuestionBannerText.setTextColor(pal.textPrimary);
            agentQuestionBannerText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            agentQuestionBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            agentQuestionBannerText.setMaxLines(2);
            agentQuestionBannerText.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams txtLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            txtLp.setMarginEnd(d(6));
            agentQuestionBannerView.addView(agentQuestionBannerText, txtLp);

            agentQuestionAnswerBtn =
                    createCompactBannerButton(
                            activity,
                            "View & Answer",
                            pal.jumpPillFill,
                            pal.jumpPillText,
                            0);
            agentQuestionAnswerBtn.setMinHeight(d(MIN_TOUCH_TARGET_DP));
            agentQuestionAnswerBtn.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));
            agentQuestionAnswerBtn.setBackground(
                    new InsetDrawable(
                            roundedSurface(pal.jumpPillFill, d(12), 0, 0),
                            0,
                            d(7),
                            0,
                            d(7)));
            agentQuestionAnswerBtn.setPadding(d(10), d(7), d(10), d(7));
            agentQuestionAnswerBtn.setOnClickListener(v -> actions.onOpenActiveQuestionSheet());
            LinearLayout.LayoutParams ansLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            ansLp.setMarginEnd(d(4));
            agentQuestionBannerView.addView(agentQuestionAnswerBtn, ansLp);

            agentQuestionDismissBtn =
                    createCompactBannerButton(
                            activity, "✕", pal.bgElevated, pal.textMuted, pal.border);
            agentQuestionDismissBtn.setMinWidth(d(MIN_TOUCH_TARGET_DP));
            agentQuestionDismissBtn.setMinimumWidth(d(MIN_TOUCH_TARGET_DP));
            agentQuestionDismissBtn.setMinHeight(d(MIN_TOUCH_TARGET_DP));
            agentQuestionDismissBtn.setMinimumHeight(d(MIN_TOUCH_TARGET_DP));
            agentQuestionDismissBtn.setBackground(
                    new InsetDrawable(
                            roundedSurface(pal.bgElevated, d(12), d(1), pal.border),
                            d(7),
                            d(7),
                            d(7),
                            d(7)));
            agentQuestionDismissBtn.setPadding(d(7), d(7), d(7), d(7));
            agentQuestionDismissBtn.setContentDescription("Dismiss agent question banner");
            agentQuestionDismissBtn.setOnClickListener(
                    v -> {
                        if (agentQuestionBannerView != null) {
                            agentQuestionBannerView.removeCallbacks(
                                    debouncedHideQuestionBannerRunnable);
                        }
                        agentQuestionBannerPolicy.onUserDismissed();
                        applyAgentQuestionBannerVisibility(View.GONE);
                    });
            agentQuestionBannerView.addView(agentQuestionDismissBtn);
            return agentQuestionBannerView;
        }

        private void applyAgentQuestionBannerVisibility(int nextVis) {
            if (agentQuestionBannerView != null
                    && agentQuestionBannerView.getVisibility() != nextVis) {
                agentQuestionBannerView.setVisibility(nextVis);
            }
        }

        private void cancelPendingQuestionBannerHide() {
            if (agentQuestionBannerView != null) {
                agentQuestionBannerView.removeCallbacks(debouncedHideQuestionBannerRunnable);
                agentQuestionBannerView.removeCallbacks(debouncedShowQuestionBannerRunnable);
            }
        }

        boolean onNeedsInputAlert(String sessionId, String rawQuestion, int optionCount) {
            return agentQuestionBannerPolicy.onNeedsInputAlert(
                    sessionId,
                    rawQuestion,
                    optionCount,
                    raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220));
        }

        void onUserInputSubmittedForActiveSession(String sessionId) {
            if (agentQuestionBannerPolicy.onUserInputSubmitted(sessionId)) {
                cancelPendingQuestionBannerHide();
                applyAgentQuestionBannerVisibility(View.GONE);
            }
        }

        void resetAgentQuestionBannerState() {
            cancelPendingQuestionBannerHide();
            agentQuestionBannerPolicy.reset();
            applyAgentQuestionBannerVisibility(View.GONE);
        }

        void bindAgentQuestionBanner(TerminalSessionModel active, ThemePalette pal) {
            if (agentQuestionBannerView == null || agentQuestionBannerText == null) {
                return;
            }
            lastBannerActive = active;
            lastBannerPalette = pal;
            TerminalAgentStateDetector.AgentQuestionPrompt qp =
                    active != null ? active.latestQuestionPrompt() : null;
            boolean shouldOfferBanner =
                    active != null && active.running() && (active.needsInput() || qp != null);
            String sessionId = active != null ? active.sessionId() : null;
            boolean running = active != null && active.running();
            boolean working = active != null && active.isWorking();
            String rawQ =
                    shouldOfferBanner
                            ? ((qp != null && !qp.fullQuestion().isEmpty())
                                    ? qp.fullQuestion()
                                    : active.previewLine())
                            : "";
            int optCount =
                    (shouldOfferBanner && qp != null && qp.options() != null)
                            ? qp.options().size()
                            : 0;
            int paletteKey = computeQuestionBannerPaletteKey(pal);
            AgentQuestionBannerPolicy.Decision decision =
                    agentQuestionBannerPolicy.bind(
                            sessionId,
                            running,
                            working,
                            shouldOfferBanner,
                            rawQ,
                            optCount,
                            paletteKey,
                            raw -> TerminalWatchController.sanitizeTerminalPreview(raw, 220));
            if (decision.cancelPendingHide()) {
                cancelPendingQuestionBannerHide();
            }
            switch (decision.action()) {
                case NOOP:
                    return;
                case HIDE_IMMEDIATE:
                    applyAgentQuestionBannerVisibility(View.GONE);
                    return;
                case SCHEDULE_DEBOUNCED_HIDE:
                    cancelPendingQuestionBannerHide();
                    if (!agentQuestionBannerView.postDelayed(
                            debouncedHideQuestionBannerRunnable, AGENT_QUESTION_HIDE_DEBOUNCE_MS)) {
                        if (agentQuestionBannerPolicy.onDebouncedHideTimerFired()) {
                            applyAgentQuestionBannerVisibility(View.GONE);
                        }
                    }
                    return;
                case SCHEDULE_DEBOUNCED_SHOW:
                    if (decision.cancelPendingHide()) {
                        cancelPendingQuestionBannerHide();
                    }
                    agentQuestionBannerView.removeCallbacks(debouncedShowQuestionBannerRunnable);
                    agentQuestionBannerView.postDelayed(
                            debouncedShowQuestionBannerRunnable, AGENT_QUESTION_APPEAR_DEBOUNCE_MS);
                    return;
                case SHOW_OR_UPDATE:
                    if (decision.textChanged() && decision.displayText() != null) {
                        agentQuestionBannerText.setText(decision.displayText());
                    }
                    if (decision.themeChanged() && pal != null && agentQuestionBannerBg != null) {
                        agentQuestionBannerBg.setColor(pal.amberTint);
                        agentQuestionBannerBg.setStroke(Math.max(2, d(1)), pal.amber);
                        agentQuestionBannerText.setTextColor(pal.textPrimary);
                    }
                    applyAgentQuestionBannerVisibility(View.VISIBLE);
                    return;
            }
        }

        TextView buildForegroundAlertHudChip(ThemePalette pal) {
            foregroundAlertHudChip = new TextView(activity);
            foregroundAlertHudChip.setTextColor(pal.amber);
            foregroundAlertHudChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            foregroundAlertHudChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            foregroundAlertHudChip.setGravity(Gravity.CENTER_VERTICAL);
            foregroundAlertHudChip.setSingleLine(true);
            foregroundAlertHudChip.setEllipsize(TextUtils.TruncateAt.END);
            foregroundAlertHudChip.setMinHeight(d(48));
            foregroundAlertHudChip.setMinimumHeight(d(48));
            foregroundAlertHudChip.setPadding(d(12), d(6), d(12), d(6));
            foregroundAlertHudChip.setElevation(d(8));
            foregroundAlertHudBg =
                    roundedSurface(pal.bgCarbon, d(12), Math.max(2, d(1)), pal.amber);
            foregroundAlertHudChip.setBackground(foregroundAlertHudBg);
            foregroundAlertHudChip.setAccessibilityLiveRegion(
                    View.ACCESSIBILITY_LIVE_REGION_POLITE);
            foregroundAlertHudChip.setVisibility(View.GONE);
            foregroundAlertHudChip.setOnClickListener(
                    v -> {
                        String target = foregroundAlertTargetSessionId;
                        boolean openQ = foregroundAlertOpenQuestionSheet;
                        dismissForegroundAlertHudChip();
                        if (target != null && !target.isEmpty()) {
                            actions.onSelectAlertedSession(target, openQ);
                        }
                    });
            return foregroundAlertHudChip;
        }

        LinearLayout buildTopHandshakeIndicatorBanner(ThemePalette pal) {
            topHandshakeBannerView = new LinearLayout(activity);
            topHandshakeBannerView.setOrientation(LinearLayout.HORIZONTAL);
            topHandshakeBannerView.setGravity(Gravity.CENTER_VERTICAL);
            topHandshakeBannerView.setPadding(d(12), d(6), d(12), d(6));
            topHandshakeBannerView.setElevation(d(6));
            topHandshakeBannerView.setBackground(
                    roundedSurface(pal.deepIonTint, d(12), d(1), pal.accentBlue));
            topHandshakeBannerView.setVisibility(View.GONE);

            ProgressBar miniPb = new ProgressBar(activity);
            LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(d(18), d(18));
            pbLp.setMarginEnd(d(8));
            topHandshakeBannerView.addView(miniPb, pbLp);

            topHandshakeBannerText = new TextView(activity);
            topHandshakeBannerText.setText("🔒 Handshaking mTLS 1.3...");
            topHandshakeBannerText.setTextColor(pal.accentCyan);
            topHandshakeBannerText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            topHandshakeBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            topHandshakeBannerText.setSingleLine(true);
            topHandshakeBannerText.setEllipsize(TextUtils.TruncateAt.END);
            topHandshakeBannerView.addView(
                    topHandshakeBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            return topHandshakeBannerView;
        }

        LinearLayout buildSyncSpinnerPill(ThemePalette pal) {
            syncSpinnerPill = new LinearLayout(activity);
            syncSpinnerPill.setOrientation(LinearLayout.HORIZONTAL);
            syncSpinnerPill.setGravity(Gravity.CENTER_VERTICAL);
            syncSpinnerPill.setPadding(d(10), d(4), d(10), d(4));
            syncSpinnerPill.setElevation(d(6));
            syncSpinnerPillBg =
                    roundedSurface(pal.deepIonTint, d(14), d(1), pal.accentBlue);
            syncSpinnerPill.setBackground(syncSpinnerPillBg);
            syncSpinnerPill.setContentDescription("Syncing terminal output");
            syncSpinnerPill.setVisibility(View.GONE);

            ProgressBar miniPb = new ProgressBar(activity);
            LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(d(14), d(14));
            pbLp.setMarginEnd(d(6));
            syncSpinnerPill.addView(miniPb, pbLp);

            syncSpinnerPillText = new TextView(activity);
            syncSpinnerPillText.setText("Syncing...");
            syncSpinnerPillText.setTextColor(pal.accentCyan);
            syncSpinnerPillText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            syncSpinnerPillText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            syncSpinnerPillText.setSingleLine(true);
            syncSpinnerPill.addView(syncSpinnerPillText);
            return syncSpinnerPill;
        }

        void setSyncSpinnerVisible(boolean visible) {
            if (syncSpinnerPill == null) {
                return;
            }
            int nextVis = visible ? View.VISIBLE : View.GONE;
            if (syncSpinnerPill.getVisibility() != nextVis) {
                syncSpinnerPill.setVisibility(nextVis);
            }
        }

        LinearLayout buildEmptySessionsCard(ThemePalette pal) {
            emptySessionsCard = new LinearLayout(activity);
            emptySessionsCard.setOrientation(LinearLayout.VERTICAL);
            emptySessionsCard.setGravity(Gravity.CENTER);
            emptySessionsCard.setPadding(d(24), d(24), d(24), d(24));
            emptySessionsCard.setBackground(
                    roundedSurface(pal.bgCarbon, d(20), d(1), pal.border));

            emptyTitleView = new TextView(activity);
            emptyTitleView.setText("No Active Chaos Sessions");
            emptyTitleView.setTextColor(pal.textPrimary);
            emptyTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            emptyTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
            emptyTitleView.setGravity(Gravity.CENTER);
            emptySessionsCard.addView(emptyTitleView);

            emptySubView = new TextView(activity);
            emptySubView.setText(
                    "SPKI-pinned mTLS 1.3 tunnel verified.\nSpawn a PTY or persistent tmux tab.");
            emptySubView.setTextColor(pal.textMuted);
            emptySubView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            emptySubView.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams esLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            esLp.topMargin = d(8);
            emptySessionsCard.addView(emptySubView, esLp);

            emptySpawnBtn =
                    createActionPillButton(
                            activity,
                            "+  Spawn ChaosTerminal",
                            pal.jumpPillFill,
                            pal.jumpPillText,
                            0);
            emptySpawnBtn.setBackground(roundedSurface(pal.jumpPillFill, d(24), 0, 0));
            emptySpawnBtn.setOnClickListener(v -> actions.onQuickNewTerminal());
            LinearLayout.LayoutParams ctaLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            ctaLp.topMargin = d(16);
            emptySessionsCard.addView(emptySpawnBtn, ctaLp);
            emptySessionsCard.setVisibility(View.GONE);
            return emptySessionsCard;
        }

        LinearLayout buildLoadingHandshakeCard(ThemePalette pal) {
            loadingHandshakeCard = new LinearLayout(activity);
            loadingHandshakeCard.setOrientation(LinearLayout.VERTICAL);
            loadingHandshakeCard.setGravity(Gravity.CENTER);
            loadingHandshakeCard.setPadding(d(22), d(20), d(22), d(20));
            loadingHandshakeCard.setBackground(
                    roundedSurface(pal.bgCarbon, d(18), d(1), pal.accentBlue));
            loadingHandshakeCard.addView(
                    new ProgressBar(activity), new LinearLayout.LayoutParams(d(36), d(36)));

            loadingHandshakeTitleView = new TextView(activity);
            loadingHandshakeTitleView.setText("Negotiating mTLS 1.3 & Host MAC Proof...");
            loadingHandshakeTitleView.setTextColor(pal.textPrimary);
            loadingHandshakeTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            loadingHandshakeTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
            loadingHandshakeTitleView.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams hsLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            hsLp.topMargin = d(10);
            loadingHandshakeCard.addView(loadingHandshakeTitleView, hsLp);

            loadingHandshakeEndpointText = new TextView(activity);
            loadingHandshakeEndpointText.setTextColor(pal.accentCyan);
            loadingHandshakeEndpointText.setTypeface(Typeface.MONOSPACE);
            loadingHandshakeEndpointText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            loadingHandshakeEndpointText.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams epLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            epLp.topMargin = d(4);
            loadingHandshakeCard.addView(loadingHandshakeEndpointText, epLp);
            return loadingHandshakeCard;
        }

        private void updateTopStatePillMaxWidth(boolean compact, boolean cwdVisible) {
            if (topSessionStatePillView == null) {
                return;
            }
            int key = (compact ? 2 : 0) | (cwdVisible ? 1 : 0);
            if (key == lastTopStatePillMaxWidthKey) {
                return;
            }
            lastTopStatePillMaxWidthKey = key;
            topSessionStatePillView.setMaxWidth(
                    d(resolveTopStatePillMaxWidthDp(compact, cwdVisible)));
        }

        void applyResponsiveChrome(Configuration cfg) {
            Configuration effectiveCfg =
                    (cfg != null) ? cfg : activity.getResources().getConfiguration();
            int screenWidthDp = effectiveCfg.screenWidthDp;
            float fontScale = effectiveCfg.fontScale > 0f ? effectiveCfg.fontScale : 1.0f;
            boolean compact = shouldUseCompactTopBarChrome(screenWidthDp, fontScale);
            lastTopBarCompact = compact;

            if (topAppBarLayout != null) {
                int barSidePad = compact ? d(2) : d(6);
                topAppBarLayout.setPadding(barSidePad, d(4), barSidePad, d(4));
            }
            if (topTitleCol != null) {
                int titleSidePad = compact ? d(2) : d(4);
                topTitleCol.setPadding(titleSidePad, 0, titleSidePad, 0);
            }
            if (tabCounterSquareText != null) {
                tabCounterSquareText.setTextSize(
                        TypedValue.COMPLEX_UNIT_DIP,
                        cappedTopBarBadgeTextDp(12.5f, fontScale, 13f));
            }
            if (topSessionTitleView != null) {
                topSessionTitleView.setTextSize(
                        TypedValue.COMPLEX_UNIT_DIP,
                        cappedTopBarBadgeTextDp(14f, fontScale, 16.5f));
            }
            if (topSessionStatePillView != null) {
                topSessionStatePillView.setTextSize(
                        TypedValue.COMPLEX_UNIT_DIP,
                        cappedTopBarBadgeTextDp(11f, fontScale, 11f));
                boolean cwdVisible =
                        topSessionCwdView != null
                                && topSessionCwdView.getVisibility() == View.VISIBLE;
                updateTopStatePillMaxWidth(lastTopBarCompact, cwdVisible);
            }
            if (topSessionCwdView != null) {
                topSessionCwdView.setTextSize(
                        TypedValue.COMPLEX_UNIT_DIP,
                        cappedTopBarBadgeTextDp(11f, fontScale, 12f));
            }
        }

        void updateTabCounterAndBadge(
                int tabCount,
                boolean hasUnread,
                boolean anyUnreadNeedsInput,
                ThemePalette pal) {
            this.lastAnyUnreadNeedsInput = anyUnreadNeedsInput;
            tabCounterSquareText.setText(Integer.toString(tabCount));
            if (unreadTabDotView != null) {
                if (unreadTabDotBg != null) {
                    unreadTabDotBg.setColor(
                            anyUnreadNeedsInput ? pal.amber : pal.statusRunningDot());
                    unreadTabDotBg.setStroke(Math.max(2, d(1)), pal.bgCarbon);
                }
                unreadTabDotView.setVisibility(hasUnread ? View.VISIBLE : View.GONE);
            }
            if (tabBtnTouch != null) {
                String tabState =
                        tabCount
                                + (tabCount == 1 ? " tab" : " tabs")
                                + (hasUnread ? ", unread activity" : "");
                applyViewStateDescription(tabBtnTouch, tabState);
                tabBtnTouch.setContentDescription(
                        "Terminal session tabs ("
                                + tabState
                                + "). Tap to toggle drawer, long press for new terminal");
            }
        }

        void bindNoActiveSessionHeader(String fallbackHostPort, ThemePalette pal) {
            agentQuestionBannerPolicy.bind(
                    null, false, false, false, "", 0, computeQuestionBannerPaletteKey(pal), null);
            cancelPendingQuestionBannerHide();
            applyAgentQuestionBannerVisibility(View.GONE);
            lastRenderedTitle = null;
            topSessionTitleView.setText("ChaosTerminal");
            if (topSubtitleRow != null) {
                lastTopSubtitleInteractive = false;
                topSubtitleRow.setOnClickListener(null);
                topSubtitleRow.setClickable(false);
                topSubtitleRow.setFocusable(false);
                topSubtitleRow.setContentDescription(null);
            }
            if (topSessionStatePillView != null) {
                topSessionStatePillView.setVisibility(View.GONE);
                lastRenderedTopStatePill = null;
            }
            lastRenderedCwdMeta = null;
            topSessionCwdView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
            topSessionCwdView.setTextColor((pal != null ? pal : ThemePalette.DARK).textMuted);
            topSessionCwdView.setText(fallbackHostPort);
            topSessionCwdView.setVisibility(
                    (fallbackHostPort == null || fallbackHostPort.isEmpty())
                            ? View.GONE
                            : View.VISIBLE);
        }

        void bindActiveSessionHeader(
                TerminalSessionModel active,
                String conciseTitle,
                boolean wsAuthenticated,
                ThemePalette pal) {
            if (!Objects.equals(conciseTitle, lastRenderedTitle)) {
                lastRenderedTitle = conciseTitle;
                topSessionTitleView.setText(conciseTitle);
            }
            final String statePillText = formatTopSessionStatePillText(active);
            final int pillTextColor;
            final int pillStrokeColor;
            final int pillFillColor;
            if (active.needsInput()) {
                pillTextColor = pal.amber;
                pillStrokeColor = pal.red;
                pillFillColor = pal.amberTint;
            } else if (active.isWorking()) {
                pillTextColor = pal.statusRunningFg();
                pillStrokeColor = pal.statusRunningStroke();
                pillFillColor = pal.rawCyanTint;
            } else if (active.isTaskFinished()) {
                pillTextColor = pal.emerald;
                pillStrokeColor = pal.emerald;
                pillFillColor = pal.emeraldTint;
            } else if (!active.running()) {
                pillTextColor = pal.textMuted;
                pillStrokeColor = pal.divider;
                pillFillColor = pal.bgElevated;
            } else {
                boolean hasSubHistory = !active.cachedSubagents().isEmpty();
                pillTextColor = hasSubHistory ? pal.statusRunningFg() : pal.textMuted;
                pillStrokeColor = hasSubHistory ? pal.statusRunningStroke() : pal.divider;
                pillFillColor = pal.bgElevated;
            }
            bindAgentQuestionBanner(active, pal);

            if (topSessionStatePillView != null && topSessionStatePillBg != null) {
                String pillKey =
                        pal.isLight
                                + "|"
                                + statePillText
                                + "|"
                                + pillTextColor
                                + "|"
                                + pillStrokeColor
                                + "|"
                                + pillFillColor;
                if (!Objects.equals(pillKey, lastRenderedTopStatePill)) {
                    lastRenderedTopStatePill = pillKey;
                    topSessionStatePillView.setText(statePillText);
                    topSessionStatePillView.setTextColor(pillTextColor);
                    topSessionStatePillBg.setColor(pillFillColor);
                    topSessionStatePillBg.setStroke(d(1), pillStrokeColor);
                }
                if (topSessionStatePillView.getVisibility() != View.VISIBLE) {
                    topSessionStatePillView.setVisibility(View.VISIBLE);
                }
            }

            final String statusNote;
            final int statusColor;
            if (!wsAuthenticated) {
                statusNote = active.isCachedOfflineSnapshot() ? "Cached" : "Offline";
                statusColor = active.isCachedOfflineSnapshot() ? pal.amber : pal.red;
            } else if (!active.running()) {
                statusNote = "Exit " + active.exitCode();
                statusColor = pal.textMuted;
            } else {
                statusNote = "";
                statusColor = pal.textMuted;
            }

            boolean cwdVisible = !statusNote.isEmpty();
            boolean interactive = isTopStatePillInteractive(active);
            if (topSubtitleRow != null) {
                if (interactive != lastTopSubtitleInteractive) {
                    lastTopSubtitleInteractive = interactive;
                    topSubtitleRow.setOnClickListener(interactive ? topSubtitleClickListener : null);
                    topSubtitleRow.setClickable(interactive);
                    topSubtitleRow.setFocusable(interactive);
                }
                topSubtitleRow.setContentDescription(
                        formatTopSubtitleContentDescription(
                                statePillText, statusNote, interactive));
            }
            updateTopStatePillMaxWidth(lastTopBarCompact, cwdVisible);
            topSessionCwdView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);

            String fullKey = pal.isLight + "|" + statusColor + "|" + statusNote;
            if (!Objects.equals(fullKey, lastRenderedCwdMeta)) {
                lastRenderedCwdMeta = fullKey;
                if (statusNote.isEmpty()) {
                    topSessionCwdView.setVisibility(View.GONE);
                } else {
                    topSessionCwdView.setText(statusNote);
                    topSessionCwdView.setTextColor(statusColor);
                    topSessionCwdView.setVisibility(View.VISIBLE);
                }
            }
        }

        void applyWorkspaceUiState(
                MainActivity.UiState nextState, boolean hasVisibleCachedOrLiveSessions) {
            if (nextState == MainActivity.UiState.LOADING) {
                if (hasVisibleCachedOrLiveSessions) {
                    loadingHandshakeCard.setVisibility(View.GONE);
                    CharSequence ep =
                            loadingHandshakeEndpointText != null
                                    ? loadingHandshakeEndpointText.getText()
                                    : "";
                    topHandshakeBannerText.setText(
                            ep != null && ep.length() > 0
                                    ? ("🔒 Handshaking mTLS 1.3 • " + ep)
                                    : "🔒 Handshaking mTLS 1.3...");
                    topHandshakeBannerView.setVisibility(View.VISIBLE);
                } else {
                    loadingHandshakeCard.setVisibility(View.VISIBLE);
                    topHandshakeBannerView.setVisibility(View.GONE);
                }
            } else {
                loadingHandshakeCard.setVisibility(View.GONE);
                topHandshakeBannerView.setVisibility(View.GONE);
            }

            offlineBannerView.setVisibility(
                    nextState == MainActivity.UiState.OFFLINE ? View.VISIBLE : View.GONE);
            emptySessionsCard.setVisibility(
                    nextState == MainActivity.UiState.EMPTY ? View.VISIBLE : View.GONE);

            boolean showPartial =
                    (nextState == MainActivity.UiState.PARTIAL && !partialBannerDismissed);
            boolean wasPartialActive = partialReplayActiveDesired;
            partialReplayActiveDesired = showPartial;
            reconcilePartialReplayAndUltrawideBanners();
            if (showPartial && !wasPartialActive) {
                if (topHudHeaderSlot != null) {
                    topHudHeaderSlot.removeCallbacks(autoDismissPartialBannerRunnable);
                    topHudHeaderSlot.postDelayed(
                            autoDismissPartialBannerRunnable, PARTIAL_REPLAY_AUTO_DISMISS_MS);
                }
            } else if (!showPartial) {
                if (topHudHeaderSlot != null) {
                    topHudHeaderSlot.removeCallbacks(autoDismissPartialBannerRunnable);
                }
                partialReplayBannerView.removeCallbacks(autoDismissPartialBannerRunnable);
            }

            if (nextState == MainActivity.UiState.ERROR) {
                errorBannerView.setVisibility(View.VISIBLE);
            }
        }

        void showForegroundAlertHudChip(
                MtlsWsClient.SessionAlertEvent alert, ThemePalette pal) {
            if (foregroundAlertHudChip == null || foregroundAlertHudBg == null) {
                return;
            }
            foregroundAlertTargetSessionId = alert.sessionId();
            boolean needsInput = "NEEDS_INPUT".equals(alert.alertKind());
            foregroundAlertOpenQuestionSheet = needsInput;
            int accent = needsInput ? pal.amber : pal.emerald;
            int strokeAccent = needsInput ? pal.red : pal.emerald;
            String concise =
                    SessionNameStore.resolveDisplayName(activity, alert.sessionId(), alert.title());
            String qSnippet = "";
            if (needsInput) {
                String raw =
                        (alert.questionPrompt() != null
                                        && !alert.questionPrompt().fullQuestion().isEmpty())
                                ? alert.questionPrompt().fullQuestion()
                                : alert.message();
                qSnippet =
                        TerminalWatchController.sanitizeTerminalPreview(raw, 80)
                                .replace('\n', ' ')
                                .trim();
            }
            String text =
                    needsInput
                            ? ("🟡 Question in "
                                    + concise
                                    + (qSnippet.isEmpty() ? "" : (": " + qSnippet))
                                    + " · Tap to answer")
                            : ("✅ Turn Done: " + concise + " · Tap to switch");

            foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
            foregroundAlertHudChip.setText(text);
            foregroundAlertHudChip.setTextColor(accent);
            foregroundAlertHudBg.setStroke(Math.max(2, d(1)), strokeAccent);
            foregroundAlertHudBg.setColor(needsInput ? pal.amberTint : pal.emeraldTint);
            foregroundAlertHudChip.setContentDescription(text);
            foregroundAlertHudChip.animate().cancel();
            long hudEnterMs =
                    caliberMotionDurationMs(
                            activity,
                            CaliberTerminalMotion.FrequencyZeroGate.PathKind.LOW_FREQ_CONFIRM,
                            CaliberTerminalMotion.MaskedDirectionalReveal.DURATION_MS);
            if (hudEnterMs > 0L) {
                foregroundAlertHudChip.setAlpha(0.0f);
                foregroundAlertHudChip.setVisibility(View.VISIBLE);
                foregroundAlertHudChip.animate().alpha(1.0f).setDuration(hudEnterMs).start();
            } else {
                foregroundAlertHudChip.setAlpha(1.0f);
                foregroundAlertHudChip.setVisibility(View.VISIBLE);
            }
            syncHeaderSlotVisibility();
            foregroundAlertHudChip.postDelayed(
                    hideForegroundAlertHudRunnable,
                    needsInput
                            ? FOREGROUND_QUESTION_HUD_AUTO_HIDE_MS
                            : FOREGROUND_ALERT_HUD_AUTO_HIDE_MS);
        }

        void dismissForegroundAlertHudChip() {
            foregroundAlertTargetSessionId = null;
            foregroundAlertOpenQuestionSheet = false;
            if (foregroundAlertHudChip != null) {
                foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
                foregroundAlertHudChip.animate().cancel();
                foregroundAlertHudChip.setAlpha(1.0f);
                foregroundAlertHudChip.setVisibility(View.GONE);
            }
            syncHeaderSlotVisibility();
        }

        void applyTheme(
                ThemePalette pal,
                TerminalSessionModel active,
                boolean wsAuthenticated) {
            if (workspaceOverlayRoot != null) {
                workspaceOverlayRoot.setBackgroundColor(pal.bgVoid);
            }
            if (mainTerminalColumn != null) {
                mainTerminalColumn.setBackgroundColor(pal.bgVoid);
            }
            if (viewportFrame != null) {
                viewportFrame.setBackgroundColor(pal.terminalBg);
            }
            if (topAppBarLayout != null) {
                topAppBarLayout.setBackgroundColor(pal.bgCarbon);
            }
            if (topBarBorderView != null) {
                topBarBorderView.setBackgroundColor(pal.divider);
            }
            if (topHudHeaderSlot != null) {
                topHudHeaderSlot.setBackgroundColor(pal.bgCarbon);
            }
            if (foregroundAlertHudChip != null) {
                boolean needsInput = foregroundAlertOpenQuestionSheet;
                int alertFg = needsInput ? pal.amber : pal.emerald;
                int alertStroke = needsInput ? pal.red : pal.emerald;
                int alertFill = needsInput ? pal.amberTint : pal.emeraldTint;
                foregroundAlertHudChip.setTextColor(alertFg);
                foregroundAlertHudBg =
                        roundedSurface(alertFill, d(12), Math.max(2, d(1)), alertStroke);
                foregroundAlertHudChip.setBackground(foregroundAlertHudBg);
            }
            if (tabCounterSquareText != null && tabCounterSquareBg != null) {
                tabCounterSquareText.setTextColor(pal.textPrimary);
                tabCounterSquareBg.setColor(pal.bgElevated);
                tabCounterSquareBg.setStroke(Math.max(2, d(2)), pal.accentBlue);
            }
            if (unreadTabDotBg != null) {
                unreadTabDotBg.setColor(
                        lastAnyUnreadNeedsInput ? pal.amber : pal.statusRunningDot());
                unreadTabDotBg.setStroke(Math.max(2, d(1)), pal.bgCarbon);
            }
            float density = activity.getResources().getDisplayMetrics().density;
            if (topSessionTitleView != null) {
                topSessionTitleView.setTextColor(pal.textPrimary);
            }
            if (topCopyBtn != null) {
                topCopyBtn.setImageDrawable(
                        TerminalVectorIcons.createCopyDrawable(density, pal.textMuted));
            }
            lastRenderedCwdMeta = null;
            lastRenderedTopStatePill = null;
            if (topSessionCwdView != null) {
                topSessionCwdView.setTextColor(pal.textMuted);
            }
            if (active != null) {
                String concise =
                        SessionNameStore.resolveDisplayName(
                                activity, active.sessionId(), active.displayTitle());
                bindActiveSessionHeader(active, concise, wsAuthenticated, pal);
            }
            if (topQuickAddBtn != null) {
                topQuickAddBtn.setImageDrawable(
                        TerminalVectorIcons.createPlusDrawable(density, pal.accentCyan));
            }
            if (topSettingsBtn != null) {
                topSettingsBtn.setImageDrawable(
                        TerminalVectorIcons.createSettingsGearDrawable(density, pal.textMuted));
            }
            if (offlineBannerView != null) {
                offlineBannerView.setBackgroundColor(pal.redTint);
                offlineBannerText.setTextColor(pal.textPrimary);
                offlineRetryBtn.setTextColor(pal.jumpPillText);
                offlineRetryBtn.setBackground(
                        roundedSurface(pal.jumpPillFill, d(12), 0, 0));
            }
            if (errorBannerView != null) {
                errorBannerView.setBackgroundColor(pal.redTint);
                errorBannerText.setTextColor(pal.red);
                errorDismissBtn.setTextColor(pal.textPrimary);
                errorDismissBtn.setBackground(
                        roundedSurface(pal.bgElevated, d(12), d(1), pal.border));
            }
            if (partialReplayBannerView != null) {
                partialReplayBannerView.setBackground(
                        roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border));
                partialReplayLabel.setTextColor(pal.accentCyan);
                partialReplayDismissBtn.setTextColor(pal.textMuted);
                partialReplayDismissBtn.setBackground(
                        new InsetDrawable(
                                roundedSurface(pal.bgElevated, d(10), d(1), pal.border),
                                0,
                                d(9),
                                0,
                                d(9)));
                partialReplayDismissBtn.setPadding(d(8), d(9), d(8), d(9));
            }
            if (agentQuestionBannerView != null && agentQuestionBannerBg != null) {
                agentQuestionBannerBg.setColor(pal.amberTint);
                agentQuestionBannerBg.setStroke(Math.max(2, d(1)), pal.amber);
                agentQuestionBannerText.setTextColor(pal.textPrimary);
                agentQuestionAnswerBtn.setTextColor(pal.jumpPillText);
                agentQuestionAnswerBtn.setBackground(
                        new InsetDrawable(
                                roundedSurface(pal.jumpPillFill, d(12), 0, 0),
                                0,
                                d(7),
                                0,
                                d(7)));
                agentQuestionAnswerBtn.setPadding(d(10), d(7), d(10), d(7));
                agentQuestionDismissBtn.setTextColor(pal.textMuted);
                agentQuestionDismissBtn.setBackground(
                        new InsetDrawable(
                                roundedSurface(pal.bgElevated, d(12), d(1), pal.border),
                                d(7),
                                d(7),
                                d(7),
                                d(7)));
                agentQuestionDismissBtn.setPadding(d(7), d(7), d(7), d(7));
            }
            if (topHandshakeBannerView != null) {
                topHandshakeBannerView.setBackground(
                        roundedSurface(pal.deepIonTint, d(12), d(1), pal.accentBlue));
                topHandshakeBannerText.setTextColor(pal.accentCyan);
            }
            if (syncSpinnerPillBg != null && syncSpinnerPillText != null) {
                syncSpinnerPillBg.setColor(pal.deepIonTint);
                syncSpinnerPillBg.setStroke(d(1), pal.accentBlue);
                syncSpinnerPillText.setTextColor(pal.accentCyan);
            }
            if (emptySessionsCard != null) {
                emptySessionsCard.setBackground(
                        roundedSurface(pal.bgCarbon, d(18), d(1), pal.border));
                emptyTitleView.setTextColor(pal.textPrimary);
                emptySubView.setTextColor(pal.textMuted);
                emptySpawnBtn.setTextColor(pal.jumpPillText);
                emptySpawnBtn.setBackground(
                        roundedSurface(pal.jumpPillFill, d(24), 0, 0));
            }
            if (loadingHandshakeCard != null) {
                loadingHandshakeCard.setBackground(
                        roundedSurface(pal.bgCarbon, d(18), d(1), pal.border));
                loadingHandshakeTitleView.setTextColor(pal.textPrimary);
                loadingHandshakeEndpointText.setTextColor(pal.textMuted);
            }
        }

        private int d(int value) {
            return dp(activity, value);
        }
    }
}
