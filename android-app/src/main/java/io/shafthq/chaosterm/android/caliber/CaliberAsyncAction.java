package io.shafthq.chaosterm.android.caliber;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import java.util.Calendar;
import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Pattern;

/**
 * Reusable 4-phase Caliber v2.1 interactive async action feedback controller & view helpers (#352):
 *
 * <ol>
 *   <li>Press acknowledgment: {@code 0.97} scale + light haptic ({@code 0ms} when reduced motion).
 *   <li>In-flight dedupe lock + {@link CaliberTerminalMotion.OpticalIconSwap} ({@code 180ms})
 *       spinner at fixed min-width ({@code CLS = 0}).
 *   <li>Outcome: {@link CaliberTerminalMotion.ConfirmPulse} ({@code 220ms}) {@code ✓ Updated}
 *       held {@code 1.2s} + {@code CONFIRM} haptic + {@code tabular-nums} freshness timestamp, OR
 *       {@code REJECT} haptic + redacted error banner + 1-tap {@code Retry} ({@code T19}).
 *   <li>Lifecycle-safe reset & stale-completion rejection via monotonic generation tokens.
 * </ol>
 */
public final class CaliberAsyncAction {

    public static final float PRESS_SCALE = 0.97f;
    public static final float REST_SCALE = 1.0f;
    public static final long PRESS_DURATION_MS = 60L;
    public static final long ICON_SWAP_DURATION_MS = CaliberTerminalMotion.OpticalIconSwap.DURATION_MS;
    public static final long CONFIRM_PULSE_DURATION_MS = CaliberTerminalMotion.ConfirmPulse.DURATION_MS;
    public static final long CONFIRM_HOLD_MS = 1200L;
    public static final long REDUCED_MOTION_MS = 0L;
    public static final int MAX_ERROR_BANNER_CHARS = 96;
    public static final String UPDATED_LABEL = "\u2713 Updated";
    public static final String RETRY_LABEL = "Retry";
    public static final String DEFAULT_ERROR_MESSAGE = "Sync failed. Tap Retry.";

    private static final Pattern URL_CREDENTIAL_PATTERN =
            Pattern.compile("(?i)\\b([a-z][a-z0-9+.-]{1,12}://)([^\\s/@]+)@");
    private static final Pattern AUTH_HEADER_PATTERN =
            Pattern.compile(
                    "(?i)\\b(?:authorization\\s*[:=]\\s*(?:(?:bearer|basic|digest|token)\\s+)?\\S+"
                            + "|(?:bearer|basic)\\s+[A-Za-z0-9._~+/=-]{6,})");
    private static final Pattern SECRET_KV_PATTERN =
            Pattern.compile(
                    "(?i)[a-z0-9_.-]*(?:token|secret|password|passphrase|api[_-]?key)\\s*[:=]\\s*\\S+");
    private static final Pattern RAW_TOKEN_PATTERN =
            Pattern.compile(
                    "\\b(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}"
                            + "|AIza[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}"
                            + "|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b");
    private static final Pattern CONTROL_CHARS_PATTERN =
            Pattern.compile("[\\x00-\\x1F\\x7F]+");

    private CaliberAsyncAction() {}

    /** Lifecycle phase of a 4-phase Caliber async action. */
    public enum Phase {
        IDLE,
        LOADING,
        SUCCESS,
        ERROR
    }

    /** Haptic intent emitted by the state machine. */
    public enum HapticKind {
        PRESS_LIGHT,
        CONFIRM,
        REJECT
    }

    /** Visual prominence variant; secondary Refresh/Sync triggers use quiet K03 chrome. */
    public enum Variant {
        PRIMARY_CTA,
        QUIET_SECONDARY_K03
    }

    /** Injectable wall clock for pure-JVM deterministic testing. */
    @FunctionalInterface
    public interface Clock {
        long nowEpochMs();
    }

    /** Injectable delayed reset scheduler (Android Handler on UI thread; virtual clock in JVM tests). */
    public interface ResetScheduler {
        Object schedule(long delayMs, Runnable task);

        void cancel(Object handle);
    }

    /** State observer receiving phase updates, haptics, and freshness/error strings. */
    public interface StateListener {
        void onStateChanged(Snapshot snapshot, HapticKind haptic);
    }

    /** Immutable snapshot of a {@link Controller}'s current UI state. */
    public static final class Snapshot {
        public final Phase phase;
        public final long generation;
        public final int lockedMinWidthPx;
        public final long lastSuccessEpochMs;
        public final String freshnessText;
        public final String redactedError;
        public final boolean reducedMotion;

        public Snapshot(
                Phase phase,
                long generation,
                int lockedMinWidthPx,
                long lastSuccessEpochMs,
                String freshnessText,
                String redactedError,
                boolean reducedMotion) {
            this.phase = phase;
            this.generation = generation;
            this.lockedMinWidthPx = lockedMinWidthPx;
            this.lastSuccessEpochMs = lastSuccessEpochMs;
            this.freshnessText = freshnessText;
            this.redactedError = redactedError;
            this.reducedMotion = reducedMotion;
        }

        public boolean isLoading() {
            return phase == Phase.LOADING;
        }

        public boolean isSuccess() {
            return phase == Phase.SUCCESS;
        }

        public boolean isError() {
            return phase == Phase.ERROR;
        }

        public long effectiveIconSwapMs() {
            return resolveDurationMs(ICON_SWAP_DURATION_MS, reducedMotion);
        }

        public long effectiveConfirmPulseMs() {
            return resolveDurationMs(CONFIRM_PULSE_DURATION_MS, reducedMotion);
        }

        public long effectivePressMs() {
            return resolveDurationMs(PRESS_DURATION_MS, reducedMotion);
        }
    }

    /** Default Android main-looper reset scheduler. */
    public static ResetScheduler mainLooperScheduler() {
        final Handler handler = new Handler(Looper.getMainLooper());
        return new ResetScheduler() {
            @Override
            public Object schedule(long delayMs, Runnable task) {
                handler.postDelayed(task, Math.max(0L, delayMs));
                return task;
            }

            @Override
            public void cancel(Object handle) {
                if (handle instanceof Runnable r) {
                    handler.removeCallbacks(r);
                }
            }
        };
    }

    public static long resolveDurationMs(long nominalMs, boolean reducedMotion) {
        if (reducedMotion || nominalMs <= 0L) {
            return REDUCED_MOTION_MS;
        }
        return Math.min(nominalMs, CaliberTerminalMotion.DohertyFlowBudget.MAX_SETTLE_MS);
    }

    /**
     * Pure-JVM testable 4-phase state machine implementing in-flight deduplication, fixed
     * min-width CLS=0 lock, 1.2s success confirm hold, secret-redacted error banners, and
     * lifecycle-safe generation invalidation.
     *
     * <p>Threading contract: callers that attach Android {@link View}-mutating listeners MUST
     * invoke {@link #tryStart}, {@link #completeSuccess}, {@link #completeError}, and
     * {@link #reset} on the Android UI thread (or marshal inside the listener).
     */
    public static final class Controller {
        private final Clock clock;
        private final ResetScheduler scheduler;
        private StateListener listener;
        private Phase phase = Phase.IDLE;
        private long generation = 0L;
        private long inFlightToken = 0L;
        private int lockedMinWidthPx = 0;
        private long lastSuccessEpochMs = 0L;
        private String freshnessText = "";
        private String redactedError = "";
        private boolean reducedMotion = false;
        private boolean detached = false;
        private Object pendingResetHandle = null;

        public Controller(Clock clock, ResetScheduler scheduler) {
            this.clock = clock != null ? clock : System::currentTimeMillis;
            this.scheduler = scheduler;
        }

        public Controller() {
            this(System::currentTimeMillis, mainLooperScheduler());
        }

        public synchronized void setListener(StateListener listener) {
            this.listener = listener;
        }

        public synchronized void setReducedMotion(boolean reducedMotion) {
            this.reducedMotion = reducedMotion;
        }

        public synchronized boolean isReducedMotion() {
            return reducedMotion;
        }

        public synchronized Phase phase() {
            return phase;
        }

        public synchronized boolean isLoading() {
            return phase == Phase.LOADING;
        }

        public synchronized int lockedMinWidthPx() {
            return lockedMinWidthPx;
        }

        public synchronized long lastSuccessEpochMs() {
            return lastSuccessEpochMs;
        }

        public synchronized String freshnessText() {
            return freshnessText;
        }

        public synchronized String redactedError() {
            return redactedError;
        }

        /** Locks minWidth to at least the pre-loading measured width to guarantee CLS = 0. */
        public synchronized int lockMinWidthPx(int measuredWidthPx) {
            if (measuredWidthPx > lockedMinWidthPx) {
                lockedMinWidthPx = measuredWidthPx;
            }
            return lockedMinWidthPx;
        }

        /** Emits Doherty <=100ms light haptic press feedback when not already loading. */
        public void notifyPressDown() {
            StateListener target;
            Snapshot snap;
            synchronized (this) {
                if (detached || phase == Phase.LOADING) {
                    return;
                }
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null) {
                target.onStateChanged(snap, HapticKind.PRESS_LIGHT);
            }
        }

        /**
         * Attempts to start the async action. Returns a positive monotonic token on entry into
         * {@link Phase#LOADING}, or {@code 0L} when an operation is already in flight (deduped)
         * or the controller is detached.
         */
        public long tryStart(int preLoadingMeasuredWidthPx) {
            StateListener target;
            Snapshot snap;
            long token;
            synchronized (this) {
                if (detached || phase == Phase.LOADING) {
                    return 0L;
                }
                cancelPendingResetLocked();
                lockMinWidthPx(preLoadingMeasuredWidthPx);
                generation++;
                token = generation;
                inFlightToken = token;
                phase = Phase.LOADING;
                redactedError = "";
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null) {
                target.onStateChanged(snap, null);
            }
            return token;
        }

        /** Completes an in-flight action as {@link Phase#SUCCESS}, holding 1.2s before idle reset. */
        public boolean completeSuccess(long token) {
            StateListener target;
            Snapshot snap;
            synchronized (this) {
                if (detached || phase != Phase.LOADING || token <= 0L || token != inFlightToken) {
                    return false;
                }
                long nowMs = Math.max(0L, clock.nowEpochMs());
                inFlightToken = 0L;
                phase = Phase.SUCCESS;
                lastSuccessEpochMs = nowMs;
                freshnessText = formatUpdatedFreshness(nowMs);
                redactedError = "";
                final long resetGen = generation;
                if (scheduler != null) {
                    pendingResetHandle =
                            scheduler.schedule(
                                    CONFIRM_HOLD_MS, () -> resetAfterConfirmHold(resetGen));
                }
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null) {
                target.onStateChanged(snap, HapticKind.CONFIRM);
            }
            return true;
        }

        /** Completes an in-flight action as {@link Phase#ERROR} with secret-redacted error text. */
        public boolean completeError(long token, String rawError) {
            StateListener target;
            Snapshot snap;
            synchronized (this) {
                if (detached || phase != Phase.LOADING || token <= 0L || token != inFlightToken) {
                    return false;
                }
                inFlightToken = 0L;
                phase = Phase.ERROR;
                redactedError = redactErrorMessage(rawError);
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null) {
                target.onStateChanged(snap, HapticKind.REJECT);
            }
            return true;
        }

        private void resetAfterConfirmHold(long expectedGeneration) {
            StateListener target;
            Snapshot snap;
            synchronized (this) {
                if (detached || phase != Phase.SUCCESS || generation != expectedGeneration) {
                    return;
                }
                pendingResetHandle = null;
                phase = Phase.IDLE;
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null) {
                target.onStateChanged(snap, null);
            }
        }

        /** Resets state to {@link Phase#IDLE}, invalidating any in-flight token and pending timer. */
        public void reset() {
            StateListener target;
            Snapshot snap;
            synchronized (this) {
                cancelPendingResetLocked();
                generation++;
                inFlightToken = 0L;
                phase = Phase.IDLE;
                redactedError = "";
                target = listener;
                snap = snapshotLocked();
            }
            if (target != null && !detached) {
                target.onStateChanged(snap, null);
            }
        }

        /** Lifecycle-safe teardown called on view detach / Activity destroy. */
        public synchronized void detach() {
            detached = true;
            cancelPendingResetLocked();
            generation++;
            inFlightToken = 0L;
            phase = Phase.IDLE;
            listener = null;
        }

        /** Re-arms a previously detached controller if the view is re-attached. */
        public synchronized void attach() {
            detached = false;
        }

        public synchronized Snapshot snapshot() {
            return snapshotLocked();
        }

        private Snapshot snapshotLocked() {
            return new Snapshot(
                    phase,
                    generation,
                    lockedMinWidthPx,
                    lastSuccessEpochMs,
                    freshnessText,
                    redactedError,
                    reducedMotion);
        }

        private void cancelPendingResetLocked() {
            if (pendingResetHandle != null && scheduler != null) {
                scheduler.cancel(pendingResetHandle);
                pendingResetHandle = null;
            }
        }
    }

    /** Redacts secrets, credentials, and control characters from user-facing sync errors. */
    public static String redactErrorMessage(String raw) {
        if (raw == null) {
            return DEFAULT_ERROR_MESSAGE;
        }
        String bounded = raw.length() > 512 ? raw.substring(0, 512) : raw;
        String singleLine = CONTROL_CHARS_PATTERN.matcher(bounded).replaceAll(" ").trim();
        if (singleLine.isEmpty()) {
            return DEFAULT_ERROR_MESSAGE;
        }
        String redacted = TerminalAgentStateDetector.redactSecretsIfPresent(singleLine);
        redacted = URL_CREDENTIAL_PATTERN.matcher(redacted).replaceAll("$1[REDACTED]@");
        redacted = AUTH_HEADER_PATTERN.matcher(redacted).replaceAll("[REDACTED]");
        redacted = SECRET_KV_PATTERN.matcher(redacted).replaceAll("[REDACTED]");
        redacted = RAW_TOKEN_PATTERN.matcher(redacted).replaceAll("[REDACTED]");
        redacted = redacted.replace('\u2014', '-').trim();
        if (redacted.isEmpty()) {
            return DEFAULT_ERROR_MESSAGE;
        }
        if (redacted.length() > MAX_ERROR_BANNER_CHARS) {
            int cut = MAX_ERROR_BANNER_CHARS - 3;
            if (cut > 0 && Character.isHighSurrogate(redacted.charAt(cut - 1))) {
                cut--;
            }
            return redacted.substring(0, cut).trim() + "...";
        }
        return redacted;
    }

    /** Formats a tabular-nums UTC/local HH:mm:ss freshness timestamp ("Updated 14:32:05"). */
    public static String formatUpdatedFreshness(long epochMs) {
        return formatUpdatedFreshness(epochMs, TimeZone.getDefault());
    }

    /** Formats a deterministic HH:mm:ss freshness label for the given timezone (JVM testable). */
    public static String formatUpdatedFreshness(long epochMs, TimeZone tz) {
        if (epochMs <= 0L) {
            return UPDATED_LABEL;
        }
        Calendar cal = Calendar.getInstance(tz != null ? tz : TimeZone.getTimeZone("UTC"), Locale.US);
        cal.setTimeInMillis(epochMs);
        return String.format(
                Locale.US,
                "Updated %02d:%02d:%02d",
                cal.get(Calendar.HOUR_OF_DAY),
                cal.get(Calendar.MINUTE),
                cal.get(Calendar.SECOND));
    }

    /**
     * Formats relative {@code last_seen} staleness age for tabular-nums display (e.g.
     * {@code "just now"}, {@code "45s ago"}, {@code "12m ago"}, {@code "2h ago"}, {@code "3d ago"}).
     */
    public static String formatRelativeStalenessAge(long lastSeenEpochMs, long nowEpochMs) {
        if (lastSeenEpochMs <= 0L || nowEpochMs <= 0L) {
            return "";
        }
        long deltaMs = nowEpochMs - lastSeenEpochMs;
        if (deltaMs <= 0L || deltaMs < 15_000L) {
            return "just now";
        }
        long seconds = deltaMs / 1000L;
        if (seconds < 60L) {
            return seconds + "s ago";
        }
        long minutes = seconds / 60L;
        if (minutes < 60L) {
            return minutes + "m ago";
        }
        long hours = minutes / 60L;
        if (hours < 24L) {
            return hours + "h ago";
        }
        long days = hours / 24L;
        return days + "d ago";
    }

    /** Formats a host status badge with relative staleness age (e.g. {@code "Offline · 12m ago"}). */
    public static String formatStatusWithStaleness(
            String statusBadge, long lastSeenEpochMs, long nowEpochMs) {
        String safeBadge = statusBadge != null ? statusBadge.trim() : "";
        String age = formatRelativeStalenessAge(lastSeenEpochMs, nowEpochMs);
        if (age.isEmpty()) {
            return safeBadge;
        }
        if (safeBadge.isEmpty()) {
            return age;
        }
        return safeBadge + " \u00B7 " + age;
    }

    /** Applies 0.97 press feedback on touch down/up/cancel without breaking click dispatch. */
    public static void attachPressFeedback(View view, Controller controller) {
        if (view == null) {
            return;
        }
        view.setOnTouchListener(
                (v, event) -> {
                    if (!v.isEnabled() || (controller != null && controller.isLoading())) {
                        return false;
                    }
                    boolean reduced =
                            controller != null
                                    ? controller.isReducedMotion()
                                    : CaliberTerminalMotion.isReducedMotionEnabled(v.getContext());
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        if (controller != null) {
                            controller.notifyPressDown();
                        } else {
                            performHaptic(v, HapticKind.PRESS_LIGHT);
                        }
                        applyPressScale(v, true, reduced);
                    } else if (action == MotionEvent.ACTION_UP
                            || action == MotionEvent.ACTION_CANCEL) {
                        applyPressScale(v, false, reduced);
                    }
                    return false;
                });
    }

    public static void applyPressScale(View view, boolean pressed, boolean reducedMotion) {
        if (view == null) {
            return;
        }
        view.animate().cancel();
        float target = pressed ? PRESS_SCALE : REST_SCALE;
        if (reducedMotion) {
            view.setScaleX(REST_SCALE);
            view.setScaleY(REST_SCALE);
            return;
        }
        view.animate()
                .scaleX(target)
                .scaleY(target)
                .setDuration(PRESS_DURATION_MS)
                .setInterpolator(CaliberTerminalMotion.caliberEaseOut())
                .start();
    }

    public static void performHaptic(View view, HapticKind kind) {
        if (view == null || kind == null) {
            return;
        }
        try {
            int constant;
            if (kind == HapticKind.PRESS_LIGHT) {
                constant = HapticFeedbackConstants.CLOCK_TICK;
            } else if (kind == HapticKind.CONFIRM) {
                constant =
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                                ? HapticFeedbackConstants.CONFIRM
                                : HapticFeedbackConstants.VIRTUAL_KEY;
            } else {
                constant =
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                                ? HapticFeedbackConstants.REJECT
                                : HapticFeedbackConstants.LONG_PRESS;
            }
            view.performHapticFeedback(constant);
        } catch (RuntimeException ignored) {
        }
    }

    /**
     * Reusable Android quiet {@code K03} secondary trigger view (48dp floor, neutral borderless
     * chrome, fixed min-width CLS=0 lock, OpticalIconSwap 180ms spinner, ConfirmPulse 220ms).
     */
    public static final class TriggerViewHolder {
        public final LinearLayout root;
        public final ProgressBar spinner;
        public final TextView labelView;
        public final Controller controller;
        private final String idleLabel;
        private final String loadingLabel;
        private boolean isLight;
        private int ownLockedMinWidthPx = 0;

        TriggerViewHolder(
                LinearLayout root,
                ProgressBar spinner,
                TextView labelView,
                Controller controller,
                String idleLabel,
                String loadingLabel,
                boolean isLight) {
            this.root = root;
            this.spinner = spinner;
            this.labelView = labelView;
            this.controller = controller;
            this.idleLabel = idleLabel;
            this.loadingLabel = loadingLabel;
            this.isLight = isLight;
        }

        public void applyTheme(boolean isLight) {
            this.isLight = isLight;
            render(controller.snapshot(), null);
        }

        public void render(Snapshot snap, HapticKind haptic) {
            if (snap == null) {
                return;
            }
            if (haptic != null) {
                performHaptic(root, haptic);
            }
            if (snap.phase == Phase.LOADING) {
                int currentW = root.getWidth();
                if (currentW > ownLockedMinWidthPx) {
                    ownLockedMinWidthPx = currentW;
                }
                if (ownLockedMinWidthPx > root.getMinimumWidth()) {
                    root.setMinimumWidth(ownLockedMinWidthPx);
                }
            }
            int muted = CaliberTerminalComponents.mutedColor(isLight);
            int connected = CaliberTerminalComponents.statusConnectedColor(isLight);
            int error = CaliberTerminalComponents.statusErrorColor(isLight);
            float density = root.getResources().getDisplayMetrics().density;
            int radiusPx = Math.round(10f * density);

            if (snap.phase == Phase.LOADING) {
                root.setEnabled(false);
                root.setClickable(false);
                root.setBackground(
                        CaliberTerminalComponents.roundedSurface(
                                CaliberTerminalComponents.surfaceForTier(1, isLight),
                                radiusPx,
                                0,
                                0));
                if (spinner.getVisibility() != View.VISIBLE) {
                    spinner.setVisibility(View.VISIBLE);
                    CaliberTerminalMotion.OpticalIconSwap.apply(spinner, snap.reducedMotion);
                }
                spinner.setIndeterminateTintList(ColorStateList.valueOf(muted));
                labelView.setTextColor(muted);
                if (loadingLabel != null && !loadingLabel.isEmpty()) {
                    labelView.setText(loadingLabel);
                    labelView.setVisibility(View.VISIBLE);
                } else {
                    labelView.setVisibility(View.GONE);
                }
            } else if (snap.phase == Phase.SUCCESS) {
                root.setEnabled(true);
                root.setClickable(true);
                root.setBackground(
                        CaliberTerminalComponents.roundedSurface(
                                CaliberTerminalComponents.surfaceForTier(1, isLight),
                                radiusPx,
                                0,
                                0));
                spinner.setVisibility(View.GONE);
                labelView.setVisibility(View.VISIBLE);
                labelView.setText(UPDATED_LABEL);
                labelView.setTextColor(connected);
                CaliberTerminalMotion.ConfirmPulse.apply(root, snap.reducedMotion);
            } else if (snap.phase == Phase.ERROR) {
                root.animate().cancel();
                root.setScaleX(REST_SCALE);
                root.setScaleY(REST_SCALE);
                root.setEnabled(true);
                root.setClickable(true);
                root.setBackground(null);
                spinner.setVisibility(View.GONE);
                labelView.setVisibility(View.VISIBLE);
                labelView.setText(RETRY_LABEL);
                labelView.setTextColor(error);
            } else {
                root.animate().cancel();
                root.setScaleX(REST_SCALE);
                root.setScaleY(REST_SCALE);
                root.setEnabled(true);
                root.setClickable(true);
                root.setBackground(null);
                spinner.setVisibility(View.GONE);
                labelView.setVisibility(View.VISIBLE);
                labelView.setText(idleLabel);
                labelView.setTextColor(muted);
            }
        }
    }

    /**
     * Builds a quiet {@code K03} secondary 48dp neutral/borderless trigger bound to a
     * {@link Controller} (zero red CTA fill, fixed min-width CLS=0, tabular-nums).
     */
    public static TriggerViewHolder createQuietSecondaryTrigger(
            Context context,
            String idleLabel,
            String loadingLabel,
            String contentDescription,
            boolean isLight,
            Controller controller) {
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = Math.round(CaliberTerminalMotion.FittsHitTargetGuard.ANDROID_MIN_DP * density);
        int padH = Math.round(8f * density);
        int padV = Math.round(4f * density);

        LinearLayout root = new LinearLayout(context);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setGravity(Gravity.CENTER);
        root.setMinimumWidth(minPx);
        root.setMinimumHeight(minPx);
        root.setPadding(padH, padV, padH, padV);
        root.setClickable(true);
        root.setFocusable(true);
        root.setContentDescription(contentDescription != null ? contentDescription : idleLabel);

        ProgressBar spinner = new ProgressBar(context, null, android.R.attr.progressBarStyleSmall);
        spinner.setIndeterminate(true);
        int spSize = Math.round(14f * density);
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(spSize, spSize);
        if (loadingLabel != null && !loadingLabel.isEmpty()) {
            spLp.setMarginEnd(Math.round(4f * density));
        }
        spinner.setLayoutParams(spLp);
        spinner.setVisibility(View.GONE);
        root.addView(spinner);

        TextView labelTv = new TextView(context);
        labelTv.setText(idleLabel != null ? idleLabel : "");
        labelTv.setTextColor(CaliberTerminalComponents.mutedColor(isLight));
        labelTv.setTypeface(Typeface.DEFAULT_BOLD);
        labelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, CaliberTerminalComponents.CHROME_TEXT_META_SP);
        labelTv.setSingleLine(true);
        labelTv.setEllipsize(TextUtils.TruncateAt.END);
        CaliberTerminalComponents.applyTabularZero(labelTv);
        root.addView(labelTv);

        Controller ctrl = controller != null ? controller : new Controller();
        ctrl.setReducedMotion(CaliberTerminalMotion.isReducedMotionEnabled(context));
        attachPressFeedback(root, ctrl);
        TriggerViewHolder holder =
                new TriggerViewHolder(root, spinner, labelTv, ctrl, idleLabel, loadingLabel, isLight);
        holder.render(ctrl.snapshot(), null);
        return holder;
    }

    /**
     * Attaches 4-phase feedback (0.97 press + dedupe lock + fixed min-width CLS=0 + ConfirmPulse /
     * Reject haptic) to an existing {@link TextView} button without altering its background stroke.
     */
    public static final class ExistingButtonBinding {
        public final TextView button;
        public final Controller controller;
        private final String idleLabel;
        private final String loadingLabel;

        public ExistingButtonBinding(
                TextView button,
                Controller controller,
                String idleLabel,
                String loadingLabel) {
            this.button = button;
            this.controller = controller != null ? controller : new Controller();
            this.idleLabel = idleLabel != null ? idleLabel : "";
            this.loadingLabel = loadingLabel != null ? loadingLabel : "...";
            this.controller.setReducedMotion(
                    CaliberTerminalMotion.isReducedMotionEnabled(button.getContext()));
            CaliberTerminalComponents.applyTabularZero(button);
            attachPressFeedback(button, this.controller);
            this.controller.setListener(this::render);
        }

        public long tryStart() {
            int measured = Math.max(button.getWidth(), button.getMinimumWidth());
            return controller.tryStart(measured);
        }

        public void render(Snapshot snap, HapticKind haptic) {
            if (snap == null) {
                return;
            }
            if (haptic != null) {
                performHaptic(button, haptic);
            }
            if (snap.lockedMinWidthPx > button.getMinimumWidth()) {
                button.setMinimumWidth(snap.lockedMinWidthPx);
            }
            if (snap.phase == Phase.LOADING) {
                button.setEnabled(false);
                button.setText(loadingLabel);
                CaliberTerminalMotion.OpticalIconSwap.apply(button, snap.reducedMotion);
            } else if (snap.phase == Phase.SUCCESS) {
                button.animate().cancel();
                button.setAlpha(1.0f);
                button.setEnabled(true);
                button.setText(UPDATED_LABEL);
                CaliberTerminalMotion.ConfirmPulse.apply(button, snap.reducedMotion);
            } else if (snap.phase == Phase.ERROR) {
                button.animate().cancel();
                button.setAlpha(1.0f);
                button.setScaleX(REST_SCALE);
                button.setScaleY(REST_SCALE);
                button.setEnabled(true);
                button.setText(RETRY_LABEL);
            } else {
                button.animate().cancel();
                button.setAlpha(1.0f);
                button.setEnabled(true);
                button.setText(idleLabel);
                button.setScaleX(REST_SCALE);
                button.setScaleY(REST_SCALE);
            }
        }

        public void detach() {
            controller.detach();
        }
    }

    /**
     * Inline redacted error banner with 1-tap 48dp {@code Retry} action ({@code T19}).
     */
    public static final class ErrorRetryBannerHolder {
        public final LinearLayout root;
        public final TextView messageView;
        public final TextView retryButton;

        ErrorRetryBannerHolder(LinearLayout root, TextView messageView, TextView retryButton) {
            this.root = root;
            this.messageView = messageView;
            this.retryButton = retryButton;
        }

        public void showError(String redactedMessage) {
            messageView.setText(redactErrorMessage(redactedMessage));
            if (root.getVisibility() != View.VISIBLE) {
                root.setVisibility(View.VISIBLE);
            }
        }

        public void hide() {
            if (root.getVisibility() != View.GONE) {
                root.setVisibility(View.GONE);
            }
        }

        public void applyTheme(boolean isLight) {
            float density = root.getResources().getDisplayMetrics().density;
            int errColor = CaliberTerminalComponents.statusErrorColor(isLight);
            int bg = CaliberTerminalComponents.surfaceForTier(1, isLight);
            root.setBackground(
                    CaliberTerminalComponents.roundedSurface(
                            bg,
                            Math.round(10f * density),
                            Math.max(1, Math.round(1f * density)),
                            errColor));
            messageView.setTextColor(errColor);
            retryButton.setTextColor(CaliberTerminalComponents.inkColor(isLight));
            retryButton.setBackground(
                    CaliberTerminalComponents.roundedSurface(
                            CaliberTerminalComponents.surfaceForTier(2, isLight),
                            Math.round(8f * density),
                            Math.max(1, Math.round(1f * density)),
                            CaliberTerminalComponents.interactiveBorderColor(isLight)));
        }
    }

    public static ErrorRetryBannerHolder createErrorRetryBanner(
            Context context, boolean isLight, View.OnClickListener onRetry) {
        float density = context.getResources().getDisplayMetrics().density;
        int minPx = Math.round(CaliberTerminalMotion.FittsHitTargetGuard.ANDROID_MIN_DP * density);

        LinearLayout root = new LinearLayout(context);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setGravity(Gravity.CENTER_VERTICAL);
        root.setPadding(
                Math.round(10f * density),
                Math.round(4f * density),
                Math.round(6f * density),
                Math.round(4f * density));
        root.setVisibility(View.GONE);

        TextView msg = new TextView(context);
        msg.setTextSize(TypedValue.COMPLEX_UNIT_SP, CaliberTerminalComponents.CHROME_TEXT_META_SP);
        msg.setMaxLines(2);
        msg.setEllipsize(TextUtils.TruncateAt.END);
        root.addView(
                msg,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView retry = new TextView(context);
        retry.setText(RETRY_LABEL);
        retry.setTypeface(Typeface.DEFAULT_BOLD);
        retry.setTextSize(TypedValue.COMPLEX_UNIT_SP, CaliberTerminalComponents.CHROME_TEXT_META_SP);
        retry.setGravity(Gravity.CENTER);
        retry.setMinWidth(minPx);
        retry.setMinimumWidth(minPx);
        retry.setMinHeight(minPx);
        retry.setMinimumHeight(minPx);
        retry.setPadding(Math.round(10f * density), 0, Math.round(10f * density), 0);
        retry.setClickable(true);
        retry.setFocusable(true);
        retry.setContentDescription("Retry sync");
        retry.setOnClickListener(onRetry);
        LinearLayout.LayoutParams retryLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, minPx);
        retryLp.setMarginStart(Math.round(6f * density));
        root.addView(retry, retryLp);

        ErrorRetryBannerHolder holder = new ErrorRetryBannerHolder(root, msg, retry);
        holder.applyTheme(isLight);
        return holder;
    }
}
