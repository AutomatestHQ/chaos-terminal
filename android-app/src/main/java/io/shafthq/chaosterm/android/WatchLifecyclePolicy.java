package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Pure-Java deterministic state, server-clock-calibrated alert freshness validator
 * ({@code RETRO-CARBON-14}), and monotonic timer calculator for ChaosTerminal
 * background watch mode. Zero Android UI/framework dependencies so pure-JVM tests can verify
 * every boundary-value branch without wall-clock sleeps.
 */
final class WatchLifecyclePolicy {

    static final long IDLE_DISCONNECT_DEBOUNCE_MS = 1_500L;
    static final long POST_ALERT_SHUTDOWN_GRACE_MS = 3_000L;
    static final long SAFETY_FUSE_DURATION_MS = 3_600_000L; // 60 minutes
    static final int ALERT_DEDUP_LRU_CAPACITY = 64;
    static final long STALE_ALERT_MAX_AGE_MS = 90_000L;
    static final long ALERT_KIND_COOLDOWN_MS = 15_000L;

    record AlertSignal(
            String sessionId,
            String title,
            String alertKind,
            String message,
            long timestampMs,
            long alertSeq,
            String alertSeqToken,
            String activityState,
            String activeCommand,
            int exitCode,
            TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt) {

        AlertSignal(
                String sessionId,
                String title,
                String alertKind,
                String message,
                long timestampMs,
                long alertSeq,
                String alertSeqToken,
                String activityState,
                String activeCommand,
                int exitCode) {
            this(
                    sessionId,
                    title,
                    alertKind,
                    message,
                    timestampMs,
                    alertSeq,
                    alertSeqToken,
                    activityState,
                    activeCommand,
                    exitCode,
                    null);
        }

        AlertSignal(
                String sessionId,
                String title,
                String alertKind,
                String message,
                long timestampMs,
                long alertSeq,
                String activityState,
                String activeCommand,
                int exitCode) {
            this(
                    sessionId,
                    title,
                    alertKind,
                    message,
                    timestampMs,
                    alertSeq,
                    alertSeq > 0L ? Long.toString(alertSeq) : "",
                    activityState,
                    activeCommand,
                    exitCode,
                    null);
        }
    }

    interface Actions {
        void startWatchFgsImmediate(
                List<String> watchedSessionIds, int workingCount, boolean pinned);

        void updateWatchFgsStatus(int workingCount, boolean pinned);

        void stopWatchFgsRemoveStatusOnly();

        void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds);

        void ensureSocketConnected();

        void disconnectSocket();

        void postSessionAlertNotification(AlertSignal alert);

        void postOsTimeoutNotification();

        void scheduleNextTimerCheck(long delayMs);

        void cancelScheduledTimerChecks();
    }

    private final LongSupplier elapsedClock;
    private final LongSupplier wallClockMs;
    private final Actions actions;

    private boolean notificationsEnabled = true;
    private boolean autoWatchEnabled = true;
    private boolean watchPinned = false;
    private boolean notificationsPermitted = true;
    private boolean activityForegrounded = true;
    private boolean activityEverForegrounded = false;
    private boolean fgsRunning = false;
    private boolean bootRestoreEligible = false;
    private boolean quietWatchActive = false;
    private boolean unpinnedObservedWorking = false;
    private boolean observedAlertWhileBackgrounded = false;

    // RETRO-CARBON-14: Calibrated server->client wall-clock offset from AUTH_OK / PONG serverTimestampMs.
    private boolean hasServerClockOffset = false;
    private long serverToClientClockOffsetMs = 0L;
    private long highestObservedAlertSeq = 0L;

    private long idleDisconnectAtElapsedMs = -1L;
    private long postAlertShutdownAtElapsedMs = -1L;
    private long safetyFuseDeadlineElapsedMs = -1L;
    private final Map<String, Long> lastAlertElapsedBySessionKind = new LinkedHashMap<>();
    private final Set<String> serverAlertedTurnKeys = new HashSet<>();
    private final Map<String, String> activeNeedsInputPreviewHashBySession = new HashMap<>();
    private final Set<String> awaitingInputSessionIds = new HashSet<>();

    private final LinkedHashMap<String, Boolean> seenAlertKeysLru =
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                    return size() > ALERT_DEDUP_LRU_CAPACITY;
                }
            };

    WatchLifecyclePolicy(LongSupplier elapsedClock, Actions actions) {
        this(elapsedClock, System::currentTimeMillis, actions);
    }

    WatchLifecyclePolicy(
            LongSupplier elapsedClock, LongSupplier wallClockMs, Actions actions) {
        this.elapsedClock = Objects.requireNonNull(elapsedClock, "elapsedClock");
        this.wallClockMs = Objects.requireNonNull(wallClockMs, "wallClockMs");
        this.actions = Objects.requireNonNull(actions, "actions");
    }

    void updateServerClockSample(long serverTimestampMs, long clientNowWallMs) {
        if (serverTimestampMs <= 0L || clientNowWallMs <= 0L) {
            return;
        }
        this.serverToClientClockOffsetMs = clientNowWallMs - serverTimestampMs;
        this.hasServerClockOffset = true;
    }

    void updateServerClockSample(long serverTimestampMs) {
        updateServerClockSample(serverTimestampMs, wallClockMs.getAsLong());
    }

    boolean hasServerClockOffset() {
        return hasServerClockOffset;
    }

    long serverToClientClockOffsetMs() {
        return serverToClientClockOffsetMs;
    }

    long highestObservedAlertSeq() {
        return highestObservedAlertSeq;
    }

    boolean isNotificationsEnabled() {
        return notificationsEnabled;
    }

    void setNotificationsEnabled(boolean enabled) {
        this.notificationsEnabled = enabled;
        if (!enabled) {
            this.watchPinned = false;
            this.unpinnedObservedWorking = false;
            this.observedAlertWhileBackgrounded = false;
            this.safetyFuseDeadlineElapsedMs = -1L;
            this.postAlertShutdownAtElapsedMs = -1L;
            this.serverAlertedTurnKeys.clear();
            this.activeNeedsInputPreviewHashBySession.clear();
            this.awaitingInputSessionIds.clear();
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
            if (this.fgsRunning) {
                this.fgsRunning = false;
                actions.stopWatchFgsRemoveStatusOnly();
            }
            if (!this.activityForegrounded) {
                long now = elapsedClock.getAsLong();
                this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
                rescheduleNextTimer(now);
            } else {
                clearAllDeadlinesAndCancelTimers();
            }
        }
    }

    boolean isAutoWatchEnabled() {
        return autoWatchEnabled;
    }

    void setAutoWatchEnabled(boolean enabled) {
        this.autoWatchEnabled = enabled;
    }

    boolean isWatchPinned() {
        return watchPinned;
    }

    void setWatchPinned(boolean pinned) {
        this.watchPinned = pinned;
        if (!pinned) {
            this.observedAlertWhileBackgrounded = false;
        }
    }

    boolean areNotificationsPermitted() {
        return notificationsPermitted;
    }

    void setNotificationsPermitted(boolean permitted) {
        this.notificationsPermitted = permitted;
    }

    boolean isActivityForegrounded() {
        return activityForegrounded;
    }

    boolean isFgsRunning() {
        return fgsRunning;
    }

    boolean isBootRestoreEligible() {
        return bootRestoreEligible;
    }

    boolean isQuietWatchActive() {
        return quietWatchActive;
    }

    boolean hasObservedAlertWhileBackgrounded() {
        return observedAlertWhileBackgrounded;
    }

    boolean hasPinObservedWorkingOrAlert() {
        return watchPinned
                ? observedAlertWhileBackgrounded
                : (unpinnedObservedWorking || observedAlertWhileBackgrounded);
    }

    long safetyFuseDeadlineElapsedMs() {
        return safetyFuseDeadlineElapsedMs;
    }

    long nextTimerDeadlineElapsedMs() {
        long earliest = -1L;
        if (idleDisconnectAtElapsedMs >= 0L) {
            earliest = idleDisconnectAtElapsedMs;
        }
        if (postAlertShutdownAtElapsedMs >= 0L
                && (earliest < 0L || postAlertShutdownAtElapsedMs < earliest)) {
            earliest = postAlertShutdownAtElapsedMs;
        }
        if (safetyFuseDeadlineElapsedMs >= 0L
                && (earliest < 0L || safetyFuseDeadlineElapsedMs < earliest)) {
            earliest = safetyFuseDeadlineElapsedMs;
        }
        return earliest;
    }

    static String computeAlertDedupKey(
            String sessionId, long alertSeq, String alertKind, long timestampMs) {
        return computeAlertDedupKey(sessionId, alertSeq, null, alertKind, timestampMs);
    }

    static String computeAlertDedupKey(
            String sessionId,
            long alertSeq,
            String alertSeqToken,
            String alertKind,
            long timestampMs) {
        String safeSid = (sessionId == null) ? "" : sessionId.trim();
        if (alertSeqToken != null) {
            String trimmedToken = alertSeqToken.trim();
            if (!trimmedToken.isEmpty()) {
                return safeSid + "|" + trimmedToken;
            }
        }
        if (alertSeq > 0L) {
            return safeSid + "|" + alertSeq;
        }
        String safeKind = (alertKind == null) ? "" : alertKind.trim();
        return safeSid + "|" + safeKind + ":" + timestampMs;
    }

    static String computePreviewHash(String rawPreview) {
        if (rawPreview == null) {
            return "empty";
        }
        String normalized = rawPreview.trim().replaceAll("\\s+", " ");
        if (normalized.isEmpty()) {
            return "empty";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(normalized.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(16);
            for (int i = 0; i < 8 && i < digest.length; i++) {
                int v = digest[i] & 0xFF;
                if (v < 0x10) {
                    hex.append('0');
                }
                hex.append(Integer.toHexString(v));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(normalized.hashCode());
        }
    }

    boolean hasServerAlertedTurn(String sessionId, String alertKind) {
        if (sessionId == null || alertKind == null) {
            return false;
        }
        String safeSid = sessionId.trim();
        String safeKind = alertKind.trim();
        if (safeSid.isEmpty() || safeKind.isEmpty()) {
            return false;
        }
        return serverAlertedTurnKeys.contains(safeSid + "|" + safeKind);
    }

    void clearSyntheticStateDedupForSession(String sessionId) {
        if (sessionId == null) {
            return;
        }
        String safeSid = sessionId.trim();
        if (safeSid.isEmpty()) {
            return;
        }
        String sidPrefix = safeSid + "|";
        seenAlertKeysLru.keySet().removeIf(k -> k.startsWith(sidPrefix));
        serverAlertedTurnKeys.removeIf(k -> k.startsWith(sidPrefix));
        activeNeedsInputPreviewHashBySession.remove(safeSid);
        awaitingInputSessionIds.remove(safeSid);
        lastAlertElapsedBySessionKind.keySet().removeIf(k -> k.startsWith(sidPrefix));
    }

    void onActivityForegrounded(boolean hasSavedAuthSession, boolean socketAuthenticated) {
        this.activityEverForegrounded = true;
        this.activityForegrounded = true;
        this.bootRestoreEligible = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        clearAllDeadlinesAndCancelTimers();

        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(
                    false,
                    this.notificationsEnabled
                            ? Collections.singletonList("*")
                            : Collections.emptyList());
        }
        if (!socketAuthenticated && hasSavedAuthSession) {
            actions.ensureSocketConnected();
        }
    }

    void onActivityStopped(List<String> workingSessionIds) {
        onActivityStopped(true, workingSessionIds);
    }

    void onActivityStopped(boolean authReady, List<String> workingSessionIds) {
        onActivityStopped(authReady, workingSessionIds, Collections.emptyList());
    }

    void onActivityStopped(
            boolean authReady,
            List<String> workingSessionIds,
            List<String> awaitingInputIds) {
        this.activityForegrounded = false;
        List<String> safeWorking = sanitizeIds(workingSessionIds);
        List<String> safeAwaiting = sanitizeIds(awaitingInputIds);
        this.awaitingInputSessionIds.clear();
        if (authReady) {
            this.awaitingInputSessionIds.addAll(safeAwaiting);
        }
        for (int i = 0; i < safeWorking.size(); i++) {
            clearSyntheticStateDedupForSession(safeWorking.get(i));
        }
        int workingCount = safeWorking.size();
        long now = elapsedClock.getAsLong();

        boolean shouldWatch =
                authReady
                        && notificationsEnabled
                        && notificationsPermitted
                        && (watchPinned
                                || (autoWatchEnabled
                                        && (workingCount > 0 || !safeAwaiting.isEmpty())));

        if (!shouldWatch) {
            this.safetyFuseDeadlineElapsedMs = -1L;
            this.postAlertShutdownAtElapsedMs = -1L;
            this.unpinnedObservedWorking = false;
            this.observedAlertWhileBackgrounded = false;
            this.awaitingInputSessionIds.clear();
            if (this.fgsRunning) {
                this.fgsRunning = false;
                actions.stopWatchFgsRemoveStatusOnly();
            }
            if (this.quietWatchActive) {
                this.quietWatchActive = false;
                actions.setQuietWatchMode(false, Collections.emptyList());
            }
            this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
            rescheduleNextTimer(now);
            return;
        }

        this.idleDisconnectAtElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        this.safetyFuseDeadlineElapsedMs = now + SAFETY_FUSE_DURATION_MS;
        this.observedAlertWhileBackgrounded = false;
        this.unpinnedObservedWorking =
                !watchPinned && (workingCount > 0 || !this.awaitingInputSessionIds.isEmpty());

        List<String> watchedIds = Collections.singletonList("*");
        this.quietWatchActive = true;
        actions.setQuietWatchMode(true, watchedIds);
        actions.ensureSocketConnected();

        if (!this.fgsRunning) {
            this.fgsRunning = true;
            actions.startWatchFgsImmediate(watchedIds, workingCount, watchPinned);
        } else {
            actions.updateWatchFgsStatus(workingCount, watchPinned);
        }
        if (this.fgsRunning) {
            rescheduleNextTimer(now);
        }
    }

    void onActivityPaused(
            boolean authReady,
            List<String> workingSessionIds,
            List<String> awaitingInputIds) {
        onActivityStopped(authReady, workingSessionIds, awaitingInputIds);
    }

    static boolean shouldRestoreWatchOnBootOrUpdate(
            boolean pairedAndAuthReady,
            boolean notificationsEnabled,
            boolean autoWatchEnabled,
            boolean notificationsPermitted) {
        return pairedAndAuthReady
                && notificationsEnabled
                && autoWatchEnabled
                && notificationsPermitted;
    }

    static boolean canStartDataSyncFgsFromBoot(int sdkInt, String action) {
        return !(sdkInt >= 35 && "android.intent.action.BOOT_COMPLETED".equals(action));
    }

    static boolean shouldReturnStartSticky(boolean backgroundWatchActive) {
        return backgroundWatchActive;
    }

    boolean onBootOrPackageReplaced(
            boolean pairedAndAuthReady, boolean notificationsPermitted) {
        return onBootOrPackageReplaced(pairedAndAuthReady, notificationsPermitted, true);
    }

    boolean onBootOrPackageReplaced(
            boolean pairedAndAuthReady,
            boolean notificationsPermitted,
            boolean allowFgsStart) {
        return onBootOrPackageReplaced(
                pairedAndAuthReady, notificationsPermitted, allowFgsStart, !allowFgsStart);
    }

    enum BootRestoreOutcome {
        RESTORED_WITH_FGS("restored_with_fgs", true),
        SKIPPED_FOREGROUND_ACTIVE("fg_active", false),
        SKIPPED_WATCH_DISABLED_OR_UNPAIRED("disabled_or_unpaired", false),
        SKIPPED_API35_FGS_DISALLOWED("api35_fgs_disallowed", false),
        SKIPPED_DUPLICATE_BOOT_IN_PROCESS("duplicate_boot_in_process", false),
        SKIPPED_FGS_DENIED("fgs_start_denied", false);

        private final String reasonTag;
        private final boolean restored;

        BootRestoreOutcome(String reasonTag, boolean restored) {
            this.reasonTag = reasonTag;
            this.restored = restored;
        }

        String reasonTag() {
            return reasonTag;
        }

        boolean restored() {
            return restored;
        }
    }

    private boolean bootCompletedHandledInProcess = false;

    boolean onBootOrPackageReplaced(
            boolean pairedAndAuthReady,
            boolean notificationsPermitted,
            boolean allowFgsStart,
            boolean fgsAlreadyRunning) {
        return evaluateBootOrPackageReplaced(
                        pairedAndAuthReady,
                        notificationsPermitted,
                        allowFgsStart,
                        fgsAlreadyRunning,
                        false)
                .restored();
    }

    BootRestoreOutcome evaluateBootOrPackageReplaced(
            boolean pairedAndAuthReady,
            boolean notificationsPermitted,
            boolean allowFgsStart,
            boolean fgsAlreadyRunning,
            boolean deduplicateBootInProcess) {
        this.notificationsPermitted = notificationsPermitted;
        if (deduplicateBootInProcess && this.bootCompletedHandledInProcess) {
            return BootRestoreOutcome.SKIPPED_DUPLICATE_BOOT_IN_PROCESS;
        }
        if (deduplicateBootInProcess) {
            this.bootCompletedHandledInProcess = true;
        }
        if (this.activityEverForegrounded && this.activityForegrounded) {
            return BootRestoreOutcome.SKIPPED_FOREGROUND_ACTIVE;
        }
        boolean shouldRestore =
                shouldRestoreWatchOnBootOrUpdate(
                        pairedAndAuthReady,
                        this.notificationsEnabled,
                        this.autoWatchEnabled,
                        notificationsPermitted);
        if (!shouldRestore) {
            this.bootRestoreEligible = false;
            return BootRestoreOutcome.SKIPPED_WATCH_DISABLED_OR_UNPAIRED;
        }
        // CT-BOOT-01: On Android 15+ (API 35-37), dataSync FGS cannot start from BOOT_COMPLETED.
        // Never open an unprotected background mTLS/WSS socket or arm a 60m safety fuse when no
        // FGS is permitted or running.
        if (!allowFgsStart && !fgsAlreadyRunning && !this.fgsRunning) {
            this.bootRestoreEligible = false;
            return BootRestoreOutcome.SKIPPED_API35_FGS_DISALLOWED;
        }
        long now = elapsedClock.getAsLong();
        this.activityForegrounded = false;
        this.idleDisconnectAtElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        this.safetyFuseDeadlineElapsedMs = now + SAFETY_FUSE_DURATION_MS;
        this.observedAlertWhileBackgrounded = false;
        this.unpinnedObservedWorking = true;

        List<String> watchedIds = Collections.singletonList("*");
        this.quietWatchActive = true;
        actions.setQuietWatchMode(true, watchedIds);
        actions.ensureSocketConnected();

        if (allowFgsStart && !this.fgsRunning) {
            this.bootRestoreEligible = true;
            this.fgsRunning = true;
            actions.startWatchFgsImmediate(watchedIds, 0, this.watchPinned);
        } else if (fgsAlreadyRunning || this.fgsRunning) {
            this.bootRestoreEligible = true;
            this.fgsRunning = true;
        }
        if (this.fgsRunning) {
            rescheduleNextTimer(now);
            return BootRestoreOutcome.RESTORED_WITH_FGS;
        }
        return BootRestoreOutcome.SKIPPED_FGS_DENIED;
    }

    void onFgsStartDeniedByOs() {
        long now = elapsedClock.getAsLong();
        this.fgsRunning = false;
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        this.awaitingInputSessionIds.clear();
        this.safetyFuseDeadlineElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        if (!this.activityForegrounded) {
            this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
            rescheduleNextTimer(now);
        } else {
            clearAllDeadlinesAndCancelTimers();
        }
    }

    void onSessionsStateChanged(List<String> workingSessionIds) {
        onSessionsStateChangedInternal(workingSessionIds, null);
    }

    void onSessionsStateChanged(
            List<String> workingSessionIds, List<String> awaitingInputIds) {
        onSessionsStateChangedInternal(
                workingSessionIds,
                awaitingInputIds == null ? Collections.emptyList() : awaitingInputIds);
    }

    private void onSessionsStateChangedInternal(
            List<String> workingSessionIds, List<String> awaitingInputIdsOrNull) {
        if (this.activityForegrounded || !this.fgsRunning) {
            return;
        }
        if (awaitingInputIdsOrNull != null
                && this.notificationsEnabled
                && this.notificationsPermitted) {
            this.awaitingInputSessionIds.clear();
            this.awaitingInputSessionIds.addAll(sanitizeIds(awaitingInputIdsOrNull));
        }
        long now = elapsedClock.getAsLong();
        if (safetyFuseDeadlineElapsedMs >= 0L && now >= safetyFuseDeadlineElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        List<String> safeWorking = sanitizeIds(workingSessionIds);
        int workingCount = safeWorking.size();
        if (workingCount > 0 || !this.awaitingInputSessionIds.isEmpty()) {
            if (workingCount > 0 && !this.watchPinned) {
                this.unpinnedObservedWorking = true;
            }
            if (this.postAlertShutdownAtElapsedMs >= 0L) {
                this.postAlertShutdownAtElapsedMs = -1L;
            }
            actions.updateWatchFgsStatus(workingCount, watchPinned);
        } else {
            actions.updateWatchFgsStatus(0, watchPinned);
            boolean readyToAutoStop =
                    this.watchPinned
                            ? this.observedAlertWhileBackgrounded
                            : (this.unpinnedObservedWorking || this.observedAlertWhileBackgrounded);
            if (readyToAutoStop && this.postAlertShutdownAtElapsedMs < 0L) {
                this.postAlertShutdownAtElapsedMs = now + POST_ALERT_SHUTDOWN_GRACE_MS;
            }
        }
        rescheduleNextTimer(now);
    }

    /**
     * Processes an inbound {@code SESSION_ALERT}. Evaluates {@link #STALE_ALERT_MAX_AGE_MS}
     * against {@code alert.timestampMs() + serverToClientClockOffsetMs} when calibrated
     * ({@code RETRO-CARBON-14}) so workstation clock lag >90s never drops live alerts.
     */
    boolean onSessionAlert(AlertSignal alert, List<String> remainingWorkingSessionIds) {
        if (!this.notificationsEnabled
                || alert == null
                || alert.sessionId() == null
                || alert.sessionId().trim().isEmpty()) {
            return false;
        }
        if (alert.alertSeq() > this.highestObservedAlertSeq) {
            this.highestObservedAlertSeq = alert.alertSeq();
        }
        String safeSid = alert.sessionId().trim();
        String safeKind = (alert.alertKind() == null) ? "" : alert.alertKind().trim();
        boolean isSynthetic =
                alert.alertSeqToken() != null && alert.alertSeqToken().startsWith("state-");
        if (isSynthetic
                && (!this.notificationsEnabled || this.activityForegrounded || !this.fgsRunning)) {
            return false;
        }
        String dedupKey =
                computeAlertDedupKey(
                        safeSid,
                        alert.alertSeq(),
                        alert.alertSeqToken(),
                        safeKind,
                        alert.timestampMs());
        if (seenAlertKeysLru.containsKey(dedupKey)) {
            return false;
        }

        // RETRO-CARBON-14: Evaluate 90s freshness window against calibrated server clock offset
        // (or treat uncalibrated inbound alerts at monotonic client receipt time).
        long nowWallMs = wallClockMs.getAsLong();
        if (alert.timestampMs() > 0L && !isSynthetic && this.hasServerClockOffset) {
            long calibratedClientWallMs = safeAddWallMs(alert.timestampMs(), serverToClientClockOffsetMs);
            if ((nowWallMs - calibratedClientWallMs) > STALE_ALERT_MAX_AGE_MS) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
        }

        String sessionKindKey = safeSid + "|" + safeKind;
        String previewHash = computePreviewHash(alert.message());
        String contentDedupKey = safeSid + "|" + safeKind + "|h:" + previewHash;

        if (isSynthetic) {
            if (serverAlertedTurnKeys.contains(sessionKindKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
        } else {
            if ("NEEDS_INPUT".equals(safeKind) || "TASK_FINISHED".equals(safeKind)) {
                serverAlertedTurnKeys.add(sessionKindKey);
            }
            if ("TASK_FINISHED".equals(safeKind)
                    && seenAlertKeysLru.containsKey(
                            safeSid + "|state-" + safeSid + "-TASK_FINISHED")) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
        }

        long now = elapsedClock.getAsLong();
        if ("NEEDS_INPUT".equals(safeKind)) {
            String prevHash = activeNeedsInputPreviewHashBySession.get(safeSid);
            if (previewHash.equals(prevHash) || seenAlertKeysLru.containsKey(contentDedupKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            activeNeedsInputPreviewHashBySession.put(safeSid, previewHash);
            if (!this.activityForegrounded) {
                awaitingInputSessionIds.add(safeSid);
            }
            seenAlertKeysLru.put(contentDedupKey, Boolean.TRUE);
        } else {
            awaitingInputSessionIds.remove(safeSid);
            if (seenAlertKeysLru.containsKey(contentDedupKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            Long lastKindAt = lastAlertElapsedBySessionKind.get(sessionKindKey);
            if (lastKindAt != null && (now - lastKindAt) < ALERT_KIND_COOLDOWN_MS) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            seenAlertKeysLru.put(contentDedupKey, Boolean.TRUE);
        }

        seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
        lastAlertElapsedBySessionKind.put(sessionKindKey, now);
        if (lastAlertElapsedBySessionKind.size() > ALERT_DEDUP_LRU_CAPACITY) {
            var it = lastAlertElapsedBySessionKind.entrySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }

        if (!this.notificationsEnabled) {
            return false;
        }

        if (!this.activityForegrounded) {
            this.observedAlertWhileBackgrounded = true;
        }
        if (this.notificationsPermitted) {
            long calibratedNotifTs =
                    (alert.timestampMs() > 0L && this.hasServerClockOffset)
                            ? safeAddWallMs(alert.timestampMs(), serverToClientClockOffsetMs)
                            : nowWallMs;
            AlertSignal displayAlert =
                    new AlertSignal(
                            alert.sessionId(),
                            alert.title(),
                            alert.alertKind(),
                            alert.message(),
                            calibratedNotifTs,
                            alert.alertSeq(),
                            alert.alertSeqToken(),
                            alert.activityState(),
                            alert.activeCommand(),
                            alert.exitCode(),
                            alert.questionPrompt());
            actions.postSessionAlertNotification(displayAlert);
        }

        if (this.activityForegrounded) {
            return true;
        }

        if (!this.fgsRunning) {
            return this.notificationsPermitted;
        }

        int remainingWorking = sanitizeIds(remainingWorkingSessionIds).size();
        if (remainingWorking > 0 || !this.awaitingInputSessionIds.isEmpty()) {
            this.postAlertShutdownAtElapsedMs = -1L;
            actions.updateWatchFgsStatus(remainingWorking, watchPinned);
        } else {
            this.postAlertShutdownAtElapsedMs = now + POST_ALERT_SHUTDOWN_GRACE_MS;
        }
        rescheduleNextTimer(now);
        return true;
    }

    private static long safeAddWallMs(long base, long delta) {
        if (delta > 0L && base > Long.MAX_VALUE - delta) {
            return Long.MAX_VALUE;
        }
        if (delta < 0L && base < Long.MIN_VALUE - delta) {
            return Long.MIN_VALUE;
        }
        return base + delta;
    }

    void onTimerTick() {
        if (this.activityForegrounded) {
            clearAllDeadlinesAndCancelTimers();
            return;
        }
        long now = elapsedClock.getAsLong();

        if (idleDisconnectAtElapsedMs >= 0L && now >= idleDisconnectAtElapsedMs) {
            this.idleDisconnectAtElapsedMs = -1L;
            if (this.quietWatchActive) {
                this.quietWatchActive = false;
                actions.setQuietWatchMode(false, Collections.emptyList());
            }
            actions.disconnectSocket();
        }

        if (safetyFuseDeadlineElapsedMs >= 0L && now >= safetyFuseDeadlineElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        if (postAlertShutdownAtElapsedMs >= 0L && now >= postAlertShutdownAtElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        rescheduleNextTimer(now);
    }

    boolean hasAwaitingInputSessions() {
        return !this.awaitingInputSessionIds.isEmpty();
    }

    void onUserStoppedWatchingFromShade() {
        shutdownBackgroundWatchAndSocket();
    }

    void onSignedOutOrLocked() {
        this.seenAlertKeysLru.clear();
        this.lastAlertElapsedBySessionKind.clear();
        this.serverAlertedTurnKeys.clear();
        this.activeNeedsInputPreviewHashBySession.clear();
        this.awaitingInputSessionIds.clear();
        this.hasServerClockOffset = false;
        this.serverToClientClockOffsetMs = 0L;
        this.highestObservedAlertSeq = 0L;
        shutdownBackgroundWatchAndSocket();
    }

    void onOsForegroundTimeout() {
        this.bootRestoreEligible = false;
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        this.awaitingInputSessionIds.clear();
        clearAllDeadlinesAndCancelTimers();
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        actions.disconnectSocket();
        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
        if (this.notificationsEnabled && this.notificationsPermitted) {
            actions.postOsTimeoutNotification();
        }
    }

    private void shutdownBackgroundWatchAndSocket() {
        this.bootRestoreEligible = false;
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        this.awaitingInputSessionIds.clear();
        clearAllDeadlinesAndCancelTimers();
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        actions.disconnectSocket();
        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
    }

    private void clearAllDeadlinesAndCancelTimers() {
        this.idleDisconnectAtElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        this.safetyFuseDeadlineElapsedMs = -1L;
        actions.cancelScheduledTimerChecks();
    }

    private void rescheduleNextTimer(long nowElapsedMs) {
        long nextDeadline = nextTimerDeadlineElapsedMs();
        if (nextDeadline < 0L) {
            actions.cancelScheduledTimerChecks();
            return;
        }
        long delayMs = Math.max(0L, nextDeadline - nowElapsedMs);
        actions.scheduleNextTimerCheck(delayMs);
    }

    private static List<String> sanitizeIds(List<String> ids) {
        if (ids == null || ids.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> out = new ArrayList<>(ids.size());
        for (String s : ids) {
            if (s != null) {
                String trimmed = s.trim();
                if (!trimmed.isEmpty()) {
                    out.add(trimmed);
                }
            }
        }
        return out;
    }
}
