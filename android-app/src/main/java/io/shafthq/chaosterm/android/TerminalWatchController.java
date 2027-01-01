package io.shafthq.chaosterm.android;

import android.Manifest;
import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Process-scoped ({@code ApplicationContext}-backed) singleton owning {@link MtlsWsClient},
 * {@link AndroidLockConfig}, {@link PhoneDeviceGuard}, {@link OidcPkceAuthManager}, and
 * {@link TerminalSessionDiskCache}, orchestrating {@link WatchLifecyclePolicy},
 * {@link TerminalWatchService}, {@link ConnectivityManager.NetworkCallback} instant handoff,
 * server clock-skew calibration, {@link DiagnosticRetrospectiveStore} telemetry, and
 * OWASP MASVS-compliant Android 10-15 notifications.
 */
final class TerminalWatchController implements MtlsWsClient.Listener, WatchLifecyclePolicy.Actions {

    static final String CHANNEL_WATCH_STATUS = "chaosterm_watch_status";
    static final String CHANNEL_INPUT_NEEDED = "chaosterm_input_needed";
    static final String CHANNEL_TASK_FINISHED = "chaosterm_task_finished";

    static final int NOTIF_ID_WATCH_STATUS = 3100;
    static final int NOTIF_ID_SESSION_ALERT = 3101;
    static final int NOTIF_ID_WATCH_TIMEOUT = 3102;

    static final String ALERT_TAG_PREFIX = "chaosterm_alert:";
    static final String ACTION_START_WATCHING = "io.shafthq.chaosterm.android.ACTION_START_WATCHING";
    static final String ACTION_STOP_WATCHING = "io.shafthq.chaosterm.android.ACTION_STOP_WATCHING";
    static final String ACTION_OPEN_WATCHED_SESSION =
            "io.shafthq.chaosterm.android.ACTION_OPEN_WATCHED_SESSION";
    static final String EXTRA_TARGET_SESSION_ID =
            "io.shafthq.chaosterm.android.EXTRA_TARGET_SESSION_ID";
    static final String EXTRA_OPEN_QUESTION_SHEET =
            "io.shafthq.chaosterm.android.EXTRA_OPEN_QUESTION_SHEET";
    static final String PERM_INTERNAL_WATCH_CONTROL =
            "io.shafthq.chaosterm.android.permission.INTERNAL_WATCH_CONTROL";
    static final long PENDING_FGS_START_WATCHDOG_MS = 10_000L;

    private static final String SAFETY_FUSE_ALARM_TAG = "chaosterm_watch_fuse";
    private static final int MAX_ALERT_PREVIEW_CHARS = 240;
    static final int MAX_QUESTION_ALERT_BIG_TEXT_CHARS = 1_200;
    private static final int MAX_SINGLE_LINE_PREVIEW_CHARS = 120;

    private static volatile TerminalWatchController instance;

    static TerminalWatchController getInstance(Context context) {
        TerminalWatchController cur = instance;
        if (cur != null) {
            return cur;
        }
        synchronized (TerminalWatchController.class) {
            if (instance == null) {
                instance = new TerminalWatchController(context.getApplicationContext());
            }
            return instance;
        }
    }

    private final Context appContext;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final NotificationManager notificationManager;
    private final AlarmManager alarmManager;
    private final ConnectivityManager connectivityManager;
    private final AndroidLockConfig lockConfig;
    private final PhoneDeviceGuard deviceGuard;
    private final OidcPkceAuthManager authManager;
    private final ServerProfileStore serverProfileStore;
    private final TerminalSessionDiskCache diskCache;
    private final MtlsWsClient wsClient;
    private final WatchLifecyclePolicy policy;

    private final Runnable timerTickRunnable = this::handlePolicyTimerTick;
    private final BroadcastReceiver stopWatchingReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent != null && ACTION_STOP_WATCHING.equals(intent.getAction())) {
                        onUserStoppedWatchingFromShade();
                    }
                }
            };

    private ConnectivityManager.NetworkCallback activeNetworkCallback = null;
    private Network lastValidatedNetwork = null;
    private long lastValidatedNetworkHandle = 0L;

    private MtlsWsClient.Listener attachedUi;
    private Runnable watchUiStateObserver;
    private volatile boolean integrityVerifiedAllowed = false;
    private int pendingFgsStartCount = 0;
    private long lastPendingFgsStartElapsedMs = 0L;
    private AlarmManager.OnAlarmListener activeFuseAlarmListener = null;
    private long scheduledFuseAlarmDeadlineMs = -1L;
    private boolean bgStateSeededFromLiveAuth = false;
    private final Map<String, String> bgLastActivityStateBySession = new HashMap<>();
    private final Set<String> bgObservedWorkingSessions = new HashSet<>();

    private TerminalWatchController(Context appContext) {
        this.appContext = appContext;
        this.notificationManager =
                (NotificationManager) appContext.getSystemService(Context.NOTIFICATION_SERVICE);
        this.alarmManager = (AlarmManager) appContext.getSystemService(Context.ALARM_SERVICE);
        this.connectivityManager =
                (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
        registerNotificationChannelsIdempotent();
        registerStopWatchingBroadcastReceiver();

        this.lockConfig = AndroidLockConfig.load(appContext);
        this.deviceGuard = new PhoneDeviceGuard(appContext, this.lockConfig);
        this.authManager = new OidcPkceAuthManager(this.lockConfig, this.deviceGuard);
        this.serverProfileStore = new ServerProfileStore(this.deviceGuard, this.lockConfig);
        this.diskCache = new TerminalSessionDiskCache(appContext);
        this.wsClient = new MtlsWsClient(this.lockConfig, this.deviceGuard, this.authManager, this);
        this.wsClient.setApplicationContext(this.appContext);
        ServerProfileStore.HostProfile activeProf = this.serverProfileStore.activeProfile();
        if (activeProf != null) {
            this.wsClient.setActiveHostProfile(activeProf);
        }
        this.policy =
                new WatchLifecyclePolicy(
                        SystemClock::elapsedRealtime, System::currentTimeMillis, this);

        this.wsClient.setCellularOnlyNetworkProbe(this::isCellularOnlyActiveNetwork);
        this.wsClient.setLocalDesiredAllowSudo(this.deviceGuard.loadAllowSudo());
        this.wsClient.setLastAlertSeqSupplier(this.policy::highestObservedAlertSeq);

        boolean initialNotificationsEnabled = ThemePalette.loadNotificationsEnabled(appContext);
        this.wsClient.setAlertsMuted(!initialNotificationsEnabled);
        this.policy.setNotificationsEnabled(initialNotificationsEnabled);
        TerminalSessionDiskCache.WorkspacePrefs prefs = this.diskCache.loadPrefs();
        if (prefs != null) {
            this.policy.setAutoWatchEnabled(prefs.autoWatchEnabled());
            TerminalSessionModel.setConfiguredScrollbackLines(prefs.scrollbackMaxLines());
            if (prefs.keepaliveProfile() != null) {
                this.wsClient.setForegroundPingIntervalSeconds(
                        prefs.keepaliveProfile().pingIntervalSeconds());
            }
        }
        refreshNotificationPermissionState();
    }

    boolean isCellularOnlyActiveNetwork() {
        if (connectivityManager == null) {
            return false;
        }
        try {
            Network active = connectivityManager.getActiveNetwork();
            if (active == null) {
                return false;
            }
            NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(active);
            if (caps == null) {
                return false;
            }
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private long lastConnectAttemptNetworkHandle = 0L;
    private boolean pausedWatchArmed = false;
    private final java.util.concurrent.atomic.AtomicBoolean bootCompletedSeenInProcess =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    static boolean shouldReconnectOnValidatedNetworkCallback(
            long previousValidatedHandle,
            long incomingValidatedHandle,
            boolean wsAuthenticated,
            boolean wsHandshakeInFlight) {
        return shouldReconnectOnValidatedNetworkCallback(
                previousValidatedHandle,
                incomingValidatedHandle,
                wsAuthenticated,
                wsHandshakeInFlight,
                0L);
    }

    static boolean shouldReconnectOnValidatedNetworkCallback(
            long previousValidatedHandle,
            long incomingValidatedHandle,
            boolean wsAuthenticated,
            boolean wsHandshakeInFlight,
            long inFlightNetworkHandle) {
        if (incomingValidatedHandle == 0L) {
            return false;
        }
        if (wsHandshakeInFlight
                && inFlightNetworkHandle != 0L
                && inFlightNetworkHandle == incomingValidatedHandle) {
            return false;
        }
        if (previousValidatedHandle == 0L) {
            return !wsAuthenticated && !wsHandshakeInFlight;
        }
        if (previousValidatedHandle != incomingValidatedHandle) {
            return true;
        }
        return !wsAuthenticated && !wsHandshakeInFlight;
    }

    static String formatRedactedTransportErrorChip(String transportMode, Throwable err) {
        String mode =
                (transportMode == null || transportMode.trim().isEmpty())
                        ? "Offline"
                        : transportMode.trim();
        if (err == null) {
            return mode;
        }
        String simpleName = err.getClass().getSimpleName();
        if (simpleName == null || simpleName.trim().isEmpty()) {
            simpleName = "IOException";
        }
        return mode + " [" + simpleName.trim() + "]";
    }

    static String sanitizeActionTag(String action) {
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            return "BOOT_COMPLETED";
        }
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return "MY_PACKAGE_REPLACED";
        }
        return "UNKNOWN";
    }

    static String formatAuthenticatedSessionConnectedSummary(
            int liveRunningTabCount, int pendingCatchupCount) {
        int safeTabs = Math.max(0, liveRunningTabCount);
        String tabLabel = (safeTabs == 1) ? "1 tab" : (safeTabs + " tabs");
        if (pendingCatchupCount > 0) {
            return "Authenticated session (" + tabLabel + ", " + pendingCatchupCount + " catch-up)";
        }
        return "Authenticated session (" + tabLabel + ")";
    }

    private static long extractNetworkHandleSafe(Network network) {
        if (network == null) {
            return 0L;
        }
        try {
            long handle = network.getNetworkHandle();
            return handle != 0L ? handle : (long) System.identityHashCode(network);
        } catch (RuntimeException ignored) {
            return (long) System.identityHashCode(network);
        }
    }

    private void syncNetworkCallbackRegistration() {
        if (connectivityManager == null) {
            return;
        }
        boolean wantMonitoring =
                policy.isActivityForegrounded()
                        || policy.isFgsRunning()
                        || policy.isBootRestoreEligible();
        if (wantMonitoring && activeNetworkCallback == null) {
            try {
                lastValidatedNetwork = connectivityManager.getActiveNetwork();
                lastValidatedNetworkHandle = extractNetworkHandleSafe(lastValidatedNetwork);
                ConnectivityManager.NetworkCallback cb =
                        new ConnectivityManager.NetworkCallback() {
                            @Override
                            public void onAvailable(Network network) {
                                if (network == null) {
                                    return;
                                }
                                mainHandler.post(() -> handleAvailableNetwork(network));
                            }

                            @Override
                            public void onLost(Network network) {
                                mainHandler.post(() -> handleNetworkLost(network));
                            }

                            @Override
                            public void onCapabilitiesChanged(
                                    Network network, NetworkCapabilities caps) {
                                if (network == null
                                        || caps == null
                                        || !caps.hasCapability(
                                                NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                                    return;
                                }
                                mainHandler.post(() -> handleValidatedNetworkHandoff(network));
                            }
                        };
                connectivityManager.registerDefaultNetworkCallback(cb, mainHandler);
                activeNetworkCallback = cb;
            } catch (RuntimeException ignored) {
                activeNetworkCallback = null;
                lastValidatedNetwork = null;
                lastValidatedNetworkHandle = 0L;
                wsClient.setTransportNetworkAvailable(true);
            }
        } else if (!wantMonitoring && activeNetworkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(activeNetworkCallback);
            } catch (RuntimeException ignored) {
            }
            activeNetworkCallback = null;
            lastValidatedNetwork = null;
            lastValidatedNetworkHandle = 0L;
            wsClient.setTransportNetworkAvailable(true);
        }
    }

    private void handleAvailableNetwork(Network network) {
        if (activeNetworkCallback == null || connectivityManager == null || network == null) {
            return;
        }
        try {
            NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(network);
            if (caps != null
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                handleValidatedNetworkHandoff(network);
            } else if (caps != null
                    && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
                wsClient.setTransportNetworkAvailable(true);
                if (isAuthAndIntegrityReady()
                        && (policy.isActivityForegrounded()
                                || policy.isFgsRunning()
                                || policy.isBootRestoreEligible())
                        && !wsClient.isAuthenticated()
                        && !wsClient.isHandshakeInFlight()) {
                    long incomingHandle = extractNetworkHandleSafe(network);
                    if (incomingHandle != 0L) {
                        this.lastConnectAttemptNetworkHandle = incomingHandle;
                    }
                    wsClient.reconnectNow();
                }
            }
        } catch (RuntimeException ignored) {
        }
    }

    private void handleNetworkLost(Network network) {
        if (activeNetworkCallback == null) {
            return;
        }
        long lostHandle = extractNetworkHandleSafe(network);
        if (lostHandle != 0L && lostHandle == this.lastValidatedNetworkHandle) {
            this.lastValidatedNetwork = null;
            this.lastValidatedNetworkHandle = 0L;
            wsClient.setTransportNetworkAvailable(false);
        }
        DiagnosticRetrospectiveStore.recordEvent(
                appContext,
                "network_handoff",
                "Transport lost; awaiting validated network");
        notifyWatchUiObserver();
    }

    private void handleValidatedNetworkHandoff(Network network) {
        if (activeNetworkCallback == null) {
            return;
        }
        long previousHandle = this.lastValidatedNetworkHandle;
        long incomingHandle = extractNetworkHandleSafe(network);
        this.lastValidatedNetwork = network;
        this.lastValidatedNetworkHandle = incomingHandle;
        wsClient.setTransportNetworkAvailable(true);
        if (!isAuthAndIntegrityReady()) {
            return;
        }
        boolean shouldStayConnected =
                policy.isActivityForegrounded()
                        || policy.isFgsRunning()
                        || policy.isBootRestoreEligible();
        if (!shouldStayConnected) {
            return;
        }
        if (shouldReconnectOnValidatedNetworkCallback(
                previousHandle,
                incomingHandle,
                wsClient.isAuthenticated(),
                wsClient.isHandshakeInFlight(),
                this.lastConnectAttemptNetworkHandle)) {
            this.lastConnectAttemptNetworkHandle = incomingHandle;
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "network_handoff",
                    "Validated network changed (cellularOnly="
                            + isCellularOnlyActiveNetwork()
                            + "); triggering immediate reconnect");
            wsClient.reconnectNow();
        }
    }

    private void registerStopWatchingBroadcastReceiver() {
        IntentFilter filter = new IntentFilter(ACTION_STOP_WATCHING);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                Api33Helper.registerNotExportedReceiver(
                        appContext,
                        stopWatchingReceiver,
                        filter,
                        PERM_INTERNAL_WATCH_CONTROL,
                        mainHandler);
            } else {
                appContext.registerReceiver(
                        stopWatchingReceiver,
                        filter,
                        PERM_INTERNAL_WATCH_CONTROL,
                        mainHandler);
            }
        } catch (RuntimeException ignored) {
        }
    }

    AndroidLockConfig lockConfig() {
        return lockConfig;
    }

    PhoneDeviceGuard deviceGuard() {
        return deviceGuard;
    }

    OidcPkceAuthManager authManager() {
        return authManager;
    }

    ServerProfileStore serverProfileStore() {
        return serverProfileStore;
    }

    TerminalSessionDiskCache diskCache() {
        return diskCache;
    }

    MtlsWsClient wsClient() {
        return wsClient;
    }

    boolean isIntegrityVerifiedAllowed() {
        return integrityVerifiedAllowed;
    }

    void setIntegrityVerifiedAllowed(boolean allowed) {
        this.integrityVerifiedAllowed = allowed;
    }

    void attachUi(MtlsWsClient.Listener uiListener, Runnable uiWatchObserver) {
        this.attachedUi = uiListener;
        this.watchUiStateObserver = uiWatchObserver;
    }

    void detachUi(MtlsWsClient.Listener uiListener) {
        if (this.attachedUi == uiListener) {
            this.attachedUi = null;
            this.watchUiStateObserver = null;
        }
    }

    boolean isNotificationsEnabled() {
        return policy.isNotificationsEnabled();
    }

    private void resetBackgroundTrackingState() {
        bgLastActivityStateBySession.clear();
        bgObservedWorkingSessions.clear();
        bgStateSeededFromLiveAuth = false;
    }

    void setNotificationsEnabled(boolean enabled) {
        ThemePalette.saveNotificationsEnabled(appContext, enabled);
        wsClient.setAlertsMuted(!enabled);
        if (!enabled) {
            resetBackgroundTrackingState();
        }
        policy.setNotificationsEnabled(enabled);
        syncNetworkCallbackRegistration();
        if (enabled && wsClient.isAuthenticated() && !policy.isQuietWatchActive()) {
            wsClient.setQuietWatchMode(false, Collections.singletonList("*"));
        }
        if (!enabled && notificationManager != null) {
            try {
                notificationManager.cancelAll();
            } catch (RuntimeException ignored) {
            }
        }
        notifyWatchUiObserver();
    }

    boolean isAutoWatchEnabled() {
        return policy.isAutoWatchEnabled();
    }

    void setAutoWatchEnabled(boolean enabled) {
        policy.setAutoWatchEnabled(enabled);
        notifyWatchUiObserver();
    }

    boolean isWatchPinned() {
        return policy.isWatchPinned();
    }

    void setWatchPinned(boolean pinned) {
        policy.setWatchPinned(pinned);
        notifyWatchUiObserver();
    }

    boolean isBackgroundWatchActive() {
        return policy.isNotificationsEnabled()
                && policy.isFgsRunning()
                && !policy.isActivityForegrounded();
    }

    private static long monotonicElapsedMs() {
        try {
            long elapsed = SystemClock.elapsedRealtime();
            if (elapsed > 0L) {
                return elapsed;
            }
        } catch (Throwable ignored) {
        }
        return System.nanoTime() / 1_000_000L;
    }

    void expireStalePendingFgsStartsIfNeeded(long nowElapsedMs) {
        if (this.pendingFgsStartCount > 0
                && (nowElapsedMs - this.lastPendingFgsStartElapsedMs)
                        > PENDING_FGS_START_WATCHDOG_MS) {
            this.pendingFgsStartCount = 0;
            this.lastPendingFgsStartElapsedMs = 0L;
        }
    }

    int pendingFgsStartCount() {
        expireStalePendingFgsStartsIfNeeded(monotonicElapsedMs());
        return pendingFgsStartCount;
    }

    boolean isBgStateSeededFromLiveAuth() {
        return bgStateSeededFromLiveAuth;
    }

    AlarmManager.OnAlarmListener activeFuseAlarmListener() {
        return activeFuseAlarmListener;
    }

    boolean areOsNotificationsEnabled() {
        return notificationManager != null && notificationManager.areNotificationsEnabled();
    }

    boolean hasPostNotificationsRuntimePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return appContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return true;
    }

    boolean areNotificationsPermitted() {
        return hasPostNotificationsRuntimePermission() && areOsNotificationsEnabled();
    }

    void refreshNotificationPermissionState() {
        policy.setNotificationsPermitted(areNotificationsPermitted());
    }

    boolean isAuthAndIntegrityReady() {
        return integrityVerifiedAllowed && (authManager.loadSavedSession() != null);
    }

    int countWorkingSessions() {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        int count = 0;
        for (int i = 0; i < sessions.size(); i++) {
            if (sessions.get(i).isWorking()) {
                count++;
            }
        }
        return count;
    }

    List<String> collectWorkingSessionIds() {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s.isWorking()) {
                ids.add(s.sessionId());
            }
        }
        return ids;
    }

    List<String> collectAwaitingInputSessionIds() {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s.running() && s.needsInput()) {
                ids.add(s.sessionId());
            }
        }
        return ids;
    }

    void onActivityStarted(boolean readyToConnect) {
        this.pausedWatchArmed = false;
        refreshNotificationPermissionState();
        resetBackgroundTrackingState();
        boolean hasSavedSession = readyToConnect && isAuthAndIntegrityReady();
        if (this.lastValidatedNetworkHandle != 0L) {
            this.lastConnectAttemptNetworkHandle = this.lastValidatedNetworkHandle;
        }
        policy.onActivityForegrounded(hasSavedSession, wsClient.isAuthenticated());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    void onActivityPaused() {
        refreshNotificationPermissionState();
        boolean authReady = isAuthAndIntegrityReady();
        if (!authReady || !policy.isNotificationsEnabled() || !areNotificationsPermitted()) {
            return;
        }
        List<String> working = collectWorkingSessionIds();
        List<String> awaiting = collectAwaitingInputSessionIds();
        boolean wantBackgroundWatch =
                policy.isWatchPinned()
                        || (policy.isAutoWatchEnabled()
                                && (!working.isEmpty() || !awaiting.isEmpty()));
        if (!wantBackgroundWatch) {
            return;
        }
        List<TerminalSessionModel> liveSnapshot =
                wsClient.isAuthenticated() ? wsClient.snapshotSessions() : Collections.emptyList();
        resetBackgroundTrackingState();
        policy.onActivityStopped(true, working, awaiting);
        this.pausedWatchArmed = policy.isFgsRunning();
        syncNetworkCallbackRegistration();
        if (this.pausedWatchArmed && wsClient.isAuthenticated()) {
            seedBackgroundActivityStates(
                    liveSnapshot, bgLastActivityStateBySession, bgObservedWorkingSessions);
            bgStateSeededFromLiveAuth = true;
        }
        notifyWatchUiObserver();
    }

    void onActivityStopped() {
        if (this.pausedWatchArmed && policy.isFgsRunning()) {
            this.pausedWatchArmed = false;
            syncNetworkCallbackRegistration();
            notifyWatchUiObserver();
            return;
        }
        this.pausedWatchArmed = false;
        refreshNotificationPermissionState();
        boolean authReady = isAuthAndIntegrityReady();
        resetBackgroundTrackingState();
        List<TerminalSessionModel> liveSnapshot =
                (authReady && wsClient.isAuthenticated())
                        ? wsClient.snapshotSessions()
                        : Collections.emptyList();
        policy.onActivityStopped(
                authReady,
                authReady ? collectWorkingSessionIds() : Collections.emptyList(),
                authReady ? collectAwaitingInputSessionIds() : Collections.emptyList());
        syncNetworkCallbackRegistration();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()
                && authReady
                && wsClient.isAuthenticated()) {
            seedBackgroundActivityStates(
                    liveSnapshot, bgLastActivityStateBySession, bgObservedWorkingSessions);
            bgStateSeededFromLiveAuth = true;
        }
        notifyWatchUiObserver();
    }

    void onBootOrPackageReplaced(String action) {
        onBootOrPackageReplaced(action, null);
    }

    void onBootOrPackageReplaced(String action, Runnable onComplete) {
        final String safeAction = sanitizeActionTag(action);
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !bootCompletedSeenInProcess.compareAndSet(false, true)) {
            if (onComplete != null) {
                onComplete.run();
            }
            return;
        }
        try {
            if (policy.isActivityForegrounded()) {
                DiagnosticRetrospectiveStore.recordEvent(
                        appContext,
                        "boot_restore",
                        safeAction + " restored=false reason=fg_active");
                if (onComplete != null) {
                    onComplete.run();
                }
                return;
            }
            refreshNotificationPermissionState();
            if (!policy.isNotificationsEnabled()
                    || !policy.isAutoWatchEnabled()
                    || !areNotificationsPermitted()) {
                DiagnosticRetrospectiveStore.recordEvent(
                        appContext,
                        "boot_restore",
                        "Skipped " + safeAction + " (watch disabled or unpermitted)");
                if (onComplete != null) {
                    onComplete.run();
                }
                return;
            }
            final boolean allowFgsStart =
                    WatchLifecyclePolicy.canStartDataSyncFgsFromBoot(Build.VERSION.SDK_INT, action);
            Thread restoreThread =
                    new Thread(
                            () -> {
                                boolean postedToMain = false;
                                try {
                                    boolean allowed = integrityVerifiedAllowed;
                                    if (!allowed) {
                                        try {
                                            PhoneDeviceGuard.IntegrityStatus status =
                                                    deviceGuard.verifyDeviceIntegrity();
                                            allowed = status != null && status.allowed();
                                            if (allowed) {
                                                integrityVerifiedAllowed = true;
                                            }
                                        } catch (RuntimeException ex) {
                                            DiagnosticRetrospectiveStore.recordEvent(
                                                    appContext,
                                                    "boot_restore",
                                                    "Integrity check failed: "
                                                            + ex.getClass().getSimpleName());
                                            return;
                                        }
                                    }
                                    final boolean pairedAndAuthReady =
                                            allowed && (authManager.loadSavedSession() != null);
                                    postedToMain =
                                            mainHandler.post(
                                                    () -> {
                                                        try {
                                                            refreshNotificationPermissionState();
                                                            WatchLifecyclePolicy.BootRestoreOutcome
                                                                    outcome =
                                                                            policy
                                                                                    .evaluateBootOrPackageReplaced(
                                                                                            pairedAndAuthReady,
                                                                                            areNotificationsPermitted(),
                                                                                            allowFgsStart,
                                                                                            false,
                                                                                            false);
                                                            boolean restored = outcome.restored();
                                                            DiagnosticRetrospectiveStore.recordEvent(
                                                                    appContext,
                                                                    "boot_restore",
                                                                    safeAction
                                                                            + " restored="
                                                                            + restored
                                                                            + " reason="
                                                                            + outcome.reasonTag()
                                                                            + " paired="
                                                                            + pairedAndAuthReady
                                                                            + " allowFgs="
                                                                            + allowFgsStart);
                                                            if (restored) {
                                                                syncNetworkCallbackRegistration();
                                                                notifyWatchUiObserver();
                                                            }
                                                        } finally {
                                                            if (onComplete != null) {
                                                                onComplete.run();
                                                            }
                                                        }
                                                    });
                                } finally {
                                    if (!postedToMain && onComplete != null) {
                                        onComplete.run();
                                    }
                                }
                            },
                            "chaosterm-boot-restore");
            restoreThread.setDaemon(true);
            restoreThread.start();
        } catch (RuntimeException ex) {
            if (onComplete != null) {
                onComplete.run();
            }
            throw ex;
        }
    }

    boolean onServiceStickyRestart(TerminalWatchService service) {
        refreshNotificationPermissionState();
        if (!policy.isNotificationsEnabled()
                || !policy.isAutoWatchEnabled()
                || !areNotificationsPermitted()) {
            return false;
        }
        Thread stickyThread =
                new Thread(
                        () -> {
                            boolean allowed = integrityVerifiedAllowed;
                            if (!allowed) {
                                try {
                                    PhoneDeviceGuard.IntegrityStatus status =
                                            deviceGuard.verifyDeviceIntegrity();
                                    allowed = status != null && status.allowed();
                                    if (allowed) {
                                        integrityVerifiedAllowed = true;
                                    }
                                } catch (RuntimeException ex) {
                                    DiagnosticRetrospectiveStore.recordEvent(
                                            appContext,
                                            "watch_fgs",
                                            "Sticky restart integrity check failed: "
                                                    + ex.getClass().getSimpleName());
                                    allowed = false;
                                }
                            }
                            final boolean pairedAndAuthReady =
                                    allowed && (authManager.loadSavedSession() != null);
                            mainHandler.post(
                                    () -> {
                                        refreshNotificationPermissionState();
                                        boolean restored =
                                                policy.onBootOrPackageReplaced(
                                                        pairedAndAuthReady,
                                                        areNotificationsPermitted(),
                                                        false,
                                                        true);
                                        if (restored) {
                                            syncNetworkCallbackRegistration();
                                            notifyWatchUiObserver();
                                        } else if (service != null
                                                && !isBackgroundWatchActive()
                                                && pendingFgsStartCount() == 0) {
                                            service.stopForegroundAndSelfImmediate();
                                        }
                                    });
                        },
                        "chaosterm-sticky-restore");
        stickyThread.setDaemon(true);
        stickyThread.start();
        return true;
    }

    void onSignedOutOrLocked() {
        resetBackgroundTrackingState();
        policy.onSignedOutOrLocked();
        syncNetworkCallbackRegistration();
        wsClient.clearSessions();
        TerminalSessionDiskCache.WorkspacePrefs existingPrefs = diskCache.loadPrefs();
        TerminalSessionDiskCache.WorkspacePrefs scrubbedPrefs =
                (existingPrefs != null)
                        ? new TerminalSessionDiskCache.WorkspacePrefs(
                                existingPrefs.baseFontSp(),
                                existingPrefs.scalePolicy(),
                                "",
                                existingPrefs.autoWatchEnabled(),
                                existingPrefs.notifPromptShownOnce(),
                                existingPrefs.autoFollowEnabled(),
                                existingPrefs.scrollbackMaxLines(),
                                existingPrefs.keepaliveProfile(),
                                existingPrefs.defaultRawInputMode())
                        : null;
        diskCache.saveSessionsNow(Collections.emptyList(), scrubbedPrefs);
        if (notificationManager != null) {
            try {
                notificationManager.cancelAll();
            } catch (RuntimeException ignored) {
            }
        }
        notifyWatchUiObserver();
    }

    int onFgsPromotedOnLooper() {
        if (this.pendingFgsStartCount > 0) {
            this.pendingFgsStartCount--;
        }
        if (this.pendingFgsStartCount == 0) {
            this.lastPendingFgsStartElapsedMs = 0L;
        }
        return this.pendingFgsStartCount;
    }

    void onFgsPromotionDeniedOnLooper() {
        if (this.pendingFgsStartCount > 0) {
            this.pendingFgsStartCount--;
        }
        if (this.pendingFgsStartCount == 0) {
            this.lastPendingFgsStartElapsedMs = 0L;
        }
        resetBackgroundTrackingState();
        policy.onFgsStartDeniedByOs();
        syncNetworkCallbackRegistration();
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "watch_fgs", "Foreground Service promotion denied by OS");
        notifyWatchUiObserver();
    }

    void onUserStoppedWatchingFromShade() {
        resetBackgroundTrackingState();
        policy.onUserStoppedWatchingFromShade();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    void onWatchServiceTimedOutByOs() {
        resetBackgroundTrackingState();
        policy.onOsForegroundTimeout();
        syncNetworkCallbackRegistration();
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "watch_fgs", "Foreground Service timed out by OS");
        notifyWatchUiObserver();
    }

    void dismissAlertForSession(String sessionId) {
        if (notificationManager == null || sessionId == null) {
            return;
        }
        String trimmed = sessionId.trim();
        if (!trimmed.isEmpty()) {
            try {
                notificationManager.cancel(ALERT_TAG_PREFIX + trimmed, NOTIF_ID_SESSION_ALERT);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void handlePolicyTimerTick() {
        policy.onTimerTick();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    private void notifyWatchUiObserver() {
        Runnable obs = this.watchUiStateObserver;
        if (obs != null) {
            obs.run();
        }
    }

    static String effectiveSessionActivityState(TerminalSessionModel s) {
        if (s == null) {
            return TerminalSessionModel.STATE_IDLE;
        }
        if (!s.running()) {
            return s.isTaskFinished()
                    ? TerminalSessionModel.STATE_TASK_FINISHED
                    : TerminalSessionModel.STATE_IDLE;
        }
        String st = s.activityState();
        return (st == null || st.isEmpty()) ? TerminalSessionModel.STATE_IDLE : st;
    }

    private void retractAlertsForWorkingSessions(List<TerminalSessionModel> sessions) {
        if (sessions == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s == null || s.isCachedOfflineSnapshot() || s.sessionId() == null) {
                continue;
            }
            String sid = s.sessionId().trim();
            if (!sid.isEmpty()
                    && s.running()
                    && TerminalSessionModel.STATE_WORKING.equals(
                            effectiveSessionActivityState(s))) {
                dismissAlertForSession(sid);
            }
        }
    }

    static void clearTurnDedupForWorkingSessions(
            List<TerminalSessionModel> sessions, WatchLifecyclePolicy targetPolicy) {
        if (sessions == null || targetPolicy == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s == null || s.isCachedOfflineSnapshot() || s.sessionId() == null) {
                continue;
            }
            String sid = s.sessionId().trim();
            if (sid.isEmpty()) {
                continue;
            }
            if (s.running()
                    && TerminalSessionModel.STATE_WORKING.equals(
                            effectiveSessionActivityState(s))) {
                targetPolicy.clearSyntheticStateDedupForSession(sid);
            }
        }
    }

    static void seedBackgroundActivityStates(
            List<TerminalSessionModel> sessions, Map<String, String> stateMap) {
        seedBackgroundActivityStates(sessions, stateMap, null);
    }

    static void seedBackgroundActivityStates(
            List<TerminalSessionModel> sessions,
            Map<String, String> stateMap,
            Set<String> observedWorkingSessions) {
        stateMap.clear();
        if (observedWorkingSessions != null) {
            observedWorkingSessions.clear();
        }
        if (sessions == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s != null
                    && !s.isCachedOfflineSnapshot()
                    && s.sessionId() != null
                    && !s.sessionId().trim().isEmpty()) {
                String sid = s.sessionId().trim();
                String eff = effectiveSessionActivityState(s);
                stateMap.put(sid, eff);
                if (observedWorkingSessions != null
                        && s.running()
                        && TerminalSessionModel.STATE_WORKING.equals(eff)) {
                    observedWorkingSessions.add(sid);
                }
            }
        }
    }

    static void reconcileBackgroundStateCatchUp(
            List<TerminalSessionModel> sessions,
            Map<String, String> lastStateBySession,
            WatchLifecyclePolicy targetPolicy,
            List<String> currentWorkingIds,
            long nowEpochMs) {
        reconcileBackgroundStateCatchUp(
                sessions, lastStateBySession, null, targetPolicy, currentWorkingIds, nowEpochMs);
    }

    static void reconcileBackgroundStateCatchUp(
            List<TerminalSessionModel> sessions,
            Map<String, String> lastStateBySession,
            Set<String> observedWorkingSessions,
            WatchLifecyclePolicy targetPolicy,
            List<String> currentWorkingIds,
            long nowEpochMs) {
        if (sessions == null
                || lastStateBySession == null
                || targetPolicy == null
                || !targetPolicy.isNotificationsEnabled()
                || targetPolicy.isActivityForegrounded()
                || !targetPolicy.isFgsRunning()) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s == null || s.isCachedOfflineSnapshot() || s.sessionId() == null) {
                continue;
            }
            String sid = s.sessionId().trim();
            if (sid.isEmpty()) {
                continue;
            }
            String curState = effectiveSessionActivityState(s);
            String prevState = lastStateBySession.get(sid);
            if (TerminalSessionModel.STATE_WORKING.equals(curState) && s.running()) {
                targetPolicy.clearSyntheticStateDedupForSession(sid);
                lastStateBySession.put(sid, curState);
                if (observedWorkingSessions != null) {
                    observedWorkingSessions.add(sid);
                }
                continue;
            }
            if (prevState == null) {
                lastStateBySession.put(sid, curState);
                if (observedWorkingSessions != null) {
                    observedWorkingSessions.remove(sid);
                }
                continue;
            }
            boolean wasObservedWorkingInSession =
                    TerminalSessionModel.STATE_WORKING.equals(prevState)
                            && (observedWorkingSessions == null
                                    || observedWorkingSessions.contains(sid));
            String synthAlertKind = null;
            if (wasObservedWorkingInSession
                    && s.running()
                    && TerminalSessionModel.STATE_NEEDS_INPUT.equals(curState)) {
                synthAlertKind = "NEEDS_INPUT";
            } else if (wasObservedWorkingInSession
                    && s.running()
                    && TerminalSessionModel.STATE_TASK_FINISHED.equals(curState)) {
                synthAlertKind = "TASK_FINISHED";
            }
            lastStateBySession.put(sid, curState);
            if (observedWorkingSessions != null) {
                observedWorkingSessions.remove(sid);
            }
            if (synthAlertKind != null && !targetPolicy.hasServerAlertedTurn(sid, synthAlertKind)) {
                String seqToken = "state-" + sid + "-" + curState;
                WatchLifecyclePolicy.AlertSignal fallback =
                        new WatchLifecyclePolicy.AlertSignal(
                                sid,
                                s.displayTitle(),
                                synthAlertKind,
                                s.previewLine(),
                                nowEpochMs,
                                0L,
                                seqToken,
                                curState,
                                s.activeCommand(),
                                s.exitCode(),
                                "NEEDS_INPUT".equals(synthAlertKind)
                                        ? s.latestQuestionPrompt()
                                        : null);
                targetPolicy.onSessionAlert(fallback, currentWorkingIds);
            }
        }
    }

    // -------------------------------------------------------------------------
    // WatchLifecyclePolicy.Actions Implementation
    // -------------------------------------------------------------------------

    @Override
    public void startWatchFgsImmediate(
            List<String> watchedSessionIds, int workingCount, boolean pinned) {
        if (!policy.isNotificationsEnabled()) {
            policy.onFgsStartDeniedByOs();
            notifyWatchUiObserver();
            return;
        }
        Intent serviceIntent = new Intent(appContext, TerminalWatchService.class);
        serviceIntent.setAction(ACTION_START_WATCHING);
        try {
            ComponentName cn = appContext.startForegroundService(serviceIntent);
            if (cn == null) {
                policy.onFgsStartDeniedByOs();
                notifyWatchUiObserver();
                return;
            }
            this.pendingFgsStartCount++;
            this.lastPendingFgsStartElapsedMs = monotonicElapsedMs();
        } catch (RuntimeException ex) {
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "watch_fgs",
                    "startForegroundService threw " + ex.getClass().getSimpleName());
            policy.onFgsStartDeniedByOs();
            notifyWatchUiObserver();
        }
    }

    @Override
    public void updateWatchFgsStatus(int workingCount, boolean pinned) {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()
                || !policy.isFgsRunning()) {
            return;
        }
        try {
            notificationManager.notify(NOTIF_ID_WATCH_STATUS, buildWatchStatusNotification());
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void stopWatchFgsRemoveStatusOnly() {
        resetBackgroundTrackingState();
        expireStalePendingFgsStartsIfNeeded(monotonicElapsedMs());
        if (this.pendingFgsStartCount > 0) {
            // ADV1-AND-01: Never invoke stopSelf() or stopService() while AMS fgRequired tokens
            // are queued on the main looper awaiting startForeground() in onStartCommand().
            return;
        }
        try {
            TerminalWatchService liveService = TerminalWatchService.peekLiveInstance();
            if (liveService != null) {
                liveService.stopForegroundAndSelfImmediate();
            } else {
                appContext.stopService(new Intent(appContext, TerminalWatchService.class));
            }
        } catch (RuntimeException ignored) {
        }
        if (notificationManager != null) {
            try {
                notificationManager.cancel(NOTIF_ID_WATCH_STATUS);
            } catch (RuntimeException ignored) {
            }
        }
    }

    @Override
    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {
        wsClient.setQuietWatchMode(quiet, watchedSessionIds);
    }

    @Override
    public void ensureSocketConnected() {
        if (isAuthAndIntegrityReady()) {
            wsClient.connect();
        }
    }

    @Override
    public void disconnectSocket() {
        wsClient.disconnect();
    }

    @Override
    public void postSessionAlertNotification(WatchLifecyclePolicy.AlertSignal alert) {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()) {
            return;
        }
        boolean isNeedsInput = "NEEDS_INPUT".equals(alert.alertKind());
        String sanitizedPreview = formatAlertNotificationBigText(alert);
        String singleLineSource =
                (isNeedsInput
                                && alert.questionPrompt() != null
                                && !alert.questionPrompt().fullQuestion().isEmpty())
                        ? sanitizeTerminalPreview(
                                alert.questionPrompt().fullQuestion(), MAX_ALERT_PREVIEW_CHARS)
                        : sanitizedPreview;
        String singleLinePreview = extractSingleLinePreview(singleLineSource);

        String baseTitle =
                sanitizeTerminalPreview(
                        SessionNameStore.resolveDisplayName(
                                appContext, alert.sessionId(), alert.title()),
                        80);
        String cmd = sanitizeTerminalPreview(alert.activeCommand(), 60);
        String conciseTitle =
                (!cmd.isEmpty() && !baseTitle.contains(cmd))
                        ? (baseTitle + " · " + cmd)
                        : baseTitle;

        final String channelId;
        final String notifTitle;
        final String category;
        final int accentColor;
        final String redactedBody;
        if ("NEEDS_INPUT".equals(alert.alertKind())) {
            channelId = CHANNEL_INPUT_NEEDED;
            notifTitle = "🟡 Input Needed: " + conciseTitle;
            category = Notification.CATEGORY_MESSAGE;
            accentColor = ThemePalette.DARK.amber;
            redactedBody = "Unlock to respond to terminal prompt";
        } else if ("SESSION_EXITED".equals(alert.alertKind())) {
            channelId = CHANNEL_TASK_FINISHED;
            notifTitle =
                    (alert.exitCode() == 0
                                    ? "✅ Session Finished: "
                                    : ("⏹ Session Exited (" + alert.exitCode() + "): "))
                            + conciseTitle;
            category = Notification.CATEGORY_STATUS;
            accentColor =
                    (alert.exitCode() == 0) ? ThemePalette.DARK.emerald : ThemePalette.DARK.amber;
            redactedBody = "Unlock to view terminal session";
        } else {
            channelId = CHANNEL_TASK_FINISHED;
            notifTitle = "✅ Turn Done: " + conciseTitle;
            category = Notification.CATEGORY_STATUS;
            accentColor = ThemePalette.DARK.emerald;
            redactedBody = "Unlock to view completed turn";
        }

        long eventTimeMs =
                (alert.timestampMs() > 0L) ? alert.timestampMs() : System.currentTimeMillis();

        Notification publicRedacted =
                new Notification.Builder(appContext, channelId)
                        .setSmallIcon(R.drawable.ic_stat_chaosterm)
                        .setContentTitle(notifTitle)
                        .setContentText(redactedBody)
                        .setCategory(category)
                        .setColor(accentColor)
                        .setVisibility(Notification.VISIBILITY_PUBLIC)
                        .setShowWhen(true)
                        .setWhen(eventTimeMs)
                        .setAutoCancel(true)
                        .build();

        PendingIntent openSessionPi =
                buildOpenSessionPendingIntent(alert.sessionId(), isNeedsInput);
        Notification.Action openTabAction =
                new Notification.Action.Builder(
                                Icon.createWithResource(appContext, R.drawable.ic_stat_chaosterm),
                                isNeedsInput ? "View & Answer" : "Open Tab",
                                openSessionPi)
                        .build();

        Notification privateAlert =
                new Notification.Builder(appContext, channelId)
                        .setSmallIcon(R.drawable.ic_stat_chaosterm)
                        .setContentTitle(notifTitle)
                        .setContentText(singleLinePreview)
                        .setStyle(
                                new Notification.BigTextStyle()
                                        .bigText(sanitizedPreview)
                                        .setBigContentTitle(notifTitle))
                        .setContentIntent(openSessionPi)
                        .addAction(openTabAction)
                        .setAutoCancel(true)
                        .setShowWhen(true)
                        .setWhen(eventTimeMs)
                        .setCategory(category)
                        .setColor(accentColor)
                        .setVisibility(Notification.VISIBILITY_PRIVATE)
                        .setPublicVersion(publicRedacted)
                        .build();

        try {
            notificationManager.notify(
                    ALERT_TAG_PREFIX + alert.sessionId(), NOTIF_ID_SESSION_ALERT, privateAlert);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void postOsTimeoutNotification() {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()) {
            return;
        }
        String title = "Background Watch Paused";
        String body =
                "Background watch paused (Android FGS time limit reached). Tap to reconnect.";
        PendingIntent openWorkspacePi = buildOpenSessionPendingIntent(null);
        Notification notice =
                new Notification.Builder(appContext, CHANNEL_TASK_FINISHED)
                        .setSmallIcon(R.drawable.ic_stat_chaosterm)
                        .setContentTitle(title)
                        .setContentText(body)
                        .setStyle(
                                new Notification.BigTextStyle()
                                        .bigText(body)
                                        .setBigContentTitle(title))
                        .setContentIntent(openWorkspacePi)
                        .setAutoCancel(true)
                        .setCategory(Notification.CATEGORY_STATUS)
                        .setColor(ThemePalette.DARK.accentBlue)
                        .setVisibility(Notification.VISIBILITY_PUBLIC)
                        .build();
        try {
            notificationManager.notify(NOTIF_ID_WATCH_TIMEOUT, notice);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void scheduleNextTimerCheck(long delayMs) {
        mainHandler.removeCallbacks(timerTickRunnable);
        mainHandler.postDelayed(timerTickRunnable, Math.max(0L, delayMs));
        syncSafetyFuseElapsedAlarm();
    }

    @Override
    public void cancelScheduledTimerChecks() {
        mainHandler.removeCallbacks(timerTickRunnable);
        cancelSafetyFuseElapsedAlarm();
    }

    private void syncSafetyFuseElapsedAlarm() {
        if (alarmManager == null) {
            return;
        }
        long fuseDeadline = policy.safetyFuseDeadlineElapsedMs();
        if (fuseDeadline > 0L && !policy.isActivityForegrounded() && policy.isFgsRunning()) {
            if (activeFuseAlarmListener == null || scheduledFuseAlarmDeadlineMs != fuseDeadline) {
                cancelSafetyFuseElapsedAlarm();
                final AlarmManager.OnAlarmListener token =
                        new AlarmManager.OnAlarmListener() {
                            @Override
                            public void onAlarm() {
                                if (activeFuseAlarmListener != this) {
                                    return;
                                }
                                activeFuseAlarmListener = null;
                                scheduledFuseAlarmDeadlineMs = -1L;
                                handlePolicyTimerTick();
                            }
                        };
                try {
                    alarmManager.set(
                            AlarmManager.ELAPSED_REALTIME,
                            fuseDeadline,
                            SAFETY_FUSE_ALARM_TAG,
                            token,
                            mainHandler);
                    activeFuseAlarmListener = token;
                    scheduledFuseAlarmDeadlineMs = fuseDeadline;
                } catch (RuntimeException ignored) {
                    activeFuseAlarmListener = null;
                    scheduledFuseAlarmDeadlineMs = -1L;
                }
            }
        } else {
            cancelSafetyFuseElapsedAlarm();
        }
    }

    private void cancelSafetyFuseElapsedAlarm() {
        AlarmManager.OnAlarmListener token = this.activeFuseAlarmListener;
        this.activeFuseAlarmListener = null;
        this.scheduledFuseAlarmDeadlineMs = -1L;
        if (alarmManager != null && token != null) {
            try {
                alarmManager.cancel(token);
            } catch (RuntimeException ignored) {
            }
        }
    }

    Notification buildWatchStatusNotification() {
        boolean authReady = isAuthAndIntegrityReady();
        List<TerminalSessionModel> sessions =
                authReady ? wsClient.snapshotSessions() : Collections.emptyList();
        int workingCount = 0;
        TerminalSessionModel firstWorking = null;
        TerminalSessionModel firstAwaiting = null;
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s.isWorking()) {
                workingCount++;
                if (firstWorking == null) {
                    firstWorking = s;
                }
            } else if (s.running() && s.needsInput() && firstAwaiting == null) {
                firstAwaiting = s;
            }
        }

        final String statusTitle;
        final String targetSessionId;
        final boolean openQuestionSheet;
        if (!authReady) {
            statusTitle = "ChaosTerminal watch stopping…";
            targetSessionId = null;
            openQuestionSheet = false;
        } else if (workingCount == 1 && firstWorking != null) {
            String base =
                    sanitizeTerminalPreview(
                            SessionNameStore.resolveDisplayName(
                                    appContext,
                                    firstWorking.sessionId(),
                                    firstWorking.displayTitle()),
                            80);
            String cmd = sanitizeTerminalPreview(firstWorking.activeCommand(), 60);
            String label = (!cmd.isEmpty() && !base.contains(cmd)) ? (base + " · " + cmd) : base;
            statusTitle = "Watching " + label + "…";
            targetSessionId = firstWorking.sessionId();
            openQuestionSheet = false;
        } else if (workingCount > 1) {
            statusTitle = "Watching " + workingCount + " active Chaos tasks…";
            targetSessionId = (firstWorking != null) ? firstWorking.sessionId() : null;
            openQuestionSheet = false;
        } else if (firstAwaiting != null) {
            String base =
                    sanitizeTerminalPreview(
                            SessionNameStore.resolveDisplayName(
                                    appContext,
                                    firstAwaiting.sessionId(),
                                    firstAwaiting.displayTitle()),
                            80);
            statusTitle = "Waiting for input · " + base;
            targetSessionId = firstAwaiting.sessionId();
            openQuestionSheet = true;
        } else if (policy.isWatchPinned()) {
            statusTitle = "Watch pinned · waiting for Chaos task…";
            targetSessionId = null;
            openQuestionSheet = false;
        } else {
            statusTitle = "ChaosTerminal background watch active…";
            targetSessionId = null;
            openQuestionSheet = false;
        }

        String statusBody;
        if (!authReady) {
            statusBody = "Disconnecting background watch session";
        } else if (openQuestionSheet) {
            statusBody = "Agent waiting for your answer · tap to view & respond";
        } else if (workingCount > 0 && (firstAwaiting != null || policy.hasAwaitingInputSessions())) {
            statusBody = "Working + waiting for input in another session";
        } else if (firstAwaiting != null || policy.hasAwaitingInputSessions()) {
            statusBody = "Agent waiting for your answer · tap to view & respond";
        } else {
            statusBody = "Quiet mTLS watch active (0 stream bytes) · auto-stops on alert";
        }
        Notification.Action stopAction =
                new Notification.Action.Builder(
                                Icon.createWithResource(appContext, R.drawable.ic_stat_chaosterm),
                                "Stop Watching",
                                buildStopWatchingPendingIntent())
                        .build();

        Notification.Builder builder =
                new Notification.Builder(appContext, CHANNEL_WATCH_STATUS)
                        .setSmallIcon(R.drawable.ic_stat_chaosterm)
                        .setContentTitle(statusTitle)
                        .setContentText(statusBody)
                        .setContentIntent(
                                buildOpenSessionPendingIntent(targetSessionId, openQuestionSheet))
                        .addAction(stopAction)
                        .setOngoing(true)
                        .setOnlyAlertOnce(true)
                        .setShowWhen(false)
                        .setCategory(Notification.CATEGORY_SERVICE)
                        .setColor(ThemePalette.DARK.accentBlue)
                        .setVisibility(Notification.VISIBILITY_PUBLIC);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Api31Helper.applyImmediateForegroundBehavior(builder);
        }
        return builder.build();
    }

    private PendingIntent buildOpenSessionPendingIntent(String sessionId) {
        return buildOpenSessionPendingIntent(sessionId, false);
    }

    private PendingIntent buildOpenSessionPendingIntent(
            String sessionId, boolean openQuestionSheet) {
        Intent openIntent = new Intent(appContext, MainActivity.class);
        openIntent.setAction(ACTION_OPEN_WATCHED_SESSION);
        String safeSid = (sessionId == null) ? "" : sessionId.trim();
        if (!safeSid.isEmpty()) {
            openIntent.setData(Uri.parse("chaosterm://session/" + Uri.encode(safeSid)));
            openIntent.putExtra(EXTRA_TARGET_SESSION_ID, safeSid);
            if (openQuestionSheet) {
                openIntent.putExtra(EXTRA_OPEN_QUESTION_SHEET, true);
            }
        } else {
            openIntent.setData(Uri.parse("chaosterm://workspace"));
        }
        openIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int baseHash =
                safeSid.isEmpty()
                        ? NOTIF_ID_WATCH_STATUS
                        : ((safeSid + (openQuestionSheet ? "#q" : "")).hashCode() & 0x7FFFFFFF);
        return PendingIntent.getActivity(
                appContext,
                baseHash,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private PendingIntent buildStopWatchingPendingIntent() {
        Intent stopIntent = new Intent(ACTION_STOP_WATCHING);
        stopIntent.setPackage(appContext.getPackageName());
        return PendingIntent.getBroadcast(
                appContext,
                NOTIF_ID_WATCH_STATUS,
                stopIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private void registerNotificationChannelsIdempotent() {
        if (notificationManager == null) {
            return;
        }
        NotificationChannel statusCh =
                new NotificationChannel(
                        CHANNEL_WATCH_STATUS,
                        "Background Watch Status",
                        NotificationManager.IMPORTANCE_LOW);
        statusCh.setDescription("Quiet ongoing indicator while watching active ChaosTerminal tasks");
        statusCh.setShowBadge(false);
        statusCh.enableVibration(false);
        statusCh.setSound(null, null);
        statusCh.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);

        NotificationChannel inputCh =
                new NotificationChannel(
                        CHANNEL_INPUT_NEEDED,
                        "Agent Input & Approval Needed",
                        NotificationManager.IMPORTANCE_HIGH);
        inputCh.setDescription(
                "Alerts when an AI coding agent or CLI prompt requires user input");
        inputCh.setShowBadge(true);
        inputCh.enableVibration(true);
        inputCh.setVibrationPattern(new long[] {0L, 180L, 90L, 220L});
        inputCh.enableLights(true);
        inputCh.setLightColor(ThemePalette.DARK.amber);
        inputCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);

        NotificationChannel finishedCh =
                new NotificationChannel(
                        CHANNEL_TASK_FINISHED,
                        "Terminal Turn Done",
                        NotificationManager.IMPORTANCE_DEFAULT);
        finishedCh.setDescription("Alerts when a watched ChaosTerminal turn or task completes");
        finishedCh.setShowBadge(true);
        finishedCh.enableVibration(true);
        finishedCh.enableLights(true);
        finishedCh.setLightColor(ThemePalette.DARK.emerald);
        finishedCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);

        List<NotificationChannel> channels = new ArrayList<>(3);
        channels.add(statusCh);
        channels.add(inputCh);
        channels.add(finishedCh);
        notificationManager.createNotificationChannels(channels);
    }

    static String formatAlertNotificationBigText(WatchLifecyclePolicy.AlertSignal alert) {
        if (alert == null) {
            return "Terminal task completed.";
        }
        boolean isNeedsInput = "NEEDS_INPUT".equals(alert.alertKind());
        if (isNeedsInput && alert.questionPrompt() != null) {
            TerminalAgentStateDetector.AgentQuestionPrompt qp = alert.questionPrompt();
            StringBuilder sb = new StringBuilder(512);
            String qBody = sanitizeTerminalPreview(qp.fullQuestion(), 840);
            if (qBody.isEmpty()) {
                qBody = sanitizeTerminalPreview(alert.message(), 840);
            }
            if (!qBody.isEmpty()) {
                sb.append(qBody);
            }
            List<TerminalAgentStateDetector.PromptOption> opts = qp.options();
            if (opts != null && !opts.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append("\n\n");
                }
                sb.append("Options:");
                int maxOpts = Math.min(9, opts.size());
                for (int i = 0; i < maxOpts; i++) {
                    TerminalAgentStateDetector.PromptOption opt = opts.get(i);
                    if (opt == null || opt.label().isEmpty()) {
                        continue;
                    }
                    String line =
                            "\n"
                                    + (opt.number() > 0 ? (opt.number() + ". ") : "• ")
                                    + sanitizeTerminalPreview(opt.label(), 90);
                    if (sb.length() + line.length() > MAX_QUESTION_ALERT_BIG_TEXT_CHARS) {
                        break;
                    }
                    sb.append(line);
                }
            }
            String formatted = sanitizeTerminalPreview(sb.toString(), MAX_QUESTION_ALERT_BIG_TEXT_CHARS);
            if (!formatted.isEmpty()) {
                return formatted;
            }
        }
        int cap = isNeedsInput ? MAX_QUESTION_ALERT_BIG_TEXT_CHARS : MAX_ALERT_PREVIEW_CHARS;
        String sanitized = sanitizeTerminalPreview(alert.message(), cap);
        if (!sanitized.isEmpty()) {
            return sanitized;
        }
        return isNeedsInput
                ? "Terminal session is waiting for your input."
                : "Terminal task completed.";
    }

    static String sanitizeTerminalPreview(String rawMessage, int maxChars) {
        if (rawMessage == null || rawMessage.isEmpty() || maxChars <= 0) {
            return "";
        }
        String redacted = TerminalAgentStateDetector.redactSecretsIfPresent(rawMessage);
        StringBuilder sb = new StringBuilder(Math.min(redacted.length(), maxChars));
        boolean lastWasNewline = true;
        for (int i = 0; i < redacted.length() && sb.length() < maxChars; ) {
            int cp = redacted.codePointAt(i);
            int charCount = Character.charCount(cp);
            i += charCount;
            if (cp == '\n') {
                if (!lastWasNewline) {
                    sb.append('\n');
                    lastWasNewline = true;
                }
            } else if (cp == '\t') {
                sb.append(' ');
                lastWasNewline = false;
            } else if (cp >= 0x20 && !(cp >= 0x7F && cp <= 0x9F)) {
                if (sb.length() + charCount > maxChars) {
                    break;
                }
                sb.appendCodePoint(cp);
                lastWasNewline = false;
            }
        }
        return sb.toString().trim();
    }

    private static String extractSingleLinePreview(String sanitizedMultiLine) {
        if (sanitizedMultiLine == null || sanitizedMultiLine.isEmpty()) {
            return "";
        }
        String oneLine =
                sanitizedMultiLine.replace('\n', ' ').replaceAll("\\s{2,}", " ").trim();
        if (oneLine.length() <= MAX_SINGLE_LINE_PREVIEW_CHARS) {
            return oneLine;
        }
        return oneLine.substring(0, MAX_SINGLE_LINE_PREVIEW_CHARS - 1).trim() + "…";
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.S)
    private static final class Api31Helper {
        static void applyImmediateForegroundBehavior(Notification.Builder builder) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.TIRAMISU)
    private static final class Api33Helper {
        static void registerNotExportedReceiver(
                Context context,
                BroadcastReceiver receiver,
                IntentFilter filter,
                String broadcastPermission,
                Handler scheduler) {
            context.registerReceiver(
                    receiver,
                    filter,
                    broadcastPermission,
                    scheduler,
                    Context.RECEIVER_NOT_EXPORTED);
        }
    }

    // -------------------------------------------------------------------------
    // MtlsWsClient.Listener Forwarding & Background Watch Hooks (Main Thread)
    // -------------------------------------------------------------------------

    @Override
    public void onServerClockSample(long serverTimestampMs, long clientWallNowMs) {
        policy.updateServerClockSample(serverTimestampMs, clientWallNowMs);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerClockSample(serverTimestampMs, clientWallNowMs);
        }
    }

    @Override
    public void onServerHealth(long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {
        DiagnosticRetrospectiveStore.updateLatestServerHealth(serverTimestampMs, health);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerHealth(serverTimestampMs, health);
        }
    }

    @Override
    public void onServerCustomTitleSynced(
            String sessionId, String customTitle, boolean customTitleLocked) {
        SessionNameStore.syncServerCustomTitle(
                appContext, sessionId, customTitle, customTitleLocked);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerCustomTitleSynced(sessionId, customTitle, customTitleLocked);
        }
    }

    @Override
    public void onHandshaking(String host, int port) {
        policy.onTimerTick();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onHandshaking(host, port);
        }
    }

    @Override
    public void onConnected(String host, int port, List<TerminalSessionModel> sessions) {
        List<String> activeIds = new ArrayList<>(sessions.size());
        for (int i = 0; i < sessions.size(); i++) {
            activeIds.add(sessions.get(i).sessionId());
        }
        SessionNameStore.pruneStaleIds(appContext, activeIds);
        int pendingCatchup = wsClient.countPendingOfflineCatchupSessions();
        int liveRunningTabs = wsClient.countLiveRunningSessions();
        DiagnosticRetrospectiveStore.recordEvent(
                appContext,
                "ws_connected",
                formatAuthenticatedSessionConnectedSummary(liveRunningTabs, pendingCatchup));
        clearTurnDedupForWorkingSessions(sessions, policy);
        retractAlertsForWorkingSessions(sessions);
        List<String> workingIds = collectWorkingSessionIds();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()) {
            if (!bgStateSeededFromLiveAuth) {
                seedBackgroundActivityStates(
                        sessions, bgLastActivityStateBySession, bgObservedWorkingSessions);
                bgStateSeededFromLiveAuth = true;
            } else {
                reconcileBackgroundStateCatchUp(
                        sessions,
                        bgLastActivityStateBySession,
                        bgObservedWorkingSessions,
                        policy,
                        workingIds,
                        System.currentTimeMillis());
            }
        } else {
            resetBackgroundTrackingState();
        }
        policy.onSessionsStateChanged(workingIds, collectAwaitingInputSessionIds());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onConnected(host, port, sessions);
        }
    }

    @Override
    public void onSessionsUpdated(
            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {
        clearTurnDedupForWorkingSessions(sessions, policy);
        retractAlertsForWorkingSessions(sessions);
        List<String> workingIds = collectWorkingSessionIds();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()) {
            if (!bgStateSeededFromLiveAuth && wsClient.isAuthenticated()) {
                seedBackgroundActivityStates(
                        sessions, bgLastActivityStateBySession, bgObservedWorkingSessions);
                bgStateSeededFromLiveAuth = true;
            } else if (bgStateSeededFromLiveAuth) {
                reconcileBackgroundStateCatchUp(
                        sessions,
                        bgLastActivityStateBySession,
                        bgObservedWorkingSessions,
                        policy,
                        workingIds,
                        System.currentTimeMillis());
            }
        } else {
            resetBackgroundTrackingState();
        }
        policy.onSessionsStateChanged(workingIds, collectAwaitingInputSessionIds());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onSessionsUpdated(sessions, newlyStartedSessionId);
        }
    }

    @Override
    public void onTerminalFrameBatch() {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onTerminalFrameBatch();
        }
    }

    @Override
    public void onOfflineReconnecting(int attempt, long nextDelayMs, String reason) {
        if (attempt == 1) {
            DiagnosticRetrospectiveStore.recordEvent(appContext, "ws_offline", reason);
        }
        if (nextDelayMs > 0L && (attempt == 1 || attempt % 5 == 0)) {
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "ws_reconnect",
                    "Attempt #" + attempt + " in " + nextDelayMs + "ms: " + reason);
        }
        policy.onTimerTick();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onOfflineReconnecting(attempt, nextDelayMs, reason);
        }
    }

    @Override
    public void onProtocolError(String diagnosticMessage) {
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "protocol_error", diagnosticMessage);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onProtocolError(diagnosticMessage);
        }
    }

    @Override
    public void onSecurityAlert(String fatalSecurityMessage) {
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "security_alert", fatalSecurityMessage);
        this.integrityVerifiedAllowed = false;
        onSignedOutOrLocked();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onSecurityAlert(fatalSecurityMessage);
        }
    }

    @Override
    public void onSessionAlert(MtlsWsClient.SessionAlertEvent alert) {
        if (alert == null) {
            return;
        }
        if (WsEnvelope.ALERT_TASK_FINISHED.equals(alert.alertKind())
                && TerminalSessionModel.STATE_WORKING.equals(alert.activityState())) {
            return;
        }
        if (alert.sessionId() != null && !alert.sessionId().trim().isEmpty()) {
            String sid = alert.sessionId().trim();
            String mappedState;
            if ("NEEDS_INPUT".equals(alert.alertKind())) {
                mappedState = TerminalSessionModel.STATE_NEEDS_INPUT;
            } else if ("SESSION_EXITED".equals(alert.alertKind())) {
                mappedState = TerminalSessionModel.STATE_IDLE;
            } else {
                mappedState = TerminalSessionModel.STATE_TASK_FINISHED;
            }
            bgLastActivityStateBySession.put(sid, mappedState);
            bgObservedWorkingSessions.remove(sid);
        }
        WatchLifecyclePolicy.AlertSignal sig =
                new WatchLifecyclePolicy.AlertSignal(
                        alert.sessionId(),
                        alert.title(),
                        alert.alertKind(),
                        alert.message(),
                        alert.timestampMs(),
                        alert.alertSeq(),
                        alert.alertSeq() > 0L ? Long.toString(alert.alertSeq()) : "",
                        alert.activityState(),
                        alert.activeCommand(),
                        alert.exitCode(),
                        alert.questionPrompt());
        boolean acceptedNew = policy.onSessionAlert(sig, collectWorkingSessionIds());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        if (!acceptedNew) {
            return;
        }
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null && policy.isActivityForegrounded()) {
            ui.onSessionAlert(alert);
        }
    }

    @Override
    public void onUserSentInput(String sessionId) {
        policy.clearSyntheticStateDedupForSession(sessionId);
    }

    @Override
    public void onHostSudoMetadataUpdated() {
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onHostSudoMetadataUpdated();
        }
    }

    @Override
    public void onAguiInterrupt(String interruptJson) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onAguiInterrupt(interruptJson);
        }
    }

    @Override
    public void onInterruptResolved(String interruptId, String decision) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onInterruptResolved(interruptId, decision);
        }
    }

    @Override
    public void onStreamingLease(long remainingTtlMs, String denialLayer) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onStreamingLease(remainingTtlMs, denialLayer);
        }
    }

    @Override
    public void onCompanionHud(io.shafthq.chaosterm.core.CompanionHudAlerts.Snapshot snapshot) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onCompanionHud(snapshot);
        }
    }

    @Override
    public void onMobileOverlay(io.shafthq.chaosterm.core.MobileOverlayInspectors.Snapshot snapshot) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onMobileOverlay(snapshot);
        }
    }

    @Override
    public void onEmergencyStopAck(String ackJson) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onEmergencyStopAck(ackJson);
        }
    }

    @Override
    public void onFilePasteResult(String sessionId, String controlJson) {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onFilePasteResult(sessionId, controlJson);
        }
    }

    @Override
    public void onFleetHostsSnapshot(List<FleetHostPeerContract.PeerHost> peers) {
        serverProfileStore.mergeLiveFleetPeers(peers);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onFleetHostsSnapshot(peers);
        }
    }
}
