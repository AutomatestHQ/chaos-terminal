package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.ActionMode;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import io.shafthq.chaosterm.android.TerminalSessionDiskCache.KeepaliveProfile;
import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.DeepLinkReviewUriValidator;
import io.shafthq.chaosterm.core.FleetHostPeerContract;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector;
import io.shafthq.chaosterm.core.Osc52ClipboardArbiter;
import io.shafthq.chaosterm.core.TerminalHyperlinkSupport;
import io.shafthq.chaosterm.core.TerminalSecurityWarningDetector;
import io.shafthq.chaosterm.core.TerminalKeyEncoder;
import io.shafthq.chaosterm.core.TerminalScrollController;
import io.shafthq.chaosterm.core.TuiClickableItemResolver;
import io.shafthq.chaosterm.core.BrowserGuardPillMapper;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import io.shafthq.chaosterm.core.OverlayPillComposer;
import io.shafthq.chaosterm.core.StreamingLeaseHud;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Primary ChaosTerminal Android activity (API 29-35).
 * Orchestrates hardware keystore boot integrity, WebSocket lifecycle, responsive session drawer,
 * durable {@code onStop()} snapshot persistence, and cohesive package-private UI controllers.
 */
public final class MainActivity extends Activity
        implements MtlsWsClient.Listener,
                VerticalTabDrawerView.Callback,
                AuthAndLockScreensController.HostCallbacks,
                ViewportScrollAndZoomController.HostCallbacks,
                TerminalKeyDockController.HostCallbacks,
                TerminalCopySheetController.HostCallbacks,
                WorkspaceSettingsController.HostCallbacks,
                TerminalUiKit.WorkspaceChromeViews.ChromeActions {

    private static final int REQUEST_RECORD_AUDIO = 0x5254;

    private static final long DRAWER_PREVIEW_THROTTLE_MS = 250L;
    private static final long DISK_CACHE_THROTTLE_MS = 2_000L;
    private static final String STATE_ACTIVE_SESSION_ID = "chaosterm_state_active_session_id";
    private static final String STATE_PENDING_DEEP_LINK_SESSION_ID =
            "chaosterm_state_pending_deep_link_session_id";

    public enum UiState {
        PERMISSION_DENIED,
        UNAUTHENTICATED,
        LOADING,
        OFFLINE,
        EMPTY,
        DEFAULT,
        PARTIAL,
        ERROR
    }

    private static volatile TerminalSessionDiskCache activeProcessDiskCache;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private boolean coldLaunchPinPending = false;
    private boolean wasAppInBackground = false;
    private TerminalWatchController watchController;
    private AndroidLockConfig lockConfig;
    private PhoneDeviceGuard deviceGuard;
    private OidcPkceAuthManager authManager;
    private ServerProfileStore serverProfileStore;
    private MtlsWsClient wsClient;
    private TerminalSessionDiskCache diskCache;
    private TerminalSessionAdapter terminalAdapter;

    private TerminalUiKit.WorkspaceChromeViews chromeViews;
    private AuthAndLockScreensController authScreensController;
    private ViewportScrollAndZoomController viewportController;
    private TerminalKeyDockController keyDockController;
    private TerminalCopySheetController copySheetController;
    private WorkspaceSettingsController settingsController;
    private StatusPillOverlay statusPillOverlay;
    private EmergencyStopController emergencyStopController;
    private VoicePttController voicePttController;
    private AndroidRichFilePasteController richFilePasteController = null;

    private ThemePalette.ThemeMode themeMode = ThemePalette.ThemeMode.SYSTEM;
    private ThemePalette activePalette = ThemePalette.DARK;
    private boolean notificationsEnabled = true;
    private boolean autoWatchEnabled = true;
    private boolean headedSpawnMode = false;
    private boolean allowSudoEnabled = WorkspaceSettingsController.DEFAULT_ALLOW_SUDO;
    private boolean screenPrivacyEnabled = TerminalUiKit.DEFAULT_SCREEN_PRIVACY_FLAG_SECURE;
    private boolean clipboardAutoClearEnabled =
            TerminalUiKit.DEFAULT_CLIPBOARD_AUTO_CLEAR_SENSITIVE;
    private boolean globalAutoFollowEnabled = true;
    private boolean defaultRawInputMode = false;
    private int scrollbackMaxLines = TerminalSessionDiskCache.DEFAULT_SCROLLBACK_MAX_LINES;
    private KeepaliveProfile keepaliveProfile = KeepaliveProfile.BALANCED;

    private boolean activityStarted = false;
    private boolean watchStartedForCurrentResume = false;
    private boolean securityWarningPillVisible = false;
    private boolean leasePillVisible = false;
    private boolean companionPillVisible = false;
    private String lastSecurityPillLabel = "";
    private String lastLeasePillLabel = "";
    private String lastCompanionPillLabel = "";
    private String lastCompanionHudLabel = "";
    private String lastOverlayPillLabel = "";
    private CompanionHudAlerts.Snapshot lastCompanionSnapshot = CompanionHudAlerts.Snapshot.empty();
    private final Set<String> dismissedMcpAlertsBySession = new HashSet<>();
    private MobileOverlayInspectors.Snapshot lastOverlaySnapshot = MobileOverlayInspectors.Snapshot.empty();
    private Dialog overlayInspectorDialog = null;
    private String lastCompanionTone = "";
    private String lastCompanionHudTone = "";
    private boolean pendingUiRefreshOnResume = false;
    private int lastInsetLeft = -1, lastInsetTop = -1, lastInsetRight = -1, lastInsetBottom = -1;
    private int lastLegacyNonImeBottomInsetPx = 0;

    private UiState currentUiState = UiState.LOADING;
    private String activeSessionId = null;
    private final Runnable pendingFreezeExpiryCheckRunnable =
            () -> {
                if (isFinishing() || isDestroyed() || wsClient == null || activeSessionId == null) {
                    return;
                }
                TerminalSessionModel cur = wsClient.getSession(activeSessionId);
                if (cur != null && cur.pollAndReleaseRedrawFreezeIfReady()) {
                    refreshActiveSessionViewport(false, true);
                } else if (cur != null) {
                    scheduleNextFreezeExpiryCheckIfNeeded(cur);
                }
            };
    private static final String STATE_PENDING_OPEN_QUESTION_SHEET = "pending_open_question_sheet";
    private static final String STATE_PENDING_PAIRING_URI = "pending_pairing_uri";
    private String pendingDeepLinkSessionId = null;
    private String pendingPairingUri = null;
    private DeepLinkReviewUriValidator.LocalLink pendingLocalLink = null;
    private boolean pendingOpenQuestionSheet = false;
    private volatile boolean finishingTeardown = false;
    private final java.util.concurrent.ExecutorService localShellLaunchExecutor =
            java.util.concurrent.Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-local-shell-launch");
                        t.setDaemon(true);
                        return t;
                    });
    private static final long MOBILE_SPAWN_RAPID_EXIT_DIAG_WINDOW_MS = 5_000L;
    private static final long QUICK_SPAWN_DEBOUNCE_WINDOW_MS = 1_200L;
    private static final long REPLAY_FREEZE_WATCHDOG_POLL_MS = 250L;
    private long lastQuickSpawnRequestUptimeMs = 0L;
    private int monotonicQuickSpawnCounter = 0;
    private final Set<String> alertedUnreadSessionIds = new HashSet<>();
    private final Map<String, Long> lastSeenRevisionBySession = new HashMap<>();
    private final Set<String> unreadSessionIds = new HashSet<>();
    private final TerminalUiKit.SessionListChromeTracker sessionListChromeTracker =
            new TerminalUiKit.SessionListChromeTracker();
    private final Map<String, Long> recentMobileSpawnUptimeById = new HashMap<>();
    private final Map<String, String> recentMobileSpawnTitleById = new HashMap<>();

    private final Predicate<TerminalSessionModel> autoViewportResizeGuard =
            s -> s != null && s.sessionId().equals(activeSessionId) && s.isMobilePtySynced();

    private long lastDiskCacheSaveUptimeMs = 0L;
    private String lastSnapshotSignature = null;
    private String lastRenderedSessionId = null;
    private long lastRenderedRevision = -1L;
    private boolean wasHoldingFrozenViewport = false;
    private boolean pendingUnfrozenReplayCommit = false;
    private long lastDrawerRenderUptimeMs = 0L;

    private Dialog activeModalDialog = null;
    private Dialog activeModalFocusOwner = null;
    private ViewTreeObserver.OnWindowFocusChangeListener activeModalFocusListener = null;
    private ActionMode activeActionMode = null;
    private Object backInvokedCallbackObj = null;
    private boolean backInvokedRegistered = false;
    private long lastBackHandledElapsedMs = -1L;
    private boolean exitBackArmed = false;
    private long exitBackArmedElapsedMs = -1L;
    private TextView floatingExitToastView = null;
    private final Runnable hideFloatingExitToastRunnable = this::hideFloatingExitToast;
    private static final long DRAWER_SYNC_TIMEOUT_MS = 5_000L;
    private Runnable pendingDrawerSyncSuccess = null;
    private java.util.function.Consumer<String> pendingDrawerSyncError = null;
    private final Runnable drawerSyncTimeoutRunnable = this::onDrawerSyncTimedOut;

    private FrameLayout rootInsetsContainer;
    private View permissionDeniedView;
    private View unauthenticatedView;
    private FrameLayout workspaceOverlayRoot;
    private VerticalTabDrawerView verticalTabDrawer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        coldLaunchPinPending = (savedInstanceState == null);
        try {
            // RETRO-CARBON-14: Non-destructive crash telemetry + targeted cache-restore poison-pill
            DiagnosticRetrospectiveStore.installNonDestructiveCrashHandlerOnce(
                    this, () -> activeProcessDiskCache);
            DiagnosticRetrospectiveStore diagStore =
                    DiagnosticRetrospectiveStore.getInstance(this);

            themeMode = ThemePalette.loadThemeMode(this);
            activePalette = ThemePalette.resolve(this, themeMode);
            notificationsEnabled = ThemePalette.loadNotificationsEnabled(this);
            screenPrivacyEnabled = TerminalUiKit.loadScreenPrivacyEnabled(this);
            clipboardAutoClearEnabled = TerminalUiKit.loadClipboardAutoClearEnabled(this);
            configureEdgeToEdgeWindow();
            TerminalUiKit.applyWindowPrivacy(getWindow(), screenPrivacyEnabled);
            activePalette.applySystemBars(getWindow());

            watchController = TerminalWatchController.getInstance(this);
            watchController.setNotificationsEnabled(notificationsEnabled);
            lockConfig = watchController.lockConfig();
            deviceGuard = watchController.deviceGuard();
            headedSpawnMode = deviceGuard.loadDefaultHeadedMode();
            allowSudoEnabled = deviceGuard.loadAllowSudo();
            authManager = watchController.authManager();
            wsClient = watchController.wsClient();
            wsClient.setLocalDesiredAllowSudo(allowSudoEnabled);
            diskCache = watchController.diskCache();
            activeProcessDiskCache = diskCache;

            if (diagStore.consumeInterruptedCacheRestoreOnStartup(this, diskCache)) {
                wsClient.clearSessions();
            }

            terminalAdapter = new TerminalSessionAdapter(this);
            chromeViews = new TerminalUiKit.WorkspaceChromeViews(this, this);
            serverProfileStore =
                    watchController != null
                            ? watchController.serverProfileStore()
                            : new ServerProfileStore(deviceGuard, lockConfig);
            authScreensController =
                    new AuthAndLockScreensController(
                            this, lockConfig, deviceGuard, authManager, this);
            authScreensController.setServerProfileStore(serverProfileStore);
            viewportController =
                    new ViewportScrollAndZoomController(
                            this, wsClient, terminalAdapter, mainHandler, this);
            keyDockController =
                    new TerminalKeyDockController(this, wsClient, mainHandler, this);
            richFilePasteController =
                    new AndroidRichFilePasteController(
                            this, wsClient, mainHandler,
                            new AndroidRichFilePasteController.Host() {
                                @Override public String activeSessionId() { return MainActivity.this.activeSessionId; }
                                @Override public boolean isConnectedAndAuthenticated() { return wsClient != null && wsClient.isAuthenticated(); }
                                @Override public boolean isComposerDraftInsertionPreferred() {
                                    return keyDockController != null && !keyDockController.isRawInputMode()
                                            && keyDockController.hasNonEmptyComposerDraft();
                                }
                                @Override public void insertFormattedPathIntoComposer(String arg) {
                                    if (keyDockController != null) keyDockController.insertOrAppendIntoLineComposer(arg, true);
                                }
                                @Override public void onPastePillStateChanged() { refreshHudOverlay(); }
                                @Override public void onFallbackPlainTextShared(String text) {
                                    if (copySheetController != null) copySheetController.handlePasteToTerminalRequest(text);
                                }
                                @Override public boolean isRawInputMode() {
                                    return keyDockController != null && keyDockController.isRawInputMode();
                                }
                                @Override public void onAttachmentTrayChanged() {
                                    if (keyDockController != null) keyDockController.refreshAttachmentTrayUi();
                                }
                                @Override public void onSendSingleAttachmentNow(String formattedShellArg) {
                                    if (keyDockController != null) {
                                        keyDockController.dispatchSingleAttachmentNow(
                                                MainActivity.this.activeSessionId, formattedShellArg);
                                    }
                                }
                            });
            copySheetController =
                    new TerminalCopySheetController(
                            this,
                            wsClient,
                            watchController,
                            terminalAdapter,
                            viewportController,
                            keyDockController,
                            this);
            settingsController =
                    new WorkspaceSettingsController(
                            this,
                            lockConfig,
                            deviceGuard,
                            authManager,
                            wsClient,
                            watchController,
                            viewportController,
                            this);
            watchController.attachUi(this, settingsController::notifyWatchRefresh);

            final boolean[] migratedLineComposerNow = new boolean[] {false};
            diagStore.armCacheRestoreBreadcrumb();
            try {
                TerminalSessionDiskCache.WorkspacePrefs prefs = diskCache.loadPrefs();
                if (prefs != null) {
                    viewportController.setInitialBaseFontAndPolicy(
                            prefs.baseFontSp(), prefs.scalePolicy());
                    if (prefs.lastActiveSessionId() != null
                            && !prefs.lastActiveSessionId().isEmpty()) {
                        activeSessionId = prefs.lastActiveSessionId();
                    }
                    autoWatchEnabled = prefs.autoWatchEnabled();
                    settingsController.setNotifPromptShownOnce(prefs.notifPromptShownOnce());
                    globalAutoFollowEnabled = prefs.autoFollowEnabled();
                    scrollbackMaxLines =
                            TerminalSessionDiskCache.sanitizeScrollbackLines(
                                    prefs.scrollbackMaxLines());
                    keepaliveProfile =
                            prefs.keepaliveProfile() != null
                                    ? prefs.keepaliveProfile()
                                    : KeepaliveProfile.BALANCED;
                    defaultRawInputMode = prefs.defaultRawInputMode();
                    TerminalSessionModel.setConfiguredScrollbackLines(scrollbackMaxLines);
                    wsClient.setForegroundPingIntervalSeconds(
                            keepaliveProfile.pingIntervalSeconds());
                    watchController.setAutoWatchEnabled(autoWatchEnabled);
                }
                SharedPreferences migrationPrefs =
                        getSharedPreferences(
                                TerminalKeyDockController.PREFS_WORKSPACE_MIGRATIONS,
                                MODE_PRIVATE);
                boolean alreadyMigratedV401 =
                        migrationPrefs.getBoolean(
                                TerminalKeyDockController.PREF_MIGRATED_DEFAULT_LINE_COMPOSER_V401,
                                false);
                defaultRawInputMode =
                        TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                                defaultRawInputMode,
                                alreadyMigratedV401,
                                () -> {
                                    migratedLineComposerNow[0] = true;
                                    migrationPrefs
                                            .edit()
                                            .putBoolean(
                                                    TerminalKeyDockController
                                                            .PREF_MIGRATED_DEFAULT_LINE_COMPOSER_V401,
                                                    true)
                                            .apply();
                                });
                boolean alreadyMigratedFontV410 =
                        migrationPrefs.getBoolean(
                                ViewportScrollAndZoomController.PREF_MIGRATED_READABLE_FONT_V410,
                                false);
                ViewportScrollAndZoomController.StartupFontMigrationResult fontMig =
                        ViewportScrollAndZoomController.resolveStartupFontAndPolicyWithV410Migration(
                                viewportController.baseFontSp(),
                                viewportController.scalePolicy(),
                                alreadyMigratedFontV410,
                                () -> {
                                    migratedLineComposerNow[0] = true;
                                    migrationPrefs
                                            .edit()
                                            .putBoolean(
                                                    ViewportScrollAndZoomController
                                                            .PREF_MIGRATED_READABLE_FONT_V410,
                                                    true)
                                            .apply();
                                });
                if (fontMig.migrated()) {
                    viewportController.setInitialBaseFontAndPolicy(
                            fontMig.baseFontSp(), fontMig.scalePolicy());
                }
                boolean alreadyMigratedBgSpawnV411 =
                        migrationPrefs.getBoolean(
                                PhoneDeviceGuard.PREF_MIGRATED_DEFAULT_BACKGROUND_SPAWN_V411,
                                false);
                headedSpawnMode =
                        PhoneDeviceGuard.resolveStartupHeadedModeWithV411Migration(
                                headedSpawnMode,
                                alreadyMigratedBgSpawnV411,
                                () -> {
                                    deviceGuard.saveDefaultHeadedMode(false);
                                    migrationPrefs
                                            .edit()
                                            .putBoolean(
                                                    PhoneDeviceGuard
                                                            .PREF_MIGRATED_DEFAULT_BACKGROUND_SPAWN_V411,
                                                    true)
                                            .apply();
                                });

                // ADV1-AND-05: Bind identity-tracked field cleared in onDestroy() (zero Activity leak)
                wsClient.setAllowAutoViewportResize(autoViewportResizeGuard);

                if (wsClient.snapshotSessions().isEmpty()) {
                    List<TerminalSessionDiskCache.CachedSessionEntry> cachedSessions =
                            diskCache.loadSessions();
                    if (cachedSessions != null && !cachedSessions.isEmpty()) {
                        wsClient.restoreCachedSessions(cachedSessions);
                    }
                }
            } finally {
                diagStore.disarmCacheRestoreBreadcrumb();
            }

            if (savedInstanceState != null) {
                String savedActiveSid =
                        savedInstanceState.getString(STATE_ACTIVE_SESSION_ID, null);
                if (savedActiveSid != null && !savedActiveSid.trim().isEmpty()) {
                    activeSessionId = savedActiveSid.trim();
                }
                String savedPendingDeepLink =
                        savedInstanceState.getString(STATE_PENDING_DEEP_LINK_SESSION_ID, null);
                if (savedPendingDeepLink != null && !savedPendingDeepLink.trim().isEmpty()) {
                    pendingDeepLinkSessionId = savedPendingDeepLink.trim();
                }
                pendingOpenQuestionSheet =
                        savedInstanceState.getBoolean(STATE_PENDING_OPEN_QUESTION_SHEET, false);
                String savedPendingPairing =
                        savedInstanceState.getString(STATE_PENDING_PAIRING_URI, null);
                if (savedPendingPairing != null && !savedPendingPairing.trim().isEmpty()) {
                    pendingPairingUri = savedPendingPairing.trim();
                }
            }

            boolean initialWantQ =
                    TerminalUiKit.extractAndConsumeOpenQuestionSheetExtra(getIntent());
            maybeOpenReviewConfirm(getIntent());
            String initialDeepLinkSid =
                    TerminalUiKit.extractAndConsumeDeepLinkSessionId(getIntent(), watchController);
            if (initialDeepLinkSid != null) {
                pendingDeepLinkSessionId = initialDeepLinkSid;
                if (initialWantQ) {
                    pendingOpenQuestionSheet = true;
                }
            }
            String initialPairingUri = extractPairingUri(getIntent());
            if (initialPairingUri != null) {
                pendingPairingUri = initialPairingUri;
            }
            DeepLinkReviewUriValidator.LocalLink initialLocalLink = extractLocalDeepLink(getIntent());
            if (initialLocalLink != null) {
                pendingLocalLink = initialLocalLink;
            }
            if (savedInstanceState == null && richFilePasteController != null) {
                richFilePasteController.captureIncomingShareIntent(getIntent());
            }
            for (TerminalSessionModel restored : wsClient.snapshotSessions()) {
                lastSeenRevisionBySession.put(
                        restored.sessionId(), restored.buffer().outputRevision());
            }

            if (migratedLineComposerNow[0]) {
                persistWorkspacePrefsAsync();
            }
            buildRootUiHierarchy();
            keyDockController.restoreInstanceState(
                    migratedLineComposerNow[0] ? null : savedInstanceState, defaultRawInputMode);
            terminalAdapter.attachListView(viewportController.terminalListView());
            terminalAdapter.setThemePalette(activePalette);
            terminalAdapter.setFontSizeSp(viewportController.effectiveFontSp());
            applyThemeToAllViews();
            viewportController.updateZoomAndFitUi(wsClient.getSession(activeSessionId));
            setContentView(rootInsetsContainer);
            installWindowInsetsHandling();
            syncDynamicPredictiveBackRegistration();
            publishProcessStateSummary();

            if (pendingLocalLink != null) {
                DeepLinkReviewUriValidator.LocalLink launchLocal = pendingLocalLink;
                pendingLocalLink = null;
                transitionToState(UiState.DEFAULT);
                openLocalTerminalFromDeepLink(launchLocal);
                boolean authenticatedRemoteReady =
                        watchController.isIntegrityVerifiedAllowed()
                                && authManager.loadSavedSession() != null
                                && wsClient.isAuthenticated();
                if (authenticatedRemoteReady) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(true);
                    applyPendingPairingUriIfAvailable();
                } else if (shouldSurfaceDeferredPairingNotice(
                        pendingPairingUri, authenticatedRemoteReady)) {
                    Toast.makeText(this, DEFERRED_PAIRING_URI_LOCAL_NOTICE, Toast.LENGTH_LONG)
                            .show();
                }
            } else if (watchController.isIntegrityVerifiedAllowed()
                    && authManager.loadSavedSession() != null
                    && wsClient.isAuthenticated()) {
                watchStartedForCurrentResume = true;
                watchController.onActivityStarted(true);
                refreshActiveSessionViewport(true, true);
                applyPendingPairingUriIfAvailable();
                applyPendingDeepLinkIfAvailable();
                if (richFilePasteController != null) richFilePasteController.flushPendingSharedFilesIfConnected();
            } else {
                chromeViews.loadingHandshakeEndpointText.setText(
                        "Verifying Android Hardware Keystore...");
                transitionToState(UiState.LOADING);
                if (!wsClient.snapshotSessions().isEmpty()) {
                    refreshActiveSessionViewport(true, true);
                }
                evaluateIntegrityAndBoot(getIntent());
            }
        } catch (Throwable fatalBootError) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "boot_error",
                            Thread.currentThread().getName(),
                            fatalBootError);
            setContentView(
                    AuthAndLockScreensController.buildFallbackDiagnosticScreen(
                            this, fatalBootError));
        }
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdgeWindow() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                && Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            getWindow().setDecorFitsSystemWindows(false);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (isFinishing() || isDestroyed()) {
            return;
        }
        setIntent(intent);
        try {
            if (intent != null
                    && intent.getBooleanExtra(OAuthRedirectActivity.EXTRA_AUTH_COMPLETED, false)) {
                evaluateIntegrityAndBoot(intent);
                return;
            }
            boolean wantQSheet = TerminalUiKit.extractAndConsumeOpenQuestionSheetExtra(intent);
            maybeOpenReviewConfirm(intent);
            String deepLinkSid =
                    TerminalUiKit.extractAndConsumeDeepLinkSessionId(intent, watchController);
            if (deepLinkSid != null) {
                pendingDeepLinkSessionId = deepLinkSid;
                pendingOpenQuestionSheet = wantQSheet;
            }
            String pairingUri = extractPairingUri(intent);
            if (pairingUri != null) {
                pendingPairingUri = pairingUri;
            }
            DeepLinkReviewUriValidator.LocalLink localLink = extractLocalDeepLink(intent);
            if (localLink != null) {
                openLocalTerminalFromDeepLink(localLink);
                boolean authenticatedRemoteReady =
                        watchController != null
                                && watchController.isIntegrityVerifiedAllowed()
                                && authManager != null
                                && authManager.loadSavedSession() != null
                                && wsClient != null
                                && wsClient.isAuthenticated();
                if (authenticatedRemoteReady) {
                    applyPendingPairingUriIfAvailable();
                } else if (shouldSurfaceDeferredPairingNotice(
                        pendingPairingUri, authenticatedRemoteReady)) {
                    Toast.makeText(this, DEFERRED_PAIRING_URI_LOCAL_NOTICE, Toast.LENGTH_LONG)
                            .show();
                }
                return;
            }
            if (richFilePasteController != null) richFilePasteController.captureIncomingShareIntent(intent);
            if (watchController != null
                    && watchController.isIntegrityVerifiedAllowed()
                    && authManager != null
                    && authManager.loadSavedSession() != null
                    && currentUiState != UiState.PERMISSION_DENIED
                    && currentUiState != UiState.UNAUTHENTICATED) {
                watchStartedForCurrentResume = true;
                watchController.onActivityStarted(true);
                applyPendingPairingUriIfAvailable();
                applyPendingDeepLinkIfAvailable();
                if (richFilePasteController != null) richFilePasteController.flushPendingSharedFilesIfConnected();
                return;
            }
            evaluateIntegrityAndBoot(intent);
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "new_intent_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        activityStarted = true;
        try {
            boolean returnedFromBackground = wasAppInBackground;
            // Defer clearing wasAppInBackground until onResume(), after setQuietWatchMode(false).
            if (returnedFromBackground) {
                pendingUiRefreshOnResume = true;
            }
            if (watchController != null) {
                if (!watchStartedForCurrentResume) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(isWorkspaceAuthenticatedState());
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
            }
            if (returnedFromBackground && wsClient != null && terminalAdapter != null) {
                pendingUiRefreshOnResume = false;
                refreshActiveSessionViewport(true, returnedFromBackground);
            }
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_start_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            TerminalUiKit.flushOverdueClipboardAutoClear(this);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        activityStarted = true;
        try {
            ThemePalette resolved = ThemePalette.resolve(this, themeMode);
            if (resolved != activePalette) {
                activePalette = resolved;
                applyThemeToAllViews();
            } else if (activePalette != null) {
                activePalette.applySystemBars(getWindow());
            }
            TerminalUiKit.flushOverdueClipboardAutoClear(this);
            if (watchController != null) {
                watchController.refreshNotificationPermissionState();
                if (!watchStartedForCurrentResume) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(isWorkspaceAuthenticatedState());
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
                applyPendingDeepLinkIfAvailable();
                settingsController.notifyWatchRefresh();
            }
            if (wsClient != null && wsClient.isQuietWatchMode()) {
                wsClient.setQuietWatchMode(false, Collections.emptyList());
            }
            if (keyDockController != null) {
                keyDockController.rebindActiveSession(activeSessionId);
            }
            boolean returnedFromBackground = wasAppInBackground;
            if (wasAppInBackground) {
                wasAppInBackground = false;
                TerminalSessionModel cur =
                        (wsClient != null && activeSessionId != null)
                                ? wsClient.getSession(activeSessionId)
                                : null;
                boolean replayInFlight =
                        wsClient == null
                                || !wsClient.isAuthenticated()
                                || (cur != null && cur.isReplayInProgress());
                viewportController.onForegroundResume(replayInFlight);
            }
            if (returnedFromBackground || pendingUiRefreshOnResume) {
                pendingUiRefreshOnResume = false;
                refreshActiveSessionViewport(true, false);
                viewportController.recalculateViewportAndArbitrate(false, true);
            }
            maybeAutoRequestFullHistory(activeSessionId);
            resyncActiveViewportSnapshotIfNeeded();
            sendActiveSessionWatchState(true);
            mainHandler.removeCallbacks(watchStateHeartbeatRunnable);
            mainHandler.postDelayed(watchStateHeartbeatRunnable, 60_000L);
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_resume_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    private void maybeAutoRequestFullHistory(String sessionId) {
        if (wsClient == null || !wsClient.isAuthenticated() || wsClient.isQuietWatchMode()) {
            return;
        }
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        TerminalSessionModel active = wsClient.getSession(sessionId);
        if (active != null
                && !active.isReplayInProgress()
                && active.partialReplay()
                && !active.hasRequestedFullHistory()) {
            if (viewportController != null) {
                TerminalScrollController expandCtrl = viewportController.activeScrollController();
                if (expandCtrl.mode() == TerminalScrollController.Mode.USER_BROWSED_UP) {
                    expandCtrl.onLazyHistoryExpansionStarted();
                    viewportController.captureCurrentAnchorIfBrowsedUp(expandCtrl);
                }
            }
            wsClient.requestFullSessionAttach(active.sessionId());
        }
    }

    private boolean isWorkspaceAuthenticatedState() {
        return currentUiState != UiState.LOADING
                && currentUiState != UiState.PERMISSION_DENIED
                && currentUiState != UiState.UNAUTHENTICATED;
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (outState != null) {
            if (activeSessionId != null && !activeSessionId.isEmpty()) {
                outState.putString(STATE_ACTIVE_SESSION_ID, activeSessionId);
            }
            if (pendingDeepLinkSessionId != null && !pendingDeepLinkSessionId.isEmpty()) {
                outState.putString(STATE_PENDING_DEEP_LINK_SESSION_ID, pendingDeepLinkSessionId);
            }
            if (pendingOpenQuestionSheet) {
                outState.putBoolean(STATE_PENDING_OPEN_QUESTION_SHEET, true);
            }
            if (pendingPairingUri != null && !pendingPairingUri.trim().isEmpty()) {
                outState.putString(STATE_PENDING_PAIRING_URI, pendingPairingUri.trim());
            }
            if (keyDockController != null) {
                keyDockController.saveInstanceState(outState);
            }
        }
    }

    @Override
    protected void onPause() {
        if (voicePttController != null) {
            long before = voicePttController.emittedCount();
            voicePttController.onPause(activeSessionId == null ? "ptt" : activeSessionId);
            String frame = voicePttController.lastEmittedFrame();
            if (wsClient != null
                    && !LocalDeviceShellSession.isLocalSessionId(activeSessionId)
                    && voicePttController.emittedCount() > before
                    && frame != null) {
                wsClient.sendVoicePttFrame(frame);
            }
        }
        persistWorkspaceSnapshotAsync();
        if (viewportController != null) {
            viewportController.onLifecycleCleanup();
        }
        mainHandler.removeCallbacks(watchStateHeartbeatRunnable);
        sendActiveSessionWatchState(false);
        if (watchController != null && !isChangingConfigurations()) {
            watchStartedForCurrentResume = false;
            watchController.onActivityPaused();
        }
        super.onPause();
    }

    private final Runnable watchStateHeartbeatRunnable =
            new Runnable() {
                @Override
                public void run() {
                    sendActiveSessionWatchState(true);
                    mainHandler.postDelayed(this, 60_000L);
                }
            };

    private void sendActiveSessionWatchState(boolean watched) {
        if (wsClient == null || activeSessionId == null || activeSessionId.trim().isEmpty()) {
            return;
        }
        wsClient.sendSessionWatchState(activeSessionId, watched);
    }

    private void drainOsc52ClipboardWrites(List<TerminalSessionModel> sessions) {
        if (sessions == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel session = sessions.get(i);
            if (session == null || session.isReplayInProgress()) {
                continue;
            }
            List<Osc52ClipboardArbiter.ClipboardWrite> writes = session.buffer().drainOsc52Writes();
            if (activeSessionId == null || !activeSessionId.equals(session.sessionId())) {
                continue;
            }
            for (int w = 0; w < writes.size(); w++) {
                Osc52ClipboardArbiter.ClipboardWrite write = writes.get(w);
                if (write != null && write.text() != null && !write.text().isEmpty()) {
                    TerminalUiKit.copyToClipboard(this, "ChaosTerminal OSC 52", write.text());
                }
            }
        }
    }

    private void updateSecurityWarningPill(TerminalSessionModel active) {
        if (statusPillOverlay == null) {
            return;
        }
        if (active == null) {
            hideSecurityWarningPillIfShown();
            return;
        }
        TerminalSecurityWarningDetector.Warning warning =
                TerminalSecurityWarningDetector.scan(active.buffer().snapshotPlainText());
        if (warning.kind() != TerminalSecurityWarningDetector.WarningKind.NONE) {
            lastSecurityPillLabel = warning.detail() == null ? "" : warning.detail();
            securityWarningPillVisible = true;
            refreshHudOverlay();
        } else {
            hideSecurityWarningPillIfShown();
        }
    }

    private void hideSecurityWarningPillIfShown() {
        if (securityWarningPillVisible && statusPillOverlay != null) {
            lastSecurityPillLabel = "";
            securityWarningPillVisible = false;
            refreshHudOverlay();
        }
    }

    private void refreshHudOverlay() {
        if (statusPillOverlay == null) {
            return;
        }
        if (lastSecurityPillLabel.isEmpty()
                && richFilePasteController != null
                && richFilePasteController.hasActiveStatusPill()) {
            ThemePalette pal = currentPalette();
            statusPillOverlay.show(richFilePasteController.activeStatusPillLabel(), pal.accentCyan, pal.deepIonTint);
            return;
        }
        String combined =
                OverlayPillComposer.compose(
                        lastSecurityPillLabel, lastLeasePillLabel, lastCompanionPillLabel);
        if (combined.isEmpty()) {
            statusPillOverlay.hide();
            return;
        }
        if (lastCompanionPillLabel.isEmpty() || !lastSecurityPillLabel.isEmpty()) {
            statusPillOverlay.show(combined);
            return;
        }
        ThemePalette pal = currentPalette();
        int fg = pal.textPrimary;
        int bg = pal.bgElevated;
        if ("red".equals(lastCompanionTone)) {
            fg = pal.red;
            bg = pal.redTint;
        } else if (BrowserGuardPillMapper.TONE_BLUE.equals(lastCompanionTone)) {
            fg = pal.accentCyan;
            bg = pal.deepIonTint;
        } else if (!lastCompanionTone.isEmpty()) {
            fg = pal.amber;
            bg = pal.amberTint;
        }
        statusPillOverlay.show(combined, fg, bg);
    }

    @Override
    protected void onStop() {
        activityStarted = false;
        watchStartedForCurrentResume = false;
        boolean changingConfigs = isChangingConfigurations();
        if (!changingConfigs) {
            wasAppInBackground = true;
        }
        if (keyDockController != null) {
            keyDockController.onStopCleanup();
        }
        if (viewportController != null) {
            viewportController.onLifecycleCleanup();
        }
        try {
            if (watchController != null && !changingConfigs) {
                watchController.onActivityStopped();
            }
            persistWorkspaceSnapshotDeduplicatedOnStop();
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_stop_error",
                            Thread.currentThread().getName(),
                            t);
        }
        super.onStop();
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (terminalAdapter != null && level >= TRIM_MEMORY_UI_HIDDEN) {
            terminalAdapter.trimMemory();
        }
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (settingsController != null) {
            settingsController.handleRequestPermissionsResult(requestCode, grantResults);
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        ThemePalette resolved = ThemePalette.resolve(newConfig, themeMode);
        if (resolved != activePalette) {
            activePalette = resolved;
            applyThemeToAllViews();
        }
        chromeViews.applyResponsiveChrome(newConfig);
        chromeViews.updateResponsiveRailPlacement(newConfig, verticalTabDrawer);
        if (verticalTabDrawer != null) {
            verticalTabDrawer.applyHeaderChromeForFontScale(newConfig);
        }
        keyDockController.updatePrimaryKeyStripFlexWeights(newConfig);
        viewportController.updateZoomAndFitUi(
                wsClient != null ? wsClient.getSession(activeSessionId) : null);
        viewportController.recalculateViewportAndArbitrate(false, false);
        ListView lv = viewportController.terminalListView();
        if (lv != null) {
            lv.post(
                    () -> {
                        viewportController.recalculateViewportAndArbitrate(false, false);
                        refreshActiveSessionViewport(false, true);
                    });
        }
    }

    @Override
    protected void onDestroy() {
        final boolean finishing = isFinishing();
        if (finishing) {
            finishingTeardown = true;
        }
        if (keyDockController != null) {
            keyDockController.onDestroyCleanup();
        }
        clearPendingDrawerSync();
        if (chromeViews != null) {
            chromeViews.detachAsyncActions();
        }
        if (viewportController != null) {
            viewportController.onLifecycleCleanup();
        }
        if (chromeViews != null) {
            chromeViews.onDestroyCleanup();
        }
        if (authScreensController != null) {
            authScreensController.shutdownCleanup();
        }
        if (settingsController != null) {
            settingsController.clearActiveSettingsRefreshHook();
        }
        localShellLaunchExecutor.shutdownNow();
        if (finishing) {
            try {
                localShellLaunchExecutor.awaitTermination(500L, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            if (wsClient != null) {
                for (TerminalSessionModel s : wsClient.snapshotSessions()) {
                    if (s != null && LocalDeviceShellSession.isLocalSessionId(s.sessionId())) {
                        if (richFilePasteController != null) {
                            richFilePasteController.clearSessionAttachments(s.sessionId());
                        }
                        wsClient.stopSession(s.sessionId(), true);
                    }
                }
            }
        }
        if (richFilePasteController != null) {
            richFilePasteController.shutdownCleanup();
        }
        if (finishing) {
            AndroidRichFilePasteController.purgeAllLocalShellAttachments(getCacheDir());
        }
        mainHandler.removeCallbacksAndMessages(null);
        detachActiveModalFocusListener(null);
        if (activeModalDialog != null && activeModalDialog.isShowing()) {
            try {
                activeModalDialog.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        activeModalDialog = null;
        OverlayInspectorSheet.clearLive(overlayInspectorDialog);
        overlayInspectorDialog = null;
        activeActionMode = null;
        mainHandler.removeCallbacks(hideFloatingExitToastRunnable);
        unregisterPredictiveBackIfRegistered();
        if (terminalAdapter != null) {
            terminalAdapter.attachListView(null);
        }
        if (wsClient != null) {
            wsClient.clearAllowAutoViewportResize(autoViewportResizeGuard);
        }
        if (watchController != null) {
            watchController.detachUi(this);
        }
        super.onDestroy();
    }

    @Override
    public void onActionModeStarted(ActionMode mode) {
        super.onActionModeStarted(mode);
        this.activeActionMode = mode;
    }

    @Override
    public void onActionModeFinished(ActionMode mode) {
        if (this.activeActionMode == mode) {
            this.activeActionMode = null;
        }
        super.onActionModeFinished(mode);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        handleUnifiedBackNavigation();
    }

    @Override
    public void onDrawerOpenStateChanged(boolean overlayOpen) {
        syncDynamicPredictiveBackRegistration();
    }

    private CaliberBackNavAndForensicsHelper.SurfaceState currentBackSurfaceState() {
        if (activeModalDialog != null && activeModalDialog.isShowing()) {
            return CaliberBackNavAndForensicsHelper.SurfaceState.MODAL_SHEET;
        }
        if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
            return CaliberBackNavAndForensicsHelper.SurfaceState.SESSION_DRAWER;
        }
        if (copySheetController != null && copySheetController.isFindInScrollbackOpen()) {
            return CaliberBackNavAndForensicsHelper.SurfaceState.FIND_IN_SCROLLBACK;
        }
        return CaliberBackNavAndForensicsHelper.SurfaceState.TERMINAL_ROOT;
    }

    private void handleUnifiedBackNavigation() {
        long nowMs = SystemClock.elapsedRealtime();
        CaliberBackNavAndForensicsHelper.SurfaceState surface = currentBackSurfaceState();
        CaliberBackNavAndForensicsHelper.BackDecision decision =
                CaliberBackNavAndForensicsHelper.evaluateBackSwipe(
                        surface,
                        nowMs,
                        lastBackHandledElapsedMs,
                        exitBackArmed,
                        exitBackArmedElapsedMs);
        if (decision.action() == CaliberBackNavAndForensicsHelper.BackAction.IGNORED_DEDUP) {
            return;
        }
        lastBackHandledElapsedMs = nowMs;
        exitBackArmed = decision.nextExitArmed();
        exitBackArmedElapsedMs = decision.nextExitArmedAtMs();
        switch (decision.action()) {
            case POP_MODAL_SHEET:
                hideFloatingExitToast();
                if (activeModalDialog != null) {
                    try {
                        activeModalDialog.dismiss();
                    } catch (RuntimeException ignored) {
                    }
                }
                break;
            case CLOSE_SESSION_DRAWER:
                hideFloatingExitToast();
                if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
                    verticalTabDrawer.closeDrawer();
                }
                break;
            case CLOSE_FIND_IN_SCROLLBACK:
                hideFloatingExitToast();
                if (copySheetController != null && copySheetController.isFindInScrollbackOpen()) {
                    copySheetController.closeFindInScrollback();
                }
                break;
            case SHOW_FLOATING_EXIT_TOAST:
                showFloatingExitToast();
                break;
            case EXIT_APP:
                hideFloatingExitToast();
                finish();
                break;
            default:
                break;
        }
        syncDynamicPredictiveBackRegistration();
    }

    private void showFloatingExitToast() {
        if (floatingExitToastView == null || isFinishing() || isDestroyed()) {
            return;
        }
        styleFloatingExitToast();
        floatingExitToastView.setVisibility(View.VISIBLE);
        floatingExitToastView.bringToFront();
        mainHandler.removeCallbacks(hideFloatingExitToastRunnable);
        mainHandler.postDelayed(
                hideFloatingExitToastRunnable,
                CaliberBackNavAndForensicsHelper.EXIT_CONFIRM_WINDOW_MS);
    }

    private void hideFloatingExitToast() {
        mainHandler.removeCallbacks(hideFloatingExitToastRunnable);
        if (floatingExitToastView != null) {
            floatingExitToastView.setVisibility(View.GONE);
        }
    }

    private void styleFloatingExitToast() {
        if (floatingExitToastView == null) {
            return;
        }
        boolean dark = !currentPalette().isLight;
        float density = getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(
                Color.parseColor(CaliberBackNavAndForensicsHelper.floatingExitToastSurfaceHex(dark)));
        bg.setCornerRadius(Math.round(999f * density));
        bg.setStroke(
                Math.max(1, Math.round(density)),
                Color.parseColor(CaliberBackNavAndForensicsHelper.floatingExitToastBorderHex(dark)));
        floatingExitToastView.setBackground(bg);
        floatingExitToastView.setTextColor(
                Color.parseColor(CaliberBackNavAndForensicsHelper.floatingExitToastTextHex(dark)));
        String dotHex = CaliberBackNavAndForensicsHelper.floatingExitToastDotHex(dark);
        String msg = "● Swipe back again to exit";
        android.text.SpannableString span = new android.text.SpannableString(msg);
        span.setSpan(
                new android.text.style.ForegroundColorSpan(Color.parseColor(dotHex)),
                0,
                1,
                android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        floatingExitToastView.setText(span);
    }

    private void publishProcessStateSummary() {
        String sessionTag =
                (activeSessionId != null && !activeSessionId.trim().isEmpty())
                        ? (LocalDeviceShellSession.isLocalSessionId(activeSessionId)
                                ? "local"
                                : "remote")
                        : "none";
        String themeTag = (themeMode != null) ? themeMode.name() : "system";
        int cols =
                (viewportController != null && viewportController.isViewportMeasured())
                        ? viewportController.basePhoneCols()
                        : 80;
        int rows =
                (viewportController != null && viewportController.isViewportMeasured())
                        ? viewportController.basePhoneRows()
                        : 24;
        CaliberBackNavAndForensicsHelper.publishProcessStateSummary(
                this, sessionTag, themeTag, cols, rows);
    }

    private void syncDynamicPredictiveBackRegistration() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return;
        }
        if (!backInvokedRegistered && !isFinishing() && !isDestroyed()) {
            OnBackInvokedCallback cb = this::handleUnifiedBackNavigation;
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb);
            this.backInvokedCallbackObj = cb;
            this.backInvokedRegistered = true;
        }
    }

    private void unregisterPredictiveBackIfRegistered() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && backInvokedRegistered
                && backInvokedCallbackObj instanceof OnBackInvokedCallback cb) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(cb);
            backInvokedCallbackObj = null;
            backInvokedRegistered = false;
        }
    }

    private void detachActiveModalFocusListener(Dialog targetDialog) {
        ViewTreeObserver.OnWindowFocusChangeListener listener = activeModalFocusListener;
        if (listener == null
                || (targetDialog != null && targetDialog != activeModalFocusOwner)) {
            return;
        }
        Window w = activeModalFocusOwner != null ? activeModalFocusOwner.getWindow() : null;
        View decor = (w != null) ? w.getDecorView() : null;
        if (decor != null && decor.getViewTreeObserver().isAlive()) {
            decor.getViewTreeObserver().removeOnWindowFocusChangeListener(listener);
        }
        activeModalFocusListener = null;
        activeModalFocusOwner = null;
    }

    @Override
    public void showTrackedDialog(final Dialog dialog) {
        showTrackedDialog(dialog, null);
    }

    public void showTrackedDialog(final Dialog dialog, final Runnable onDismiss) {
        final boolean[] dismissFired = new boolean[1];
        final Runnable runOnceOnDismiss =
                onDismiss == null
                        ? null
                        : () -> {
                            if (!dismissFired[0]) {
                                dismissFired[0] = true;
                                onDismiss.run();
                            }
                        };
        if (dialog == null || isFinishing() || isDestroyed()) {
            if (dialog != null && runOnceOnDismiss != null) {
                runOnceOnDismiss.run();
            }
            return;
        }
        if (activeModalDialog != null && activeModalDialog != dialog) {
            detachActiveModalFocusListener(null);
            if (activeModalDialog.isShowing()) {
                try {
                    activeModalDialog.dismiss();
                } catch (RuntimeException ignored) {
                }
            }
        } else if (activeModalFocusOwner == dialog) {
            detachActiveModalFocusListener(dialog);
        }
        activeModalDialog = dialog;
        dialog.setOnShowListener(
                d -> TerminalUiKit.flushOverdueClipboardAutoClear(MainActivity.this));
        dialog.setOnDismissListener(
                d -> {
                    detachActiveModalFocusListener(dialog);
                    if (activeModalDialog == dialog) {
                        activeModalDialog = null;
                        if (settingsController != null) {
                            settingsController.clearActiveSettingsRefreshHook();
                        }
                    }
                    if (runOnceOnDismiss != null) {
                        runOnceOnDismiss.run();
                    }
                });
        TerminalUiKit.applyWindowPrivacy(dialog.getWindow(), screenPrivacyEnabled);
        try {
            dialog.show();
        } catch (RuntimeException ignored) {
            detachActiveModalFocusListener(dialog);
            if (activeModalDialog == dialog) {
                activeModalDialog = null;
                if (settingsController != null) {
                    settingsController.clearActiveSettingsRefreshHook();
                }
            }
            if (runOnceOnDismiss != null) {
                runOnceOnDismiss.run();
            }
            return;
        }
        if (activeModalDialog == dialog && dialog.isShowing()) {
            try {
                Window dialogWindow = dialog.getWindow();
                View decor = dialogWindow != null ? dialogWindow.getDecorView() : null;
                if (decor != null && decor.getViewTreeObserver().isAlive()) {
                    detachActiveModalFocusListener(null);
                    ViewTreeObserver.OnWindowFocusChangeListener focusListener =
                            hasFocus -> {
                                if (hasFocus) {
                                    TerminalUiKit.flushOverdueClipboardAutoClear(MainActivity.this);
                                }
                            };
                    activeModalFocusOwner = dialog;
                    activeModalFocusListener = focusListener;
                    decor.getViewTreeObserver().addOnWindowFocusChangeListener(focusListener);
                }
            } catch (RuntimeException ignored) {
                detachActiveModalFocusListener(dialog);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Durable Disk Snapshot Persistence (RETRO-CARBON-14)
    // -------------------------------------------------------------------------

    private TerminalSessionDiskCache.WorkspacePrefs currentWorkspacePrefs() {
        return new TerminalSessionDiskCache.WorkspacePrefs(
                viewportController.baseFontSp(),
                viewportController.scalePolicy(),
                activeSessionId,
                autoWatchEnabled,
                settingsController != null && settingsController.isNotifPromptShownOnce(),
                globalAutoFollowEnabled,
                scrollbackMaxLines,
                keepaliveProfile,
                defaultRawInputMode);
    }

    private boolean isSnapshotPersistenceBlockedByAuthState() {
        return currentUiState == UiState.PERMISSION_DENIED
                || currentUiState == UiState.UNAUTHENTICATED;
    }

    private void persistWorkspaceSnapshotThrottled() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        if (SystemClock.uptimeMillis() - lastDiskCacheSaveUptimeMs < DISK_CACHE_THROTTLE_MS) {
            return;
        }
        persistWorkspaceSnapshotAsync();
    }

    private void persistWorkspaceSnapshotAsync() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotRemoteSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void persistWorkspaceSnapshotDeduplicatedOnStop() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        List<TerminalSessionModel> sessions = wsClient.snapshotRemoteSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        String sig = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        if (sig.equals(lastSnapshotSignature)) {
            diskCache.awaitPendingAsyncFlush(120L);
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        lastSnapshotSignature = sig;
        diskCache.saveSessionsNow(sessions, prefs);
        // Ensure prior async command-history saves flush even when snapshot signature changed.
        diskCache.awaitPendingAsyncFlush(120L);
    }

    @Override
    public void persistWorkspaceSnapshotNow() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotRemoteSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsNow(sessions, prefs);
    }

    // -------------------------------------------------------------------------
    // Hardware Keystore Boot Integrity & UI Hierarchy Construction
    // -------------------------------------------------------------------------

    private void evaluateIntegrityAndBoot(final Intent incomingIntent) {
        authScreensController.evaluateIntegrityAsync(
                integrity -> applyIntegrityResultOnUi(integrity, incomingIntent),
                uiErr ->
                        setContentView(
                                AuthAndLockScreensController.buildFallbackDiagnosticScreen(
                                        this, uiErr)));
    }

    private void applyIntegrityResultOnUi(
            PhoneDeviceGuard.IntegrityStatus integrity, Intent incomingIntent) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (!integrity.allowed()) {
            resetWorkspaceForLockedOrSignedOutState();
            if (watchController != null) {
                watchController.setIntegrityVerifiedAllowed(false);
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            authScreensController.bindPermissionDeniedFailure(
                    integrity.failureReason(), integrity.diagnosticCode());
            transitionToState(UiState.PERMISSION_DENIED);
            return;
        }
        if (watchController != null) {
            watchController.setIntegrityVerifiedAllowed(true);
        }
        authScreensController.bindIntegrityVerifiedStatus(integrity);

        if (incomingIntent != null
                && incomingIntent.getBooleanExtra(
                        OAuthRedirectActivity.EXTRA_AUTH_COMPLETED, false)) {
            boolean ok =
                    incomingIntent.getBooleanExtra(OAuthRedirectActivity.EXTRA_AUTH_SUCCESS, false);
            String err = incomingIntent.getStringExtra(OAuthRedirectActivity.EXTRA_AUTH_ERROR);
            incomingIntent.removeExtra(OAuthRedirectActivity.EXTRA_AUTH_COMPLETED);
            if (!ok && err != null && !err.isEmpty()) {
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            }
        }

        if (authManager.loadSavedSession() == null) {
            resetWorkspaceForLockedOrSignedOutState();
            if (watchController != null) {
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            authScreensController.refreshUnauthenticatedEndpointInputs();
            applyPendingPairingUriIfAvailable();
            transitionToState(UiState.UNAUTHENTICATED);
            return;
        }

        applyPendingPairingUriIfAvailable();
        if (wsClient.isAuthenticated()) {
            refreshActiveSessionViewport(true, true);
            applyPendingDeepLinkIfAvailable();
            if (richFilePasteController != null) richFilePasteController.flushPendingSharedFilesIfConnected();
        } else {
            transitionToState(UiState.LOADING);
            if (!wsClient.snapshotSessions().isEmpty()) {
                refreshActiveSessionViewport(true, true);
            }
            wsClient.connect();
        }
    }

    private void resetWorkspaceForLockedOrSignedOutState() {
        keyDockController.clearAllPendingSessionWireTasks();
        activeSessionId = null;
        pendingDeepLinkSessionId = null;
        pendingOpenQuestionSheet = false;
        alertedUnreadSessionIds.clear();
        unreadSessionIds.clear();
        lastSeenRevisionBySession.clear();
        sessionListChromeTracker.reset();
        chromeViews.dismissForegroundAlertHudChip();
        chromeViews.resetAgentQuestionBannerState();
        chromeViews.resetOfflineRetry();
        clearPendingDrawerSync();
        keyDockController.dismissCommandEchoChipImmediate();
        if (richFilePasteController != null) {
            richFilePasteController.onConnectionLostOrReset(true);
        }
        lastSnapshotSignature =
                TerminalSessionDiskCache.computeSnapshotSignature(
                        Collections.emptyList(), currentWorkspacePrefs());
    }

    private void buildRootUiHierarchy() {
        rootInsetsContainer = new FrameLayout(this);
        rootInsetsContainer.setBackgroundColor(activePalette.bgVoid);
        permissionDeniedView = authScreensController.buildPermissionDeniedScreen();
        unauthenticatedView = authScreensController.buildUnauthenticatedScreen();
        verticalTabDrawer = new VerticalTabDrawerView(this, this);
        verticalTabDrawer.setDialogShower(this::showTrackedDialog);
        workspaceOverlayRoot =
                chromeViews.buildAuthenticatedWorkspace(
                        currentPalette(),
                        verticalTabDrawer,
                        viewportController,
                        keyDockController,
                        copySheetController);

        int match = ViewGroup.LayoutParams.MATCH_PARENT;
        rootInsetsContainer.addView(permissionDeniedView, new FrameLayout.LayoutParams(match, match));
        rootInsetsContainer.addView(unauthenticatedView, new FrameLayout.LayoutParams(match, match));
        rootInsetsContainer.addView(workspaceOverlayRoot, new FrameLayout.LayoutParams(match, match));

        Configuration cfg = getResources().getConfiguration();
        chromeViews.updateResponsiveRailPlacement(cfg, verticalTabDrawer);
        keyDockController.updatePrimaryKeyStripFlexWeights(cfg);
        statusPillOverlay = new StatusPillOverlay(this, currentPalette());
        viewportController.setZeroSigwinchHeaderHeightProvider(statusPillOverlay::headerSlotHeightPx);
        statusPillOverlay.attachToHeaderSlot(
                chromeViews.topHudHeaderSlot,
                () -> {
                    if (viewportController != null) {
                        viewportController.suppressNextHeaderHeightResizeForZeroSigwinchPill();
                    }
                    chromeViews.syncHeaderSlotVisibility();
                });
        statusPillOverlay.setOnClickListener(v -> {
            if (richFilePasteController != null && richFilePasteController.isUploadInFlight()) {
                richFilePasteController.cancelActiveUpload();
                return;
            }
            maybeOpenOverlayInspector();
        });
        if (richFilePasteController != null) richFilePasteController.installDragAndDropTarget(workspaceOverlayRoot);
        emergencyStopController =
                new EmergencyStopController(
                        this,
                        currentPalette(),
                        json -> {
                            if (wsClient != null) {
                                wsClient.sendEmergencyStop(json);
                            }
                        });
        emergencyStopController.attach(workspaceOverlayRoot);
        floatingExitToastView = new TextView(this);
        floatingExitToastView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        floatingExitToastView.setSingleLine(true);
        floatingExitToastView.setEllipsize(TextUtils.TruncateAt.END);
        floatingExitToastView.setGravity(Gravity.CENTER);
        floatingExitToastView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        float exitToastDensity = getResources().getDisplayMetrics().density;
        int exitPadH = Math.round(16f * exitToastDensity);
        int exitPadV = Math.round(10f * exitToastDensity);
        floatingExitToastView.setPadding(exitPadH, exitPadV, exitPadH, exitPadV);
        floatingExitToastView.setElevation(Math.round(8f * exitToastDensity));
        floatingExitToastView.setVisibility(View.GONE);
        styleFloatingExitToast();
        FrameLayout.LayoutParams exitToastLp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        exitToastLp.bottomMargin = Math.round(88f * exitToastDensity);
        workspaceOverlayRoot.addView(floatingExitToastView, exitToastLp);
        voicePttController =
                new VoicePttController(
                        () ->
                                checkSelfPermission("android.permission.RECORD_AUDIO")
                                        == android.content.pm.PackageManager.PERMISSION_GRANTED,
                        SystemClock::uptimeMillis);
    }

    private void installWindowInsetsHandling() {
        rootInsetsContainer.setOnApplyWindowInsetsListener(
                (v, insets) -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        Insets sysBars = insets.getInsets(WindowInsets.Type.systemBars());
                        Insets combined =
                                insets.getInsets(
                                        WindowInsets.Type.systemBars() | WindowInsets.Type.ime());
                        boolean imeVis = insets.isVisible(WindowInsets.Type.ime());
                        int extraImeBottomPx = Math.max(0, combined.bottom - sysBars.bottom);
                        keyDockController.updateImeToggleUi(imeVis);
                        viewportController.updateImeInsetsState(imeVis, extraImeBottomPx);
                        applyWindowPaddingIfChanged(
                                v,
                                combined.left,
                                combined.top,
                                combined.right,
                                combined.bottom,
                                sysBars.bottom);
                        return WindowInsets.CONSUMED;
                    }
                    return applyLegacyInsetsApi29(v, insets);
                });
    }

    @SuppressWarnings("deprecation")
    private WindowInsets applyLegacyInsetsApi29(View v, WindowInsets insets) {
        int bottom = insets.getSystemWindowInsetBottom();
        boolean imeVis = bottom > dp(120);
        if (!imeVis && bottom >= 0) {
            lastLegacyNonImeBottomInsetPx = bottom;
        }
        int extraImeBottomPx = imeVis ? Math.max(0, bottom - lastLegacyNonImeBottomInsetPx) : 0;
        keyDockController.updateImeToggleUi(imeVis);
        viewportController.updateImeInsetsState(imeVis, extraImeBottomPx);
        applyWindowPaddingIfChanged(
                v,
                insets.getSystemWindowInsetLeft(),
                insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(),
                bottom,
                lastLegacyNonImeBottomInsetPx);
        return insets.consumeSystemWindowInsets();
    }

    private int lastSystemNavBottomInsetPx = -1;

    private void applyWindowPaddingIfChanged(
            View v, int left, int top, int right, int bottom, int systemNavBottomPx) {
        if (left != lastInsetLeft
                || top != lastInsetTop
                || right != lastInsetRight
                || bottom != lastInsetBottom) {
            boolean nonImeChanged =
                    lastInsetLeft >= 0
                            && (left != lastInsetLeft
                                    || top != lastInsetTop
                                    || right != lastInsetRight
                                    || systemNavBottomPx != lastSystemNavBottomInsetPx);
            lastInsetLeft = left;
            lastInsetTop = top;
            lastInsetRight = right;
            lastInsetBottom = bottom;
            lastSystemNavBottomInsetPx = systemNavBottomPx;
            v.setPadding(left, top, right, bottom);
            if (activityStarted) {
                viewportController.onWindowInsetsPaddingChanged(nonImeChanged);
            }
        }
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (event != null
                && workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE
                && (activeModalDialog == null || !activeModalDialog.isShowing())
                && (verticalTabDrawer == null || !verticalTabDrawer.isOverlayDrawerOpen())) {
            if (keyDockController.interceptActivityKeyEvent(
                    event,
                    activeActionMode,
                    viewportController.terminalListView(),
                    super::dispatchKeyEvent)) {
                return true;
            }
        }
        return super.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent ev) {
        if (workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE
                && verticalTabDrawer != null
                && !verticalTabDrawer.isPinnedMode()) {
            viewportController.onDispatchTouchEvent(ev);
        }
        return super.dispatchTouchEvent(ev);
    }

    private void transitionToState(UiState nextState) {
        this.currentUiState = nextState;
        permissionDeniedView.setVisibility(
                nextState == UiState.PERMISSION_DENIED ? View.VISIBLE : View.GONE);
        unauthenticatedView.setVisibility(
                nextState == UiState.UNAUTHENTICATED ? View.VISIBLE : View.GONE);
        boolean showWorkspace =
                nextState != UiState.PERMISSION_DENIED && nextState != UiState.UNAUTHENTICATED;
        workspaceOverlayRoot.setVisibility(showWorkspace ? View.VISIBLE : View.GONE);
        if (showWorkspace) {
            chromeViews.applyWorkspaceUiState(
                    nextState, wsClient != null && !wsClient.snapshotSessions().isEmpty());
        }
    }

    @Override
    public void refreshActiveSessionViewport(
            boolean forceDrawerUpdate, boolean forceViewportUpdate) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        String prevActiveSid = activeSessionId;
        if (activeSessionId == null || wsClient.getSession(activeSessionId) == null) {
            activeSessionId = sessions.isEmpty() ? null : sessions.get(0).sessionId();
            if (!java.util.Objects.equals(prevActiveSid, activeSessionId)) {
                recomputeCompanionHudForActiveSession();
            }
            if (activeSessionId != null
                    && prevActiveSid != null
                    && !activeSessionId.equals(prevActiveSid)) {
                TerminalSessionModel fallbackTarget = wsClient.getSession(activeSessionId);
                commitSessionBufferBeforeSwitch(fallbackTarget);
                viewportController.onTabSelected(
                        !wsAuthed
                                || (fallbackTarget != null && fallbackTarget.isReplayInProgress()));
            } else if (!java.util.Objects.equals(prevActiveSid, activeSessionId)
                    && keyDockController != null) {
                keyDockController.refreshAttachmentTrayUi();
            }
        }

        TerminalSessionModel active =
                (activeSessionId != null && wsClient != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        maybeAutoRequestFullHistory(activeSessionId);
        drainOsc52ClipboardWrites(sessions);
        updateSecurityWarningPill(active);
        ThemePalette pal = currentPalette();
        int tabBadgePaletteKey = TerminalUiKit.computeTabBadgePaletteKey(pal);
        String foregroundAlertTargetSid = chromeViews.foregroundAlertTargetSessionId();
        if (sessionListChromeTracker.needsRebuild(
                sessions,
                activeSessionId,
                alertedUnreadSessionIds,
                lastSeenRevisionBySession,
                foregroundAlertTargetSid,
                tabBadgePaletteKey,
                forceDrawerUpdate)) {
            unreadSessionIds.clear();
            boolean anyUnreadNeedsInput = false;
            long activeSeenRev = -1L;
            int sessionCount = sessions.size();
            String[] rebuiltSessionIds = new String[sessionCount];
            long[] rebuiltStates = new long[sessionCount];
            for (int i = 0; i < sessionCount; i++) {
                TerminalSessionModel s = sessions.get(i);
                String sid = s.sessionId();
                long rev = s.buffer().outputRevision();
                boolean running = s.running();
                boolean working = s.isWorking();
                boolean needsInput = s.needsInput();
                boolean taskFinished = s.isTaskFinished();
                boolean hasQuestion = s.latestQuestionPrompt() != null;
                int exitCode = s.exitCode();
                if (working) {
                    alertedUnreadSessionIds.remove(sid);
                    if (sid.equals(chromeViews.foregroundAlertTargetSessionId())) {
                        chromeViews.dismissForegroundAlertHudChip();
                    }
                }
                boolean unread = false;
                if (sid.equals(activeSessionId)) {
                    lastSeenRevisionBySession.put(sid, rev);
                    activeSeenRev = rev;
                    alertedUnreadSessionIds.remove(sid);
                } else {
                    Long seen = lastSeenRevisionBySession.get(sid);
                    if (seen == null) {
                        lastSeenRevisionBySession.put(sid, rev);
                    } else if (rev > seen || alertedUnreadSessionIds.contains(sid)) {
                        unread = true;
                        unreadSessionIds.add(sid);
                        if (needsInput) {
                            anyUnreadNeedsInput = true;
                        }
                    }
                }
                rebuiltSessionIds[i] = sid;
                rebuiltStates[i] =
                        TerminalUiKit.SessionListChromeTracker.packState(
                                running,
                                working,
                                needsInput,
                                taskFinished,
                                hasQuestion,
                                unread,
                                exitCode);
            }
            int liveRunningTabCount =
                    wsClient != null
                            ? wsClient.countLiveRunningSessions()
                            : MtlsWsClient.countLiveRunningSessions(
                                    sessions, Collections.emptySet());
            chromeViews.updateTabCounterAndBadge(
                    liveRunningTabCount,
                    !unreadSessionIds.isEmpty(),
                    anyUnreadNeedsInput,
                    pal);
            sessionListChromeTracker.recordRebuilt(
                    rebuiltSessionIds,
                    rebuiltStates,
                    activeSessionId,
                    tabBadgePaletteKey,
                    activeSeenRev);
        } else if (active != null) {
            long activeRev = active.buffer().outputRevision();
            if (sessionListChromeTracker.shouldUpdateActiveSeenRevision(activeRev)) {
                lastSeenRevisionBySession.put(activeSessionId, activeRev);
            }
        }

        if (verticalTabDrawer.isPinnedMode() || verticalTabDrawer.isDrawerOpen()) {
            long nowMs = SystemClock.uptimeMillis();
            if (forceDrawerUpdate
                    || (nowMs - lastDrawerRenderUptimeMs >= DRAWER_PREVIEW_THROTTLE_MS)) {
                lastDrawerRenderUptimeMs = nowMs;
                verticalTabDrawer.renderSessions(
                        sessions,
                        activeSessionId,
                        Collections.unmodifiableSet(unreadSessionIds),
                        SessionNameStore.loadAll(this));
            }
        } else if (forceDrawerUpdate && sessions.isEmpty()) {
            verticalTabDrawer.renderSessions(
                    sessions, activeSessionId, Collections.emptySet(), SessionNameStore.loadAll(this));
        }

        if (keyDockController != null) {
            keyDockController.rebindActiveSession(activeSessionId);
        }

        if (active == null) {
            wasHoldingFrozenViewport = false;
            pendingUnfrozenReplayCommit = false;
            chromeViews.setSyncSpinnerVisible(false);
            terminalAdapter.setViewportFrozen(false);
            lastRenderedSessionId = null;
            lastRenderedRevision = -1L;
            chromeViews.bindNoActiveSessionHeader(
                    deviceGuard.loadLanHost() + ":" + deviceGuard.loadLanPort(),
                    pal);
            terminalAdapter.submitLines(null, null);
            viewportController.syncJumpPillUi();
            viewportController.updateZoomAndFitUi(null);
            if (wsAuthed) {
                if (currentUiState != UiState.LOADING && currentUiState != UiState.OFFLINE) {
                    transitionToState(UiState.EMPTY);
                }
                persistWorkspaceSnapshotThrottled();
            }
            return;
        }

        if (!active.isReplayInProgress() && viewportController.isViewportMeasured()) {
            if (active.sessionId().equals(viewportController.pendingPostReplayMobileSyncSessionId())
                    && wsAuthed) {
                viewportController.clearPendingPostReplayMobileSync();
                viewportController.performMobilePtySync(active, true);
            } else if (forceViewportUpdate
                    || !active.sessionId().equals(lastRenderedSessionId)) {
                viewportController.recalculateViewportAndArbitrate(false, false);
            } else {
                viewportController.updateZoomAndFitUi(active);
            }
        } else {
            viewportController.updateZoomAndFitUi(active);
        }

        String conciseTitle =
                SessionNameStore.resolveDisplayName(this, active.sessionId(), active.displayTitle());
        chromeViews.bindActiveSessionHeader(active, conciseTitle, wsAuthed, pal);

        active.pollAndReleaseRedrawFreezeIfReady();
        scheduleNextFreezeExpiryCheckIfNeeded(active);
        if (keyDockController != null) {
            keyDockController.refreshSelectTextChip();
        }

        TerminalScrollController scrollCtrl = active.scrollController();
        scrollCtrl.setGlobalAutoFollow(globalAutoFollowEnabled);
        scrollCtrl.onAltScreenChanged(active.buffer().isInAltScreen());

        if (coldLaunchPinPending) {
            coldLaunchPinPending = false;
            scrollCtrl.onColdLaunch(!wsAuthed || active.isReplayInProgress());
        }

        boolean holdingFrozen = active.isHoldingFrozenViewport();
        boolean showSyncPill =
                (currentUiState == UiState.LOADING && !sessions.isEmpty())
                        || active.isReplayInProgress()
                        || holdingFrozen;
        chromeViews.setSyncSpinnerVisible(showSyncPill);

        if (holdingFrozen) {
            if (!active.sessionId().equals(lastRenderedSessionId) || terminalAdapter.getCount() == 0) {
                terminalAdapter.setViewportFrozen(false);
                terminalAdapter.submitLines(active.sessionId(), active.snapshotDisplayLines());
                lastRenderedSessionId = active.sessionId();
                if (scrollCtrl.isFollowingTail()) {
                    viewportController.pinActiveListToExactBottom();
                }
            }
            terminalAdapter.setViewportFrozen(true);
            wasHoldingFrozenViewport = true;
            pendingUnfrozenReplayCommit = false;
        } else {
            boolean justUnfroze = wasHoldingFrozenViewport;
            wasHoldingFrozenViewport = false;
            if (justUnfroze) {
                pendingUnfrozenReplayCommit = true;
            }
            terminalAdapter.setViewportFrozen(false);

            // RETRO-CARBON-15: Refresh line list without evicting preserved SpannedString LruCache
            boolean geometryOrBufferUpdated = active.consumeCacheInvalidationPending();
            long currentRev = active.buffer().outputRevision();
            boolean sameSession = active.sessionId().equals(lastRenderedSessionId);
            if (!sameSession) {
                pendingUnfrozenReplayCommit = false;
            }
            boolean commitUnfrozenReplayNow =
                    (pendingUnfrozenReplayCommit || active.hasPendingPausedReplayCommit())
                            && !scrollCtrl.isInteractionHold();
            boolean snapshotCommitted = false;
            boolean useSmoothLiveTailFollow = false;
            int addedLines = 0;
            if (justUnfroze
                    || commitUnfrozenReplayNow
                    || forceViewportUpdate
                    || geometryOrBufferUpdated
                    || !sameSession
                    || currentRev != lastRenderedRevision) {
                lastRenderedSessionId = active.sessionId();
                lastRenderedRevision = currentRev;

                if (sameSession && scrollCtrl.mode() == TerminalScrollController.Mode.USER_BROWSED_UP) {
                    viewportController.captureCurrentAnchorIfBrowsedUp(scrollCtrl);
                }
                addedLines =
                        (sameSession && !justUnfroze && !commitUnfrozenReplayNow)
                                ? active.consumeNewlyCommittedPrimaryLines()
                                : 0;
                if (!sameSession || justUnfroze || commitUnfrozenReplayNow) {
                    active.consumeNewlyCommittedPrimaryLines();
                }
                useSmoothLiveTailFollow =
                        sameSession
                                && !justUnfroze
                                && !commitUnfrozenReplayNow
                                && !forceViewportUpdate
                                && !geometryOrBufferUpdated
                                && !active.isReplayInProgress()
                                && !active.buffer().isInAltScreen()
                                && !scrollCtrl.pendingPostReplayPin()
                                && scrollCtrl.isFollowingTail()
                                && globalAutoFollowEnabled
                                && !scrollCtrl.isInteractionHold();
                terminalAdapter.setForceWasAtBottomOverride(
                        !useSmoothLiveTailFollow
                                && scrollCtrl.isFollowingTail()
                                && globalAutoFollowEnabled);
                if (commitUnfrozenReplayNow) {
                    snapshotCommitted =
                            terminalAdapter.submitLinesBypassingReadingPause(
                                    active.sessionId(),
                                    active.snapshotDisplayLines(),
                                    useSmoothLiveTailFollow);
                    if (snapshotCommitted) {
                        pendingUnfrozenReplayCommit = false;
                        active.clearPendingPausedReplayCommit();
                    }
                } else {
                    snapshotCommitted =
                            terminalAdapter.submitLines(
                                    active.sessionId(),
                                    active.snapshotDisplayLines(),
                                    useSmoothLiveTailFollow);
                }
                terminalAdapter.setForceWasAtBottomOverride(false);
                copySheetController.refreshFindMatchesOnOutputIfOpen();
            }

            boolean wsAuthedNow = wsAuthed;
            long connGen = wsClient.currentConnectionGeneration();
            boolean replaySettled =
                    !active.isReplayInProgress()
                            && (!wsAuthedNow
                                    || connGen <= 0L
                                    || active.lastReplayGeneration() == connGen);
            if (wsAuthedNow && replaySettled && scrollCtrl.pendingPostReplayPin()) {
                viewportController.applyScrollAction(scrollCtrl.onReplaySettled());
            } else if (snapshotCommitted && !scrollCtrl.isInteractionHold()) {
                boolean atBottomNow =
                        viewportController.isListViewAtExactPixelBottom(
                                viewportController.terminalListView());
                TerminalScrollController.ScrollAction outAction =
                        scrollCtrl.onOutputSnapshotCommitted(addedLines, atBottomNow);
                if (useSmoothLiveTailFollow
                        && outAction == TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM) {
                    viewportController.smoothScrollActiveListToBottom();
                    viewportController.syncJumpPillUi();
                } else {
                    viewportController.applyScrollAction(outAction);
                }
            } else {
                if (!snapshotCommitted && addedLines > 0) {
                    scrollCtrl.onDeferredOutputWhilePaused(addedLines);
                }
                viewportController.syncJumpPillUi();
            }
        }

        if (wsAuthed) {
            transitionToState(
                    active.partialReplay()
                                    && !chromeViews.isPartialBannerDismissedForSession(
                                            active.sessionId(), active.lastReplayGeneration())
                            ? UiState.PARTIAL
                            : UiState.DEFAULT);
            persistWorkspaceSnapshotThrottled();
        }
    }

    // -------------------------------------------------------------------------
    // VerticalTabDrawerView.Callback & MtlsWsClient.Listener
    // -------------------------------------------------------------------------

    @Override
    public void onDrawerOpened() {
        if (wsClient != null) {
            lastDrawerRenderUptimeMs = SystemClock.uptimeMillis();
            verticalTabDrawer.renderSessions(
                    wsClient.snapshotSessions(),
                    activeSessionId,
                    Collections.unmodifiableSet(unreadSessionIds),
                    SessionNameStore.loadAll(this));
            if (serverProfileStore != null) {
                verticalTabDrawer.renderHostProfiles(
                        serverProfileStore.listGroupedByOs(),
                        serverProfileStore.activeProfileId());
            }
        }
    }

    @Override
    public void onRefreshSessionsAndFleetRequested(
            Runnable onSuccess, java.util.function.Consumer<String> onError) {
        clearPendingDrawerSync();
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (wsClient == null) {
            if (onError != null) {
                onError.accept("Terminal client unavailable. Tap Retry.");
            }
            return;
        }
        lastDrawerRenderUptimeMs = SystemClock.uptimeMillis();
        if (verticalTabDrawer != null) {
            verticalTabDrawer.renderSessions(
                    wsClient.snapshotSessions(),
                    activeSessionId,
                    Collections.unmodifiableSet(unreadSessionIds),
                    SessionNameStore.loadAll(this));
            if (serverProfileStore != null) {
                verticalTabDrawer.renderHostProfiles(
                        serverProfileStore.listGroupedByOs(),
                        serverProfileStore.activeProfileId());
            }
        }
        if (wsClient.isAuthenticated()) {
            pendingDrawerSyncSuccess = onSuccess;
            pendingDrawerSyncError = onError;
            mainHandler.postDelayed(drawerSyncTimeoutRunnable, DRAWER_SYNC_TIMEOUT_MS);
            wsClient.requestServerHealth();
            wsClient.requestFleetHosts();
            return;
        }
        List<TerminalSessionModel> snapshot = wsClient.snapshotSessions();
        boolean allLocalOnly = !snapshot.isEmpty();
        for (int i = 0; i < snapshot.size(); i++) {
            if (!LocalDeviceShellSession.isLocalSessionId(snapshot.get(i).sessionId())) {
                allLocalOnly = false;
                break;
            }
        }
        if (allLocalOnly) {
            if (onSuccess != null) {
                onSuccess.run();
            }
            return;
        }
        if (onError != null) {
            onError.accept("Workstation offline. Tap Retry.");
        }
    }

    private void completePendingDrawerSyncSuccess() {
        Runnable cb = pendingDrawerSyncSuccess;
        clearPendingDrawerSync();
        if (cb != null) {
            cb.run();
        }
    }

    private void onDrawerSyncTimedOut() {
        java.util.function.Consumer<String> errCb = pendingDrawerSyncError;
        clearPendingDrawerSync();
        if (errCb != null && !isFinishing() && !isDestroyed()) {
            errCb.accept("Fleet sync timed out. Tap Retry.");
        }
    }

    private void clearPendingDrawerSync() {
        mainHandler.removeCallbacks(drawerSyncTimeoutRunnable);
        pendingDrawerSyncSuccess = null;
        pendingDrawerSyncError = null;
    }

    @Override
    public void onRenameSessionRequested(TerminalSessionModel session) {
        if (session != null) {
            copySheetController.showRenameChatDialog(session);
        }
    }

    @Override
    public void onSelectSession(String sessionId) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        final boolean wsReadyForResync = wsAuthed && !wsClient.isQuietWatchMode();
        if (sessionId != null && watchController != null) {
            watchController.dismissAlertForSession(sessionId);
        }
        if (sessionId != null
                && sessionId.equals(chromeViews.foregroundAlertTargetSessionId())) {
            chromeViews.dismissForegroundAlertHudChip();
        }
        if (sessionId != null) {
            alertedUnreadSessionIds.remove(sessionId);
            sessionListChromeTracker.invalidate();
        }
        if (sessionId == null || sessionId.equals(activeSessionId)) {
            return;
        }
        keyDockController.clearLatchedModifiersOnly();
        keyDockController.dismissCommandEchoChipImmediate();
        viewportController.releaseMobileSizeOnTabSwitch(sessionId);

        if (keyDockController.commandEditText() != null) {
            keyDockController.commandEditText().resetVirtualComposingState();
        }
        String previousSessionId = activeSessionId;
        activeSessionId = sessionId;
        recomputeCompanionHudForActiveSession();
        if (previousSessionId != null && wsClient != null) {
            TerminalSessionModel previous = wsClient.getSession(previousSessionId);
            if (previous != null) {
                previous.buffer().compressInactiveScrollback();
            }
        }
        TerminalSessionModel selected = wsClient.getSession(sessionId);
        if (selected != null) {
            selected.buffer().expandScrollback();
        }
        boolean requestedAttachNow = false;
        if (selected != null) {
            lastSeenRevisionBySession.put(sessionId, selected.buffer().outputRevision());
        }
        // P0-AND-03: Bind editor session and commit new session's display lines to terminalAdapter
        // BEFORE onTabSelected / recalculateViewportAndArbitrate so pinning and font resizing never
        // operate against the previous session's row count.
        commitSessionBufferBeforeSwitch(selected);
        if (previousSessionId == null || !sessionId.equals(previousSessionId)) {
            viewportController.onTabSelected(
                    !wsAuthed
                            || requestedAttachNow
                            || (selected != null && selected.isReplayInProgress()));
        }

        viewportController.recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        resyncViewportSnapshotIfNeeded(selected, wsReadyForResync);
        keyDockController.ensureEditorFocusedForModifierChord();
        persistWorkspacePrefsAsync();
        publishProcessStateSummary();
    }

    private void commitSessionBufferBeforeSwitch(TerminalSessionModel target) {
        String targetSid = (target != null) ? target.sessionId() : null;
        if (keyDockController != null) {
            keyDockController.rebindActiveSession(targetSid);
            keyDockController.refreshAttachmentTrayUi();
        }
        wasHoldingFrozenViewport = false;
        pendingUnfrozenReplayCommit = false;
        terminalAdapter.setViewportFrozen(false);
        terminalAdapter.setForceWasAtBottomOverride(false);
        if (target != null) {
            target.clearPendingPausedReplayCommit();
            target.consumeNewlyCommittedPrimaryLines();
            lastRenderedSessionId = targetSid;
            lastRenderedRevision = target.buffer().outputRevision();
            terminalAdapter.submitLines(targetSid, target.snapshotDisplayLines());
        } else {
            lastRenderedSessionId = null;
            lastRenderedRevision = -1L;
            terminalAdapter.submitLines(null, null);
        }
    }

    @Override
    public void recordMobileSessionSpawnRequest(
            String title, boolean headed, int cols, int rows) {
        String safeTitle = (title == null || title.isEmpty()) ? "term" : title;
        DiagnosticRetrospectiveStore.recordEvent(
                this,
                "session_create",
                "Requested "
                        + safeTitle
                        + " ("
                        + (headed ? "headed" : "headless")
                        + ", "
                        + cols
                        + "x"
                        + rows
                        + ")");
    }

    static boolean shouldRouteQuickNewToLocal(boolean wsAuthenticated) {
        return !wsAuthenticated;
    }

    @Override
    public void onQuickNewTerminal() {
        long nowUptime = SystemClock.uptimeMillis();
        if (lastQuickSpawnRequestUptimeMs > 0L
                && (nowUptime - lastQuickSpawnRequestUptimeMs) < QUICK_SPAWN_DEBOUNCE_WINDOW_MS) {
            return;
        }
        lastQuickSpawnRequestUptimeMs = nowUptime;
        if (wsClient == null || shouldRouteQuickNewToLocal(wsClient.isAuthenticated())) {
            onNewLocalTerminal();
            return;
        }
        int spawnCols =
                viewportController.isViewportMeasured() ? viewportController.basePhoneCols() : 80;
        int spawnRows =
                viewportController.isViewportMeasured() ? viewportController.basePhoneRows() : 24;
        String title = nextUniqueQuickTerminalTitle(wsClient.snapshotRemoteSessions());
        recordMobileSessionSpawnRequest(title, headedSpawnMode, spawnCols, spawnRows);
        wsClient.startSession(
                title, "~", "/bin/bash", "tmux", headedSpawnMode, spawnCols, spawnRows);
    }

    static String nextUniqueQuickTerminalTitle(List<TerminalSessionModel> sessions) {
        Set<Integer> usedOrdinals = new HashSet<>();
        if (sessions != null) {
            for (int i = 0; i < sessions.size(); i++) {
                TerminalSessionModel s = sessions.get(i);
                if (s == null || LocalDeviceShellSession.isLocalSessionId(s.sessionId())) {
                    continue;
                }
                int ord = extractQuickTerminalOrdinal(s.title());
                if (ord > 0) {
                    usedOrdinals.add(ord);
                }
                int dispOrd = extractQuickTerminalOrdinal(s.displayTitle());
                if (dispOrd > 0) {
                    usedOrdinals.add(dispOrd);
                }
            }
        }
        int candidate = 1;
        while (usedOrdinals.contains(candidate)) {
            candidate++;
        }
        return "term-" + candidate;
    }

    static int extractQuickTerminalOrdinal(String rawTitle) {
        if (rawTitle == null) {
            return -1;
        }
        String trimmed = rawTitle.trim();
        if (!trimmed.startsWith("term-")) {
            return -1;
        }
        int idx = "term-".length();
        int end = idx;
        while (end < trimmed.length() && Character.isDigit(trimmed.charAt(end))) {
            end++;
        }
        if (end == idx) {
            return -1;
        }
        if (end < trimmed.length()) {
            char next = trimmed.charAt(end);
            if (!Character.isWhitespace(next) && next != '·') {
                return -1;
            }
        }
        try {
            int parsed = Integer.parseInt(trimmed.substring(idx, end));
            return parsed > 0 ? parsed : -1;
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    static String formatSpawnedSessionDiagnosticTitle(
            TerminalSessionModel spawnedModel, String fallbackSessionId) {
        if (spawnedModel == null) {
            return fallbackSessionId;
        }
        String display = spawnedModel.displayTitle();
        if (display == null || display.trim().isEmpty()) {
            return fallbackSessionId;
        }
        if (LocalDeviceShellSession.isLocalSessionId(spawnedModel.sessionId())
                || display.contains(" · ")) {
            return display;
        }
        String cmd = spawnedModel.activeCommand();
        if (cmd != null && !cmd.trim().isEmpty()) {
            return display + " · " + cmd.trim();
        }
        return display;
    }

    @Override
    public void onNewLocalTerminal() {
        openLocalTerminalFromDeepLink(new DeepLinkReviewUriValidator.LocalLink("", "Local Shell"));
    }

    @Override
    public void onSelectHostProfile(ServerProfileStore.HostProfile profile) {
        if (profile == null || serverProfileStore == null || wsClient == null) {
            return;
        }
        if (profile.ephemeralFleetPeer()) {
            if (!wsClient.isAuthenticated()) {
                if (verticalTabDrawer != null) {
                    verticalTabDrawer.renderHostProfiles(
                            serverProfileStore.listGroupedByOs(),
                            serverProfileStore.activeProfileId());
                }
                Toast.makeText(
                                this,
                                "Connect to paired workstation before opening "
                                        + profile.displayName(),
                                Toast.LENGTH_SHORT)
                        .show();
                refreshActiveSessionViewport(true, true);
                return;
            }
            if (!profile.online()) {
                if (verticalTabDrawer != null) {
                    verticalTabDrawer.renderHostProfiles(
                            serverProfileStore.listGroupedByOs(),
                            serverProfileStore.activeProfileId());
                }
                Toast.makeText(
                                this,
                                "Android host is currently offline",
                                Toast.LENGTH_SHORT)
                        .show();
                refreshActiveSessionViewport(true, true);
                return;
            }
            serverProfileStore.setActiveProfile(profile.profileId());
            if (verticalTabDrawer != null) {
                verticalTabDrawer.renderHostProfiles(
                        serverProfileStore.listGroupedByOs(),
                        serverProfileStore.activeProfileId());
            }
            refreshActiveSessionViewport(true, true);
            int spawnCols =
                    (viewportController != null && viewportController.isViewportMeasured())
                            ? viewportController.basePhoneCols()
                            : 80;
            int spawnRows =
                    (viewportController != null && viewportController.isViewportMeasured())
                            ? viewportController.basePhoneRows()
                            : 24;
            wsClient.startRemoteAndroidSession(
                    profile, "Android · " + profile.displayName(), spawnCols, spawnRows);
            return;
        }
        serverProfileStore.setActiveProfile(profile.profileId());
        wsClient.switchTargetHostProfile(profile);
        if (verticalTabDrawer != null) {
            verticalTabDrawer.renderHostProfiles(
                    serverProfileStore.listGroupedByOs(),
                    serverProfileStore.activeProfileId());
        }
        refreshActiveSessionViewport(true, true);
    }

    @Override
    public void onFleetHostsSnapshot(List<FleetHostPeerContract.PeerHost> peers) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (serverProfileStore != null && verticalTabDrawer != null) {
            verticalTabDrawer.renderHostProfiles(
                    serverProfileStore.listGroupedByOs(),
                    serverProfileStore.activeProfileId());
        }
        completePendingDrawerSyncSuccess();
    }

    private void openLocalTerminalFromDeepLink(final DeepLinkReviewUriValidator.LocalLink link) {
        if (wsClient == null) {
            return;
        }
        final int spawnCols =
                (viewportController != null && viewportController.isViewportMeasured())
                        ? viewportController.basePhoneCols()
                        : 80;
        final int spawnRows =
                (viewportController != null && viewportController.isViewportMeasured())
                        ? viewportController.basePhoneRows()
                        : 24;
        final String label = (link != null && !link.label().isEmpty()) ? link.label() : "Local Shell";
        final String rawCwd = (link != null && link.cwd() != null) ? link.cwd().trim() : "";
        final String cwd =
                !rawCwd.isEmpty()
                        ? rawCwd
                        : (getFilesDir() != null ? getFilesDir().getAbsolutePath() : "");
        if (currentUiState != UiState.DEFAULT) {
            transitionToState(UiState.DEFAULT);
        }
        localShellLaunchExecutor.execute(
                () -> {
                    try {
                        if (finishingTeardown || isFinishing() || isDestroyed()) {
                            return;
                        }
                        final LocalDeviceShellSession started =
                                wsClient.startLocalDeviceSession(label, cwd, spawnCols, spawnRows);
                        if (finishingTeardown || isFinishing() || isDestroyed()) {
                            wsClient.stopSession(started.sessionId(), true);
                            return;
                        }
                        runOnUiThread(
                                () -> {
                                    if (finishingTeardown || isFinishing() || isDestroyed()) {
                                        wsClient.stopSession(started.sessionId(), true);
                                        return;
                                    }
                                    activeSessionId = started.sessionId();
                                    if (keyDockController != null) {
                                        keyDockController.rebindActiveSession(started.sessionId());
                                        keyDockController.refreshAttachmentTrayUi();
                                    }
                                    if (currentUiState != UiState.DEFAULT) {
                                        transitionToState(UiState.DEFAULT);
                                    }
                                    refreshActiveSessionViewport(true, true);
                                });
                    } catch (final java.io.IOException ex) {
                        runOnUiThread(
                                () -> {
                                    if (isFinishing() || isDestroyed()) {
                                        return;
                                    }
                                    Toast.makeText(
                                                    MainActivity.this,
                                                    "Unable to start local device shell: "
                                                            + ex.getMessage(),
                                                    Toast.LENGTH_LONG)
                                            .show();
                                });
                    }
                });
    }

    @Override
    public void onCustomNewTerminalDialog() {
        copySheetController.showCustomNewTerminalDialog();
    }

    @Override
    public void onSessionActionsRequested(final TerminalSessionModel session) {
        copySheetController.showSessionActionsSheet(session);
    }

    @Override
    public void onSessionStopDispatched(final String sessionId) {
        if (sessionId != null) {
            recentMobileSpawnUptimeById.remove(sessionId);
            recentMobileSpawnTitleById.remove(sessionId);
            if (richFilePasteController != null) {
                richFilePasteController.clearSessionAttachments(sessionId);
            }
        }
    }

    @Override
    public void onStopSessionRequested(final TerminalSessionModel session) {
        copySheetController.showStopSessionDialog(session);
    }

    @Override
    public void onHandshaking(String host, int port) {
        chromeViews.loadingHandshakeEndpointText.setText(
                host + ":" + port + " (TLSv1.3 + SPKI Pin)");
        transitionToState(UiState.LOADING);
    }

    @Override
    public void onConnected(String host, int port, List<TerminalSessionModel> sessions) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (watchController == null) {
            int pendingCatchup =
                    wsClient != null ? wsClient.countPendingOfflineCatchupSessions() : 0;
            int liveActiveCount =
                    wsClient != null
                            ? wsClient.countLiveRunningSessions()
                            : MtlsWsClient.countLiveRunningSessions(
                                    sessions, Collections.emptySet());
            DiagnosticRetrospectiveStore.recordEvent(
                    this,
                    "ws_connected",
                    TerminalWatchController.formatAuthenticatedSessionConnectedSummary(
                            liveActiveCount, pendingCatchup));
        }
        viewportController.resetResizeArbitratorOnReconnect();
        Set<String> liveIds = new HashSet<>(sessions.size() * 2);
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            s.setMobilePtySynced(false);
            lastSeenRevisionBySession.put(s.sessionId(), s.buffer().outputRevision());
            liveIds.add(s.sessionId());
        }
        if (!liveIds.isEmpty()) {
            SessionNameStore.pruneStaleIds(this, liveIds);
        }
        chromeViews.errorBannerView.setVisibility(View.GONE);
        chromeViews.completeOfflineRetrySuccess();
        if (watchController != null
                && watchController.isIntegrityVerifiedAllowed()
                && authManager != null
                && authManager.loadSavedSession() != null) {
            applyPendingPairingUriIfAvailable();
        }
        applyPendingDeepLinkIfAvailable();
        viewportController.recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        resyncActiveViewportSnapshotIfNeeded();
        if (wsClient != null) {
            wsClient.requestServerHealth();
            wsClient.requestFleetHosts();
        }
        publishProcessStateSummary();
        if (richFilePasteController != null) richFilePasteController.flushPendingSharedFilesIfConnected();
        keyDockController.ensureEditorFocusedForModifierChord();
        ListView lv = viewportController.terminalListView();
        if (lv != null) {
            lv.post(
                    () -> {
                        viewportController.recalculateViewportAndArbitrate(false, false);
                        refreshActiveSessionViewport(false, true);
                    });
        }
        settingsController.maybePromptPostNotificationsOnceOnFirstWorking(
                isWorkspaceAuthenticatedState() && hasWindowFocus());
        if (sessions.isEmpty()) {
            transitionToState(UiState.EMPTY);
            persistWorkspaceSnapshotNow();
        }
    }

    @Override
    public void onSessionsUpdated(
            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        if (isFinishing() || isDestroyed()) {
            return;
        }
        long nowUptime = SystemClock.uptimeMillis();
        boolean mobileSpawned = newlyStartedSessionId != null && !newlyStartedSessionId.isEmpty();
        if (mobileSpawned) {
            activeSessionId = newlyStartedSessionId;
            TerminalSessionModel spawnedModel =
                    wsClient != null ? wsClient.getSession(newlyStartedSessionId) : null;
            String spawnedTitle =
                    spawnedModel != null ? spawnedModel.displayTitle() : newlyStartedSessionId;
            if (spawnedModel != null) {
                spawnedModel.setMobileOriginSession(true);
            }
            recentMobileSpawnUptimeById.put(newlyStartedSessionId, nowUptime);
            recentMobileSpawnTitleById.put(newlyStartedSessionId, spawnedTitle);
            DiagnosticRetrospectiveStore.recordEvent(
                    this,
                    "session_created",
                    "Attached "
                            + formatSpawnedSessionDiagnosticTitle(spawnedModel, newlyStartedSessionId)
                            + " ("
                            + newlyStartedSessionId
                            + ")");
            chromeViews.resetPartialBannerDismissedForSession(newlyStartedSessionId);
            keyDockController.dismissCommandEchoChipImmediate();
            // P0-AND-03: Submit the newly created session's buffer FIRST before pinning or resizing.
            commitSessionBufferBeforeSwitch(spawnedModel);
            viewportController.onTabSelected(!wsAuthed);
        } else if (!recentMobileSpawnUptimeById.isEmpty()) {
            Set<String> presentIds = new HashSet<>(sessions.size() * 2 + 1);
            for (int i = 0; i < sessions.size(); i++) {
                presentIds.add(sessions.get(i).sessionId());
            }
            Iterator<Map.Entry<String, Long>> it =
                    recentMobileSpawnUptimeById.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Long> entry = it.next();
                String trackedId = entry.getKey();
                long ageMs = Math.max(0L, nowUptime - entry.getValue());
                if (ageMs > MOBILE_SPAWN_RAPID_EXIT_DIAG_WINDOW_MS) {
                    it.remove();
                    recentMobileSpawnTitleById.remove(trackedId);
                } else if (shouldTreatTrackedSpawnAsDisappeared(
                        trackedId,
                        presentIds,
                        wsClient != null && wsClient.isLocalSessionRunning(trackedId))) {
                    it.remove();
                    String vanishedTitle = recentMobileSpawnTitleById.remove(trackedId);
                    showRapidSessionExitDiagnosticBanner(
                            trackedId,
                            vanishedTitle != null ? vanishedTitle : trackedId,
                            0,
                            ageMs);
                }
            }
        }
        viewportController.recalculateViewportAndArbitrate(mobileSpawned, mobileSpawned);
        sessionListChromeTracker.invalidate();
        refreshActiveSessionViewport(true, mobileSpawned);
        applyPendingDeepLinkIfAvailable();
        if (richFilePasteController != null) richFilePasteController.flushPendingSharedFilesIfConnected();
        settingsController.maybePromptPostNotificationsOnceOnFirstWorking(
                isWorkspaceAuthenticatedState() && hasWindowFocus());
        if (sessions.isEmpty() && wsAuthed) {
            persistWorkspaceSnapshotNow();
        }
    }

    @Override
    public void onAguiInterrupt(String interruptJson) {
        if (isFinishing() || isDestroyed() || interruptJson == null || interruptJson.isEmpty()) {
            return;
        }
        try {
            AguiInterruptEnvelope.Interrupt interrupt =
                    AguiInterruptEnvelope.parseSseOrNdjson(interruptJson);
            AguiInterruptApprovalSheet.show(
                    this,
                    currentPalette(),
                    interrupt,
                    (parsed, decision) -> {
                        AguiInterruptEnvelope.Resume unsigned =
                                AguiInterruptEnvelope.unsignedResume(parsed, decision);
                        String sig;
                        try {
                            sig = PhysicalApprovalCrypto.signResumeHex(unsigned);
                        } catch (Exception ignored) {
                            return;
                        }
                        if (sig == null || sig.isEmpty() || wsClient == null) {
                            return;
                        }
                        wsClient.sendAguiResume(
                                AguiInterruptEnvelope.wireResumeJson(
                                        new AguiInterruptEnvelope.Resume(
                                                unsigned.tenantId(),
                                                unsigned.runId(),
                                                unsigned.interruptId(),
                                                unsigned.payloadSha256(),
                                                unsigned.decision(),
                                                unsigned.batchLeaseScope(),
                                                unsigned.nonce(),
                                                unsigned.expiresAtEpochMs(),
                                                "ES256",
                                                sig)));
                    });
        } catch (RuntimeException ignored) {
            // Fail closed: malformed interrupts never open the sheet.
        }
    }

    @Override
    public void onInterruptResolved(String interruptId, String decision) {
        AguiInterruptApprovalSheet.dismissOpen();
    }

    @Override
    public void onStreamingLease(long remainingTtlMs, String denialLayer) {
        if (statusPillOverlay == null) {
            return;
        }
        String label = StreamingLeaseHud.format(remainingTtlMs, denialLayer);
        if (label.isEmpty()) {
            lastLeasePillLabel = "";
            leasePillVisible = false;
            if (emergencyStopController != null) {
                emergencyStopController.hide();
            }
            refreshHudOverlay();
            return;
        }
        lastLeasePillLabel = label;
        leasePillVisible = true;
        if (emergencyStopController != null) {
            if (remainingTtlMs > 0L) {
                emergencyStopController.show();
            } else {
                emergencyStopController.hide();
            }
        }
        refreshHudOverlay();
    }

    private void clearTransientRemoteHudOverlays() {
        leasePillVisible = false;
        companionPillVisible = false;
        lastLeasePillLabel = "";
        lastCompanionPillLabel = "";
        lastCompanionHudLabel = "";
        lastOverlayPillLabel = "";
        lastCompanionSnapshot = CompanionHudAlerts.Snapshot.empty();
        dismissedMcpAlertsBySession.clear();
        lastOverlaySnapshot = MobileOverlayInspectors.Snapshot.empty();
        lastCompanionTone = "";
        lastCompanionHudTone = "";
        dismissOverlayInspectorIfShown();
        if (emergencyStopController != null) {
            emergencyStopController.hide();
        }
        if (richFilePasteController != null) {
            richFilePasteController.onConnectionLostOrReset(false);
        }
        refreshHudOverlay();
    }

    @Override
    public void onCompanionHud(CompanionHudAlerts.Snapshot snapshot) {
        if (statusPillOverlay == null) {
            return;
        }
        lastCompanionSnapshot =
                snapshot == null ? CompanionHudAlerts.Snapshot.empty() : snapshot;
        recomputeCompanionHudForActiveSession();
        syncInspectorSheetIfShowing();
    }

    private CompanionHudAlerts.Snapshot effectiveCompanionSnapshot() {
        String key = currentMcpDismissalKey(lastCompanionSnapshot);
        if (!key.isEmpty() && dismissedMcpAlertsBySession.contains(key)) {
            return CompanionHudAlerts.withoutMcpAlert(lastCompanionSnapshot);
        }
        return lastCompanionSnapshot;
    }

    private String currentMcpDismissalKey(CompanionHudAlerts.Snapshot snapshot) {
        return CompanionHudAlerts.scopedDismissKeyForMcpUnpinned(activeSessionId, snapshot);
    }

    private void recomputeCompanionHudForActiveSession() {
        CompanionHudAlerts.Snapshot effective = effectiveCompanionSnapshot();
        lastCompanionHudLabel = CompanionHudAlerts.formatPillBar(effective);
        lastCompanionHudTone = CompanionHudAlerts.dominantTone(effective);
        rebuildCompanionOverlayLabel();
    }

    private void dismissMcpUnpinnedForCurrentSession() {
        dismissMcpUnpinnedByKey(currentMcpDismissalKey(lastCompanionSnapshot));
    }

    private void dismissMcpUnpinnedByKey(String key) {
        if (key != null && !key.isEmpty()) {
            dismissedMcpAlertsBySession.add(key);
        }
        recomputeCompanionHudForActiveSession();
        syncInspectorSheetIfShowing();
    }

    private Runnable captureMcpDismissAction(CompanionHudAlerts.Snapshot snapshot) {
        final String capturedKey = currentMcpDismissalKey(snapshot);
        return () -> dismissMcpUnpinnedByKey(capturedKey);
    }

    private void syncInspectorSheetIfShowing() {
        CompanionHudAlerts.Snapshot effective = effectiveCompanionSnapshot();
        boolean hasOverlay = !MobileOverlayInspectors.formatInspectorSheet(lastOverlaySnapshot).isEmpty();
        boolean hasMcp = !CompanionHudAlerts.formatMcpUnpinnedInspector(effective).isEmpty();
        if (!hasOverlay && !hasMcp) {
            dismissOverlayInspectorIfShown();
        } else if (overlayInspectorDialog != null && overlayInspectorDialog.isShowing()) {
            OverlayInspectorSheet.refresh(
                    overlayInspectorDialog,
                    lastOverlaySnapshot,
                    effective,
                    requestJson -> wsClient != null && wsClient.sendOverlayOp(requestJson),
                    captureMcpDismissAction(effective));
        }
    }

    @Override
    public void onOverlayOpResult(String resultJson) {
        OverlayInspectorSheet.applyOpResult(resultJson);
    }

    @Override
    public void onFilePasteResult(String sessionId, String controlJson) {
        if (richFilePasteController != null) richFilePasteController.handleServerFilePasteResult(sessionId, controlJson);
    }

    @Override
    public void onMobileOverlay(MobileOverlayInspectors.Snapshot snapshot) {
        if (statusPillOverlay == null) {
            return;
        }
        lastOverlaySnapshot =
                snapshot == null ? MobileOverlayInspectors.Snapshot.empty() : snapshot;
        lastOverlayPillLabel = MobileOverlayInspectors.formatPillBar(lastOverlaySnapshot);
        rebuildCompanionOverlayLabel();
        CompanionHudAlerts.Snapshot effective = effectiveCompanionSnapshot();
        if (MobileOverlayInspectors.formatInspectorSheet(lastOverlaySnapshot).isEmpty()
                && CompanionHudAlerts.formatMcpUnpinnedInspector(effective).isEmpty()) {
            dismissOverlayInspectorIfShown();
        } else if (overlayInspectorDialog != null && overlayInspectorDialog.isShowing()) {
            OverlayInspectorSheet.refresh(
                    overlayInspectorDialog,
                    lastOverlaySnapshot,
                    effective,
                    requestJson -> wsClient != null && wsClient.sendOverlayOp(requestJson),
                    captureMcpDismissAction(effective));
        }
    }

    private void maybeOpenOverlayInspector() {
        if (overlayInspectorDialog != null && overlayInspectorDialog.isShowing()) {
            return;
        }
        CompanionHudAlerts.Snapshot effective = effectiveCompanionSnapshot();
        if (MobileOverlayInspectors.formatInspectorSheet(lastOverlaySnapshot).isEmpty()
                && CompanionHudAlerts.formatMcpUnpinnedInspector(effective).isEmpty()) {
            return;
        }
        Dialog sheet =
                OverlayInspectorSheet.show(
                        this,
                        currentPalette(),
                        lastOverlaySnapshot,
                        effective,
                        requestJson -> wsClient != null && wsClient.sendOverlayOp(requestJson),
                        captureMcpDismissAction(effective));
        if (sheet != null) {
            overlayInspectorDialog = sheet;
            showTrackedDialog(
                    sheet,
                    () -> {
                        if (overlayInspectorDialog == sheet) {
                            overlayInspectorDialog = null;
                        }
                        OverlayInspectorSheet.clearLive(sheet);
                    });
        }
    }

    private void dismissOverlayInspectorIfShown() {
        Dialog sheet = overlayInspectorDialog;
        overlayInspectorDialog = null;
        if (sheet != null && sheet.isShowing()) {
            try {
                sheet.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        OverlayInspectorSheet.clearLive(sheet);
    }

    private void rebuildCompanionOverlayLabel() {
        lastCompanionPillLabel =
                OverlayPillComposer.compose(lastCompanionHudLabel, lastOverlayPillLabel, "");
        companionPillVisible = !lastCompanionPillLabel.isEmpty();
        if (!companionPillVisible) {
            lastCompanionTone = "";
        } else if (lastOverlaySnapshot.otel().loopWarning()
                || lastOverlaySnapshot.cacheEpoch().isAlert()) {
            lastCompanionTone = CompanionHudAlerts.TONE_RED;
        } else {
            lastCompanionTone = lastCompanionHudTone;
        }
        refreshHudOverlay();
    }

    @Override
    public void onEmergencyStopAck(String ackJson) {
        if (statusPillOverlay != null) {
            securityWarningPillVisible = false;
            lastSecurityPillLabel = "";
            clearTransientRemoteHudOverlays();
            statusPillOverlay.show(ackJson == null ? "STOP" : ackJson);
        }
    }

    private void maybeOpenReviewConfirm(android.content.Intent intent) {
        if (intent == null || intent.getData() == null) {
            return;
        }
        String raw = intent.getData().toString();
        if (!DeepLinkReviewUriValidator.isSafe(raw)) {
            return;
        }
        ReviewConfirmSheet.show(
                this,
                currentPalette(),
                DeepLinkReviewUriValidator.parse(raw),
                (link, signedConfirmJson) -> {
                    if (wsClient == null
                            || signedConfirmJson == null
                            || signedConfirmJson.isEmpty()
                            || link == null
                            || !signedConfirmJson.contains("\"signature\"")) {
                        return;
                    }
                    wsClient.sendReviewConfirm(signedConfirmJson);
                });
    }

    @Override
    public void onSessionExited(String sessionId, String title, int exitCode) {
        if (isFinishing() || isDestroyed() || sessionId == null || sessionId.isEmpty()) {
            return;
        }
        sessionListChromeTracker.invalidate();
        String label = (title != null && !title.isEmpty()) ? title : sessionId;
        DiagnosticRetrospectiveStore.recordEvent(
                this,
                "session_exited",
                "Session " + label + " exited (code " + exitCode + ")");
        Long spawnedAt = recentMobileSpawnUptimeById.remove(sessionId);
        String spawnedTitle = recentMobileSpawnTitleById.remove(sessionId);
        if (spawnedAt != null) {
            long ageMs = Math.max(0L, SystemClock.uptimeMillis() - spawnedAt);
            if (ageMs <= MOBILE_SPAWN_RAPID_EXIT_DIAG_WINDOW_MS || exitCode != 0) {
                showRapidSessionExitDiagnosticBanner(
                        sessionId,
                        spawnedTitle != null ? spawnedTitle : label,
                        exitCode,
                        ageMs);
            }
        }
    }

    static boolean shouldTreatTrackedSpawnAsDisappeared(
            String trackedId, Set<String> presentIds, boolean localSessionRunning) {
        if (trackedId == null || trackedId.isEmpty()) {
            return false;
        }
        if (presentIds != null && presentIds.contains(trackedId)) {
            return false;
        }
        if (LocalDeviceShellSession.isLocalSessionId(trackedId) && localSessionRunning) {
            return false;
        }
        return true;
    }

    static String formatRapidSessionExitDiagnostic(
            String sessionId, String title, int exitCode, long lifetimeMs) {
        String safeTitle = (title != null && !title.isEmpty()) ? title : (sessionId != null ? sessionId : "");
        long safeLifetimeMs = Math.max(0L, lifetimeMs);
        if (LocalDeviceShellSession.isLocalSessionId(sessionId)) {
            return "Local device shell '"
                    + safeTitle
                    + "' exited immediately (code "
                    + exitCode
                    + ", "
                    + safeLifetimeMs
                    + "ms). Check Diagnostics or local shell availability.";
        }
        return "New terminal '"
                + safeTitle
                + "' exited immediately on workstation (code "
                + exitCode
                + ", "
                + safeLifetimeMs
                + "ms). Upgrade workstation daemon or check Diagnostics.";
    }

    private void showRapidSessionExitDiagnosticBanner(
            String sessionId, String title, int exitCode, long lifetimeMs) {
        String diag = formatRapidSessionExitDiagnostic(sessionId, title, exitCode, lifetimeMs);
        DiagnosticRetrospectiveStore.recordEvent(
                this, "session_rapid_exit", sessionId + ": " + diag);
        if (chromeViews != null && chromeViews.errorBannerText != null && chromeViews.errorBannerView != null) {
            chromeViews.errorBannerText.setText("⚠ " + diag);
            chromeViews.errorBannerView.setVisibility(View.VISIBLE);
        }
    }

    @Override
    public void onServerHealth(long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {
        DiagnosticRetrospectiveStore.updateLatestServerHealth(serverTimestampMs, health);
        if (settingsController != null) {
            settingsController.onServerHealthUpdated();
        }
    }

    @Override
    public void onServerCustomTitleSynced(
            String sessionId, String customTitle, boolean customTitleLocked) {
        if (sessionId == null || sessionId.isEmpty() || isFinishing() || isDestroyed()) {
            return;
        }
        if (customTitleLocked && customTitle != null && !customTitle.trim().isEmpty()) {
            SessionNameStore.setCustomName(this, sessionId, customTitle.trim());
        } else if (!customTitleLocked) {
            SessionNameStore.clearCustomName(this, sessionId);
        }
        chromeViews.invalidateCachedTitle();
        sessionListChromeTracker.invalidate();
        refreshActiveSessionViewport(true, false);
    }

    @Override
    public void onSessionAlert(MtlsWsClient.SessionAlertEvent alert) {
        if (alert != null
                && alert.sessionId() != null
                && WsEnvelope.ALERT_SESSION_EXITED.equals(alert.alertKind())) {
            onSessionExited(alert.sessionId(), alert.title(), alert.exitCode());
        }
        if (!notificationsEnabled
                || isFinishing()
                || isDestroyed()
                || !activityStarted
                || alert == null
                || alert.sessionId() == null) {
            return;
        }
        String sid = alert.sessionId();
        if (sid.equals(activeSessionId)) {
            boolean allowNeedsInputCue = true;
            if ("NEEDS_INPUT".equals(alert.alertKind())) {
                TerminalSessionModel active = wsClient != null ? wsClient.getSession(sid) : null;
                TerminalAgentStateDetector.AgentQuestionPrompt alertQp = alert.questionPrompt();
                TerminalAgentStateDetector.AgentQuestionPrompt activeQp =
                        active != null ? active.latestQuestionPrompt() : null;
                TerminalUiKit.AgentQuestionBannerPolicy.AlertPrompt resolved =
                        TerminalUiKit.AgentQuestionBannerPolicy.resolveNeedsInputAlertPrompt(
                                alertQp != null ? alertQp.fullQuestion() : null,
                                (alertQp != null && alertQp.options() != null)
                                        ? alertQp.options().size()
                                        : 0,
                                alert.message(),
                                activeQp != null ? activeQp.fullQuestion() : null,
                                (activeQp != null && activeQp.options() != null)
                                        ? activeQp.options().size()
                                        : 0,
                                active != null ? active.previewLine() : null);
                String alertRawQ = resolved.rawQuestion();
                int alertOptCount = resolved.optionCount();
                allowNeedsInputCue =
                        chromeViews.onNeedsInputAlert(sid, alertRawQ, alertOptCount);
            }
            refreshActiveSessionViewport(true, false);
            boolean isTaskDoneAlert = "TASK_FINISHED".equals(alert.alertKind());
            if (isTaskDoneAlert) {
                chromeViews.showForegroundAlertHudChip(alert, currentPalette());
            }
            if ((("NEEDS_INPUT".equals(alert.alertKind()) && allowNeedsInputCue) || isTaskDoneAlert)
                    && rootInsetsContainer != null) {
                int hapticCode =
                        (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                                ? HapticFeedbackConstants.CONFIRM
                                : HapticFeedbackConstants.CLOCK_TICK;
                rootInsetsContainer.performHapticFeedback(hapticCode);
            }
            return;
        }
        alertedUnreadSessionIds.add(sid);
        sessionListChromeTracker.invalidate();
        refreshActiveSessionViewport(true, false);
        chromeViews.showForegroundAlertHudChip(alert, currentPalette());
    }

    @Override
    public void onTerminalFrameBatch() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (!activityStarted) {
            pendingUiRefreshOnResume = true;
            return;
        }
        refreshActiveSessionViewport(false, false);
        resyncActiveViewportSnapshotIfNeeded();
    }

    private void resyncActiveViewportSnapshotIfNeeded() {
        if (wsClient == null || !wsClient.isAuthenticated() || wsClient.isQuietWatchMode()) {
            return;
        }
        String sid = activeSessionId;
        TerminalSessionModel model =
                (sid != null && !sid.isEmpty()) ? wsClient.getSession(sid) : null;
        resyncViewportSnapshotIfNeeded(model, true);
    }

    private void resyncViewportSnapshotIfNeeded(TerminalSessionModel model, boolean wsReady) {
        if (!wsReady || wsClient == null || model == null || model.isReplayInProgress()) {
            return;
        }
        if (model.consumeNeedsSnapshotResyncIfReady(true)) {
            boolean measured = viewportController != null && viewportController.isViewportMeasured();
            int cols = measured ? viewportController.basePhoneCols() : model.serverCols();
            int rows = measured ? viewportController.basePhoneRows() : model.serverRows();
            wsClient.resizeSessionAsync(model.sessionId(), cols, rows, true, true);
        }
    }

    @Override
    public void onOfflineReconnecting(int attempt, long nextDelayMs, String reason) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        clearTransientRemoteHudOverlays();
        if (attempt == 1 && watchController == null) {
            DiagnosticRetrospectiveStore.recordEvent(this, "ws_offline", reason);
        }
        String formattedDelay = String.format(Locale.US, "%.1fs", nextDelayMs / 1000.0);
        chromeViews.offlineBannerText.setText(
                "Offline (" + reason + ") - reconnect #" + attempt + " in " + formattedDelay);
        chromeViews.completeOfflineRetryError(reason);
        if (pendingDrawerSyncError != null) {
            java.util.function.Consumer<String> errCb = pendingDrawerSyncError;
            clearPendingDrawerSync();
            errCb.accept(reason != null ? reason : "Workstation offline. Tap Retry.");
        }
        transitionToState(UiState.OFFLINE);
        if (!activityStarted) {
            pendingUiRefreshOnResume = true;
            return;
        }
        if (!wsClient.snapshotSessions().isEmpty()) {
            refreshActiveSessionViewport(false, false);
        }
    }

    @Override
    public void onProtocolError(String diagnosticMessage) {
        clearTransientRemoteHudOverlays();
        if (watchController == null) {
            DiagnosticRetrospectiveStore.recordEvent(this, "protocol_error", diagnosticMessage);
        }
        chromeViews.completeOfflineRetryError(diagnosticMessage);
        if (pendingDrawerSyncError != null) {
            java.util.function.Consumer<String> errCb = pendingDrawerSyncError;
            clearPendingDrawerSync();
            errCb.accept(diagnosticMessage != null ? diagnosticMessage : "Protocol error. Tap Retry.");
        }
        chromeViews.errorBannerText.setText("⚠ " + diagnosticMessage);
        transitionToState(UiState.ERROR);
    }

    @Override
    public void onSecurityAlert(String fatalSecurityMessage) {
        clearTransientRemoteHudOverlays();
        DiagnosticRetrospectiveStore.recordEvent(this, "security_alert", fatalSecurityMessage);
        resetWorkspaceForLockedOrSignedOutState();
        authScreensController.bindPermissionDeniedFailure(
                fatalSecurityMessage, PhoneDeviceGuard.computeEnrollmentDiagnosticCode(this));
        transitionToState(UiState.PERMISSION_DENIED);
    }

    // -------------------------------------------------------------------------
    // Deep-Link Navigation & Theme Application
    // -------------------------------------------------------------------------

    private static DeepLinkReviewUriValidator.LocalLink extractLocalDeepLink(Intent intent) {
        if (intent == null || !Intent.ACTION_VIEW.equals(intent.getAction())) {
            return null;
        }
        Uri data = intent.getData();
        if (data == null) {
            return null;
        }
        String raw = data.toString();
        if (DeepLinkReviewUriValidator.isLocalUri(raw)) {
            intent.setData(null);
            return DeepLinkReviewUriValidator.parseLocal(raw);
        }
        return null;
    }

    private static String extractPairingUri(Intent intent) {
        if (intent == null || !Intent.ACTION_VIEW.equals(intent.getAction())) {
            return null;
        }
        Uri data = intent.getData();
        if (data == null) {
            return null;
        }
        String raw = data.toString();
        if (raw != null
                && (raw.regionMatches(
                                true,
                                0,
                                "chaosterm://pair/v1",
                                0,
                                "chaosterm://pair/v1".length())
                        || DeepLinkReviewUriValidator.isConnectUri(raw))) {
            intent.setData(null);
            return raw;
        }
        return null;
    }

    static final String DEFERRED_PAIRING_URI_LOCAL_NOTICE =
            "Pairing request deferred while offline in local shell - it will prompt once authenticated.";

    static boolean shouldSurfaceDeferredPairingNotice(
            String pendingPairingUri, boolean authenticatedRemoteReady) {
        return !authenticatedRemoteReady
                && pendingPairingUri != null
                && !pendingPairingUri.trim().isEmpty();
    }

    private void applyPendingPairingUriIfAvailable() {
        String raw = pendingPairingUri;
        if (raw == null || raw.isEmpty() || authScreensController == null) {
            return;
        }
        pendingPairingUri = null;
        authScreensController.confirmAndApplyExternalPairingUri(
                raw,
                applied -> {
                    if (applied != null && wsClient != null) {
                        wsClient.switchTargetHostProfile(applied);
                    }
                    if (deviceGuard != null
                            && wsClient != null
                            && authManager != null
                            && authManager.loadSavedSession() != null) {
                        wsClient.connect();
                    }
                });
    }

    private void applyPendingDeepLinkIfAvailable() {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        String targetSid = pendingDeepLinkSessionId;
        if (targetSid == null
                || targetSid.isEmpty()
                || wsClient == null
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        if (wsClient.getSession(targetSid) != null) {
            boolean openQ = pendingOpenQuestionSheet;
            if (wsAuthed) {
                pendingDeepLinkSessionId = null;
                pendingOpenQuestionSheet = false;
            }
            selectOrRefocusSessionFromDeepLink(targetSid, openQ);
        } else if (wsAuthed && !wsClient.snapshotSessions().isEmpty()) {
            pendingDeepLinkSessionId = null;
            pendingOpenQuestionSheet = false;
        }
    }

    private void selectOrRefocusSessionFromDeepLink(String sessionId) {
        selectOrRefocusSessionFromDeepLink(sessionId, false);
    }

    private void selectOrRefocusSessionFromDeepLink(String sessionId, boolean openQuestionSheet) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        if (sessionId == null
                || sessionId.isEmpty()
                || wsClient == null
                || terminalAdapter == null
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        if (watchController != null) {
            watchController.dismissAlertForSession(sessionId);
        }
        alertedUnreadSessionIds.remove(sessionId);
        unreadSessionIds.remove(sessionId);
        sessionListChromeTracker.invalidate();
        if (sessionId.equals(chromeViews.foregroundAlertTargetSessionId())) {
            chromeViews.dismissForegroundAlertHudChip();
        }
        if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
            verticalTabDrawer.closeDrawer();
        }
        if (!sessionId.equals(activeSessionId)) {
            onSelectSession(sessionId);
        } else {
            TerminalSessionModel selected = wsClient.getSession(sessionId);
            if (selected != null) {
                lastSeenRevisionBySession.put(sessionId, selected.buffer().outputRevision());
            }
            refreshActiveSessionViewport(true, true);
            persistWorkspacePrefsAsync();
        }
        if (openQuestionSheet && copySheetController != null) {
            final TerminalSessionModel targetModel = wsClient.getSession(sessionId);
            if (targetModel != null) {
                mainHandler.post(
                        () -> {
                            if (!isFinishing() && !isDestroyed()) {
                                copySheetController.showAgentQuestionChooserSheet(targetModel);
                            }
                        });
            }
        }
    }

    @Override
    public void applyNotificationsEnabled(boolean enabled, boolean showToast) {
        this.notificationsEnabled = enabled;
        ThemePalette.saveNotificationsEnabled(this, enabled);
        if (watchController != null) {
            watchController.setNotificationsEnabled(enabled);
        }
        if (!enabled) {
            chromeViews.dismissForegroundAlertHudChip();
            alertedUnreadSessionIds.clear();
            sessionListChromeTracker.invalidate();
        }
        settingsController.notifyWatchRefresh();
        if (showToast) {
            Toast.makeText(
                            this,
                            enabled
                                    ? "🔔 Notifications turned ON"
                                    : "🔕 Notifications turned OFF - all background alerts stopped",
                            Toast.LENGTH_SHORT)
                    .show();
        }
    }

    @Override
    public void applyThemeMode(ThemePalette.ThemeMode newMode) {
        if (newMode == null) {
            return;
        }
        this.themeMode = newMode;
        ThemePalette.saveThemeMode(this, newMode);
        this.activePalette = ThemePalette.resolve(this, newMode);
        applyThemeToAllViews();
    }

    private void applyThemeToAllViews() {
        ThemePalette pal = currentPalette();
        pal.applySystemBars(getWindow());
        if (rootInsetsContainer != null) {
            rootInsetsContainer.setBackgroundColor(pal.bgVoid);
        }
        TerminalSessionModel curActive =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        chromeViews.applyTheme(pal, curActive, wsClient != null && wsClient.isAuthenticated());
        sessionListChromeTracker.invalidate();
        if (terminalAdapter != null) {
            terminalAdapter.setThemePalette(pal);
        }
        if (verticalTabDrawer != null) {
            verticalTabDrawer.applyTheme(pal);
        }
        if (statusPillOverlay != null) {
            statusPillOverlay.applyPalette(pal);
            refreshHudOverlay();
        }
        if (emergencyStopController != null) {
            emergencyStopController.applyPalette(pal);
        }
        if (floatingExitToastView != null) {
            styleFloatingExitToast();
        }
        authScreensController.applyTheme(pal);
        viewportController.applyTheme(pal);
        keyDockController.applyTheme(pal);
        copySheetController.applyTheme(pal);
        if (settingsController != null) {
            settingsController.notifyWatchRefresh();
        }
    }

    // --- Package-Private HostCallbacks & ChromeActions Bridge Methods ---

    @Override public ThemePalette currentPalette() { return activePalette != null ? activePalette : ThemePalette.DARK; }
    @Override public ThemePalette.ThemeMode currentThemeMode() { return themeMode; }
    @Override public String activeSessionId() { return activeSessionId; }
    @Override public boolean isActivityStarted() { return activityStarted; }
    @Override public boolean isGlobalAutoFollowEnabled() { return globalAutoFollowEnabled; }
    @Override public boolean isAllowSudoEnabled() { return allowSudoEnabled; }
    @Override public boolean isScreenPrivacyEnabled() { return screenPrivacyEnabled; }
    @Override public boolean isClipboardAutoClearEnabled() { return clipboardAutoClearEnabled; }
    @Override public boolean isHeadedSpawnMode() { return headedSpawnMode; }
    @Override public boolean isDefaultRawInputMode() { return defaultRawInputMode; }
    @Override public int scrollbackMaxLines() { return scrollbackMaxLines; }
    @Override public KeepaliveProfile keepaliveProfile() { return keepaliveProfile; }
    @Override public boolean isNotificationsEnabled() { return notificationsEnabled; }
    @Override public boolean isAutoWatchEnabled() { return autoWatchEnabled; }
    @Override public boolean isRawInputMode() { return keyDockController != null && keyDockController.isRawInputMode(); }

    @Override
    public void setGlobalAutoFollowEnabled(boolean enabled) {
        this.globalAutoFollowEnabled = enabled;
        persistWorkspacePrefsAsync();
        viewportController.onGlobalAutoFollowToggled(enabled);
    }

    @Override
    public void setAllowSudoEnabled(boolean enabled) {
        this.allowSudoEnabled = enabled;
        deviceGuard.saveAllowSudo(enabled);
        wsClient.sendSudoPolicyUpdate(enabled);
    }

    @Override
    public void setScreenPrivacyEnabled(boolean enabled) {
        this.screenPrivacyEnabled = enabled;
        TerminalUiKit.saveScreenPrivacyEnabled(this, enabled);
        TerminalUiKit.applyWindowPrivacy(getWindow(), enabled);
        if (activeModalDialog != null) {
            TerminalUiKit.applyWindowPrivacy(activeModalDialog.getWindow(), enabled);
        }
    }

    @Override
    public void setClipboardAutoClearEnabled(boolean enabled) {
        this.clipboardAutoClearEnabled = enabled;
        TerminalUiKit.saveClipboardAutoClearEnabled(this, enabled);
        if (!enabled) {
            TerminalUiKit.cancelPendingClipboardAutoClear();
        }
    }

    @Override
    public void setHeadedSpawnMode(boolean headed) {
        if (this.headedSpawnMode != headed) {
            this.headedSpawnMode = headed;
            deviceGuard.saveDefaultHeadedMode(headed);
        }
    }

    @Override
    public void setDefaultRawInputMode(boolean defaultRaw) {
        this.defaultRawInputMode = defaultRaw;
        keyDockController.setRawInputModeWithoutFocus(defaultRaw);
        persistWorkspacePrefsAsync();
    }

    @Override
    public void setScrollbackMaxLines(int maxLines) {
        this.scrollbackMaxLines = TerminalSessionDiskCache.sanitizeScrollbackLines(maxLines);
        TerminalSessionModel.setConfiguredScrollbackLines(this.scrollbackMaxLines);
        persistWorkspacePrefsAsync();
    }

    @Override
    public void setKeepaliveProfile(KeepaliveProfile profile) {
        if (profile != null) {
            this.keepaliveProfile = profile;
            wsClient.setForegroundPingIntervalSeconds(profile.pingIntervalSeconds());
            persistWorkspacePrefsAsync();
        }
    }

    @Override
    public void setAutoWatchEnabled(boolean enabled) {
        this.autoWatchEnabled = enabled;
        if (watchController != null) {
            watchController.setAutoWatchEnabled(enabled);
        }
        persistWorkspacePrefsAsync();
    }

    @Override
    public void persistWorkspacePrefsAsync() {
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    @Override public void focusAndShowSoftKeyboard() { if (keyDockController != null) keyDockController.focusAndShowSoftKeyboard(); }
    @Override public void openDrawerIfOverlay() { if (verticalTabDrawer != null && !verticalTabDrawer.isPinnedMode()) verticalTabDrawer.openDrawer(); }
    @Override public void closeDrawerIfOverlay() { if (verticalTabDrawer != null && !verticalTabDrawer.isPinnedMode()) verticalTabDrawer.closeDrawer(); }
    @Override public void onLongPressTerminalLine(StyledLine line, int position) { copySheetController.showQuantumContextSheet(line, position); }
    private void scheduleNextFreezeExpiryCheckIfNeeded(TerminalSessionModel active) {
        mainHandler.removeCallbacks(pendingFreezeExpiryCheckRunnable);
        if (active == null) {
            return;
        }
        long delayMs = active.buffer().nextPendingFreezeExpiryDelayMs(System.nanoTime());
        if (delayMs >= 0L) {
            mainHandler.postDelayed(pendingFreezeExpiryCheckRunnable, Math.max(4L, delayMs + 2L));
        } else if (active.isReplayInProgress() || active.isHoldingFrozenViewport()) {
            mainHandler.postDelayed(
                    pendingFreezeExpiryCheckRunnable, REPLAY_FREEZE_WATCHDOG_POLL_MS);
        }
    }

    @Override public boolean recalculateViewportOnUserInput() { return viewportController.recalculateViewportOnUserInput(); }
    @Override
    public void onUserPromptSubmitted() {
        if (chromeViews != null) {
            chromeViews.onUserInputSubmittedForActiveSession(activeSessionId);
        }
        viewportController.onUserPromptSubmitted();
    }

    @Override
    public void onQuestionAnswerDispatched(String sessionId) {
        if (chromeViews != null
                && sessionId != null
                && sessionId.equals(activeSessionId)) {
            chromeViews.onUserInputSubmittedForActiveSession(sessionId);
        }
    }
    @Override
    public boolean hasPendingPausedReplayCommit() {
        if (pendingUnfrozenReplayCommit) {
            return true;
        }
        TerminalSessionModel active =
                (activeSessionId != null && wsClient != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        return active != null && active.hasPendingPausedReplayCommit();
    }

    @Override public void onUserScrollGestureStarted() { }
    @Override public void onPasteToTerminalRequested(String pasteText) { copySheetController.handlePasteToTerminalRequest(pasteText); }
    @Override public boolean onBinaryClipboardPasteIfPresent(boolean preferComposer) {
        return richFilePasteController != null && richFilePasteController.tryPasteBinaryClipboardIfPresent(preferComposer);
    }
    @Override public boolean onRichImeCommitContent(android.view.inputmethod.InputContentInfo info, int flags) {
        return richFilePasteController != null && richFilePasteController.handleImeCommitContent(info, flags);
    }
    @Override public android.view.ContentInfo onReceiveRichContent(android.view.ContentInfo payload) {
        return richFilePasteController != null ? richFilePasteController.handleOnReceiveContent(payload) : payload;
    }
    @Override public void onPickFilesToPasteRequested() {
        if (richFilePasteController != null) richFilePasteController.launchSystemFilePicker();
    }
    @Override public List<PendingAttachmentTrayState.PendingAttachment> activeSessionAttachments() {
        return richFilePasteController != null
                ? richFilePasteController.attachmentsForSession(activeSessionId)
                : Collections.emptyList();
    }
    @Override public boolean hasUploadingAttachmentsForActiveSession() {
        return richFilePasteController != null
                && richFilePasteController.hasUploadingForSession(activeSessionId);
    }
    @Override public PendingAttachmentTrayState.SendBatch consumeReadyAttachmentsForSend(
            String sessionId, String rawDraft) {
        return richFilePasteController != null
                ? richFilePasteController.consumeReadyAttachmentsForSend(sessionId, rawDraft)
                : new PendingAttachmentTrayState.SendBatch(
                        rawDraft == null ? "" : rawDraft, Collections.emptyList(), 0);
    }
    @Override public android.graphics.Bitmap cachedAttachmentThumbnail(String attachmentId) {
        return richFilePasteController != null
                ? richFilePasteController.cachedThumbnail(attachmentId)
                : null;
    }
    @Override public void requestAttachmentThumbnail(PendingAttachmentTrayState.PendingAttachment item) {
        if (richFilePasteController != null) richFilePasteController.requestThumbnail(item);
    }
    @Override public void removeAttachment(String attachmentId) {
        if (richFilePasteController != null) richFilePasteController.removeAttachment(attachmentId);
    }
    @Override public boolean retryAttachmentUpload(String attachmentId) {
        return richFilePasteController != null && richFilePasteController.retryAttachment(attachmentId);
    }
    @Override public void loadAttachmentPreview(
            PendingAttachmentTrayState.PendingAttachment item,
            AndroidRichFilePasteController.PreviewCallback callback) {
        if (richFilePasteController != null) richFilePasteController.loadAttachmentPreview(item, callback);
    }
    @Override public void sendSingleAttachmentNow(String attachmentId) {
        if (richFilePasteController != null) richFilePasteController.sendSingleAttachmentNow(attachmentId);
    }
    @Override public void showTrackedModalDialog(Dialog dialog) {
        showTrackedDialog(dialog, null);
    }
    @Override public void showTrackedModalDialog(Dialog dialog, Runnable onDismiss) {
        showTrackedDialog(dialog, onDismiss);
    }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (richFilePasteController != null && richFilePasteController.handleActivityResult(requestCode, resultCode, data)) return;
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public boolean onVoicePttTouch(android.view.MotionEvent event) {
        if (voicePttController == null || event == null) {
            return false;
        }
        int action = event.getActionMasked();
        if (action == android.view.MotionEvent.ACTION_DOWN) {
            if (LocalDeviceShellSession.isLocalSessionId(activeSessionId)) {
                return false;
            }
            if (checkSelfPermission("android.permission.RECORD_AUDIO")
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                        new String[] {"android.permission.RECORD_AUDIO"},
                        REQUEST_RECORD_AUDIO);
                return true;
            }
            if (voicePttController.press(activeSessionId == null ? "ptt" : activeSessionId)
                    && wsClient != null) {
                String frame = voicePttController.lastEmittedFrame();
                if (frame != null) {
                    wsClient.sendVoicePttFrame(frame);
                }
            }
            return true;
        }
        if (action == android.view.MotionEvent.ACTION_UP
                || action == android.view.MotionEvent.ACTION_CANCEL) {
            long before = voicePttController.emittedCount();
            String sid = activeSessionId == null ? "ptt" : activeSessionId;
            if (action == android.view.MotionEvent.ACTION_CANCEL
                    || LocalDeviceShellSession.isLocalSessionId(activeSessionId)) {
                voicePttController.cancel(sid);
            } else {
                voicePttController.release(sid);
            }
            String frame = voicePttController.lastEmittedFrame();
            if (wsClient != null
                    && !LocalDeviceShellSession.isLocalSessionId(activeSessionId)
                    && voicePttController.emittedCount() > before
                    && frame != null) {
                wsClient.sendVoicePttFrame(frame);
            }
            return true;
        }
        return true;
    }

    @Override
    public void onEmergencyStopRequested() {
        if (emergencyStopController != null) {
            emergencyStopController.fire();
        }
    }
    @Override
    public boolean mouseCaptureActive() {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null) ? wsClient.getSession(activeSessionId) : null;
        return cur != null && cur.buffer().mouseTrackingMode() != 0;
    }
    @Override
    public boolean selectTextBypassEnabled() {
        return viewportController != null && viewportController.selectTextBypass();
    }
    @Override
    public void setSelectTextBypassEnabled(boolean enabled) {
        if (viewportController != null) {
            viewportController.setSelectTextBypass(enabled);
        }
    }
    @Override public void onSessionTitleChanged() { chromeViews.invalidateCachedTitle(); sessionListChromeTracker.invalidate(); refreshActiveSessionViewport(true, true); }
    @Override public void onTopHudChildVisibilityChanged() { if (chromeViews != null) chromeViews.syncHeaderSlotVisibility(); }
    @Override public void onRetryIntegrityAndReconnect() { transitionToState(UiState.LOADING); evaluateIntegrityAndBoot(getIntent()); }
    @Override public void onSaveEndpointsAndReconnect() { transitionToState(UiState.LOADING); wsClient.reconnectNow(); }

    @Override
    public void onSignOutRequested() {
        clearTransientRemoteHudOverlays();
        authManager.signOut();
        resetWorkspaceForLockedOrSignedOutState();
        if (watchController != null) {
            watchController.onSignedOutOrLocked();
        } else {
            wsClient.disconnect();
            wsClient.clearSessions();
        }
        evaluateIntegrityAndBoot(null);
    }

    @Override public void onToggleDrawer() { verticalTabDrawer.toggleDrawer(); }
    @Override public void onCustomNewTerminal() { onCustomNewTerminalDialog(); }
    @Override public void onOpenMultiLineCopy() { copySheetController.showMultiLineCopySheet(-1); }
    @Override public void onOpenSettings() { settingsController.showUnifiedSettingsDialog(); }
    @Override public void onRetryReconnectNow() { transitionToState(UiState.LOADING); wsClient.reconnectNow(); }
    @Override public void onSelectAlertedSession(String sessionId) { selectOrRefocusSessionFromDeepLink(sessionId, false); }
    @Override public void onSelectAlertedSession(String sessionId, boolean openQuestionSheet) { selectOrRefocusSessionFromDeepLink(sessionId, openQuestionSheet); }

    @Override
    public void onOpenActiveQuestionSheet() {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur != null && copySheetController != null) {
            copySheetController.showAgentQuestionChooserSheet(cur);
        }
    }

    @Override
    public boolean onSingleTapTerminalCell(
            StyledLine line, ViewportMetricsCalculator.TapCoordinates coords) {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur == null
                || !cur.running()
                || cur.isReplayInProgress()
                || keyDockController == null
                || coords == null
                || !coords.inLiveViewport()) {
            return false;
        }
        List<StyledLine> viewportStyledLines = extractLiveViewportStyledLines(cur);
        List<String> viewportLines = extractPlainLines(viewportStyledLines);
        if (!matchesSnapshotRow(viewportLines, coords.screenRow1Based(), line)) {
            return false;
        }
        if (activateTerminalHyperlink(cur, viewportLines, viewportStyledLines, coords)) {
            return true;
        }
        TuiClickableItemResolver.PromptSafetyState safety =
                TuiClickableItemResolver.detectPromptSafetyState(
                        viewportLines, -1, -1, cur.buffer().isInAltScreen());
        TuiClickableItemResolver.TuiShortcutPlan plan =
                TuiClickableItemResolver.resolveSingleTapDirectTarget(
                        viewportLines,
                        coords.screenRow1Based(),
                        coords.col1Based(),
                        cur.resolvedAgentKind(),
                        safety,
                        cur.buffer().applicationCursorKeys(),
                        cur.buffer().kittyKeyboardFlags(),
                        cur.buffer().mouseTrackingMode(),
                        cur.buffer().sgrMouseEncoding());
        if (plan.isEmpty()) {
            return false;
        }
        dispatchShortcutPlan(cur.sessionId(), plan);
        return true;
    }

    @Override
    public boolean onDoubleTapTerminalCell(
            StyledLine line, ViewportMetricsCalculator.TapCoordinates coords) {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur == null
                || !cur.running()
                || cur.isReplayInProgress()
                || keyDockController == null
                || coords == null
                || !coords.inLiveViewport()) {
            return false;
        }
        List<StyledLine> viewportStyledLines = extractLiveViewportStyledLines(cur);
        List<String> viewportLines = extractPlainLines(viewportStyledLines);
        if (!matchesSnapshotRow(viewportLines, coords.screenRow1Based(), line)) {
            return false;
        }
        if (activateTerminalHyperlink(cur, viewportLines, viewportStyledLines, coords)) {
            return true;
        }
        TuiClickableItemResolver.PromptSafetyState safety =
                TuiClickableItemResolver.detectPromptSafetyState(
                        viewportLines, -1, -1, cur.buffer().isInAltScreen());
        TuiClickableItemResolver.TuiShortcutPlan plan =
                TuiClickableItemResolver.resolveDoubleTap(
                        viewportLines,
                        coords.screenRow1Based(),
                        coords.col1Based(),
                        cur.resolvedAgentKind(),
                        safety,
                        cur.buffer().applicationCursorKeys(),
                        cur.buffer().kittyKeyboardFlags(),
                        cur.buffer().mouseTrackingMode(),
                        cur.buffer().sgrMouseEncoding());
        if (plan.isEmpty()) {
            return false;
        }
        dispatchShortcutPlan(cur.sessionId(), plan);
        return true;
    }

    @Override
    public boolean onAltScreenMouseWheel(
            ViewportMetricsCalculator.TapCoordinates coords, boolean scrollUp) {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur == null
                || !cur.running()
                || coords == null
                || !coords.inLiveViewport()
                || cur.buffer().mouseTrackingMode() == 0
                || keyDockController == null) {
            return false;
        }
        String wire =
                TerminalKeyEncoder.encodeMouseWheel(
                        coords.col1Based(),
                        coords.screenRow1Based(),
                        scrollUp,
                        cur.buffer().sgrMouseEncoding());
        if (wire == null || wire.isEmpty()) {
            return false;
        }
        keyDockController.enqueueOrderedSessionInput(cur.sessionId(), wire, 0L, 0L, false);
        return true;
    }

    private boolean activateTerminalHyperlink(
            TerminalSessionModel cur,
            List<String> viewportLines,
            List<StyledLine> viewportStyledLines,
            ViewportMetricsCalculator.TapCoordinates coords) {
        if (cur == null || coords == null) {
            return false;
        }
        String uri = cur.buffer().hyperlinkUriAt(coords.screenRow1Based(), coords.col1Based());
        if (uri == null || uri.isEmpty()) {
            java.util.function.IntPredicate softWrapPredicate =
                    viewportStyledLines != null
                            ? r ->
                                    r >= 0
                                            && r < viewportStyledLines.size()
                                            && viewportStyledLines.get(r) != null
                                            && viewportStyledLines.get(r).softWrapped()
                            : null;
            TerminalHyperlinkSupport.UrlHit hit =
                    TerminalHyperlinkSupport.findHttpUrlAcrossWrap(
                            viewportLines,
                            coords.screenRow1Based(),
                            coords.col1Based(),
                            softWrapPredicate);
            uri = hit == null ? "" : hit.uri();
        }
        TerminalHyperlinkSupport.LinkPreview preview =
                TerminalHyperlinkSupport.previewForConfirmation(uri);
        if (!preview.openable()) {
            if (uri != null && !uri.isEmpty()) {
                return false;
            }
            TerminalHyperlinkSupport.PathHit pathHit =
                    TerminalHyperlinkSupport.findPosixPathAcrossWrap(
                            viewportLines, coords.screenRow1Based(), coords.col1Based());
            if (pathHit == null || isFinishing() || isDestroyed()) {
                return false;
            }
            final String path = pathHit.posixPath();
            ThemePalette pal = currentPalette();
            final AlertDialog[] pathDialogRef = new AlertDialog[1];
            LinearLayout pathHeader =
                    TerminalUiKit.createModalHeaderRow(
                            this,
                            pal,
                            "Diagnostic path",
                            pal.textPrimary,
                            pal.textMuted,
                            TextUtils.TruncateAt.END,
                            "Close diagnostic path dialog",
                            v -> {
                                if (pathDialogRef[0] != null) {
                                    pathDialogRef[0].dismiss();
                                }
                            });
            pathHeader.setBackgroundColor(pal.bgCarbon);
            pathHeader.setPadding(
                    TerminalUiKit.dp(this, 20),
                    TerminalUiKit.dp(this, 14),
                    TerminalUiKit.dp(this, 8),
                    TerminalUiKit.dp(this, 6));
            AlertDialog pathDialog =
                    TerminalUiKit.newThemedAlertDialogBuilder(this, pal)
                            .setCustomTitle(pathHeader)
                            .setMessage(path)
                            .setPositiveButton(
                                    "Copy path",
                                    (dialog, which) ->
                                            TerminalUiKit.copyToClipboard(
                                                    this, "ChaosTerminal path", path))
                            .setNeutralButton(
                                    "Insert into composer",
                                    (dialog, which) -> {
                                        if (keyDockController != null
                                                && !isFinishing()
                                                && !isDestroyed()) {
                                            keyDockController.insertOrAppendIntoLineComposer(
                                                    path, true);
                                        }
                                    })
                            .setNegativeButton("Cancel", null)
                            .create();
            pathDialogRef[0] = pathDialog;
            showTrackedDialog(pathDialog);
            return true;
        }
        final String openUri = uri;
        String message = preview.displayUri();
        if (TerminalHyperlinkSupport.isLikelyMedia(uri)) {
            message = "Media link. Open only if you trust this host.\n" + message;
        }
        if (isFinishing() || isDestroyed()) {
            return false;
        }
        ThemePalette linkPal = currentPalette();
        final AlertDialog[] linkDialogRef = new AlertDialog[1];
        LinearLayout linkHeader =
                TerminalUiKit.createModalHeaderRow(
                        this,
                        linkPal,
                        preview.host().isEmpty() ? "Open link" : preview.host(),
                        linkPal.textPrimary,
                        linkPal.textMuted,
                        TextUtils.TruncateAt.END,
                        "Close open link dialog",
                        v -> {
                            if (linkDialogRef[0] != null) {
                                linkDialogRef[0].dismiss();
                            }
                        });
        linkHeader.setBackgroundColor(linkPal.bgCarbon);
        linkHeader.setPadding(
                TerminalUiKit.dp(this, 20),
                TerminalUiKit.dp(this, 14),
                TerminalUiKit.dp(this, 8),
                TerminalUiKit.dp(this, 6));
        AlertDialog linkDialog =
                TerminalUiKit.newThemedAlertDialogBuilder(this, linkPal)
                        .setCustomTitle(linkHeader)
                        .setMessage(message)
                        .setPositiveButton(
                                "Open",
                                (dialog, which) -> {
                                    try {
                                        Intent view =
                                                new Intent(
                                                        Intent.ACTION_VIEW,
                                                        android.net.Uri.parse(openUri));
                                        view.addCategory(Intent.CATEGORY_BROWSABLE);
                                        startActivity(view);
                                    } catch (RuntimeException ignored) {
                                        // Fail closed: a missing browser never crashes the terminal.
                                    }
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        linkDialogRef[0] = linkDialog;
        showTrackedDialog(linkDialog);
        return true;
    }

    static boolean matchesSnapshotRow(
            List<String> viewportLines, int screenRow1Based, StyledLine tappedLine) {
        if (viewportLines == null
                || screenRow1Based < 1
                || screenRow1Based > viewportLines.size()) {
            return false;
        }
        if (tappedLine == null) {
            return false;
        }
        String tappedPlain = tappedLine.plainText() == null ? "" : tappedLine.plainText();
        String livePlain = viewportLines.get(screenRow1Based - 1);
        return tappedPlain.equals(livePlain == null ? "" : livePlain);
    }

    private List<StyledLine> extractLiveViewportStyledLines(TerminalSessionModel session) {
        List<StyledLine> allLines = session.snapshotDisplayLines();
        int ptyRows = Math.max(1, session.buffer().rows());
        int start = Math.max(0, allLines.size() - ptyRows);
        List<StyledLine> out = new ArrayList<>(Math.max(0, allLines.size() - start));
        for (int i = start; i < allLines.size(); i++) {
            out.add(allLines.get(i));
        }
        return out;
    }

    private static List<String> extractPlainLines(List<StyledLine> styledLines) {
        List<String> out = new ArrayList<>(styledLines.size());
        for (int i = 0; i < styledLines.size(); i++) {
            StyledLine sl = styledLines.get(i);
            out.add((sl != null && sl.plainText() != null) ? sl.plainText() : "");
        }
        return out;
    }

    private void dispatchShortcutPlan(
            String sessionId, TuiClickableItemResolver.TuiShortcutPlan plan) {
        List<TuiClickableItemResolver.WireStep> steps = plan.steps();
        for (int i = 0; i < steps.size(); i++) {
            TuiClickableItemResolver.WireStep step = steps.get(i);
            long gapMs = (i == 0) ? 0L : step.gapAfterPrevMs();
            keyDockController.enqueueOrderedSessionInput(
                    sessionId, step.wireBytes(), 0L, gapMs, step.isInterrupt());
        }
    }

    @Override
    public void onTopStatePillTapped() {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur == null || copySheetController == null) {
            return;
        }
        if (cur.needsInput() || cur.latestQuestionPrompt() != null) {
            copySheetController.showAgentQuestionChooserSheet(cur);
        }
    }

    @Override
    public void onRenameActiveSession() {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur != null) {
            copySheetController.showRenameChatDialog(cur);
        }
    }

    @Override
    public void onComposerCaretActiveChanged(boolean active) {
        if (terminalAdapter != null) {
            terminalAdapter.setComposerCaretActive(active);
        }
    }

    private int dp(int value) {
        return TerminalUiKit.dp(this, value);
    }
}
