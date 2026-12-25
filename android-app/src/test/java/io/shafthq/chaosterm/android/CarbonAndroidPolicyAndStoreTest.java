package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import android.text.InputType;
import android.view.inputmethod.EditorInfo;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.TerminalKeyEncoder;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG verification suite for Android policy, display-column copy unwrap, viewport
 * clamping, OAuth redirect scheme derivation, fault-isolated disk cache persistence, and zero-PII
 * diagnostic telemetry ({@code RETRO-CARBON-13}, {@code RETRO-CARBON-14}, {@code RETRO-CARBON-15}).
 */
public final class CarbonAndroidPolicyAndStoreTest {

    @Test
    public void testWatchLifecycleClockSkewCalibrationPreservesLiveAlerts() {
        AtomicLong elapsedMs = new AtomicLong(10_000L);
        AtomicLong wallMs = new AtomicLong(1_765_000_200_000L);
        List<WatchLifecyclePolicy.AlertSignal> postedAlerts = new ArrayList<>();

        WatchLifecyclePolicy.Actions recordingActions =
                new WatchLifecyclePolicy.Actions() {
                    @Override
                    public void startWatchFgsImmediate(
                            List<String> watchedSessionIds, int workingCount, boolean pinned) {}

                    @Override
                    public void updateWatchFgsStatus(int workingCount, boolean pinned) {}

                    @Override
                    public void stopWatchFgsRemoveStatusOnly() {}

                    @Override
                    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {}

                    @Override
                    public void ensureSocketConnected() {}

                    @Override
                    public void disconnectSocket() {}

                    @Override
                    public void postSessionAlertNotification(
                            WatchLifecyclePolicy.AlertSignal alert) {
                        postedAlerts.add(alert);
                    }

                    @Override
                    public void postOsTimeoutNotification() {}

                    @Override
                    public void scheduleNextTimerCheck(long delayMs) {}

                    @Override
                    public void cancelScheduledTimerChecks() {}
                };

        WatchLifecyclePolicy policy =
                new WatchLifecyclePolicy(elapsedMs::get, wallMs::get, recordingActions);
        policy.setNotificationsPermitted(true);
        policy.setAutoWatchEnabled(true);
        policy.onActivityStopped(true, List.of("sid-alpha", "sid-beta"));
        Assert.assertTrue(policy.isFgsRunning());

        // Simulate workstation clock lagging 180 seconds behind mobile wall clock (RETRO-CARBON-14)
        long clientWallNowMs = wallMs.get();
        long laggingServerNowMs = clientWallNowMs - 180_000L;
        policy.updateServerClockSample(laggingServerNowMs, clientWallNowMs);
        Assert.assertTrue(policy.hasServerClockOffset());
        Assert.assertEquals(policy.serverToClientClockOffsetMs(), 180_000L);

        // Live alert stamped with laggingServerNowMs - 1,000ms (only 1s old on server timeline)
        elapsedMs.set(11_000L);
        WatchLifecyclePolicy.AlertSignal liveSignal =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-alpha",
                        "agent-tab",
                        "NEEDS_INPUT",
                        "Approve command?",
                        laggingServerNowMs - 1_000L,
                        11L,
                        "NEEDS_INPUT",
                        "claude",
                        0);
        boolean liveAllowed = policy.onSessionAlert(liveSignal, List.of("sid-beta"));
        Assert.assertTrue(
                liveAllowed,
                "Calibrated server clock offset must prevent >90s workstation clock lag from dropping live alerts");
        Assert.assertEquals(policy.highestObservedAlertSeq(), 11L);
        Assert.assertEquals(postedAlerts.size(), 1);

        // Genuinely stale alert (120s old even on server timeline) must still be dropped
        elapsedMs.set(12_000L);
        WatchLifecyclePolicy.AlertSignal staleSignal =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-beta",
                        "build-tab",
                        "TASK_FINISHED",
                        "Build finished",
                        laggingServerNowMs - 120_000L,
                        12L,
                        "IDLE",
                        "",
                        0);
        boolean staleAllowed = policy.onSessionAlert(staleSignal, List.of());
        Assert.assertFalse(
                staleAllowed, "Genuinely stale alerts (>90s calibrated age) must be dropped");
        Assert.assertEquals(policy.highestObservedAlertSeq(), 12L);
        Assert.assertEquals(postedAlerts.size(), 1);
    }

    @Test
    public void testTerminalLineCopyHelperCjkAndWideColumnContinuation() {
        // 20 CJK ideographs occupy 40 monospace columns despite having UTF-16 length == 20
        String twentyCjkChars = "漢字テスト文字列幅検証二十文字連続出力行";
        Assert.assertEquals(twentyCjkChars.length(), 20);
        Assert.assertEquals(TerminalLineCopyHelper.displayColumnWidth(twentyCjkChars), 40);

        // Combining acute accent (U+0301) adds 0 display columns
        Assert.assertEquals(TerminalLineCopyHelper.displayColumnWidth("e\u0301"), 1);

        StyledLine row1 = plainStyledLine(1L, twentyCjkChars, false);
        StyledLine row2 = plainStyledLine(2L, "続行URLパラメータ", false);
        StyledLine row3 = plainStyledLine(3L, "short line", false);

        Assert.assertTrue(
                TerminalLineCopyHelper.isContinuationPair(row1, row2, 40),
                "40-column CJK row must trigger hard-wrap continuation at terminalCols=40");
        Assert.assertFalse(
                TerminalLineCopyHelper.isContinuationPair(row2, row3, 40),
                "16-column row must not trigger hard-wrap continuation at terminalCols=40");

        String smartJoined =
                TerminalLineCopyHelper.joinLines(
                        List.of(row1, row2, row3),
                        0,
                        2,
                        40,
                        TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART);
        Assert.assertEquals(smartJoined, twentyCjkChars + "続行URLパラメータ\nshort line");
    }

    @Test
    public void testViewportMetricsUnifiedFiveRowFloorAndClamping() {
        Assert.assertEquals(ViewportMetricsCalculator.MIN_ROWS, 5);
        Assert.assertEquals(ViewportMetricsCalculator.MAX_ROWS, 200);
        Assert.assertEquals(ViewportMetricsCalculator.MIN_COLS, 20);
        Assert.assertEquals(ViewportMetricsCalculator.MAX_COLS, 240);
        Assert.assertEquals(
                ViewportMetricsCalculator.MIN_ROWS, AnsiTerminalBuffer.MIN_TERMINAL_ROWS);

        Assert.assertEquals(ViewportMetricsCalculator.clampRows(2), 5);
        Assert.assertEquals(ViewportMetricsCalculator.clampRows(500), 200);
        Assert.assertEquals(ViewportMetricsCalculator.clampCols(8), 20);
        Assert.assertEquals(ViewportMetricsCalculator.clampCols(400), 240);

        // Compact split-screen height with IME open should clamp cleanly to 5 rows (not 8)
        int rows = ViewportMetricsCalculator.computeRowsForFontSp(40, 12.0f, 3.0f, 3.0f);
        Assert.assertEquals(rows, 5);
    }

    @Test
    public void testAndroidLockConfigRedirectSchemeAndPbkdf2Bounds() {
        // Construct synthetic client ID dynamically so zero literal OAuth patterns exist in repo
        String prefix = "123456" + "7890-abcdef123";
        String suffix = ".apps.google" + "usercontent.com";
        String reversePrefix = "com.google" + "usercontent.apps.";

        String derived =
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        prefix + suffix, AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);
        Assert.assertEquals(derived, reversePrefix + prefix);

        Assert.assertEquals(
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        AndroidLockConfig.GOOGLE_OAUTH_CLIENT_ID,
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME),
                AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);
        Assert.assertEquals(
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        "", AndroidLockConfig.GOOGLE_REDIRECT_SCHEME),
                AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);

        Assert.assertEquals(
                AndroidLockConfig.sanitizePbkdf2Iterations("50000"),
                LockHashEngine.PBKDF2_MIN_ITERATIONS);
        Assert.assertEquals(
                AndroidLockConfig.sanitizePbkdf2Iterations("5000000"),
                LockHashEngine.PBKDF2_MAX_ITERATIONS);
        Assert.assertEquals(AndroidLockConfig.sanitizePbkdf2Iterations("310000"), 310_000);
        Assert.assertEquals(
                AndroidLockConfig.clampPbkdf2Iterations(10_000),
                LockHashEngine.PBKDF2_MIN_ITERATIONS);
    }

    @Test
    public void testAndroidLockConfigLoadPropertiesSafelyFailsClosedOnMalformedUnicodeEscape() {
        byte[] malformedMidStream =
                "DEFAULT_CHAOS_HOST=evil.example\nBROKEN=\\u12ZZ\nLOCKED_PRODUCTION_BUILD=true\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Properties midProps = loadPropertiesSafelyForTest(new ByteArrayInputStream(malformedMidStream));
        Assert.assertTrue(midProps.isEmpty());
        AndroidLockConfig midCfg = AndroidLockConfig.fromProperties(midProps);
        Assert.assertEquals(midCfg.defaultServerHost(), AndroidLockConfig.DEFAULT_CHAOS_HOST);
        Assert.assertEquals(
                midCfg.pinnedServerSpkiSha256Hex(),
                AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX);
        Assert.assertEquals(
                midCfg.lockedProductionBuild(), AndroidLockConfig.LOCKED_PRODUCTION_BUILD);

        byte[] truncatedEscape = "BROKEN=\\u12".getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertTrue(
                loadPropertiesSafelyForTest(new ByteArrayInputStream(truncatedEscape)).isEmpty());

        InputStream failingStream =
                new InputStream() {
                    @Override
                    public int read() throws IOException {
                        throw new IOException("simulated read failure");
                    }
                };
        Assert.assertTrue(loadPropertiesSafelyForTest(failingStream).isEmpty());
        Assert.assertTrue(loadPropertiesSafelyForTest(null).isEmpty());

        byte[] valid =
                "DEFAULT_CHAOS_HOST=10.10.10.5\nDEFAULT_CHAOS_PORT=9444\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Properties validProps = loadPropertiesSafelyForTest(new ByteArrayInputStream(valid));
        AndroidLockConfig validCfg = AndroidLockConfig.fromProperties(validProps);
        Assert.assertEquals(validCfg.defaultServerHost(), "10.10.10.5");
        Assert.assertEquals(validCfg.defaultServerPort(), 9444);
    }

    @Test
    public void testAndroidLockConfigLoadFromAssetsFailsClosedOnCorruptExistingAsset() {
        // Missing asset in dev/unsealed build preserves compile-time defaults.
        AndroidLockConfig missingCfg =
                AndroidLockConfig.loadFromAssets(
                        name -> {
                            throw new FileNotFoundException(name);
                        });
        Assert.assertEquals(missingCfg.defaultServerHost(), AndroidLockConfig.DEFAULT_CHAOS_HOST);
        Assert.assertEquals(missingCfg.defaultServerPort(), AndroidLockConfig.DEFAULT_CHAOS_PORT);
        Assert.assertEquals(
                missingCfg.lockedProductionBuild(), AndroidLockConfig.LOCKED_PRODUCTION_BUILD);

        // Valid existing asset loads normally.
        byte[] valid =
                "DEFAULT_CHAOS_HOST=10.20.30.40\nDEFAULT_CHAOS_PORT=9445\nLOCKED_PRODUCTION_BUILD=true\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        AndroidLockConfig loadedCfg =
                AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(valid));
        Assert.assertEquals(loadedCfg.defaultServerHost(), "10.20.30.40");
        Assert.assertEquals(loadedCfg.defaultServerPort(), 9445);
        Assert.assertTrue(loadedCfg.lockedProductionBuild());

        // Malformed Unicode escape in an existing asset MUST fail closed.
        byte[] malformed =
                "DEFAULT_CHAOS_HOST=evil.example\nBROKEN=\\u12ZZ\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(malformed)));

        // Truncated escape in an existing asset MUST fail closed.
        byte[] truncated = "BROKEN=\\u12".getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(truncated)));

        // Binary NUL content in an existing asset MUST fail closed.
        byte[] binary = new byte[] {'A', '=', '1', 0, 'B'};
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(binary)));

        // Oversized existing asset MUST fail closed.
        byte[] oversized = new byte[AndroidLockConfig.MAX_LOCK_ASSET_BYTES + 1];
        java.util.Arrays.fill(oversized, (byte) 'a');
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(oversized)));

        // Non-FileNotFoundException IOException on open MUST fail closed.
        Assert.assertThrows(
                IllegalStateException.class,
                () ->
                        AndroidLockConfig.loadFromAssets(
                                name -> {
                                    throw new IOException("corrupt apk entry");
                                }));

        // Mid-stream IOException MUST fail closed.
        InputStream failingStream =
                new InputStream() {
                    @Override
                    public int read() throws IOException {
                        throw new IOException("simulated read failure");
                    }
                };
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> failingStream));

        // Null stream returned for existing asset MUST fail closed.
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> null));

        // 0-byte, whitespace-only, comment-only, and ASCII control-byte assets MUST fail closed.
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(new byte[0])));
        byte[] wsOnly = "   \r\n\t  \n".getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertThrows(
                IllegalStateException.class,
                () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(wsOnly)));
        byte[] commentsOnly = "# comment only\n".getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertThrows(
                IllegalStateException.class,
                () ->
                        AndroidLockConfig.loadFromAssets(
                                name -> new ByteArrayInputStream(commentsOnly)));
        for (String degenerate : new String[] {"=", "   =   \n", ":\n", "=value\n"}) {
            byte[] raw = degenerate.getBytes(StandardCharsets.ISO_8859_1);
            Assert.assertThrows(
                    IllegalStateException.class,
                    () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(raw)));
        }
        for (int bad : new int[] {0x01, 0x1B, 0x7F}) {
            byte[] ctrl = new byte[] {'A', '=', (byte) bad, '1'};
            Assert.assertThrows(
                    IllegalStateException.class,
                    () -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(ctrl)));
        }
    }

    @Test
    public void testTerminalSessionDiskCacheFaultIsolationAndWatermarkRoundTrip() throws Exception {
        Path tempDir = Files.createTempDirectory("cpt_sl4a_cache_test_");
        try {
            File cacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            // Seed JSON containing valid prefs, 2 malformed session entries, and 1 valid entry
            String partiallyCorruptJson =
                    "{"
                            + "\"version\":3,"
                            + "\"baseFontSp\":13.0,"
                            + "\"scalePolicy\":\"ALWAYS_SYNC_ON_FOCUS\","
                            + "\"lastActiveSessionId\":\"sid-good\","
                            + "\"autoWatchEnabled\":true,"
                            + "\"notifPromptShownOnce\":true,"
                            + "\"autoFollowEnabled\":false,"
                            + "\"scrollbackMaxLines\":50000,"
                            + "\"keepaliveProfile\":\"FAST_ROAMING\","
                            + "\"defaultRawInputMode\":true,"
                            + "\"sessions\":["
                            + "  {\"sessionId\":\"\",\"title\":\"broken-empty-id\"},"
                            + "  \"not-a-session-map\","
                            + "  {"
                            + "    \"sessionId\":\"sid-good\","
                            + "    \"title\":\"build-runner\","
                            + "    \"backend\":\"tmux\","
                            + "    \"cwd\":\"~/repo\","
                            + "    \"shell\":\"/bin/zsh\","
                            + "    \"running\":true,"
                            + "    \"exitCode\":0,"
                            + "    \"serverCols\":110,"
                            + "    \"serverRows\":6,"
                            + "    \"outputWatermark\":987654,"
                            + "    \"ansiTailBase64\":\"SGVsbG8gQ2hhb3M=\""
                            + "  }"
                            + "]"
                            + "}";
            Files.writeString(cacheFile.toPath(), partiallyCorruptJson, StandardCharsets.UTF_8);

            TerminalSessionDiskCache cache = new TerminalSessionDiskCache(cacheFile);
            TerminalSessionDiskCache.WorkspacePrefs prefs = cache.loadPrefs();
            Assert.assertNotNull(prefs);
            Assert.assertEquals(prefs.baseFontSp(), 13.0f, 0.01f);
            Assert.assertEquals(
                    prefs.scalePolicy(),
                    ViewportMetricsCalculator.ScalePolicy.ALWAYS_SYNC_ON_FOCUS);
            Assert.assertEquals(prefs.lastActiveSessionId(), "sid-good");
            Assert.assertFalse(prefs.autoFollowEnabled());
            Assert.assertEquals(prefs.scrollbackMaxLines(), 50_000);
            Assert.assertEquals(
                    prefs.keepaliveProfile(),
                    TerminalSessionDiskCache.KeepaliveProfile.FAST_ROAMING);
            Assert.assertTrue(prefs.defaultRawInputMode());

            List<TerminalSessionDiskCache.CachedSessionEntry> loaded = cache.loadSessions();
            Assert.assertEquals(
                    loaded.size(), 1, "Valid session must survive sibling entry corruption");
            Assert.assertTrue(
                    cacheFile.isFile(), "Cache file must not be deleted on single-entry fault");
            TerminalSessionDiskCache.CachedSessionEntry good = loaded.get(0);
            Assert.assertEquals(good.sessionId(), "sid-good");
            Assert.assertEquals(
                    good.serverRows(), 6, "6-row session (>=5 floor) must be preserved");
            Assert.assertEquals(good.outputWatermark(), 987_654L);
            Assert.assertEquals(
                    new String(good.rawAnsiTail(), StandardCharsets.UTF_8), "Hello Chaos");

            // Verify synchronous saveSessionsNow round-trip preserves outputWatermark
            TerminalSessionModel liveModel =
                    new TerminalSessionModel(
                            "sid-sync",
                            "sync-tab",
                            "tmux",
                            "~/work",
                            "/bin/bash",
                            true,
                            0,
                            false,
                            90,
                            7);
            liveModel.applySessionOutputFrame(
                    1L,
                    "Line1\r\n".getBytes(StandardCharsets.UTF_8),
                    null,
                    false,
                    false,
                    false,
                    90,
                    7,
                    false,
                    0L,
                    7L);
            Assert.assertEquals(liveModel.outputWatermark(), 7L);
            String sigBefore =
                    TerminalSessionDiskCache.computeSnapshotSignature(List.of(liveModel), prefs);
            Assert.assertTrue(sigBefore.contains("sid-sync"));
            cache.saveSessionsNow(List.of(liveModel), prefs);

            List<TerminalSessionDiskCache.CachedSessionEntry> reloaded = cache.loadSessions();
            Assert.assertEquals(reloaded.size(), 1);
            Assert.assertEquals(reloaded.get(0).sessionId(), "sid-sync");
            Assert.assertEquals(reloaded.get(0).outputWatermark(), 7L);
            Assert.assertEquals(reloaded.get(0).serverRows(), 7);

            SessionNameStore.resetForTesting();
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "Locked Tab", true);
            Assert.assertEquals(SessionNameStore.getCustomName(null, "sid-sync"), "Locked Tab");
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "", false);
            Assert.assertNull(SessionNameStore.getCustomName(null, "sid-sync"));
            SessionNameStore.resetForTesting();
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    @Test
    public void testDiagnosticRetrospectiveStoreZeroPiiRedactionAndTargetedQuarantine()
            throws Exception {
        String syntheticEmail = "operator" + "@" + "domain.invalid";
        String syntheticHome = "/" + "home/" + "operator/workspace";
        String syntheticJwt = "eyJhbGciOiJSUzI1NiJ9" + ".eyJzdWIiOiIxMjMifQ" + ".sigTokenPart";
        String syntheticIp = "192.168" + ".42.19";
        String syntheticWss = "wss://" + "relay.domain.invalid/chaosterm/ws";
        String syntheticMac = "aa:bb:cc:dd:ee:ff";
        String syntheticWin = "C:\\Users\\alice\\secrets";
        String syntheticWinEsc = "C:\\\\Users\\\\bob\\\\keys";
        String syntheticIpv6 = "fe80::1ff:fe23:4567:890a%eth0";
        String syntheticIpv6Ula = "fc00::1";

        String raw =
                "Auth failed for "
                        + syntheticEmail
                        + " in "
                        + syntheticHome
                        + " token="
                        + syntheticJwt
                        + " peer="
                        + syntheticIp
                        + " url="
                        + syntheticWss
                        + " mac="
                        + syntheticMac
                        + " win="
                        + syntheticWin
                        + " winEsc=\""
                        + syntheticWinEsc
                        + "\" Authorization: Bearer tok_hdr_and"
                        + " bearer tok_bare_and"
                        + " TUNNEL_TOKEN=cf_and_tok"
                        + " client_secret=\"cs_and\""
                        + " refresh_token=rt_and"
                        + " id_token=id_and"
                        + " CHAOSTERM_KEYSTORE_PASSWORD=pw_and"
                        + " v6="
                        + syntheticIpv6
                        + " ula="
                        + syntheticIpv6Ula
                        + " global=2001:db8::1"
                        + " local=::1"
                        + " ts=12:34:56";
        String scrubbed = DiagnosticRetrospectiveStore.sanitizeZeroPii(raw);
        for (String leak :
                new String[]{
                    syntheticEmail,
                    "operator",
                    syntheticJwt,
                    syntheticIp,
                    "relay.domain.invalid",
                    syntheticMac,
                    "alice",
                    "bob",
                    "tok_hdr_and",
                    "tok_bare_and",
                    "cf_and_tok",
                    "cs_and",
                    "rt_and",
                    "id_and",
                    "pw_and",
                    "fe80::",
                    "fc00::",
                    "2001:db8::1",
                    "::1"
                }) {
            Assert.assertFalse(
                    scrubbed.contains(leak),
                    "Android DiagnosticRetrospectiveStore leaked " + leak + ": " + scrubbed);
        }
        Assert.assertTrue(scrubbed.contains("<redacted-jwt>"));
        Assert.assertTrue(scrubbed.contains("<redacted-email>"));
        Assert.assertTrue(scrubbed.contains("<redacted-mac>"));
        Assert.assertTrue(scrubbed.contains("<redacted-url>"));
        Assert.assertTrue(scrubbed.contains("<redacted-ip>"));
        Assert.assertTrue(scrubbed.contains("<redacted-token>"));
        Assert.assertTrue(scrubbed.contains("<redacted-secret>"));
        Assert.assertTrue(scrubbed.contains("ts=12:34:56"));
        Assert.assertEquals(DiagnosticRetrospectiveStore.sanitizeZeroPii(scrubbed), scrubbed);

        Path tempDir = Files.createTempDirectory("cpt_sl4a_diag_test_");
        try {
            File sessionCacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            Files.writeString(
                    sessionCacheFile.toPath(), "{\"version\":3}", StandardCharsets.UTF_8);
            TerminalSessionDiskCache diskCache = new TerminalSessionDiskCache(sessionCacheFile);
            DiagnosticRetrospectiveStore store =
                    new DiagnosticRetrospectiveStore(tempDir.toFile());

            // Unarmed startup check must NOT touch session_cache_v3.json
            Assert.assertFalse(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache));
            Assert.assertTrue(sessionCacheFile.isFile());

            // Armed breadcrumb simulates a crash mid-cache-restore -> must quarantine session_cache_v3.json
            store.armCacheRestoreBreadcrumb();
            Assert.assertTrue(store.isCacheRestoreArmed());
            Assert.assertTrue(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache));
            Assert.assertFalse(store.isCacheRestoreArmed());
            Assert.assertFalse(sessionCacheFile.exists());
            Assert.assertEquals(store.snapshotEntries().size(), 1);
            Assert.assertEquals(store.snapshotEntries().get(0).category(), "cache_quarantine");
            Assert.assertTrue(store.awaitPendingPersist(2_000L));
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    @Test
    public void testPhoneDeviceGuardNormalizeInternetWssEndpoint() {
        Assert.assertEquals(
                PhoneDeviceGuard.normalizeInternetWssEndpoint("https://tunnel.example.invalid"),
                "wss://tunnel.example.invalid");
        Assert.assertEquals(
                PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://tunnel.example.invalid/ws"),
                "wss://tunnel.example.invalid/ws");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("10.0.0.5"), "");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("   "), "");
    }

    @Test
    public void testStage5OfflineCatchupRetentionWatermarkRegressionAndPartialReplay() {
        // Stage5-A01: Pending offline-exited session with resumeWatermark must survive intermediate unrequested
        // SESSION_LIST until SESSION_EXITED / barriered post-catchup SESSION_LIST completes.
        Map<String, TerminalSessionModel> sessionsById = new LinkedHashMap<>();
        Set<String> pendingCatchup = new HashSet<>();
        TerminalSessionModel cachedExited =
                new TerminalSessionModel(
                        "sid-off", "build", "pty", "/tmp", "/bin/bash", true, 0, false, 80, 24);
        cachedExited.setCachedOfflineSnapshot(true);
        cachedExited.updateOutputWatermark(24L);
        sessionsById.put("sid-off", cachedExited);

        SessionSummary liveTab = new SessionSummary("sid-live", "shell", "/tmp", 80, 24, "pty", true, 1000L);

        // 1. AUTH_OK arrives without sid-off -> sid-off MUST remain in sessionsById & enter pendingCatchup
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                true,
                null,
                Map.of("sid-off", 24L));
        Assert.assertTrue(sessionsById.containsKey("sid-off"));
        Assert.assertTrue(pendingCatchup.contains("sid-off"));

        // 2. Intermediate unrequested broadcast SESSION_LIST (requestId == null) arrives before catch-up -> still retained!
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                false,
                null,
                Collections.emptyMap());
        Assert.assertTrue(
                sessionsById.containsKey("sid-off"),
                "Stage5-A01: Unrequested SESSION_LIST must not evict pending offline catch-up session");

        // 3. Catch-up delta output + exit status apply cleanly while retained
        TerminalSessionModel retained = sessionsById.get("sid-off");
        retained.applySessionOutputFrame(
                1L,
                "FINAL_OFFLINE_OUTPUT\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                24L,
                46L);
        Assert.assertEquals(retained.outputWatermark(), 46L);
        Assert.assertTrue(retained.buffer().snapshotPlainText().contains("FINAL_OFFLINE_OUTPUT"));
        pendingCatchup.remove("sid-off");
        retained.markExited(0);
        Assert.assertFalse(retained.running());

        // 4. Barriered post-catchup SESSION_LIST (requestId == "auth-1") clears any expired pending IDs
        pendingCatchup.add("sid-expired-ttl");
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                false,
                "auth-1",
                Collections.emptyMap());
        Assert.assertTrue(pendingCatchup.isEmpty());

        // Stage5-A02: Server watermark regression (endOffset == 0L < stale outputWatermark 500L) MUST reset buffer
        // and lower outputWatermark to 0L so subsequent live output <= 500L is NOT dropped!
        TerminalSessionModel regressed =
                new TerminalSessionModel(
                        "sid-reset", "server", "pty", "/tmp", "/bin/bash", true, 0, false, 80, 24);
        regressed.applySessionOutputFrame(
                1L,
                "STALE_PRE_RESTART_LINE\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                0L,
                500L);
        Assert.assertEquals(regressed.outputWatermark(), 500L);
        Assert.assertTrue(regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE"));

        regressed.onWatermarkedReplayComplete(2L, false, 0L, 80, 24, false);
        Assert.assertEquals(
                regressed.outputWatermark(),
                0L,
                "Stage5-A02: endOffset=0L regression must reset watermark to 0L");
        Assert.assertFalse(
                regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE"),
                "Stage5-A02: Stale pre-restart terminal buffer must be cleared on watermark regression");

        regressed.applySessionOutputFrame(
                2L,
                "FRESH_LIVE_AFTER_RESET\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                0L,
                24L);
        Assert.assertEquals(regressed.outputWatermark(), 24L);
        Assert.assertTrue(
                regressed.buffer().snapshotPlainText().contains("FRESH_LIVE_AFTER_RESET"),
                "Stage5-A02: Live post-reset output below old watermark must render");

        // Stage5-A04: Cold-start 64 KiB disk tail with 400 KiB watermark MUST keep partialReplay=true across delta catch-up
        byte[] capped64k = new byte[64 * 1024];
        Assert.assertTrue(MtlsWsClient.isPartialDiskSnapshot(400_000L, capped64k));
        Assert.assertFalse(MtlsWsClient.isPartialDiskSnapshot(1_024L, new byte[1_024]));
        TerminalSessionModel coldPartial =
                new TerminalSessionModel(
                        "sid-cold", "cold", "pty", "/tmp", "/bin/bash", true, 0, true, 80, 24);
        coldPartial.updateOutputWatermark(400_000L);
        // Non-replay delta catchup (wasReplaying == false, partial == false) must NOT clear partialReplay!
        coldPartial.onWatermarkedReplayComplete(1L, false, 400_128L, 80, 24, false);
        Assert.assertTrue(
                coldPartial.partialReplay(),
                "Stage5-A04: Non-replay delta catch-up must preserve partialReplay=true from truncated disk cache");
        // Full explicit replay (isReplay == true, partial == false) MUST clear partialReplay=false!
        coldPartial.armExplicitAttachReplay();
        coldPartial.applySessionOutputFrame(
                1L,
                "FULL_HISTORY\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                true,
                false,
                true,
                80,
                24,
                false,
                0L,
                400_128L);
        Assert.assertFalse(
                coldPartial.partialReplay(),
                "Stage5-A04: Full isReplay=true attach must clear partialReplay=false");
    }

    @Test
    public void testSavePrefsAsyncCallerSeqOrderingPreventsStaleOverwriteAndClearResurrection()
            throws Exception {
        // Stage5-A03: Queued savePrefsAsync allocated before saveSessionsNow / clearNow MUST NOT clobber newer prefs
        // or resurrect session_cache_v3.json after quarantine!
        Path tempDir = Files.createTempDirectory("cpt_adv_a03_cache_");
        try {
            File cacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            TerminalSessionDiskCache cache = new TerminalSessionDiskCache(cacheFile);

            TerminalSessionDiskCache.WorkspacePrefs stalePrefs =
                    new TerminalSessionDiskCache.WorkspacePrefs(
                            11.0f, ViewportMetricsCalculator.ScalePolicy.values()[0], "stale-tab");
            TerminalSessionDiskCache.WorkspacePrefs freshPrefs =
                    new TerminalSessionDiskCache.WorkspacePrefs(
                            16.0f, ViewportMetricsCalculator.ScalePolicy.values()[0], "fresh-tab");

            CountDownLatch workerBlocked = new CountDownLatch(1);
            CountDownLatch releaseWorker = new CountDownLatch(1);
            cache.executeOnDiskThreadForTesting(
                    () -> {
                        workerBlocked.countDown();
                        try {
                            releaseWorker.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            Assert.assertTrue(workerBlocked.await(2, TimeUnit.SECONDS));

            // 1. Queue stalePrefs async BEFORE synchronous saveSessionsNow(freshPrefs)
            cache.savePrefsAsync(stalePrefs);
            cache.saveSessionsNow(Collections.emptyList(), freshPrefs);
            releaseWorker.countDown();
            Assert.assertTrue(cache.awaitPendingAsyncFlush(3_000L));

            TerminalSessionDiskCache.WorkspacePrefs loaded = cache.loadPrefs();
            Assert.assertEquals(
                    loaded.lastActiveSessionId(),
                    "fresh-tab",
                    "Stage5-A03: Stale queued savePrefsAsync must not overwrite newer synchronous saveSessionsNow");
            Assert.assertEquals(loaded.baseFontSp(), 16.0f, 0.01f);

            // 2. Queue savePrefsAsync BEFORE synchronous clearNow() -> cache file must NOT be resurrected!
            CountDownLatch workerBlocked2 = new CountDownLatch(1);
            CountDownLatch releaseWorker2 = new CountDownLatch(1);
            cache.executeOnDiskThreadForTesting(
                    () -> {
                        workerBlocked2.countDown();
                        try {
                            releaseWorker2.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            Assert.assertTrue(workerBlocked2.await(2, TimeUnit.SECONDS));

            cache.savePrefsAsync(stalePrefs);
            cache.clearNow();
            Assert.assertFalse(cacheFile.exists());
            releaseWorker2.countDown();
            Assert.assertTrue(cache.awaitPendingAsyncFlush(3_000L));
            Assert.assertFalse(
                    cacheFile.exists(),
                    "Stage5-A03: Queued savePrefsAsync before clearNow() must never resurrect session_cache_v3.json");
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    private static StyledLine plainStyledLine(long id, String text, boolean softWrapped) {
        StyledSpan span =
                new StyledSpan(
                        text,
                        AnsiTerminalBuffer.DEFAULT_FG_ARGB,
                        AnsiTerminalBuffer.DEFAULT_BG_ARGB,
                        false,
                        false,
                        false,
                        false,
                        false);
        return new StyledLine(id, List.of(span), false, "", softWrapped, -1);
    }

    private static void deleteDirQuietly(File dir) {
        if (dir == null || !dir.exists()) {
            return;
        }
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) {
                deleteDirQuietly(c);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        dir.delete();
    }

    @Test
    public void testReconnectInputBufferQueuesWithinFiveSecondsAndExpiresStale() {
        long ttl = 5_000_000_000L;
        MtlsWsClient.ReconnectInputBuffer buf = new MtlsWsClient.ReconnectInputBuffer(1024, ttl);
        byte[] first = "ls -la\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] second = "pwd\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        Assert.assertTrue(buf.enqueue("sess-old", first, 1_000_000_000L));
        Assert.assertTrue(buf.enqueue("sess-live", second, 4_000_000_000L));

        java.util.List<MtlsWsClient.QueuedSessionInput> flushed =
                buf.drainValid(7_500_000_000L, java.util.Set.of("sess-live"), "sess-live");
        Assert.assertEquals(flushed.size(), 1);
        Assert.assertEquals(flushed.get(0).sessionId(), "sess-live");
        Assert.assertEquals(
                new String(flushed.get(0).utf8Bytes(), java.nio.charset.StandardCharsets.UTF_8),
                "pwd\n");
        Assert.assertEquals(buf.size(), 0);
    }

    @Test
    public void testFrozenPreReplayViewportHoldsCachedScreenUntilFinishReplay() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-15", "chaos-shell", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        model.seedCachedRawAnsiTail(
                "cached-prompt$ make test\r\nBUILD SUCCESS".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Assert.assertFalse(model.isHoldingFrozenViewport());

        model.prepareForReplayGeneration(2L);
        Assert.assertTrue(model.isHoldingFrozenViewport());
        String frozenSnap = model.snapshotDisplayLines().get(0).plainText();
        Assert.assertTrue(frozenSnap.contains("cached-prompt$ make test"));

        byte[] chunk1 = "replaying-line-1\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(2L, chunk1, "", true, false, false, 80, 24, false, 0L, (long) chunk1.length);
        Assert.assertTrue(model.isHoldingFrozenViewport());
        Assert.assertTrue(model.snapshotDisplayLines().get(0).plainText().contains("cached-prompt$"));

        byte[] chunk2 = "live-bottom-ready$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                2L, chunk2, "", true, false, true, 80, 24, false, (long) chunk1.length, (long) (chunk1.length + chunk2.length));
        Assert.assertFalse(model.isHoldingFrozenViewport());
        String finalText = model.buffer().snapshotPlainText();
        Assert.assertTrue(finalText.contains("live-bottom-ready$"));
    }

    @Test
    public void testFrozenPreReplayViewportClearedOnDisconnectAndQuietWatch() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-15b", "chaos-shell", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        model.seedCachedRawAnsiTail(
                "stale-prompt$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(10L);
        Assert.assertTrue(model.isReplayInProgress());
        Assert.assertTrue(model.isHoldingFrozenViewport());

        model.onTransportDisconnected();
        Assert.assertFalse(model.isReplayInProgress());
        Assert.assertFalse(model.isHoldingFrozenViewport());

        model.seedCachedRawAnsiTail(
                "stale-prompt-2$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(11L);
        Assert.assertTrue(model.isReplayInProgress());
        Assert.assertTrue(model.isHoldingFrozenViewport());

        model.onQuietWatchArmed();
        Assert.assertFalse(model.isReplayInProgress());
        Assert.assertFalse(model.isHoldingFrozenViewport());
    }

    @Test
    public void testReconnectInputBufferByteCapEvictsOldestFifoAndClearResets() {
        MtlsWsClient.ReconnectInputBuffer buf =
                new MtlsWsClient.ReconnectInputBuffer(256, 5_000_000_000L);
        byte[] first = new byte[150];
        java.util.Arrays.fill(first, (byte) 'a');
        byte[] second = new byte[150];
        java.util.Arrays.fill(second, (byte) 'b');

        Assert.assertTrue(buf.enqueue("s1", first, 100L));
        Assert.assertTrue(buf.enqueue("s1", second, 200L));
        Assert.assertEquals(buf.size(), 1);

        List<MtlsWsClient.QueuedSessionInput> drained =
                buf.drainValid(300L, Set.of("s1"), "s1");
        Assert.assertEquals(drained.size(), 1);
        Assert.assertEquals(drained.get(0).utf8Bytes(), second);
        Assert.assertEquals(buf.size(), 0);

        Assert.assertTrue(buf.enqueue("s1", "hi".getBytes(StandardCharsets.UTF_8), 400L));
        Assert.assertEquals(buf.size(), 1);
        buf.clear();
        Assert.assertEquals(buf.size(), 0);
        Assert.assertTrue(buf.drainValid(500L, Set.of("s1"), "s1").isEmpty());
    }

    @Test
    public void testPrimaryScreenFullEraseRedrawFreezePreventsTopToBottomSweep() {
        // v4.1.0: Parser-native CSI 2 J / CSI 3 J shadow double-buffering inside AnsiTerminalBuffer

        TerminalSessionModel model =
                new TerminalSessionModel(
                        "tmux:agent-cli",
                        "agent-cli",
                        "tmux",
                        "/work",
                        "/bin/bash",
                        true,
                        0,
                        false,
                        80,
                        24);

        StringBuilder initialTranscript = new StringBuilder();
        for (int i = 1; i <= 120; i++) {
            initialTranscript.append("line-").append(i).append("\r\n");
        }
        byte[] initBytes = initialTranscript.toString().getBytes(StandardCharsets.UTF_8);
        model.applySessionOutputFrame(1L, initBytes, "", false, false, false, 80, 24, false, 0L, (long) initBytes.length);
        int preEraseCount = model.snapshotDisplayLines().size();
        Assert.assertTrue(preEraseCount >= 120, "Expected >=120 initial lines, got " + preEraseCount);

        // Chunk 1 of an Ink / coding-agent full-transcript redraw: CSI 2J + CSI 3J + CSI H + first 10 lines (start of transcript)
        StringBuilder chunk1Sb = new StringBuilder("\u001B[2J\u001B[3J\u001B[H");
        for (int i = 1; i <= 10; i++) {
            chunk1Sb.append("redrawn-line-").append(i).append("\r\n");
        }
        byte[] chunk1 = chunk1Sb.toString().getBytes(StandardCharsets.UTF_8);
        long off1 = initBytes.length;
        model.applySessionOutputFrame(
                1L, chunk1, "", false, false, false, 80, 24, false, off1, off1 + chunk1.length);

        // While multi-chunk redraw is in flight, snapshotDisplayLines() MUST hold pre-erase viewport (no jump to line 0!)
        Assert.assertTrue(model.isHoldingRedrawFreeze());
        List<StyledLine> duringChunk1 = model.snapshotDisplayLines();
        Assert.assertEquals(duringChunk1.size(), preEraseCount);
        Assert.assertEquals(duringChunk1.get(0).plainText(), "line-1");

        // Chunk 2 & Chunk 3 finish re-streaming lines 11..125
        StringBuilder chunk2Sb = new StringBuilder();
        for (int i = 11; i <= 125; i++) {
            chunk2Sb.append("redrawn-line-").append(i).append("\r\n");
        }
        byte[] chunk2 = chunk2Sb.toString().getBytes(StandardCharsets.UTF_8);
        long off2 = off1 + chunk1.length;
        model.applySessionOutputFrame(
                1L, chunk2, "", false, false, false, 80, 24, false, off2, off2 + chunk2.length);

        // Simulate quiet settle elapsed -> atomic swap directly to complete 125-line transcript
        long futureMs = (System.nanoTime() / 1_000_000L) + 500_000L;
        Assert.assertTrue(model.pollAndReleaseRedrawFreezeIfReadyAt(futureMs));
        Assert.assertFalse(model.isHoldingRedrawFreeze());
        List<StyledLine> finalLines = model.snapshotDisplayLines();
        Assert.assertTrue(finalLines.size() >= 125, "Expected >=125 final lines, got " + finalLines.size());
        Assert.assertEquals(finalLines.get(0).plainText(), "redrawn-line-1");
    }

    @Test
    public void testMultilineComposerDefaultV401MigrationEnterNewlineAndEscapedSend() throws Exception {
        // 1. Fresh install WorkspacePrefs defaults to ⏎ Line composer mode (defaultRawInputMode == false)
        Path tempDir = Files.createTempDirectory("cpt_v401_composer_test_");
        try {
            TerminalSessionDiskCache freshCache =
                    new TerminalSessionDiskCache(tempDir.resolve("session_cache_v3.json").toFile());
            Assert.assertFalse(
                    freshCache.loadPrefs().defaultRawInputMode(),
                    "Fresh WorkspacePrefs must default to ⏎ Line composer mode (rawInputMode=false)");
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }

        // 2. One-time v4.0.1 migration switches v4.0.0 installs with persisted rawInputMode=true to ⏎ Line once
        AtomicLong migrationRuns = new AtomicLong(0L);
        boolean firstLaunchRawMode =
                TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        true, false, migrationRuns::incrementAndGet);
        Assert.assertFalse(
                firstLaunchRawMode,
                "First launch of v4.0.1 must migrate persisted v4.0.0 rawInputMode=true to ⏎ Line mode");
        Assert.assertEquals(migrationRuns.get(), 1L);

        // Subsequent v4.0.1 launches after migration flag is set preserve explicit user choice
        Assert.assertFalse(
                TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        false, true, migrationRuns::incrementAndGet));
        Assert.assertTrue(
                TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        true, true, migrationRuns::incrementAndGet));
        Assert.assertEquals(
                migrationRuns.get(),
                1L,
                "One-time v4.0.1 migration callback must not re-fire once alreadyMigratedV401=true");

        // 3. Multiline composer InputType, IME_FLAG_NO_ENTER_ACTION, and maxLines=5 invariants
        Assert.assertEquals(TerminalKeyDockController.LINE_COMPOSER_MAX_LINES, 5);
        int inputType = TerminalKeyDockController.LINE_COMPOSER_MULTILINE_INPUT_TYPE;
        Assert.assertNotEquals(inputType & InputType.TYPE_CLASS_TEXT, 0);
        Assert.assertNotEquals(inputType & InputType.TYPE_TEXT_FLAG_MULTI_LINE, 0);
        Assert.assertNotEquals(inputType & InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, 0);

        int imeOpts = TerminalKeyDockController.LINE_COMPOSER_IME_OPTIONS;
        Assert.assertNotEquals(imeOpts & EditorInfo.IME_FLAG_NO_ENTER_ACTION, 0);
        Assert.assertEquals(
                imeOpts & EditorInfo.IME_MASK_ACTION,
                EditorInfo.IME_ACTION_NONE,
                "Composer imeOptions must not advertise IME_ACTION_SEND or IME_ACTION_DONE");

        // 4. Keyboard Enter in ⏎ Line mode (plain or Shift+Enter) strictly inserts '\n', never submits
        Assert.assertEquals(
                TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, ModifierStateMachine.Chord.NONE),
                TerminalKeyDockController.EnterKeyDisposition.INSERT_COMPOSER_NEWLINE);
        Assert.assertEquals(
                TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, new ModifierStateMachine.Chord(false, false, true)),
                TerminalKeyDockController.EnterKeyDisposition.INSERT_COMPOSER_NEWLINE);
        Assert.assertEquals(
                TerminalKeyDockController.classifyEnterKeyDisposition(
                        true, ModifierStateMachine.Chord.NONE),
                TerminalKeyDockController.EnterKeyDisposition.DISPATCH_RAW_PTY_ENTER);
        Assert.assertEquals(
                TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, new ModifierStateMachine.Chord(true, false, false)),
                TerminalKeyDockController.EnterKeyDisposition.DISPATCH_RAW_PTY_ENTER);

        // 5. Explicit Send button wire framing: empty -> bare "\r"; control-only -> empty; single-line unwrapped;
        //    multiline -> real '\n' newlines (wrapped in DECSET 2004 bracketed paste when session supports it) + "\r"
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames(null, true), List.of("\r"));
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("", true), List.of("\r"));
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("\n\r\n", true),
                List.of("\r"));
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("\u0003\033", true),
                List.of());
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("\u0003\n", true),
                List.of());
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("a\u0003\nb", true),
                List.of("\033[200~a\nb\033[201~", "\r"));
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("git status", true),
                List.of("git status", "\r"));
        Assert.assertEquals(
                TerminalKeyDockController.buildLineComposerSendWireFrames("git status\n", false),
                List.of("git status", "\r"));

        String multilineDraft = "First line\nSecond line\r\nThird line\n";
        List<String> rawFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(multilineDraft, false);
        Assert.assertEquals(rawFrames, List.of("First line\nSecond line\nThird line", "\r"));
        Assert.assertFalse(rawFrames.get(0).contains("\\n"));
        Assert.assertEquals(rawFrames.get(0).indexOf('\r'), -1);

        List<String> bracketedFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(multilineDraft, true);
        Assert.assertEquals(
                bracketedFrames,
                List.of("\033[200~First line\nSecond line\nThird line\033[201~", "\r"));
        Assert.assertFalse(bracketedFrames.get(0).contains("\\n"));

        String shellScriptDraft =
                "cd /workspace/project\n\n# Comment line must not swallow commands\n"
                        + "if [ -d .git ]; then\n  python3 - << 'EOF'\nprint(\"ok\\n\")\nEOF\nfi\n";
        List<String> scriptFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(shellScriptDraft, true);
        Assert.assertEquals(scriptFrames.size(), 2);
        Assert.assertTrue(scriptFrames.get(0).startsWith("\033[200~cd /workspace/project\n\n# Comment"));
        Assert.assertTrue(scriptFrames.get(0).contains("print(\"ok\\n\")\nEOF\nfi\033[201~"));
        Assert.assertEquals(scriptFrames.get(1), "\r");

        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/bash", "/bin/bash"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("agy", "/bin/bash"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("grok", "/bin/bash"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "cmd.exe"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", "cmd.exe"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "/mnt/c/Program Files/PowerShell/7/pwsh.exe", "/bin/sh"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("bash -c mytool.exe", "/bin/sh"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh", "/bin/sh"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh -c foo.exe", "/bin/sh"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh -c /tmp/pwsh.exe", "/bin/sh"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/usr/bin/cat ./claude.exe", "/bin/sh"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat C:\\Program Files\\pwsh.exe", "cmd.exe"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat pwsh.exe", "cmd.exe"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat subdir\\pwsh.exe", "cmd.exe"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Users\\\u0130\\pwsh.exe", "cmd.exe"));
        Assert.assertTrue(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\app.exe.dir\\PWSH.EXE -NoLogo", "cmd.exe"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\cat .\\claude.exe", "cmd.exe"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("\"\"", "cmd.exe"));
        Assert.assertFalse(
                TerminalKeyDockController.matchesBracketedCapableShellOrAgent("cmd.exe", "cmd.exe"));

        String echoSummary =
                TerminalKeyDockController.formatCommandEchoSummary(
                        TerminalKeyEncoder.normalizeComposerDraft(multilineDraft));
        Assert.assertEquals(echoSummary, "First line Second line Third line");
        Assert.assertEquals(echoSummary.indexOf('\n'), -1);
    }

    @Test
    public void testUnifiedTerminalScrollControllerV410MigrationAndMobileSessionParity() {
        Assert.assertEquals(ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP, 13.0f);
        Assert.assertEquals(ViewportMetricsCalculator.MIN_AUTO_FIT_SP, 9.5f);
        AtomicLong migCount = new AtomicLong(0L);
        ViewportScrollAndZoomController.StartupFontMigrationResult mig =
                ViewportScrollAndZoomController.resolveStartupFontAndPolicyWithV410Migration(
                        11.5f,
                        ViewportMetricsCalculator.ScalePolicy.LOCK_AUTO_FIT,
                        false,
                        migCount::incrementAndGet);
        Assert.assertTrue(mig.migrated());
        Assert.assertEquals(mig.baseFontSp(), 13.0f);
        Assert.assertEquals(mig.scalePolicy(), ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT);
        Assert.assertEquals(migCount.get(), 1L);

        TerminalSessionModel mobileSpawnedTmux =
                new TerminalSessionModel("sess-mob-1", "term-1", "tmux", "~", "/bin/bash", true, 0, false, 68, 28);
        mobileSpawnedTmux.setMobileOriginSession(true);
        Assert.assertFalse(mobileSpawnedTmux.isDesktopSharedSession());
        TerminalSessionModel desktopTmux =
                new TerminalSessionModel("tmux:work", "work", "tmux", "~", "/bin/bash", true, 0, false, 120, 36);
        Assert.assertTrue(desktopTmux.isDesktopSharedSession());

        io.shafthq.chaosterm.core.TerminalScrollController ctrl =
                new io.shafthq.chaosterm.core.TerminalScrollController();
        Assert.assertEquals(
                ctrl.onColdLaunch(true),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertTrue(ctrl.pendingPostReplayPin());
        Assert.assertEquals(
                ctrl.onReplaySettled(),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertFalse(ctrl.pendingPostReplayPin());
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        Assert.assertEquals(
                ctrl.mode(),
                io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);
        Assert.assertEquals(
                ctrl.onOutputSnapshotCommitted(5, false),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
        Assert.assertEquals(ctrl.unreadLines(), 5);
        Assert.assertEquals(
                ctrl.onUserPromptSubmitted(),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertEquals(
                ctrl.mode(),
                io.shafthq.chaosterm.core.TerminalScrollController.Mode.FOLLOWING_TAIL);
    }

    @Test
    public void testPermanentNormalListViewScrollingGesturePauseAndAnchorPreservationV402() {
        // 1. stackFromBottom is permanently false; bottom offset math is strictly finite (never -99999)
        Assert.assertFalse(
                ViewportScrollAndZoomController.PERMANENT_STACK_FROM_BOTTOM,
                "ListView stackFromBottom must remain permanently false to prevent AOSP resetList() jump to index 0");
        ViewportScrollAndZoomController.pinToExactBottom(null, 0);

        // 2. Anchor index resolution across live appends and scrollback ring-buffer top eviction
        List<StyledLine> beforeEviction = new ArrayList<>();
        for (long ln = 100L; ln < 300L; ln++) {
            beforeEviction.add(
                    new StyledLine(
                            ln,
                            List.of(new StyledSpan("row-" + ln, AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0, false, false, false, false, false)),
                            false,
                            ""));
        }
        // User is scrolled mid-history at index 80 (lineNumber = 180)
        Assert.assertEquals(beforeEviction.get(80).lineNumber(), 180L);

        // Live append at bottom without top eviction: index remains 80 (zero jump)
        List<StyledLine> afterBottomAppend = new ArrayList<>(beforeEviction);
        for (long ln = 300L; ln < 325L; ln++) {
            afterBottomAppend.add(
                    new StyledLine(
                            ln,
                            List.of(new StyledSpan("row-" + ln, AnsiTerminalBuffer.DEFAULT_FG_ARGB, 0, false, false, false, false, false)),
                            false,
                            ""));
        }
        Assert.assertEquals(
                TerminalSessionAdapter.resolveAnchoredPosition(afterBottomAppend, 80, 180L),
                80,
                "Bottom append without eviction must keep exact index 80");

        // Ring-buffer top eviction drops 35 oldest lines (100..134): lineNumber 180 shifts to index 45 (never 0!)
        List<StyledLine> afterTopEviction = new ArrayList<>(afterBottomAppend.subList(35, afterBottomAppend.size()));
        int resolvedAfterEviction =
                TerminalSessionAdapter.resolveAnchoredPosition(afterTopEviction, 80, 180L);
        Assert.assertEquals(resolvedAfterEviction, 45);
        Assert.assertEquals(afterTopEviction.get(resolvedAfterEviction).lineNumber(), 180L);
        Assert.assertNotEquals(resolvedAfterEviction, 0, "Scrollback eviction must never jump mid-history user to index 0");

        // 3. Touch/fling scroll pause defers dataset mutation mid-gesture and commits atomically at IDLE
        TerminalSessionAdapter.ScrollPauseCoordinator coordinator =
                new TerminalSessionAdapter.ScrollPauseCoordinator();
        TerminalSessionAdapter.ScrollPauseCoordinator.SubmitDisposition initDisp =
                coordinator.onSubmit("tab-a", beforeEviction);
        Assert.assertTrue(initDisp.shouldCommitNow());
        coordinator.forceCommitLines(initDisp.snapshotToCommit());
        Assert.assertEquals(coordinator.committedLines().size(), 200);

        coordinator.setScrollPaused(true);
        Assert.assertTrue(coordinator.isScrollPaused());
        TerminalSessionAdapter.ScrollPauseCoordinator.SubmitDisposition pausedDisp =
                coordinator.onSubmit("tab-a", afterBottomAppend);
        Assert.assertFalse(pausedDisp.shouldCommitNow());
        Assert.assertTrue(coordinator.hasPendingPausedUpdate());
        Assert.assertEquals(
                coordinator.committedLines().size(),
                200,
                "Adapter count must stay immutable while touch drag or fling is active");

        TerminalSessionAdapter.ScrollPauseCoordinator.UnpauseFlush flush =
                coordinator.setScrollPaused(false);
        Assert.assertTrue(flush.flushLines());
        coordinator.forceCommitLines(flush.latestLines());
        Assert.assertFalse(coordinator.isScrollPaused());
        Assert.assertFalse(coordinator.hasPendingPausedUpdate());
        Assert.assertEquals(
                coordinator.committedLines().size(),
                225,
                "Deferred output lines must flush cleanly as soon as scroll state returns to IDLE");
    }

    @Test
    public void testPromptAndImeMultiChunk1200LineCsi3jRedrawNeverTransportsNearTopV403() {
        // -------------------------------------------------------------------------
        // PART A: Prompt submission in a 1,200-line Gemini CLI session ("sample-automation-tests")
        // reproducing 1797236391633.jpeg (25 slow chunks over >600ms with 70ms cellular jitter
        // and brand-new StyledLine.lineNumber() IDs after CSI 2 J + CSI 3 J + CSI H).
        // -------------------------------------------------------------------------
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-sample-1200",
                        "sample-automation-tests",
                        "PTY",
                        "/workspace/sample-automation-tests",
                        "/bin/bash",
                        true,
                        0,
                        true,
                        80,
                        35);

        StringBuilder initial1200 = new StringBuilder();
        for (int i = 0; i < 1200; i++) {
            if (i > 0) {
                initial1200.append("\r\n");
            }
            initial1200.append(String.format("orig-line-%04d: gemini transcript row", i));
        }
        long tMs = 10_000L;
        model.feedLiveChunkAtForTest(
                initial1200.toString().getBytes(StandardCharsets.UTF_8), tMs);

        List<StyledLine> preEraseLines = model.snapshotDisplayLinesAt(tMs);
        Assert.assertEquals(preEraseLines.size(), 1200);
        model.consumeNewlyCommittedPrimaryLines();

        long oldMaxLineNum = TerminalSessionAdapter.findMaxLineNumber(preEraseLines);
        long bottomViewerAnchorLineNum = preEraseLines.get(1165).lineNumber();
        long midHistoryReaderAnchorLineNum = preEraseLines.get(600).lineNumber();

        int totalRebuiltLines = 1220;
        int chunks = 25;
        int emittedLines = 0;
        for (int c = 0; c < chunks; c++) {
            tMs += (c % 3 == 1) ? 35L : 15L; // 25 chunks spanning ~530 ms within 800 ms shadow hold window
            int targetEnd = ((c + 1) * totalRebuiltLines) / chunks;
            StringBuilder chunkSb = new StringBuilder();
            if (c == 0) {
                chunkSb.append("\u001b[2J\u001b[3J\u001b[H");
            }
            while (emittedLines < targetEnd) {
                if (emittedLines > 0) {
                    chunkSb.append("\r\n");
                }
                chunkSb.append(String.format("rebuilt-line-%04d: updated gemini row", emittedLines));
                emittedLines++;
            }
            model.feedLiveChunkAtForTest(
                    chunkSb.toString().getBytes(StandardCharsets.UTF_8), tMs);

            List<StyledLine> midStreamDisplay = model.snapshotDisplayLinesAt(tMs);
            Assert.assertTrue(
                    midStreamDisplay.size() >= 1200,
                    "Prompt redraw chunk "
                            + c
                            + " must never expose truncated ~50-line list (got "
                            + midStreamDisplay.size()
                            + ")");
        }

        // Advance past fast recovery once >= 1,200 lines arrived -> atomic swap to 1,220 lines
        tMs += 40L;
        Assert.assertFalse(model.isHoldingRedrawFreezeAt(tMs));
        List<StyledLine> rebuiltLines = model.snapshotDisplayLinesAt(tMs);
        Assert.assertEquals(rebuiltLines.size(), 1220);
        Assert.assertTrue(
                rebuiltLines.get(0).lineNumber() > oldMaxLineNum,
                "CSI 3 J must mint brand-new lineNumbers > oldMaxLineNum");

        // Net committed primary lines must be exact delta (+20), never +1,200 bogus 999+ new!
        Assert.assertEquals(model.consumeNewlyCommittedPrimaryLines(), 20);

        // Viewer at bottom (1165, wasAtBottom=true) lands at bottom (1219), never 0 or 49
        Assert.assertEquals(
                TerminalSessionAdapter.resolveAnchoredPosition(
                        rebuiltLines, 1165, bottomViewerAnchorLineNum, oldMaxLineNum, true),
                1219);
        // Reader scrolled up mid-history (600, wasAtBottom=false) stays at 600, never 0, 49, or 1219
        Assert.assertEquals(
                TerminalSessionAdapter.resolveAnchoredPosition(
                        rebuiltLines, 600, midHistoryReaderAnchorLineNum, oldMaxLineNum, false),
                600);

        // -------------------------------------------------------------------------
        // PART B: Soft-keyboard (IME) open (height 1800 -> 900, rows 35 -> 18) and
        // close (height 900 -> 1800, rows 18 -> 35) + SIGWINCH 1,220-line CSI 3 J redraws.
        // -------------------------------------------------------------------------
        io.shafthq.chaosterm.core.TerminalScrollController bottomImeCtrl =
                new io.shafthq.chaosterm.core.TerminalScrollController();
        io.shafthq.chaosterm.core.TerminalScrollController midHistoryImeCtrl =
                new io.shafthq.chaosterm.core.TerminalScrollController();
        midHistoryImeCtrl.onTouchDown();
        midHistoryImeCtrl.onTouchDragUpPastSlop(true);
        midHistoryImeCtrl.onGestureEndedBeforeFlush(false);

        Assert.assertEquals(
                bottomImeCtrl.onViewportHeightOrFontChanged(),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assert.assertEquals(
                midHistoryImeCtrl.onViewportHeightOrFontChanged(),
                io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);

        tMs += 140L;
        List<StyledLine> beforeImeOpenResize = model.snapshotDisplayLinesAt(tMs);
        io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor preImeMidAnchor =
                io.shafthq.chaosterm.core.TerminalScrollController.captureAnchor(
                        beforeImeOpenResize, 600, -14);
        Assert.assertTrue(model.resizeBufferIfIdle(80, 18));
        Assert.assertEquals(model.consumeNewlyCommittedPrimaryLines(), 0);

        emittedLines = 0;
        for (int c = 0; c < chunks; c++) {
            tMs += 20L;
            int targetEnd = ((c + 1) * totalRebuiltLines) / chunks;
            StringBuilder chunkSb = new StringBuilder();
            if (c == 0) {
                chunkSb.append("\u001b[2J\u001b[3J\u001b[H");
            }
            while (emittedLines < targetEnd) {
                if (emittedLines > 0) {
                    chunkSb.append("\r\n");
                }
                chunkSb.append(String.format("rebuilt-line-%04d: updated gemini row", emittedLines));
                emittedLines++;
            }
            model.feedLiveChunkAtForTest(
                    chunkSb.toString().getBytes(StandardCharsets.UTF_8), tMs);
            Assert.assertTrue(model.snapshotDisplayLinesAt(tMs).size() >= 1200);
        }
        tMs += 30L;
        Assert.assertFalse(model.isHoldingRedrawFreezeAt(tMs));
        List<StyledLine> postImeLines = model.snapshotDisplayLinesAt(tMs);
        Assert.assertEquals(postImeLines.size(), 1220);
        Assert.assertEquals(
                io.shafthq.chaosterm.core.TerminalScrollController.resolveAnchoredIndex(
                        postImeLines, preImeMidAnchor),
                600);
    }

    @Test
    public void testAllowSudoDefaultOffCrossOsUiStateAndDiagnosticsReport() {
        Assert.assertFalse(WorkspaceSettingsController.DEFAULT_ALLOW_SUDO);
        Assert.assertEquals(WorkspaceSettingsController.PREF_ALLOW_SUDO, "pref_allow_sudo");

        // 1. Default OFF on Linux: enabled toggle, unchecked, security guard subtitle
        WorkspaceSettingsController.HostSudoUiState linuxDefault =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        false, true, Boolean.TRUE, "linux", Boolean.FALSE);
        Assert.assertFalse(linuxDefault.toggleChecked());
        Assert.assertTrue(linuxDefault.toggleEnabled());
        Assert.assertTrue(linuxDefault.subtitle().contains("Off by default"));

        // 2. Toggled ON on macOS: enabled toggle, checked
        WorkspaceSettingsController.HostSudoUiState macEnabled =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.TRUE, "darwin", Boolean.FALSE);
        Assert.assertTrue(macEnabled.toggleChecked());
        Assert.assertTrue(macEnabled.toggleEnabled());
        Assert.assertTrue(macEnabled.subtitle().contains("Enabled for newly opened"));

        // 3. Connected to Windows: toggle forced unchecked & disabled with OS label
        WorkspaceSettingsController.HostSudoUiState winUnsupported =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.FALSE, "windows", Boolean.FALSE);
        Assert.assertFalse(winUnsupported.toggleChecked());
        Assert.assertFalse(winUnsupported.toggleEnabled());
        Assert.assertEquals(
                winUnsupported.subtitle(), "Not supported on connected host OS (Windows)");

        // 4. Legacy systemd NoNewPrivileges=true warning when allowSudo=true
        WorkspaceSettingsController.HostSudoUiState legacyUnitWarn =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.TRUE, "linux", Boolean.TRUE);
        Assert.assertTrue(legacyUnitWarn.toggleChecked());
        Assert.assertTrue(legacyUnitWarn.toggleEnabled());
        Assert.assertTrue(legacyUnitWarn.subtitle().contains("NoNewPrivileges"));

        // 5. Diagnostic report includes ChaosTerminal header & Host OS / Sudo posture
        io.shafthq.chaosterm.core.WsEnvelope.ServerHealthSnapshot health =
                new io.shafthq.chaosterm.core.WsEnvelope.ServerHealthSnapshot(
                        "4.2.0",
                        12_000L,
                        "DIRECT_MTLS_1_3",
                        1,
                        32L * 1024L * 1024L,
                        256L * 1024L * 1024L,
                        2,
                        0,
                        0L,
                        0L,
                        true,
                        1_700_000_000_000L,
                        "OK",
                        10L,
                        Collections.singletonList("AUTH: ok"),
                        Boolean.TRUE,
                        Boolean.FALSE,
                        "linux",
                        Boolean.FALSE);
        DiagnosticRetrospectiveStore.updateLatestServerHealth(1_700_000_000_000L, health);
        DiagnosticRetrospectiveStore store = new DiagnosticRetrospectiveStore(null);
        String report = store.buildRedactedDiagnosticReport(null, "Direct LAN mTLS 1.3", 3L);
        Assert.assertTrue(report.contains("=== ChaosTerminal Diagnostics & Retrospectives ==="));
        Assert.assertTrue(report.contains("Host OS: linux · Sudo: disabled (supported)"));
    }

    @Test
    public void verifyFastPreAuthTunnelTimeoutAndPoisonedEndpointRejection() {
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://api.trycloudflare.com"), "");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("https://api.trycloudflare.com"), "");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://trycloudflare.com"), "");
        Assert.assertEquals(
                PhoneDeviceGuard.normalizeInternetWssEndpoint(
                        "https://link-revolutionary-knee-waters.trycloudflare.com"),
                "wss://link-revolutionary-knee-waters.trycloudflare.com");

        int cachedProbeSoTimeout =
                MtlsWsClient.computePreAuthHandshakeSoTimeoutMs(
                        MtlsWsClient.WSS_CACHED_TUNNEL_PROBE_TIMEOUT_MS);
        Assert.assertEquals(cachedProbeSoTimeout, MtlsWsClient.WSS_PRE_AUTH_HANDSHAKE_TIMEOUT_MS);
        Assert.assertTrue(
                cachedProbeSoTimeout <= 10_000,
                "Pre-auth handshake read timeout must never stall for 45s on dead Quick Tunnels");
        Assert.assertTrue(
                MtlsWsClient.isEphemeralQuickTunnelHost(
                        "bridge-letters-wells-roots.trycloudflare.com"));
        Assert.assertFalse(MtlsWsClient.isEphemeralQuickTunnelHost("term.automatest.org"));
    }

    @Test
    public void verifyViewportMetrics5ArgBinarySearchParity() {
        int[] widths = {320, 480, 720, 1080, 1440};
        int[] colsSet = {40, 80, 120, 160};
        float[] baseSps = {9.0f, 12.0f, 14.5f, 18.0f};
        float[] scaledDensities = {1.5f, 2.0f, 2.75f, 3.5f};
        for (int width : widths) {
            for (int cols : colsSet) {
                for (float baseSp : baseSps) {
                    for (float sd : scaledDensities) {
                        float solved =
                                ViewportMetricsCalculator.solveExactFitSp(
                                        width, cols, baseSp, sd, sd);
                        float maxClamped =
                                Math.max(ViewportMetricsCalculator.MIN_AUTO_FIT_SP, baseSp);
                        Assert.assertTrue(solved >= ViewportMetricsCalculator.MIN_AUTO_FIT_SP);
                        Assert.assertTrue(solved <= maxClamped + 1e-4f);
                        // Verify maximal feasible 0.02sp step matches exhaustive linear scan.
                        float expected = ViewportMetricsCalculator.MIN_AUTO_FIT_SP;
                        int lo = Math.round(ViewportMetricsCalculator.MIN_AUTO_FIT_SP * 50.0f);
                        int hi = Math.round(maxClamped * 50.0f);
                        for (int step = hi; step >= lo; step--) {
                            float cand = step * 0.02f;
                            float adv =
                                    ViewportMetricsCalculator.maxMonospaceCellAdvancePx(
                                            cand, sd, sd);
                            if (Math.ceil((double) adv * cols) <= width) {
                                expected = Math.min(maxClamped, cand);
                                break;
                            }
                        }
                        Assert.assertEquals(
                                solved,
                                expected,
                                1e-4f,
                                "w=" + width + " cols=" + cols + " base=" + baseSp + " sd=" + sd);
                    }
                }
            }
        }
    }

    @Test
    public void verifyDiagnosticRetrospectiveStoreAsyncFlushAndClearOrdering() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-diag-async-");
        try {
            DiagnosticRetrospectiveStore store =
                    new DiagnosticRetrospectiveStore(tmpDir.toFile());
            for (int i = 0; i < 5; i++) {
                store.appendEntry(1_700_000_000_000L + i, "test_cat", "event-" + i, "detail-" + i);
            }
            Assert.assertEquals(store.snapshotEntries().size(), 5);
            Assert.assertTrue(store.awaitPendingPersist(2_000L));
            Path logPath = tmpDir.resolve(DiagnosticRetrospectiveStore.DIAGNOSTICS_FILENAME);
            Assert.assertTrue(Files.isRegularFile(logPath));
            String persisted = Files.readString(logPath, StandardCharsets.UTF_8);
            Assert.assertTrue(persisted.contains("event-4"));

            // Clear queued right after append must win and leave no resurrected file.
            store.appendEntry(1_700_000_000_010L, "test_cat", "stale-before-clear", "");
            store.clearAll();
            Assert.assertTrue(store.awaitPendingPersist(2_000L));
            Assert.assertFalse(Files.exists(logPath));
            Assert.assertTrue(store.snapshotEntries().isEmpty());
        } finally {
            deleteDirQuietly(tmpDir.toFile());
        }
    }

    // assert-justified: #91 retires resolveDeepSubagentSnapshotAsync and SUBAGENT_SCAN_EXECUTOR in favor of lightweight synchronous roster cache
    @Test
    public void verifyLightweightSubagentRosterAndCachedRead() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sub-lite-1", "Orchestrator", "tmux", "~", "/bin/bash", true, 0, false);
        model.setActivityState(TerminalSessionModel.STATE_WORKING);
        String frame =
                "  • Agent(adversarial-reviewer: Lite Reviewer)\r\n"
                        + "Reading file · 12s\r\n"
                        + "· high · 1 subagent(s)\r\n";
        model.buffer().appendAnsi(frame);

        Assert.assertEquals(model.cachedSubagentSnapshot().activeCount(), 1);
        Assert.assertEquals(model.cachedActiveSubagentCount(), 1);

        // Same-size server roster update must not be masked by prior cached snapshot.
        model.updateSubagentRoster(
                1,
                0,
                List.of(
                        new io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo(
                                "AgentA", "m", "running", "1s", true)));
        Assert.assertEquals(model.cachedSubagents().get(0).name(), "AgentA");
        model.updateSubagentRoster(
                1,
                0,
                List.of(
                        new io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo(
                                "AgentB", "m", "running", "2s", true)));
        Assert.assertEquals(model.cachedSubagents().get(0).name(), "AgentB");
        Assert.assertTrue(
                model.cachedSubagentSnapshot().subagents().stream()
                        .anyMatch(s -> "AgentB".equals(s.name())),
                "Post-swap snapshot must reflect AgentB");
    }

    @Test
    public void testExplicitAttachAndTrickleReplayFreezeSelfExpireWithinHardCap() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-freeze-cap", "headed-term-1", "tmux", "~", "/bin/bash", true, 0, true, 80, 24);
        model.seedCachedRawAnsiTail(
                "3/8 steps · Running command...\r\n".getBytes(StandardCharsets.UTF_8));
        Assert.assertFalse(model.isHoldingFrozenViewport());

        // 1. Explicit attach armed without arriving replay stream must self-expire after REPLAY_IN_PROGRESS_MAX_NS
        model.armExplicitAttachReplay();
        Assert.assertTrue(model.isPendingExplicitAttachReset());
        Assert.assertTrue(model.isHoldingFrozenViewport());

        model.rewindReplayTimersForTest(TerminalSessionModel.REPLAY_IN_PROGRESS_MAX_NS + 10_000_000L, 0L);
        Assert.assertTrue(model.pollAndReleaseRedrawFreezeIfReady());
        Assert.assertFalse(model.isPendingExplicitAttachReset());
        Assert.assertFalse(model.isHoldingFrozenViewport());

        // 2. Multi-chunk trickling cellular replay must never hold frozen viewport past REPLAY_FREEZE_HARD_CAP_NS
        model.seedCachedRawAnsiTail(
                "3/8 steps · Running command...\r\n".getBytes(StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(7L);
        byte[] trickle = "chunk-1\r\n".getBytes(StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                7L, trickle, "", true, true, false, 80, 24, false, 0L, (long) trickle.length);
        Assert.assertTrue(model.isReplayInProgress());
        Assert.assertTrue(model.isHoldingFrozenViewport());

        // Idle age is only 100ms (trickle still arriving), but total wall-clock freeze exceeded 3.5s hard cap
        model.rewindReplayTimersForTest(100_000_000L, 50_000_000L);
        Assert.assertTrue(model.pollAndReleaseRedrawFreezeIfReady());
        Assert.assertFalse(model.isReplayInProgress());
        Assert.assertFalse(model.isHoldingFrozenViewport());
        Assert.assertTrue(model.snapshotDisplayLines().get(0).plainText().contains("chunk-1"));
    }

    @Test
    public void testOptimisticStopSuppressionFiltersUnrequestedBroadcastUntilAuthoritativeList() {
        List<io.shafthq.chaosterm.core.SessionSummary> serverListWithTerm2 =
                List.of(
                        new io.shafthq.chaosterm.core.SessionSummary(
                                "s1", "headed-term-1", "~", 80, 24, "/bin/bash", true, 1000L),
                        new io.shafthq.chaosterm.core.SessionSummary(
                                "s2", "term-2", "~", 68, 40, "/bin/bash", true, 2000L));
        java.util.Map<String, Long> stopped = new java.util.HashMap<>();
        long now = 10_000_000_000L;
        stopped.put("s2", Long.valueOf(now + MtlsWsClient.OPTIMISTIC_STOP_SUPPRESS_NS));

        // Unrequested broadcast SESSION_LIST (requestId == null) arriving 50ms after Kill Terminal must not resurrect s2
        List<io.shafthq.chaosterm.core.SessionSummary> filteredBroadcast =
                MtlsWsClient.filterOptimisticallyStoppedSummaries(
                        serverListWithTerm2, stopped, null, false, now + 50_000_000L);
        Assert.assertEquals(filteredBroadcast.size(), 1);
        Assert.assertEquals(filteredBroadcast.get(0).sessionId(), "s1");
        Assert.assertTrue(stopped.containsKey("s2"));

        // Authoritative stop-* response clears suppression cleanly
        List<io.shafthq.chaosterm.core.SessionSummary> afterStopList =
                List.of(
                        new io.shafthq.chaosterm.core.SessionSummary(
                                "s1", "headed-term-1", "~", 80, 24, "/bin/bash", true, 1000L));
        List<io.shafthq.chaosterm.core.SessionSummary> filteredAuth =
                MtlsWsClient.filterOptimisticallyStoppedSummaries(
                        afterStopList, stopped, "stop-42", false, now + 120_000_000L);
        Assert.assertEquals(filteredAuth.size(), 1);
        Assert.assertTrue(stopped.isEmpty());
    }

    @Test public void testLazyReplayResetQuietWatchAndForceRedraw() {
        TerminalSessionModel m = new TerminalSessionModel("s", "sh", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        m.applySessionOutputFrame(1L, "\033[20;1HBOT\033[?2026h".getBytes(java.nio.charset.StandardCharsets.UTF_8), "", false, false, false, 80, 24, false, 0L, 18L);
        Assert.assertTrue(m.buffer().isSyncOutputActive());
        m.onQuietWatchArmed();
        Assert.assertFalse(m.buffer().isSyncOutputActive());
        Assert.assertFalse(m.consumeNeedsSnapshotResyncIfReady(false));
        Assert.assertTrue(m.needsSnapshotResyncOnResume());
        Assert.assertTrue(m.consumeNeedsSnapshotResyncIfReady(true));
        Assert.assertFalse(m.consumeNeedsSnapshotResyncIfReady(true));

        m.prepareForReplayGeneration(2L);
        Assert.assertTrue(m.buffer().snapshotPlainText().contains("BOT"));
        m.onQuietWatchArmed();
        Assert.assertTrue(m.consumeNeedsSnapshotResyncIfReady(true));
        Assert.assertFalse(m.consumeNeedsSnapshotResyncIfReady(true));

        // Foreground watermark gap while awaiting replay immediately arms resync without requiring quiet-watch
        m.prepareForReplayGeneration(3L);
        m.applySessionOutputFrame(3L, "GAP".getBytes(java.nio.charset.StandardCharsets.UTF_8), "", false, false, false, 80, 24, false, 500L, 503L);
        Assert.assertTrue(m.needsSnapshotResyncOnResume());
        Assert.assertTrue(m.consumeNeedsSnapshotResyncIfReady(true));

        Assert.assertEquals(io.shafthq.chaosterm.core.WsEnvelopeCodec.decode(io.shafthq.chaosterm.core.WsEnvelopeCodec.encode(io.shafthq.chaosterm.core.WsEnvelope.sessionResize("r", "s", 80, 24, true))).forceRedraw(), Boolean.TRUE);
    }

    private static Properties loadPropertiesSafelyForTest(InputStream in) {
        Properties props = new Properties();
        if (in == null) {
            return props;
        }
        try {
            props.load(in);
        } catch (IOException | IllegalArgumentException ignored) {
            props.clear();
        }
        return props;
    }

    @Test
    public void onQuietWatchArmedResetsFullHistoryRequested() {
        TerminalSessionModel m =
                new TerminalSessionModel("sess-qw-1", "qw", "headed", "~", "/bin/bash", true, 0, false, 80, 24);
        m.armExplicitAttachReplay();
        Assert.assertTrue(m.hasRequestedFullHistory());
        m.onQuietWatchArmed();
        Assert.assertFalse(m.hasRequestedFullHistory());
    }
}
