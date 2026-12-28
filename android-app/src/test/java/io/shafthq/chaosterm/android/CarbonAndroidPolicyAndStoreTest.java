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
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(policy.isFgsRunning()).isTrue();

        // Simulate workstation clock lagging 180 seconds behind mobile wall clock (RETRO-CARBON-14)
        long clientWallNowMs = wallMs.get();
        long laggingServerNowMs = clientWallNowMs - 180_000L;
        policy.updateServerClockSample(laggingServerNowMs, clientWallNowMs);
        Assertions.assertThat(policy.hasServerClockOffset()).isTrue();
        Assertions.assertThat(policy.serverToClientClockOffsetMs()).isEqualTo(180_000L);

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
        Assertions.assertThat(liveAllowed).as("%s", "Calibrated server clock offset must prevent >90s workstation clock lag from dropping live alerts").isTrue();
        Assertions.assertThat(policy.highestObservedAlertSeq()).isEqualTo(11L);
        Assertions.assertThat(postedAlerts.size()).isEqualTo(1);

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
        Assertions.assertThat(staleAllowed).as("%s", "Genuinely stale alerts (>90s calibrated age) must be dropped").isFalse();
        Assertions.assertThat(policy.highestObservedAlertSeq()).isEqualTo(12L);
        Assertions.assertThat(postedAlerts.size()).isEqualTo(1);
    }

    @Test
    public void testTerminalLineCopyHelperCjkAndWideColumnContinuation() {
        // 20 CJK ideographs occupy 40 monospace columns despite having UTF-16 length == 20
        String twentyCjkChars = "漢字テスト文字列幅検証二十文字連続出力行";
        Assertions.assertThat(twentyCjkChars.length()).isEqualTo(20);
        Assertions.assertThat(TerminalLineCopyHelper.displayColumnWidth(twentyCjkChars)).isEqualTo(40);

        // Combining acute accent (U+0301) adds 0 display columns
        Assertions.assertThat(TerminalLineCopyHelper.displayColumnWidth("e\u0301")).isEqualTo(1);

        StyledLine row1 = plainStyledLine(1L, twentyCjkChars, false);
        StyledLine row2 = plainStyledLine(2L, "続行URLパラメータ", false);
        StyledLine row3 = plainStyledLine(3L, "short line", false);

        Assertions.assertThat(TerminalLineCopyHelper.isContinuationPair(row1, row2, 40)).as("%s", "40-column CJK row must trigger hard-wrap continuation at terminalCols=40").isTrue();
        Assertions.assertThat(TerminalLineCopyHelper.isContinuationPair(row2, row3, 40)).as("%s", "16-column row must not trigger hard-wrap continuation at terminalCols=40").isFalse();

        String smartJoined =
                TerminalLineCopyHelper.joinLines(
                        List.of(row1, row2, row3),
                        0,
                        2,
                        40,
                        TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART);
        Assertions.assertThat(smartJoined).isEqualTo(twentyCjkChars + "続行URLパラメータ\nshort line");
    }

    @Test
    public void testViewportMetricsUnifiedFiveRowFloorAndClamping() {
        Assertions.assertThat(ViewportMetricsCalculator.MIN_ROWS).isEqualTo(5);
        Assertions.assertThat(ViewportMetricsCalculator.MAX_ROWS).isEqualTo(200);
        Assertions.assertThat(ViewportMetricsCalculator.MIN_COLS).isEqualTo(20);
        Assertions.assertThat(ViewportMetricsCalculator.MAX_COLS).isEqualTo(240);
        Assertions.assertThat(ViewportMetricsCalculator.MIN_ROWS).isEqualTo(AnsiTerminalBuffer.MIN_TERMINAL_ROWS);

        Assertions.assertThat(ViewportMetricsCalculator.clampRows(2)).isEqualTo(5);
        Assertions.assertThat(ViewportMetricsCalculator.clampRows(500)).isEqualTo(200);
        Assertions.assertThat(ViewportMetricsCalculator.clampCols(8)).isEqualTo(20);
        Assertions.assertThat(ViewportMetricsCalculator.clampCols(400)).isEqualTo(240);

        // Compact split-screen height with IME open should clamp cleanly to 5 rows (not 8)
        int rows = ViewportMetricsCalculator.computeRowsForFontSp(40, 12.0f, 3.0f, 3.0f);
        Assertions.assertThat(rows).isEqualTo(5);
    }

    @Test
    public void testAndroidLockConfigRedirectSchemeAndPbkdf2Bounds() {
        // Construct synthetic client ID dynamically so zero literal OAuth patterns exist in repo
        String prefix = "123456" + "7890-abcdef123";
        String suffix = ".apps.exampleoidc.com";
        String reversePrefix = "com.exampleoidc.apps.";

        String derived =
                AndroidLockConfig.deriveReverseDnsRedirectScheme(
                        prefix + suffix, AndroidLockConfig.OIDC_REDIRECT_SCHEME);
        Assertions.assertThat(derived).isEqualTo(reversePrefix + prefix);

        Assertions.assertThat(AndroidLockConfig.deriveReverseDnsRedirectScheme(
                        AndroidLockConfig.OIDC_CLIENT_ID,
                        AndroidLockConfig.OIDC_REDIRECT_SCHEME)).isEqualTo(AndroidLockConfig.OIDC_REDIRECT_SCHEME);
        Assertions.assertThat(AndroidLockConfig.deriveReverseDnsRedirectScheme(
                        "", AndroidLockConfig.OIDC_REDIRECT_SCHEME)).isEqualTo(AndroidLockConfig.OIDC_REDIRECT_SCHEME);

        Assertions.assertThat(AndroidLockConfig.sanitizePbkdf2Iterations("50000")).isEqualTo(LockHashEngine.PBKDF2_MIN_ITERATIONS);
        Assertions.assertThat(AndroidLockConfig.sanitizePbkdf2Iterations("5000000")).isEqualTo(LockHashEngine.PBKDF2_MAX_ITERATIONS);
        Assertions.assertThat(AndroidLockConfig.sanitizePbkdf2Iterations("310000")).isEqualTo(310_000);
        Assertions.assertThat(AndroidLockConfig.clampPbkdf2Iterations(10_000)).isEqualTo(LockHashEngine.PBKDF2_MIN_ITERATIONS);
    }

    @Test
    public void testAndroidLockConfigLoadPropertiesSafelyFailsClosedOnMalformedUnicodeEscape() {
        byte[] malformedMidStream =
                "DEFAULT_CHAOS_HOST=evil.example\nBROKEN=\\u12ZZ\nLOCKED_PRODUCTION_BUILD=true\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Properties midProps = loadPropertiesSafelyForTest(new ByteArrayInputStream(malformedMidStream));
        Assertions.assertThat(midProps.isEmpty()).isTrue();
        AndroidLockConfig midCfg = AndroidLockConfig.fromProperties(midProps);
        Assertions.assertThat(midCfg.defaultServerHost()).isEqualTo(AndroidLockConfig.DEFAULT_CHAOS_HOST);
        Assertions.assertThat(midCfg.pinnedServerSpkiSha256Hex()).isEqualTo(AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX);
        Assertions.assertThat(midCfg.lockedProductionBuild()).isEqualTo(AndroidLockConfig.LOCKED_PRODUCTION_BUILD);

        byte[] truncatedEscape = "BROKEN=\\u12".getBytes(StandardCharsets.ISO_8859_1);
        Assertions.assertThat(loadPropertiesSafelyForTest(new ByteArrayInputStream(truncatedEscape)).isEmpty()).isTrue();

        InputStream failingStream =
                new InputStream() {
                    @Override
                    public int read() throws IOException {
                        throw new IOException("simulated read failure");
                    }
                };
        Assertions.assertThat(loadPropertiesSafelyForTest(failingStream).isEmpty()).isTrue();
        Assertions.assertThat(loadPropertiesSafelyForTest(null).isEmpty()).isTrue();

        byte[] valid =
                "DEFAULT_CHAOS_HOST=10.10.10.5\nDEFAULT_CHAOS_PORT=9444\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Properties validProps = loadPropertiesSafelyForTest(new ByteArrayInputStream(valid));
        AndroidLockConfig validCfg = AndroidLockConfig.fromProperties(validProps);
        Assertions.assertThat(validCfg.defaultServerHost()).isEqualTo("10.10.10.5");
        Assertions.assertThat(validCfg.defaultServerPort()).isEqualTo(9444);
    }

    @Test
    public void testAndroidLockConfigLoadFromAssetsFailsClosedOnCorruptExistingAsset() {
        // Missing asset in dev/unsealed build preserves compile-time defaults.
        AndroidLockConfig missingCfg =
                AndroidLockConfig.loadFromAssets(
                        name -> {
                            throw new FileNotFoundException(name);
                        });
        Assertions.assertThat(missingCfg.defaultServerHost()).isEqualTo(AndroidLockConfig.DEFAULT_CHAOS_HOST);
        Assertions.assertThat(missingCfg.defaultServerPort()).isEqualTo(AndroidLockConfig.DEFAULT_CHAOS_PORT);
        Assertions.assertThat(missingCfg.lockedProductionBuild()).isEqualTo(AndroidLockConfig.LOCKED_PRODUCTION_BUILD);

        // Valid existing asset loads normally.
        byte[] valid =
                "DEFAULT_CHAOS_HOST=10.20.30.40\nDEFAULT_CHAOS_PORT=9445\nLOCKED_PRODUCTION_BUILD=true\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        AndroidLockConfig loadedCfg =
                AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(valid));
        Assertions.assertThat(loadedCfg.defaultServerHost()).isEqualTo("10.20.30.40");
        Assertions.assertThat(loadedCfg.defaultServerPort()).isEqualTo(9445);
        Assertions.assertThat(loadedCfg.lockedProductionBuild()).isTrue();

        // Malformed Unicode escape in an existing asset MUST fail closed.
        byte[] malformed =
                "DEFAULT_CHAOS_HOST=evil.example\nBROKEN=\\u12ZZ\n"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(malformed)));

        // Truncated escape in an existing asset MUST fail closed.
        byte[] truncated = "BROKEN=\\u12".getBytes(StandardCharsets.ISO_8859_1);
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(truncated)));

        // Binary NUL content in an existing asset MUST fail closed.
        byte[] binary = new byte[] {'A', '=', '1', 0, 'B'};
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(binary)));

        // Oversized existing asset MUST fail closed.
        byte[] oversized = new byte[AndroidLockConfig.MAX_LOCK_ASSET_BYTES + 1];
        java.util.Arrays.fill(oversized, (byte) 'a');
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(oversized)));

        // Non-FileNotFoundException IOException on open MUST fail closed.
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() ->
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
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> failingStream));

        // Null stream returned for existing asset MUST fail closed.
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> null));

        // 0-byte, whitespace-only, comment-only, and ASCII control-byte assets MUST fail closed.
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(new byte[0])));
        byte[] wsOnly = "   \r\n\t  \n".getBytes(StandardCharsets.ISO_8859_1);
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(wsOnly)));
        byte[] commentsOnly = "# comment only\n".getBytes(StandardCharsets.ISO_8859_1);
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() ->
                        AndroidLockConfig.loadFromAssets(
                                name -> new ByteArrayInputStream(commentsOnly)));
        for (String degenerate : new String[] {"=", "   =   \n", ":\n", "=value\n"}) {
            byte[] raw = degenerate.getBytes(StandardCharsets.ISO_8859_1);
            Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(raw)));
        }
        for (int bad : new int[] {0x01, 0x1B, 0x7F}) {
            byte[] ctrl = new byte[] {'A', '=', (byte) bad, '1'};
            Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> AndroidLockConfig.loadFromAssets(name -> new ByteArrayInputStream(ctrl)));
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
            Assertions.assertThat(prefs).isNotNull();
            Assertions.assertThat(prefs.baseFontSp()).isCloseTo(13.0f, Assertions.within(0.01f));
            Assertions.assertThat(prefs.scalePolicy()).isEqualTo(ViewportMetricsCalculator.ScalePolicy.ALWAYS_SYNC_ON_FOCUS);
            Assertions.assertThat(prefs.lastActiveSessionId()).isEqualTo("sid-good");
            Assertions.assertThat(prefs.autoFollowEnabled()).isFalse();
            Assertions.assertThat(prefs.scrollbackMaxLines()).isEqualTo(50_000);
            Assertions.assertThat(prefs.keepaliveProfile()).isEqualTo(TerminalSessionDiskCache.KeepaliveProfile.FAST_ROAMING);
            Assertions.assertThat(prefs.defaultRawInputMode()).isTrue();

            List<TerminalSessionDiskCache.CachedSessionEntry> loaded = cache.loadSessions();
            Assertions.assertThat(loaded.size()).as("%s", "Valid session must survive sibling entry corruption").isEqualTo(1);
            Assertions.assertThat(cacheFile.isFile()).as("%s", "Cache file must not be deleted on single-entry fault").isTrue();
            TerminalSessionDiskCache.CachedSessionEntry good = loaded.get(0);
            Assertions.assertThat(good.sessionId()).isEqualTo("sid-good");
            Assertions.assertThat(good.serverRows()).as("%s", "6-row session (>=5 floor) must be preserved").isEqualTo(6);
            Assertions.assertThat(good.outputWatermark()).isEqualTo(987_654L);
            Assertions.assertThat(new String(good.rawAnsiTail(), StandardCharsets.UTF_8)).isEqualTo("Hello Chaos");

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
            Assertions.assertThat(liveModel.outputWatermark()).isEqualTo(7L);
            String sigBefore =
                    TerminalSessionDiskCache.computeSnapshotSignature(List.of(liveModel), prefs);
            Assertions.assertThat(sigBefore.contains("sid-sync")).isTrue();
            cache.saveSessionsNow(List.of(liveModel), prefs);

            List<TerminalSessionDiskCache.CachedSessionEntry> reloaded = cache.loadSessions();
            Assertions.assertThat(reloaded.size()).isEqualTo(1);
            Assertions.assertThat(reloaded.get(0).sessionId()).isEqualTo("sid-sync");
            Assertions.assertThat(reloaded.get(0).outputWatermark()).isEqualTo(7L);
            Assertions.assertThat(reloaded.get(0).serverRows()).isEqualTo(7);

            SessionNameStore.resetForTesting();
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "Locked Tab", true);
            Assertions.assertThat(SessionNameStore.getCustomName(null, "sid-sync")).isEqualTo("Locked Tab");
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "", false);
            Assertions.assertThat(SessionNameStore.getCustomName(null, "sid-sync")).isNull();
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
            Assertions.assertThat(scrubbed.contains(leak)).as("%s", "Android DiagnosticRetrospectiveStore leaked " + leak + ": " + scrubbed).isFalse();
        }
        Assertions.assertThat(scrubbed.contains("<redacted-jwt>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-email>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-mac>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-url>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-ip>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-token>")).isTrue();
        Assertions.assertThat(scrubbed.contains("<redacted-secret>")).isTrue();
        Assertions.assertThat(scrubbed.contains("ts=12:34:56")).isTrue();
        Assertions.assertThat(DiagnosticRetrospectiveStore.sanitizeZeroPii(scrubbed)).isEqualTo(scrubbed);

        Path tempDir = Files.createTempDirectory("cpt_sl4a_diag_test_");
        try {
            File sessionCacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            Files.writeString(
                    sessionCacheFile.toPath(), "{\"version\":3}", StandardCharsets.UTF_8);
            TerminalSessionDiskCache diskCache = new TerminalSessionDiskCache(sessionCacheFile);
            DiagnosticRetrospectiveStore store =
                    new DiagnosticRetrospectiveStore(tempDir.toFile());

            // Unarmed startup check must NOT touch session_cache_v3.json
            Assertions.assertThat(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache)).isFalse();
            Assertions.assertThat(sessionCacheFile.isFile()).isTrue();

            // Armed breadcrumb simulates a crash mid-cache-restore -> must quarantine session_cache_v3.json
            store.armCacheRestoreBreadcrumb();
            Assertions.assertThat(store.isCacheRestoreArmed()).isTrue();
            Assertions.assertThat(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache)).isTrue();
            Assertions.assertThat(store.isCacheRestoreArmed()).isFalse();
            Assertions.assertThat(sessionCacheFile.exists()).isFalse();
            Assertions.assertThat(store.snapshotEntries().size()).isEqualTo(1);
            Assertions.assertThat(store.snapshotEntries().get(0).category()).isEqualTo("cache_quarantine");
            Assertions.assertThat(store.awaitPendingPersist(2_000L)).isTrue();
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    @Test
    public void testPhoneDeviceGuardNormalizeInternetWssEndpoint() {
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("https://tunnel.example.invalid")).isEqualTo("wss://tunnel.example.invalid");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://tunnel.example.invalid/ws")).isEqualTo("wss://tunnel.example.invalid/ws");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("10.0.0.5")).isEqualTo("");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("   ")).isEqualTo("");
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
        Assertions.assertThat(sessionsById.containsKey("sid-off")).isTrue();
        Assertions.assertThat(pendingCatchup.contains("sid-off")).isTrue();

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
        Assertions.assertThat(sessionsById.containsKey("sid-off")).as("%s", "Stage5-A01: Unrequested SESSION_LIST must not evict pending offline catch-up session").isTrue();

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
        Assertions.assertThat(retained.outputWatermark()).isEqualTo(46L);
        Assertions.assertThat(retained.buffer().snapshotPlainText().contains("FINAL_OFFLINE_OUTPUT")).isTrue();
        pendingCatchup.remove("sid-off");
        retained.markExited(0);
        Assertions.assertThat(retained.running()).isFalse();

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
        Assertions.assertThat(pendingCatchup.isEmpty()).isTrue();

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
        Assertions.assertThat(regressed.outputWatermark()).isEqualTo(500L);
        Assertions.assertThat(regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE")).isTrue();

        regressed.onWatermarkedReplayComplete(2L, false, 0L, 80, 24, false);
        Assertions.assertThat(regressed.outputWatermark()).as("%s", "Stage5-A02: endOffset=0L regression must reset watermark to 0L").isEqualTo(0L);
        Assertions.assertThat(regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE")).as("%s", "Stage5-A02: Stale pre-restart terminal buffer must be cleared on watermark regression").isFalse();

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
        Assertions.assertThat(regressed.outputWatermark()).isEqualTo(24L);
        Assertions.assertThat(regressed.buffer().snapshotPlainText().contains("FRESH_LIVE_AFTER_RESET")).as("%s", "Stage5-A02: Live post-reset output below old watermark must render").isTrue();

        // Stage5-A04: Cold-start 64 KiB disk tail with 400 KiB watermark MUST keep partialReplay=true across delta catch-up
        byte[] capped64k = new byte[64 * 1024];
        Assertions.assertThat(MtlsWsClient.isPartialDiskSnapshot(400_000L, capped64k)).isTrue();
        Assertions.assertThat(MtlsWsClient.isPartialDiskSnapshot(1_024L, new byte[1_024])).isFalse();
        TerminalSessionModel coldPartial =
                new TerminalSessionModel(
                        "sid-cold", "cold", "pty", "/tmp", "/bin/bash", true, 0, true, 80, 24);
        coldPartial.updateOutputWatermark(400_000L);
        // Non-replay delta catchup (wasReplaying == false, partial == false) must NOT clear partialReplay!
        coldPartial.onWatermarkedReplayComplete(1L, false, 400_128L, 80, 24, false);
        Assertions.assertThat(coldPartial.partialReplay()).as("%s", "Stage5-A04: Non-replay delta catch-up must preserve partialReplay=true from truncated disk cache").isTrue();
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
        Assertions.assertThat(coldPartial.partialReplay()).as("%s", "Stage5-A04: Full isReplay=true attach must clear partialReplay=false").isFalse();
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
            Assertions.assertThat(workerBlocked.await(2, TimeUnit.SECONDS)).isTrue();

            // 1. Queue stalePrefs async BEFORE synchronous saveSessionsNow(freshPrefs)
            cache.savePrefsAsync(stalePrefs);
            cache.saveSessionsNow(Collections.emptyList(), freshPrefs);
            releaseWorker.countDown();
            Assertions.assertThat(cache.awaitPendingAsyncFlush(3_000L)).isTrue();

            TerminalSessionDiskCache.WorkspacePrefs loaded = cache.loadPrefs();
            Assertions.assertThat(loaded.lastActiveSessionId()).as("%s", "Stage5-A03: Stale queued savePrefsAsync must not overwrite newer synchronous saveSessionsNow").isEqualTo("fresh-tab");
            Assertions.assertThat(loaded.baseFontSp()).isCloseTo(16.0f, Assertions.within(0.01f));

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
            Assertions.assertThat(workerBlocked2.await(2, TimeUnit.SECONDS)).isTrue();

            cache.savePrefsAsync(stalePrefs);
            cache.clearNow();
            Assertions.assertThat(cacheFile.exists()).isFalse();
            releaseWorker2.countDown();
            Assertions.assertThat(cache.awaitPendingAsyncFlush(3_000L)).isTrue();
            Assertions.assertThat(cacheFile.exists()).as("%s", "Stage5-A03: Queued savePrefsAsync before clearNow() must never resurrect session_cache_v3.json").isFalse();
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

        Assertions.assertThat(buf.enqueue("sess-old", first, 1_000_000_000L)).isTrue();
        Assertions.assertThat(buf.enqueue("sess-live", second, 4_000_000_000L)).isTrue();

        java.util.List<MtlsWsClient.QueuedSessionInput> flushed =
                buf.drainValid(7_500_000_000L, java.util.Set.of("sess-live"), "sess-live");
        Assertions.assertThat(flushed.size()).isEqualTo(1);
        Assertions.assertThat(flushed.get(0).sessionId()).isEqualTo("sess-live");
        Assertions.assertThat(new String(flushed.get(0).utf8Bytes(), java.nio.charset.StandardCharsets.UTF_8)).isEqualTo("pwd\n");
        Assertions.assertThat(buf.size()).isEqualTo(0);
    }

    @Test
    public void testFrozenPreReplayViewportHoldsCachedScreenUntilFinishReplay() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-15", "chaos-shell", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        model.seedCachedRawAnsiTail(
                "cached-prompt$ make test\r\nBUILD SUCCESS".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();

        model.prepareForReplayGeneration(2L);
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();
        String frozenSnap = model.snapshotDisplayLines().get(0).plainText();
        Assertions.assertThat(frozenSnap.contains("cached-prompt$ make test")).isTrue();

        byte[] chunk1 = "replaying-line-1\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(2L, chunk1, "", true, false, false, 80, 24, false, 0L, (long) chunk1.length);
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();
        Assertions.assertThat(model.snapshotDisplayLines().get(0).plainText().contains("cached-prompt$")).isTrue();

        byte[] chunk2 = "live-bottom-ready$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                2L, chunk2, "", true, false, true, 80, 24, false, (long) chunk1.length, (long) (chunk1.length + chunk2.length));
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();
        String finalText = model.buffer().snapshotPlainText();
        Assertions.assertThat(finalText.contains("live-bottom-ready$")).isTrue();
    }

    @Test
    public void testFrozenPreReplayViewportClearedOnDisconnectAndQuietWatch() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-15b", "chaos-shell", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        model.seedCachedRawAnsiTail(
                "stale-prompt$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(10L);
        Assertions.assertThat(model.isReplayInProgress()).isTrue();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();

        model.onTransportDisconnected();
        Assertions.assertThat(model.isReplayInProgress()).isFalse();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();

        model.seedCachedRawAnsiTail(
                "stale-prompt-2$ ".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(11L);
        Assertions.assertThat(model.isReplayInProgress()).isTrue();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();

        model.onQuietWatchArmed();
        Assertions.assertThat(model.isReplayInProgress()).isFalse();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();
    }

    @Test
    public void testReconnectInputBufferByteCapEvictsOldestFifoAndClearResets() {
        MtlsWsClient.ReconnectInputBuffer buf =
                new MtlsWsClient.ReconnectInputBuffer(256, 5_000_000_000L);
        byte[] first = new byte[150];
        java.util.Arrays.fill(first, (byte) 'a');
        byte[] second = new byte[150];
        java.util.Arrays.fill(second, (byte) 'b');

        Assertions.assertThat(buf.enqueue("s1", first, 100L)).isTrue();
        Assertions.assertThat(buf.enqueue("s1", second, 200L)).isTrue();
        Assertions.assertThat(buf.size()).isEqualTo(1);

        List<MtlsWsClient.QueuedSessionInput> drained =
                buf.drainValid(300L, Set.of("s1"), "s1");
        Assertions.assertThat(drained.size()).isEqualTo(1);
        Assertions.assertThat(drained.get(0).utf8Bytes()).isEqualTo(second);
        Assertions.assertThat(buf.size()).isEqualTo(0);

        Assertions.assertThat(buf.enqueue("s1", "hi".getBytes(StandardCharsets.UTF_8), 400L)).isTrue();
        Assertions.assertThat(buf.size()).isEqualTo(1);
        buf.clear();
        Assertions.assertThat(buf.size()).isEqualTo(0);
        Assertions.assertThat(buf.drainValid(500L, Set.of("s1"), "s1").isEmpty()).isTrue();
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
        Assertions.assertThat(preEraseCount >= 120).as("%s", "Expected >=120 initial lines, got " + preEraseCount).isTrue();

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
        Assertions.assertThat(model.isHoldingRedrawFreeze()).isTrue();
        List<StyledLine> duringChunk1 = model.snapshotDisplayLines();
        Assertions.assertThat(duringChunk1.size()).isEqualTo(preEraseCount);
        Assertions.assertThat(duringChunk1.get(0).plainText()).isEqualTo("line-1");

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
        Assertions.assertThat(model.pollAndReleaseRedrawFreezeIfReadyAt(futureMs)).isTrue();
        Assertions.assertThat(model.isHoldingRedrawFreeze()).isFalse();
        List<StyledLine> finalLines = model.snapshotDisplayLines();
        Assertions.assertThat(finalLines.size() >= 125).as("%s", "Expected >=125 final lines, got " + finalLines.size()).isTrue();
        Assertions.assertThat(finalLines.get(0).plainText()).isEqualTo("redrawn-line-1");
    }

    @Test
    public void testMultilineComposerDefaultV401MigrationEnterNewlineAndEscapedSend() throws Exception {
        // 1. Fresh install WorkspacePrefs defaults to ⏎ Line composer mode (defaultRawInputMode == false)
        Path tempDir = Files.createTempDirectory("cpt_v401_composer_test_");
        try {
            TerminalSessionDiskCache freshCache =
                    new TerminalSessionDiskCache(tempDir.resolve("session_cache_v3.json").toFile());
            Assertions.assertThat(freshCache.loadPrefs().defaultRawInputMode()).as("%s", "Fresh WorkspacePrefs must default to ⏎ Line composer mode (rawInputMode=false)").isFalse();
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }

        // 2. One-time v4.0.1 migration switches v4.0.0 installs with persisted rawInputMode=true to ⏎ Line once
        AtomicLong migrationRuns = new AtomicLong(0L);
        boolean firstLaunchRawMode =
                TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        true, false, migrationRuns::incrementAndGet);
        Assertions.assertThat(firstLaunchRawMode).as("%s", "First launch of v4.0.1 must migrate persisted v4.0.0 rawInputMode=true to ⏎ Line mode").isFalse();
        Assertions.assertThat(migrationRuns.get()).isEqualTo(1L);

        // Subsequent v4.0.1 launches after migration flag is set preserve explicit user choice
        Assertions.assertThat(TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        false, true, migrationRuns::incrementAndGet)).isFalse();
        Assertions.assertThat(TerminalKeyDockController.resolveStartupRawInputModeWithV401Migration(
                        true, true, migrationRuns::incrementAndGet)).isTrue();
        Assertions.assertThat(migrationRuns.get()).as("%s", "One-time v4.0.1 migration callback must not re-fire once alreadyMigratedV401=true").isEqualTo(1L);

        // 3. Multiline composer InputType, IME_FLAG_NO_ENTER_ACTION, and maxLines=5 invariants
        Assertions.assertThat(TerminalKeyDockController.LINE_COMPOSER_MAX_LINES).isEqualTo(5);
        int inputType = TerminalKeyDockController.LINE_COMPOSER_MULTILINE_INPUT_TYPE;
        Assertions.assertThat(inputType & InputType.TYPE_CLASS_TEXT).isNotEqualTo(0);
        Assertions.assertThat(inputType & InputType.TYPE_TEXT_FLAG_MULTI_LINE).isNotEqualTo(0);
        Assertions.assertThat(inputType & InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).isNotEqualTo(0);

        int imeOpts = TerminalKeyDockController.LINE_COMPOSER_IME_OPTIONS;
        Assertions.assertThat(imeOpts & EditorInfo.IME_FLAG_NO_ENTER_ACTION).isNotEqualTo(0);
        Assertions.assertThat(imeOpts & EditorInfo.IME_MASK_ACTION).as("%s", "Composer imeOptions must not advertise IME_ACTION_SEND or IME_ACTION_DONE").isEqualTo(EditorInfo.IME_ACTION_NONE);

        // 4. Keyboard Enter in ⏎ Line mode (plain or Shift+Enter) strictly inserts '\n', never submits
        Assertions.assertThat(TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, ModifierStateMachine.Chord.NONE)).isEqualTo(TerminalKeyDockController.EnterKeyDisposition.INSERT_COMPOSER_NEWLINE);
        Assertions.assertThat(TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, new ModifierStateMachine.Chord(false, false, true))).isEqualTo(TerminalKeyDockController.EnterKeyDisposition.INSERT_COMPOSER_NEWLINE);
        Assertions.assertThat(TerminalKeyDockController.classifyEnterKeyDisposition(
                        true, ModifierStateMachine.Chord.NONE)).isEqualTo(TerminalKeyDockController.EnterKeyDisposition.DISPATCH_RAW_PTY_ENTER);
        Assertions.assertThat(TerminalKeyDockController.classifyEnterKeyDisposition(
                        false, new ModifierStateMachine.Chord(true, false, false))).isEqualTo(TerminalKeyDockController.EnterKeyDisposition.DISPATCH_RAW_PTY_ENTER);

        // 5. Explicit Send button wire framing: empty -> bare "\r"; control-only -> empty; single-line unwrapped;
        //    multiline -> real '\n' newlines (wrapped in DECSET 2004 bracketed paste when session supports it) + "\r"
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames(null, true)).isEqualTo(List.of("\r"));
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("", true)).isEqualTo(List.of("\r"));
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("\n\r\n", true)).isEqualTo(List.of("\r"));
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("\u0003\033", true)).isEqualTo(List.of());
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("\u0003\n", true)).isEqualTo(List.of());
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("a\u0003\nb", true)).isEqualTo(List.of("\033[200~a\nb\033[201~", "\r"));
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("git status", true)).isEqualTo(List.of("git status", "\r"));
        Assertions.assertThat(TerminalKeyDockController.buildLineComposerSendWireFrames("git status\n", false)).isEqualTo(List.of("git status", "\r"));

        String multilineDraft = "First line\nSecond line\r\nThird line\n";
        List<String> rawFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(multilineDraft, false);
        Assertions.assertThat(rawFrames).isEqualTo(List.of("First line\nSecond line\nThird line", "\r"));
        Assertions.assertThat(rawFrames.get(0).contains("\\n")).isFalse();
        Assertions.assertThat(rawFrames.get(0).indexOf('\r')).isEqualTo(-1);

        List<String> bracketedFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(multilineDraft, true);
        Assertions.assertThat(bracketedFrames).isEqualTo(List.of("\033[200~First line\nSecond line\nThird line\033[201~", "\r"));
        Assertions.assertThat(bracketedFrames.get(0).contains("\\n")).isFalse();

        String shellScriptDraft =
                "cd /workspace/project\n\n# Comment line must not swallow commands\n"
                        + "if [ -d .git ]; then\n  python3 - << 'EOF'\nprint(\"ok\\n\")\nEOF\nfi\n";
        List<String> scriptFrames =
                TerminalKeyDockController.buildLineComposerSendWireFrames(shellScriptDraft, true);
        Assertions.assertThat(scriptFrames.size()).isEqualTo(2);
        Assertions.assertThat(scriptFrames.get(0).startsWith("\033[200~cd /workspace/project\n\n# Comment")).isTrue();
        Assertions.assertThat(scriptFrames.get(0).contains("print(\"ok\\n\")\nEOF\nfi\033[201~")).isTrue();
        Assertions.assertThat(scriptFrames.get(1)).isEqualTo("\r");

        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/bash", "/bin/bash")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("agy", "/bin/bash")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("grok", "/bin/bash")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "cmd.exe")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", "cmd.exe")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "/mnt/c/Program Files/PowerShell/7/pwsh.exe", "/bin/sh")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("bash -c mytool.exe", "/bin/sh")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh", "/bin/sh")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh -c foo.exe", "/bin/sh")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/bin/sh -c /tmp/pwsh.exe", "/bin/sh")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("/usr/bin/cat ./claude.exe", "/bin/sh")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat C:\\Program Files\\pwsh.exe", "cmd.exe")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat pwsh.exe", "cmd.exe")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\run.bat subdir\\pwsh.exe", "cmd.exe")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Users\\\u0130\\pwsh.exe", "cmd.exe")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\app.exe.dir\\PWSH.EXE -NoLogo", "cmd.exe")).isTrue();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent(
                        "C:\\tools\\cat .\\claude.exe", "cmd.exe")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("\"\"", "cmd.exe")).isFalse();
        Assertions.assertThat(TerminalKeyDockController.matchesBracketedCapableShellOrAgent("cmd.exe", "cmd.exe")).isFalse();

        String echoSummary =
                TerminalKeyDockController.formatCommandEchoSummary(
                        TerminalKeyEncoder.normalizeComposerDraft(multilineDraft));
        Assertions.assertThat(echoSummary).isEqualTo("First line Second line Third line");
        Assertions.assertThat(echoSummary.indexOf('\n')).isEqualTo(-1);
    }

    @Test
    public void testUnifiedTerminalScrollControllerV410MigrationAndMobileSessionParity() {
        Assertions.assertThat(ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP).isEqualTo(13.0f);
        Assertions.assertThat(ViewportMetricsCalculator.MIN_AUTO_FIT_SP).isEqualTo(9.5f);
        AtomicLong migCount = new AtomicLong(0L);
        ViewportScrollAndZoomController.StartupFontMigrationResult mig =
                ViewportScrollAndZoomController.resolveStartupFontAndPolicyWithV410Migration(
                        11.5f,
                        ViewportMetricsCalculator.ScalePolicy.LOCK_AUTO_FIT,
                        false,
                        migCount::incrementAndGet);
        Assertions.assertThat(mig.migrated()).isTrue();
        Assertions.assertThat(mig.baseFontSp()).isEqualTo(13.0f);
        Assertions.assertThat(mig.scalePolicy()).isEqualTo(ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT);
        Assertions.assertThat(migCount.get()).isEqualTo(1L);

        TerminalSessionModel mobileSpawnedTmux =
                new TerminalSessionModel("sess-mob-1", "term-1", "tmux", "~", "/bin/bash", true, 0, false, 68, 28);
        mobileSpawnedTmux.setMobileOriginSession(true);
        Assertions.assertThat(mobileSpawnedTmux.isDesktopSharedSession()).isFalse();
        TerminalSessionModel desktopTmux =
                new TerminalSessionModel("tmux:work", "work", "tmux", "~", "/bin/bash", true, 0, false, 120, 36);
        Assertions.assertThat(desktopTmux.isDesktopSharedSession()).isTrue();

        io.shafthq.chaosterm.core.TerminalScrollController ctrl =
                new io.shafthq.chaosterm.core.TerminalScrollController();
        Assertions.assertThat(ctrl.onColdLaunch(true)).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.pendingPostReplayPin()).isTrue();
        Assertions.assertThat(ctrl.onReplaySettled()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.pendingPostReplayPin()).isFalse();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        Assertions.assertThat(ctrl.mode()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(5, false)).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(5);
        Assertions.assertThat(ctrl.onUserPromptSubmitted()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.mode()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.Mode.FOLLOWING_TAIL);
    }

    @Test
    public void testPermanentNormalListViewScrollingGesturePauseAndAnchorPreservationV402() {
        // 1. stackFromBottom is permanently false; bottom offset math is strictly finite (never -99999)
        Assertions.assertThat(ViewportScrollAndZoomController.PERMANENT_STACK_FROM_BOTTOM).as("%s", "ListView stackFromBottom must remain permanently false to prevent AOSP resetList() jump to index 0").isFalse();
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
        Assertions.assertThat(beforeEviction.get(80).lineNumber()).isEqualTo(180L);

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
        Assertions.assertThat(TerminalSessionAdapter.resolveAnchoredPosition(afterBottomAppend, 80, 180L)).as("%s", "Bottom append without eviction must keep exact index 80").isEqualTo(80);

        // Ring-buffer top eviction drops 35 oldest lines (100..134): lineNumber 180 shifts to index 45 (never 0!)
        List<StyledLine> afterTopEviction = new ArrayList<>(afterBottomAppend.subList(35, afterBottomAppend.size()));
        int resolvedAfterEviction =
                TerminalSessionAdapter.resolveAnchoredPosition(afterTopEviction, 80, 180L);
        Assertions.assertThat(resolvedAfterEviction).isEqualTo(45);
        Assertions.assertThat(afterTopEviction.get(resolvedAfterEviction).lineNumber()).isEqualTo(180L);
        Assertions.assertThat(resolvedAfterEviction).as("%s", "Scrollback eviction must never jump mid-history user to index 0").isNotEqualTo(0);

        // 3. Touch/fling scroll pause defers dataset mutation mid-gesture and commits atomically at IDLE
        TerminalSessionAdapter.ScrollPauseCoordinator coordinator =
                new TerminalSessionAdapter.ScrollPauseCoordinator();
        TerminalSessionAdapter.ScrollPauseCoordinator.SubmitDisposition initDisp =
                coordinator.onSubmit("tab-a", beforeEviction);
        Assertions.assertThat(initDisp.shouldCommitNow()).isTrue();
        coordinator.forceCommitLines(initDisp.snapshotToCommit());
        Assertions.assertThat(coordinator.committedLines().size()).isEqualTo(200);

        coordinator.setScrollPaused(true);
        Assertions.assertThat(coordinator.isScrollPaused()).isTrue();
        TerminalSessionAdapter.ScrollPauseCoordinator.SubmitDisposition pausedDisp =
                coordinator.onSubmit("tab-a", afterBottomAppend);
        Assertions.assertThat(pausedDisp.shouldCommitNow()).isFalse();
        Assertions.assertThat(coordinator.hasPendingPausedUpdate()).isTrue();
        Assertions.assertThat(coordinator.committedLines().size()).as("%s", "Adapter count must stay immutable while touch drag or fling is active").isEqualTo(200);

        TerminalSessionAdapter.ScrollPauseCoordinator.UnpauseFlush flush =
                coordinator.setScrollPaused(false);
        Assertions.assertThat(flush.flushLines()).isTrue();
        coordinator.forceCommitLines(flush.latestLines());
        Assertions.assertThat(coordinator.isScrollPaused()).isFalse();
        Assertions.assertThat(coordinator.hasPendingPausedUpdate()).isFalse();
        Assertions.assertThat(coordinator.committedLines().size()).as("%s", "Deferred output lines must flush cleanly as soon as scroll state returns to IDLE").isEqualTo(225);
    }

    @Test
    public void testPromptAndImeMultiChunk1200LineCsi3jRedrawNeverTransportsNearTopV403() {
        // -------------------------------------------------------------------------
        // PART A: Prompt submission in a 1,200-line Codex CLI session ("sample-automation-tests")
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
            initial1200.append(String.format("orig-line-%04d: agent transcript row", i));
        }
        long tMs = 10_000L;
        model.feedLiveChunkAtForTest(
                initial1200.toString().getBytes(StandardCharsets.UTF_8), tMs);

        List<StyledLine> preEraseLines = model.snapshotDisplayLinesAt(tMs);
        Assertions.assertThat(preEraseLines.size()).isEqualTo(1200);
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
                chunkSb.append(String.format("rebuilt-line-%04d: updated agent row", emittedLines));
                emittedLines++;
            }
            model.feedLiveChunkAtForTest(
                    chunkSb.toString().getBytes(StandardCharsets.UTF_8), tMs);

            List<StyledLine> midStreamDisplay = model.snapshotDisplayLinesAt(tMs);
            Assertions.assertThat(midStreamDisplay.size() >= 1200).as("%s", "Prompt redraw chunk "
                            + c
                            + " must never expose truncated ~50-line list (got "
                            + midStreamDisplay.size()
                            + ")").isTrue();
        }

        // Advance past fast recovery once >= 1,200 lines arrived -> atomic swap to 1,220 lines
        tMs += 40L;
        Assertions.assertThat(model.isHoldingRedrawFreezeAt(tMs)).isFalse();
        List<StyledLine> rebuiltLines = model.snapshotDisplayLinesAt(tMs);
        Assertions.assertThat(rebuiltLines.size()).isEqualTo(1220);
        Assertions.assertThat(rebuiltLines.get(0).lineNumber() > oldMaxLineNum).as("%s", "CSI 3 J must mint brand-new lineNumbers > oldMaxLineNum").isTrue();

        // Net committed primary lines must be exact delta (+20), never +1,200 bogus 999+ new!
        Assertions.assertThat(model.consumeNewlyCommittedPrimaryLines()).isEqualTo(20);

        // Viewer at bottom (1165, wasAtBottom=true) lands at bottom (1219), never 0 or 49
        Assertions.assertThat(TerminalSessionAdapter.resolveAnchoredPosition(
                        rebuiltLines, 1165, bottomViewerAnchorLineNum, oldMaxLineNum, true)).isEqualTo(1219);
        // Reader scrolled up mid-history (600, wasAtBottom=false) stays at 600, never 0, 49, or 1219
        Assertions.assertThat(TerminalSessionAdapter.resolveAnchoredPosition(
                        rebuiltLines, 600, midHistoryReaderAnchorLineNum, oldMaxLineNum, false)).isEqualTo(600);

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

        Assertions.assertThat(bottomImeCtrl.onViewportHeightOrFontChanged()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(midHistoryImeCtrl.onViewportHeightOrFontChanged()).isEqualTo(io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction.RESTORE_ANCHOR);

        tMs += 140L;
        List<StyledLine> beforeImeOpenResize = model.snapshotDisplayLinesAt(tMs);
        io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor preImeMidAnchor =
                io.shafthq.chaosterm.core.TerminalScrollController.captureAnchor(
                        beforeImeOpenResize, 600, -14);
        Assertions.assertThat(model.resizeBufferIfIdle(80, 18)).isTrue();
        Assertions.assertThat(model.consumeNewlyCommittedPrimaryLines()).isEqualTo(0);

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
                chunkSb.append(String.format("rebuilt-line-%04d: updated agent row", emittedLines));
                emittedLines++;
            }
            model.feedLiveChunkAtForTest(
                    chunkSb.toString().getBytes(StandardCharsets.UTF_8), tMs);
            Assertions.assertThat(model.snapshotDisplayLinesAt(tMs).size() >= 1200).isTrue();
        }
        tMs += 30L;
        Assertions.assertThat(model.isHoldingRedrawFreezeAt(tMs)).isFalse();
        List<StyledLine> postImeLines = model.snapshotDisplayLinesAt(tMs);
        Assertions.assertThat(postImeLines.size()).isEqualTo(1220);
        Assertions.assertThat(io.shafthq.chaosterm.core.TerminalScrollController.resolveAnchoredIndex(
                        postImeLines, preImeMidAnchor)).isEqualTo(600);
    }

    @Test
    public void testAllowSudoDefaultOffCrossOsUiStateAndDiagnosticsReport() {
        Assertions.assertThat(WorkspaceSettingsController.DEFAULT_ALLOW_SUDO).isFalse();
        Assertions.assertThat(WorkspaceSettingsController.PREF_ALLOW_SUDO).isEqualTo("pref_allow_sudo");

        // 1. Default OFF on Linux: enabled toggle, unchecked, security guard subtitle
        WorkspaceSettingsController.HostSudoUiState linuxDefault =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        false, true, Boolean.TRUE, "linux", Boolean.FALSE);
        Assertions.assertThat(linuxDefault.toggleChecked()).isFalse();
        Assertions.assertThat(linuxDefault.toggleEnabled()).isTrue();
        Assertions.assertThat(linuxDefault.subtitle().contains("Off by default")).isTrue();

        // 2. Toggled ON on macOS: enabled toggle, checked
        WorkspaceSettingsController.HostSudoUiState macEnabled =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.TRUE, "darwin", Boolean.FALSE);
        Assertions.assertThat(macEnabled.toggleChecked()).isTrue();
        Assertions.assertThat(macEnabled.toggleEnabled()).isTrue();
        Assertions.assertThat(macEnabled.subtitle().contains("Enabled for newly opened")).isTrue();

        // 3. Connected to Windows: toggle forced unchecked & disabled with OS label
        WorkspaceSettingsController.HostSudoUiState winUnsupported =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.FALSE, "windows", Boolean.FALSE);
        Assertions.assertThat(winUnsupported.toggleChecked()).isFalse();
        Assertions.assertThat(winUnsupported.toggleEnabled()).isFalse();
        Assertions.assertThat(winUnsupported.subtitle()).isEqualTo("Not supported on connected host OS (Windows)");

        // 4. Legacy systemd NoNewPrivileges=true warning when allowSudo=true
        WorkspaceSettingsController.HostSudoUiState legacyUnitWarn =
                WorkspaceSettingsController.resolveHostSudoUiState(
                        true, true, Boolean.TRUE, "linux", Boolean.TRUE);
        Assertions.assertThat(legacyUnitWarn.toggleChecked()).isTrue();
        Assertions.assertThat(legacyUnitWarn.toggleEnabled()).isTrue();
        Assertions.assertThat(legacyUnitWarn.subtitle().contains("NoNewPrivileges")).isTrue();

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
        Assertions.assertThat(report.contains("=== ChaosTerminal Diagnostics & Retrospectives ===")).isTrue();
        Assertions.assertThat(report.contains("Host OS: linux · Sudo: disabled (supported)")).isTrue();
    }

    @Test
    public void verifyFastPreAuthTunnelTimeoutAndPoisonedEndpointRejection() {
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://api.trycloudflare.com")).isEqualTo("");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("https://api.trycloudflare.com")).isEqualTo("");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://trycloudflare.com")).isEqualTo("");
        Assertions.assertThat(PhoneDeviceGuard.normalizeInternetWssEndpoint(
                        "https://link-revolutionary-knee-waters.trycloudflare.com")).isEqualTo("wss://link-revolutionary-knee-waters.trycloudflare.com");

        int cachedProbeSoTimeout =
                MtlsWsClient.computePreAuthHandshakeSoTimeoutMs(
                        MtlsWsClient.WSS_CACHED_TUNNEL_PROBE_TIMEOUT_MS);
        Assertions.assertThat(cachedProbeSoTimeout).isEqualTo(MtlsWsClient.WSS_PRE_AUTH_HANDSHAKE_TIMEOUT_MS);
        Assertions.assertThat(cachedProbeSoTimeout <= 10_000).as("%s", "Pre-auth handshake read timeout must never stall for 45s on dead Quick Tunnels").isTrue();
        Assertions.assertThat(MtlsWsClient.isEphemeralQuickTunnelHost(
                        "bridge-letters-wells-roots.trycloudflare.com")).isTrue();
        Assertions.assertThat(MtlsWsClient.isEphemeralQuickTunnelHost("term.automatest.org")).isFalse();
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
                        Assertions.assertThat(solved >= ViewportMetricsCalculator.MIN_AUTO_FIT_SP).isTrue();
                        Assertions.assertThat(solved <= maxClamped + 1e-4f).isTrue();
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
                        Assertions.assertThat(solved).as("%s", "w=" + width + " cols=" + cols + " base=" + baseSp + " sd=" + sd).isCloseTo(expected, Assertions.within(1e-4f));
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
            Assertions.assertThat(store.snapshotEntries().size()).isEqualTo(5);
            Assertions.assertThat(store.awaitPendingPersist(2_000L)).isTrue();
            Path logPath = tmpDir.resolve(DiagnosticRetrospectiveStore.DIAGNOSTICS_FILENAME);
            Assertions.assertThat(Files.isRegularFile(logPath)).isTrue();
            String persisted = Files.readString(logPath, StandardCharsets.UTF_8);
            Assertions.assertThat(persisted.contains("event-4")).isTrue();

            // Clear queued right after append must win and leave no resurrected file.
            store.appendEntry(1_700_000_000_010L, "test_cat", "stale-before-clear", "");
            store.clearAll();
            Assertions.assertThat(store.awaitPendingPersist(2_000L)).isTrue();
            Assertions.assertThat(Files.exists(logPath)).isFalse();
            Assertions.assertThat(store.snapshotEntries().isEmpty()).isTrue();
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

        Assertions.assertThat(model.cachedSubagentSnapshot().activeCount()).isEqualTo(1);
        Assertions.assertThat(model.cachedActiveSubagentCount()).isEqualTo(1);

        // Same-size server roster update must not be masked by prior cached snapshot.
        model.updateSubagentRoster(
                1,
                0,
                List.of(
                        new io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo(
                                "AgentA", "m", "running", "1s", true)));
        Assertions.assertThat(model.cachedSubagents().get(0).name()).isEqualTo("AgentA");
        model.updateSubagentRoster(
                1,
                0,
                List.of(
                        new io.shafthq.chaosterm.core.TerminalAgentStateDetector.SubagentInfo(
                                "AgentB", "m", "running", "2s", true)));
        Assertions.assertThat(model.cachedSubagents().get(0).name()).isEqualTo("AgentB");
        Assertions.assertThat(model.cachedSubagentSnapshot().subagents().stream()
                        .anyMatch(s -> "AgentB".equals(s.name()))).as("%s", "Post-swap snapshot must reflect AgentB").isTrue();
    }

    @Test
    public void testExplicitAttachAndTrickleReplayFreezeSelfExpireWithinHardCap() {
        TerminalSessionModel model =
                new TerminalSessionModel(
                        "sess-freeze-cap", "headed-term-1", "tmux", "~", "/bin/bash", true, 0, true, 80, 24);
        model.seedCachedRawAnsiTail(
                "3/8 steps · Running command...\r\n".getBytes(StandardCharsets.UTF_8));
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();

        // 1. Explicit attach armed without arriving replay stream must self-expire after REPLAY_IN_PROGRESS_MAX_NS
        model.armExplicitAttachReplay();
        Assertions.assertThat(model.isPendingExplicitAttachReset()).isTrue();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();

        model.rewindReplayTimersForTest(TerminalSessionModel.REPLAY_IN_PROGRESS_MAX_NS + 10_000_000L, 0L);
        Assertions.assertThat(model.pollAndReleaseRedrawFreezeIfReady()).isTrue();
        Assertions.assertThat(model.isPendingExplicitAttachReset()).isFalse();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();

        // 2. Multi-chunk trickling cellular replay must never hold frozen viewport past REPLAY_FREEZE_HARD_CAP_NS
        model.seedCachedRawAnsiTail(
                "3/8 steps · Running command...\r\n".getBytes(StandardCharsets.UTF_8));
        model.prepareForReplayGeneration(7L);
        byte[] trickle = "chunk-1\r\n".getBytes(StandardCharsets.UTF_8);
        model.applySessionOutputFrame(
                7L, trickle, "", true, true, false, 80, 24, false, 0L, (long) trickle.length);
        Assertions.assertThat(model.isReplayInProgress()).isTrue();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isTrue();

        // Idle age is only 100ms (trickle still arriving), but total wall-clock freeze exceeded 3.5s hard cap
        model.rewindReplayTimersForTest(100_000_000L, 50_000_000L);
        Assertions.assertThat(model.pollAndReleaseRedrawFreezeIfReady()).isTrue();
        Assertions.assertThat(model.isReplayInProgress()).isFalse();
        Assertions.assertThat(model.isHoldingFrozenViewport()).isFalse();
        Assertions.assertThat(model.snapshotDisplayLines().get(0).plainText().contains("chunk-1")).isTrue();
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
        Assertions.assertThat(filteredBroadcast.size()).isEqualTo(1);
        Assertions.assertThat(filteredBroadcast.get(0).sessionId()).isEqualTo("s1");
        Assertions.assertThat(stopped.containsKey("s2")).isTrue();

        // Authoritative stop-* response clears suppression cleanly
        List<io.shafthq.chaosterm.core.SessionSummary> afterStopList =
                List.of(
                        new io.shafthq.chaosterm.core.SessionSummary(
                                "s1", "headed-term-1", "~", 80, 24, "/bin/bash", true, 1000L));
        List<io.shafthq.chaosterm.core.SessionSummary> filteredAuth =
                MtlsWsClient.filterOptimisticallyStoppedSummaries(
                        afterStopList, stopped, "stop-42", false, now + 120_000_000L);
        Assertions.assertThat(filteredAuth.size()).isEqualTo(1);
        Assertions.assertThat(stopped.isEmpty()).isTrue();
    }

    @Test public void testLazyReplayResetQuietWatchAndForceRedraw() {
        TerminalSessionModel m = new TerminalSessionModel("s", "sh", "tmux", "~", "/bin/bash", true, 0, false, 80, 24);
        m.applySessionOutputFrame(1L, "\033[20;1HBOT\033[?2026h".getBytes(java.nio.charset.StandardCharsets.UTF_8), "", false, false, false, 80, 24, false, 0L, 18L);
        Assertions.assertThat(m.buffer().isSyncOutputActive()).isTrue();
        m.onQuietWatchArmed();
        Assertions.assertThat(m.buffer().isSyncOutputActive()).isFalse();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(false)).isFalse();
        Assertions.assertThat(m.needsSnapshotResyncOnResume()).isTrue();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(true)).isTrue();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(true)).isFalse();

        m.prepareForReplayGeneration(2L);
        Assertions.assertThat(m.buffer().snapshotPlainText().contains("BOT")).isTrue();
        m.onQuietWatchArmed();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(true)).isTrue();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(true)).isFalse();

        // Foreground watermark gap while awaiting replay immediately arms resync without requiring quiet-watch
        m.prepareForReplayGeneration(3L);
        m.applySessionOutputFrame(3L, "GAP".getBytes(java.nio.charset.StandardCharsets.UTF_8), "", false, false, false, 80, 24, false, 500L, 503L);
        Assertions.assertThat(m.needsSnapshotResyncOnResume()).isTrue();
        Assertions.assertThat(m.consumeNeedsSnapshotResyncIfReady(true)).isTrue();

        Assertions.assertThat(io.shafthq.chaosterm.core.WsEnvelopeCodec.decode(io.shafthq.chaosterm.core.WsEnvelopeCodec.encode(io.shafthq.chaosterm.core.WsEnvelope.sessionResize("r", "s", 80, 24, true))).forceRedraw()).isEqualTo(Boolean.TRUE);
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
        Assertions.assertThat(m.hasRequestedFullHistory()).isTrue();
        m.onQuietWatchArmed();
        Assertions.assertThat(m.hasRequestedFullHistory()).isFalse();
    }
}
