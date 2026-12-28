package io.shafthq.chaosterm.server;

import org.testng.annotations.Test;

import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.MacNormalizer;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import io.shafthq.chaosterm.core.SessionSummary;
import io.shafthq.chaosterm.core.WsEnvelopeCodec;
import io.shafthq.chaosterm.core.WsEnvelope;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;

/**
 * End-to-end automated integration test suite for {@code io.shafthq.chaosterm.server}.
 */
public final class ChaosServerIntegrationTest {

    @Test(groups = "posix-pty")
    public void runFullHostServerVerificationSuite() throws Exception {
        main(new String[0]);
    }


    private static final String TEST_SALT_HEX =
            "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";
    private static final String CHAOS_WIFI_MAC = "c8:7f:54:2a:91:0b";
    private static final String CHAOS_MACHINE_ID = "4a90b81e7f2c4d659012ab34cd56ef78";
    private static final String CHAOS_PRODUCT_NAME = "dev-workstation-linux-01";
    private static final String PHONE_WIFI_MAC = "a4:c3:f0:88:77:66";
    private static final String PHONE_DEVICE_SEAL = "mobile-client-android-id-9876543210fedcba";
    private static final String OWNER_SUB = "109876543210987654321";
    private static final String OWNER_EMAIL = "Owner.Host@example.com";
    private static final String OAUTH_CLIENT_ID = "7744112233-chaosterm.apps.example.invalid";

    private ChaosServerIntegrationTest() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== Running io.shafthq.chaosterm.server Integration Test Suite ===");
        long t0 = System.currentTimeMillis();

        testBuildLockAndHardwareAndArpGates();
        testOidcTokenVerifierRsa2048AndEs256();
        testRealPosixPtyAndLiveTmuxMultiplexer();
        testCycle3DesktopLifecycleGates();
        testMtlsWebSocketRfc6455FullRoundTrip();

        long elapsed = System.currentTimeMillis() - t0;
        System.out.println("=== ALL CHAOS-SERVER INTEGRATION TESTS PASSED (" + elapsed + " ms) ===");
    }

    // -------------------------------------------------------------------------
    // 1. BuildLockConfig, HostHardwareGuard & KernelArpMacGate
    // -------------------------------------------------------------------------
    private static void testBuildLockAndHardwareAndArpGates() throws Exception {
        System.out.println("[TEST 1/4] Verifying BuildLockConfig, HostHardwareGuard & KernelArpMacGate...");

        String hostHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, CHAOS_WIFI_MAC + "|" + CHAOS_MACHINE_ID + "|" + CHAOS_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_WIFI_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_DEVICE_SEAL);
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL.toLowerCase());
        String dummySpkiHex = "11".repeat(32);

        // Locked build MUST reject devLoopbackMode == true
        expectThrows(SecurityException.class, () -> new BuildLockConfig(
                TEST_SALT_HEX, hostHash, phoneMacHash, phoneDeviceHash, oidcIdHash,
                OAUTH_CLIENT_ID, dummySpkiHex, "/server.p12", "secret".toCharArray(),
                true, true));

        // Properties loader MUST reject devLoopbackMode=true
        Properties badProps = new Properties();
        badProps.setProperty("devLoopbackMode", "true");
        expectThrows(SecurityException.class, () -> BuildLockConfig.fromLockedProperties(badProps));

        // CLI MUST reject any loopback/bypass flag
        expectThrows(SecurityException.class, () -> ChaosDaemonMain.parseArgs(new String[]{"--dev-loopback"}));

        // CLI --version and --probe check
        ByteArrayOutputStream cliOut = new ByteArrayOutputStream();
        int verCode = ChaosDaemonMain.executeCli(
                new String[]{"--version"},
                new PrintStream(cliOut, true, StandardCharsets.UTF_8),
                System.err);
        assertTrue(verCode == 0, "--version exit code must be 0");
        assertTrue(cliOut.toString(StandardCharsets.UTF_8).contains("ChaosTerminal server"),
                "--version output missing banner");

        BuildLockConfig lockedCfg = new BuildLockConfig(
                TEST_SALT_HEX, hostHash, phoneMacHash, phoneDeviceHash, oidcIdHash,
                OAUTH_CLIENT_ID, dummySpkiHex, "/server.p12", "secret".toCharArray());
        assertTrue(lockedCfg.lockedBuild() && !lockedCfg.devLoopbackMode(), "Expected strict locked config");

        // Matching workstation hardware passes even when docker/tailscale virtual NICs exist
        HostHardwareGuard matchingGuard = new HostHardwareGuard(lockedCfg, new HostHardwareGuard.HardwareProbe() {
            @Override
            public String osName() {
                return "Linux";
            }

            @Override
            public List<HostHardwareGuard.NicEntry> readPhysicalNics() {
                assertTrue(HostHardwareGuard.isIgnoredInterfaceName("lo"), "lo must be ignored");
                assertTrue(HostHardwareGuard.isIgnoredInterfaceName("docker0"), "docker0 must be ignored");
                assertTrue(HostHardwareGuard.isIgnoredInterfaceName("veth99a1"), "veth must be ignored");
                assertTrue(HostHardwareGuard.isIgnoredInterfaceName("tailscale0"), "tailscale0 must be ignored");
                assertTrue(!HostHardwareGuard.isIgnoredInterfaceName("wlp3s0"), "wlp3s0 must be kept");
                return List.of(
                        new HostHardwareGuard.NicEntry("enp2s0", "10:22:33:44:55:66"),
                        new HostHardwareGuard.NicEntry("wlp3s0", "C8-7F-54-2A-91-0B"));
            }

            @Override
            public String readMachineId() {
                return CHAOS_MACHINE_ID;
            }

            @Override
            public String readProductName() {
                return CHAOS_PRODUCT_NAME;
            }

            @Override
            public String readBoardName() {
                return "DEV-BOARD-01";
            }
        });
        HostHardwareGuard.FingerprintReport report = matchingGuard.verifyStrictOrAbort();
        assertTrue(report.physicalNics().size() == 2, "Expected 2 physical NICs");

        // Intruder machine MUST abort immediately with SecurityException
        HostHardwareGuard intruderGuard = new HostHardwareGuard(lockedCfg, new HostHardwareGuard.HardwareProbe() {
            @Override
            public String osName() {
                return "Linux";
            }

            @Override
            public List<HostHardwareGuard.NicEntry> readPhysicalNics() {
                return List.of(new HostHardwareGuard.NicEntry("eth0", "aa:bb:cc:dd:ee:01"));
            }

            @Override
            public String readMachineId() {
                return CHAOS_MACHINE_ID;
            }

            @Override
            public String readProductName() {
                return "ThinkPad X1 Carbon";
            }

            @Override
            public String readBoardName() {
                return "21HM";
            }
        });
        expectThrows(SecurityException.class, intruderGuard::verifyOrAbort);

        // KernelArpMacGate: verify /proc/net/arp primary read + incomplete 00:00:00:00:00:00 fallback to `ip neigh show`
        Path fakeArpFile = Files.createTempFile("chaosterm-proc-arp-", ".txt");
        try {
            Files.writeString(fakeArpFile, String.join("\n",
                    "IP address       HW type     Flags       HW address            Mask     Device",
                    "192.168.1.50     0x1         0x2         a4:c3:f0:88:77:66     *        wlp3s0",
                    "10.0.0.42        0x1         0x0         00:00:00:00:00:00     *        wlp3s0",
                    "172.20.10.9      0x1         0x2         de:ad:be:ef:00:01     *        wlp3s0") + "\n",
                    StandardCharsets.UTF_8);

            AtomicInteger ipNeighCalls = new AtomicInteger();
            KernelArpMacGate arpGate = new KernelArpMacGate(lockedCfg, fakeArpFile, (argv, timeout) -> {
                ipNeighCalls.incrementAndGet();
                assertTrue(argv.equals(List.of("ip", "neigh", "show", "10.0.0.42")),
                        "Unexpected ip neigh argv: " + argv);
                return Optional.of("10.0.0.42 dev wlp3s0 lladdr A4:C3:F0:88:77:66 REACHABLE\n");
            }, false);

            // 192.168.1.50 resolved directly from /proc/net/arp without spawning `ip neigh`
            String mac1 = arpGate.verifyOrThrow(InetAddress.getByName("192.168.1.50"));
            assertTrue(PHONE_WIFI_MAC.equals(mac1) && ipNeighCalls.get() == 0,
                    "Expected direct /proc/net/arp hit");

            // 10.0.0.42 has incomplete 00:00:00:00:00:00 in /proc/net/arp -> falls back to `ip neigh show`
            String mac2 = arpGate.verifyOrThrow(InetAddress.getByName("10.0.0.42"));
            assertTrue(PHONE_WIFI_MAC.equals(mac2) && ipNeighCalls.get() == 1,
                    "Expected ip neigh fallback for incomplete ARP entry");

            // Wrong MAC on LAN -> rejected!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("172.20.10.9")));

            // Public IP 8.8.8.8 -> rejected before ARP!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("8.8.8.8")));

            // 127.0.0.1 in locked build -> rejected!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("127.0.0.1")));
        } finally {
            Files.deleteIfExists(fakeArpFile);
        }
        System.out.println("  -> BuildLockConfig, HostHardwareGuard & KernelArpMacGate OK");
    }

    // -------------------------------------------------------------------------
    // 2. OidcTokenVerifier (Real RSA-2048 & EC P-256 JWT + JWKS Caching)
    // -------------------------------------------------------------------------
    private static void testOidcTokenVerifierRsa2048AndEs256() throws Exception {
        System.out.println("[TEST 2/4] Verifying OidcTokenVerifier with real RSA-2048 & ES256 JWK keys...");

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair rsaKp = rsaGen.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) rsaKp.getPublic();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair ecKp = ecGen.generateKeyPair();
        ECPublicKey ecPub = (ECPublicKey) ecKp.getPublic();

        String jwksJson = buildJwksJson("oidc-rsa-kid-1", rsaPub, "oidc-ec-kid-2", ecPub);
        Instant fixedNow = Instant.parse("2026-12-10T12:30:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        long nowSec = fixedNow.getEpochSecond();

        BuildLockConfig cfg = createTestBuildLockConfig("22".repeat(32), Path.of("/nonexistent.p12"));

        AtomicInteger jwksFetches = new AtomicInteger();
        OidcTokenVerifier verifier = new OidcTokenVerifier(cfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"), () -> {
            jwksFetches.incrementAndGet();
            return new OidcTokenVerifier.JwksResponse(
                    jwksJson, Optional.of("public, max-age=3600, must-revalidate"));
        }, fixedClock);

        // Case A: Valid RS256 OIDC id_token -> PASS
        String validRsaJwt = signRsa256Jwt(
                "oidc-rsa-kid-1",
                rsaKp,
                "https://idp.example.invalid",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec + 600);
        OidcTokenVerifier.VerificationResult resPass = verifier.verify(validRsaJwt);
        assertTrue(resPass instanceof OidcTokenVerifier.VerificationResult.Verified,
                "Expected valid RS256 JWT to verify, got: " + resPass);

        // Verify Cache-Control max-age caching prevented redundant HTTP fetches
        OidcTokenVerifier.VerificationResult resCached = verifier.verify(validRsaJwt);
        assertTrue(resCached instanceof OidcTokenVerifier.VerificationResult.Verified,
                "Expected cached RS256 verification pass");
        assertTrue(jwksFetches.get() == 1, "Expected exactly 1 JWKS fetch due to max-age cache");

        // Case B: Wrong aud -> FAIL
        String wrongAudJwt = signRsa256Jwt(
                "oidc-rsa-kid-1",
                rsaKp,
                "https://idp.example.invalid",
                "wrong-client-id.apps.example.invalid",
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec + 600);
        assertTrue(verifier.verify(wrongAudJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected,
                "Wrong aud JWT must be rejected");

        // Case C: Expired exp (now - 120s, beyond 30s skew) -> FAIL
        String expiredJwt = signRsa256Jwt(
                "oidc-rsa-kid-1",
                rsaKp,
                "https://idp.example.invalid",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec - 120);
        assertTrue(verifier.verify(expiredJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected,
                "Expired exp JWT must be rejected");

        // Case D: Wrong sub|email hash -> FAIL
        String wrongUserJwt = signRsa256Jwt(
                "oidc-rsa-kid-1",
                rsaKp,
                "https://idp.example.invalid",
                OAUTH_CLIENT_ID,
                "999999999999999999999",
                "intruder@example.com",
                true,
                nowSec + 600);
        assertTrue(verifier.verify(wrongUserJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected,
                "Wrong sub|email identity hash must be rejected");

        // Case E: Tampered signature -> FAIL
        String tamperedJwt = validRsaJwt.substring(0, validRsaJwt.length() - 4) + "AAAA";
        assertTrue(verifier.verify(tamperedJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected,
                "Tampered signature JWT must be rejected");

        // Case F: Valid ES256 rotated OIDC key -> PASS
        String validEs256Jwt = signEs256Jwt(
                "oidc-ec-kid-2",
                ecKp,
                "https://idp.example.invalid",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                nowSec + 600);
        assertTrue(verifier.verify(validEs256Jwt) instanceof OidcTokenVerifier.VerificationResult.Verified,
                "Expected valid ES256 JWT to verify");

        // Case G: Bare hostname iss without https:// prefix -> FAIL
        String bareIssJwt = signEs256Jwt(
                "oidc-ec-kid-2",
                ecKp,
                "idp.example.invalid",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                nowSec + 600);
        assertTrue(verifier.verify(bareIssJwt) instanceof OidcTokenVerifier.VerificationResult.Rejected,
                "Bare hostname iss without https:// must be rejected");

        System.out.println("  -> OidcTokenVerifier RS256 + ES256 + Cache-Control + negative cases OK");
    }

    // -------------------------------------------------------------------------
    // 3. Real POSIX PTY + ANSI + TIOCSWINSZ Resize + Ctrl+C SIGINT + Live tmux
    // -------------------------------------------------------------------------
    private static void testRealPosixPtyAndLiveTmuxMultiplexer() throws Exception {
        System.out.println("[TEST 3/4] Verifying real POSIX PTY (isatty, ANSI, stty resize, Ctrl+C, tmux)...");

        String isolatedTmuxSocket = "chaosterm_it_" + UUID.randomUUID().toString().substring(0, 8);
        String tmuxSessionName = "workstationdev";

        // Spawn a pre-existing detached tmux session on our isolated socket before starting manager!
        runCheckedCommand(List.of(
                "tmux", "-L", isolatedTmuxSocket, "new-session", "-d", "-s", tmuxSessionName));

        try (PtySessionManager manager = new PtySessionManager(
                true,
                isolatedTmuxSocket,
                PtySessionManager.TMUX_POLL_INTERVAL_MS,
                RuntimeDaemonConfig.DEFAULT_MAX_SESSIONS,
                PtySessionManager.SCROLLBACK_BUFFER_BYTES,
                PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                PtySessionManager.MAX_RECENT_EXITED_SESSIONS,
                PtySessionManager.RECENT_EXITED_SCROLLBACK_TTL_MS,
                null,
                null,
                "headless",
                ServerRetrospectiveStore.inMemory(),
                new LinuxProcTreeInspector(),
                HookSignalReader.fromEnvironment())) {
            // 3A. Verify pre-existing tmux session is auto-discovered and attached via real PTY
            List<SessionSummary> discovered = manager.listSessions();
            boolean foundTmux = discovered.stream()
                    .anyMatch(s -> "tmux".equals(s.backend()) && s.title().startsWith(tmuxSessionName + " · "));
            assertTrue(foundTmux, "Expected pre-existing tmux session to be auto-discovered: " + discovered);

            // 3B. Spawn a dedicated interactive bash POSIX PTY session
            SessionSummary bashSession = manager.startSession("host-bash", "/tmp", 100, 30, "/bin/bash");
            String sid = bashSession.sessionId();

            ByteArrayOutputStream liveCapture = new ByteArrayOutputStream();
            manager.subscribeWithReplay(sid, (sessionId, chunk, isReplay) -> {
                synchronized (liveCapture) {
                    liveCapture.writeBytes(chunk);
                }
            });

            // Confirm genuine TTY (`isatty() == True`) and ANSI color escape sequences
            String probeCmd = "python3 -c \"import sys; print('PTY_ISATTY=' + str(sys.stdout.isatty()))\""
                    + " && printf '\\033[32mANSI_COLOR_OK\\033[0m\\n'\n";
            manager.sendInput(sid, probeCmd.getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "PTY_ISATTY=True", 5000);
            awaitOutputContains(liveCapture, "\u001b[32mANSI_COLOR_OK\u001b[0m", 5000);

            // Resize PTY window to 132 cols x 43 rows and verify via `stty size`
            manager.resizeSession(sid, 132, 43);
            manager.sendInput(sid, "stty size | awk '{print \"WINSZ=\"$1\"x\"$2}'\n"
                    .getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "WINSZ=43x132", 5000);

            // Verify raw Ctrl+C (\x03) triggers real kernel PTY line-discipline SIGINT
            String sigintScript = "python3 -c \"import signal,time; "
                    + "signal.signal(signal.SIGINT, lambda *a: (print('CAUGHT_CTRL_C_SIGINT', flush=True), exit(0))); "
                    + "print('WAITING_FOR_SIGINT', flush=True); time.sleep(30)\"\n";
            manager.sendInput(sid, sigintScript.getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "WAITING_FOR_SIGINT", 5000);
            manager.sendInput(sid, new byte[]{0x03}); // Raw Ctrl+C
            awaitOutputContains(liveCapture, "CAUGHT_CTRL_C_SIGINT", 5000);

            // Verify 512 KB scrollback ring buffer replay delivers isReplay=true history to late subscriber
            ByteArrayOutputStream replayCapture = new ByteArrayOutputStream();
            List<Boolean> replayFlags = new CopyOnWriteArrayList<>();
            manager.replayScrollbackOnly(sid, (sessionId, chunk, isReplay) -> {
                replayFlags.add(isReplay);
                replayCapture.writeBytes(chunk);
            });
            String replayedText = replayCapture.toString(StandardCharsets.UTF_8);
            assertTrue(!replayFlags.isEmpty() && replayFlags.stream().allMatch(Boolean::booleanValue),
                    "Scrollback replay chunks must all be marked isReplay=true");
            assertTrue(replayedText.contains("PTY_ISATTY=True") && replayedText.contains("WINSZ=43x132"),
                    "512 KB scrollback replay missing prior session output");

            // 3C. Verify Headed tmux session preserves 100% of multi-page burst scrollback history
            //     (simulating running an ~150-line CLI `--help` command twice inside a 36-row tmux pane!)
            SessionSummary headedTmux = manager.startSession(
                    "host-1", "/tmp", 96, 36, "/bin/bash", "tmux", Boolean.TRUE);
            assertTrue("headed".equals(headedTmux.backend()),
                    "Expected headed tmux backend badge, got: " + headedTmux.backend());
            String hsid = headedTmux.sessionId();
            ByteArrayOutputStream tmuxBurstStream = new ByteArrayOutputStream();
            io.shafthq.chaosterm.core.AnsiTerminalBuffer mobileBuffer =
                    new io.shafthq.chaosterm.core.AnsiTerminalBuffer(96, 36, 20_000);
            manager.subscribeWithReplay(hsid, (sessionId, chunk, isReplay) -> {
                synchronized (tmuxBurstStream) {
                    tmuxBurstStream.writeBytes(chunk);
                    mobileBuffer.feedBytes(chunk);
                }
            });

            for (int burst = 1; burst <= 2; burst++) {
                String burstCmd = "for i in $(seq -w 1 150); do printf \"\\033[36mAGY_HELP_B"
                        + burst + "_LINE_%s\\033[0m --option-flag description text\\n\" \"$i\"; done\n";
                manager.sendInput(hsid, burstCmd.getBytes(StandardCharsets.UTF_8));
                awaitOutputContains(tmuxBurstStream, "AGY_HELP_B" + burst + "_LINE_150", 8000);
            }

            String renderedMobileTranscript = mobileBuffer.plainTextPreview();
            int prevIdx = -1;
            for (int burst = 1; burst <= 2; burst++) {
                for (int lineNum = 1; lineNum <= 150; lineNum++) {
                    String token = String.format("AGY_HELP_B%d_LINE_%03d", burst, lineNum);
                    int idx = renderedMobileTranscript.indexOf(token);
                    assertTrue(idx > prevIdx,
                            "Uncropped tmux scrollback missing or out-of-order token " + token
                                    + " (idx=" + idx + ", prevIdx=" + prevIdx + ")");
                    prevIdx = idx;
                }
            }
            assertTrue(manager.stopSession(hsid, true), "Expected headed tmux stopSession(force=true)");

            // 3D. Real Linux PTY `bash --norc --noprofile -i` readline UP/DOWN wrapped-prompt history test (54 cols)
            verifyRealBashReadlineWrappedPromptHistory(manager);

            // 3E. Desktop (140-col) -> Mobile client (54-col) live tmux attach + resize + UP/DOWN readline test
            verifyDesktopToMobileTmuxReadlineHistory(manager, isolatedTmuxSocket);

            // Cleanly stop session
            assertTrue(manager.stopSession(sid, false), "Expected stopSession to return true");
            for (SessionSummary s : manager.listSessions()) {
                if ("tmux".equals(s.backend())) {
                    manager.stopSession(s.sessionId(), true);
                }
            }
        } finally {
            // Ensure isolated tmux test server is cleaned up
            new ProcessBuilder(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", isolatedTmuxSocket, "kill-server"))
                    .start()
                    .waitFor(2, TimeUnit.SECONDS);
        }
        System.out.println("  -> Real POSIX PTY (isatty=True, ANSI, TIOCSWINSZ 43x132, Ctrl+C SIGINT, tmux) OK");
    }

    private static void verifyRealBashReadlineWrappedPromptHistory(PtySessionManager manager) throws Exception {
        System.out.println("  -> [3D] Verifying real 54-col POSIX PTY bash --norc -i readline UP/DOWN on 86-char prompt...");
        int cols = 54;
        int rows = 28;
        SessionSummary rlSession = manager.startSession("host-readline-54", "/tmp", cols, rows, "/bin/bash");
        String rsid = rlSession.sessionId();

        ByteArrayOutputStream rawStream = new ByteArrayOutputStream();
        io.shafthq.chaosterm.core.AnsiTerminalBuffer termBuf =
                new io.shafthq.chaosterm.core.AnsiTerminalBuffer(cols, rows, 20_000);
        manager.subscribeWithReplay(rsid, (sessionId, chunk, isReplay) -> {
            synchronized (rawStream) {
                rawStream.writeBytes(chunk);
                termBuf.feedBytes(chunk);
            }
        });

        // Replace login shell with deterministic `bash --norc --noprofile -i` carrying an 86-char colored CHAOS prompt
        String visiblePrompt = "dev@workstation-linux-host-node-01-alpha-server:/home/dev/workdir/automatest-web-app$ ";
        assertTrue(visiblePrompt.length() == 86, "Expected exact 86-char visible prompt, got " + visiblePrompt.length());
        String launchCleanBash = "exec env TERM=xterm-256color HISTFILE= COLUMNS=54 LINES=28 "
                + "PS1='\\[\\e[01;32m\\]dev@workstation-linux-host-node-01-alpha-server\\[\\e[00m\\]:"
                + "\\[\\e[01;34m\\]/home/dev/workdir/automatest-web-app\\[\\e[00m\\]$ ' "
                + "/bin/bash --norc --noprofile -i\r";
        manager.sendInput(rsid, launchCleanBash.getBytes(StandardCharsets.UTF_8));
        awaitBufferLastTwoRowsPrompt(termBuf, visiblePrompt, cols, 5000);
        awaitStreamQuiet(rawStream, 80, 2000);

        // Clear screen inside clean interactive bash and emit 2 historical sentinel lines above the prompt
        manager.sendInput(rsid, "\u000C".getBytes(StandardCharsets.UTF_8));
        awaitStreamQuiet(rawStream, 80, 2000);
        termBuf.clear();

        String sentinelCmd = "printf 'HIST_GUARD_ROW_01_PRISTINE\\nHIST_GUARD_ROW_02_PRISTINE\\n'\r";
        manager.sendInput(rsid, sentinelCmd.getBytes(StandardCharsets.UTF_8));
        awaitBufferContains(termBuf, "HIST_GUARD_ROW_02_PRISTINE", 5000);
        awaitBufferLastTwoRowsPrompt(termBuf, visiblePrompt, cols, 5000);

        // Execute three 70..124 char commands so readline history has multi-row wrapped entries
        String cmdA = "true --host-daemon-unzip-simulation ~/Downloads/chaos_terminal_v4_host_daemon.zip -d ~/chaos-terminal-bin";
        String cmdB = "true --host-autostart-installer ~/chaos-terminal-bin/install-host-autostart.sh --verify-systemd-service-unit-active";
        String cmdC = "true --host-short-74-char-check ~/chaos-terminal-bin/verify-mtls-pin-ok";
        assertTrue(cmdA.length() >= 70 && cmdB.length() >= 110 && cmdC.length() >= 70, "Commands must span 70..130 chars");

        for (String cmd : List.of(cmdA, cmdB, cmdC)) {
            int beforeCount = countOccurrences(termBuf.plainTextPreview().replace("\n", ""), "automatest-web-app$ ");
            manager.sendInput(rsid, (cmd + "\r").getBytes(StandardCharsets.UTF_8));
            awaitPromptCountAtLeast(termBuf, beforeCount + 1, 5000);
            awaitBufferLastTwoRowsPrompt(termBuf, visiblePrompt, cols, 5000);
        }

        // Snapshot all historical lines strictly above the final active 2-row 86-char prompt!
        List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> beforeArrows = termBuf.snapshotLines();
        assertTrue(beforeArrows.size() >= 6, "Expected historical lines + active 2-row prompt, got " + beforeArrows.size());
        int promptStartIdx = beforeArrows.size() - 2;
        assertEqualsStr(visiblePrompt.substring(0, cols), beforeArrows.get(promptStartIdx).plainText(),
                "Active prompt sub-row 0 before arrow keys");
        assertEqualsStr(visiblePrompt.substring(cols), beforeArrows.get(promptStartIdx + 1).plainText(),
                "Active prompt sub-row 1 before arrow keys");

        List<String> frozenHistoryAbovePrompt = new ArrayList<>(promptStartIdx);
        for (int i = 0; i < promptStartIdx; i++) {
            frozenHistoryAbovePrompt.add(beforeArrows.get(i).plainText());
        }

        // Press UP (cmdC), UP (cmdB), UP (cmdA), DOWN (cmdB), UP (cmdA) and verify EVERY recall!
        Object[][] steps = new Object[][]{
                {"\u001B[A", cmdC},
                {"\u001B[A", cmdB},
                {"\u001B[A", cmdA},
                {"\u001B[B", cmdB},
                {"\u001B[A", cmdA}
        };
        for (Object[] step : steps) {
            String keySeq = (String) step[0];
            String expectedCmd = (String) step[1];
            manager.sendInput(rsid, keySeq.getBytes(StandardCharsets.UTF_8));
            String expectedActiveLogical = visiblePrompt + expectedCmd;
            awaitActiveWrappedPromptEquals(termBuf, promptStartIdx, cols, expectedActiveLogical, 5000);

            // Assert EVERY historical line above promptStartIdx is 100% UNTOUCHED!
            List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> curSnap = termBuf.snapshotLines();
            for (int i = 0; i < promptStartIdx; i++) {
                assertEqualsStr(frozenHistoryAbovePrompt.get(i), curSnap.get(i).plainText(),
                        "Historical line " + i + " corrupted during readline arrow navigation!");
            }
            // Assert NO row exceeds `cols` characters (preventing Android TextView double-wrap!)
            for (int i = promptStartIdx; i < curSnap.size(); i++) {
                String rowText = curSnap.get(i).plainText();
                assertTrue(rowText.length() <= cols,
                        "Row " + i + " exceeded cols=" + cols + " (" + rowText.length() + "): " + rowText);
            }
        }

        assertTrue(manager.stopSession(rsid, true), "Stop 54-col readline test session");
        System.out.println("  -> [3D] 54-col bash readline UP/UP/UP/DOWN/UP wrapped history 100% pristine!");
    }

    private static void verifyDesktopToMobileTmuxReadlineHistory(
            PtySessionManager manager, String isolatedTmuxSocket) throws Exception {
        System.out.println("  -> [3E] Verifying 140-col desktop tmux -> 54-col mobile attach + resize + UP/DOWN...");
        String deskSock = isolatedTmuxSocket + "_desk";
        String deskSessionName = "chaosdesk54";
        String visiblePrompt = "dev@workstation-linux-host-node-01-alpha-server:/home/dev/workdir/automatest-web-app$ ";
        String bashInit = "env TERM=xterm-256color HISTFILE= BASH_SILENCE_DEPRECATION_WARNING=1 "
                + "PS1='\\[\\e[01;32m\\]dev@workstation-linux-host-node-01-alpha-server\\[\\e[00m\\]:"
                + "\\[\\e[01;34m\\]/home/dev/workdir/automatest-web-app\\[\\e[00m\\]$ ' "
                + resolveBashBinary() + " --norc --noprofile -i";
        runCheckedCommand(List.of(
                "tmux", "-L", deskSock, "new-session", "-d",
                "-s", deskSessionName, "-x", "140", "-y", "36", bashInit));
        try {
            awaitTmuxPaneContains(deskSock, deskSessionName, "automatest-web-app$", 5000);
            String cmd1 = "true --unzip-desktop ~/Downloads/chaos_terminal_v4_host_daemon.zip -d ~/chaos-terminal-bin";
            String cmd2 = "true --install-autostart ~/chaos-terminal-bin/install-host-autostart.sh";
            runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", deskSock, "send-keys", "-t", deskSessionName,
                    "echo TMUX_DESKTOP_HISTORY_GUARD_OK", "Enter"));
            awaitTmuxPaneContains(deskSock, deskSessionName, "TMUX_DESKTOP_HISTORY_GUARD_OK", 5000);
            runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", deskSock, "send-keys", "-t", deskSessionName, cmd1, "Enter"));
            awaitTmuxPaneContains(deskSock, deskSessionName, "--unzip-desktop", 5000);
            runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", deskSock, "send-keys", "-t", deskSessionName, cmd2, "Enter"));
            awaitTmuxPaneContains(deskSock, deskSessionName, "--install-autostart", 5000);
            awaitTmuxPaneEndsWithPrompt(deskSock, deskSessionName, visiblePrompt, 5000);

            try (PtySessionManager mobileMgr = new PtySessionManager(true, deskSock, "headless")) {
                SessionSummary attached = mobileMgr.listSessions().stream()
                        .filter(s -> "desk".equals(s.backend()) || s.title().startsWith("desk #") || s.title().contains(deskSessionName))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("Failed to discover desktop session " + deskSessionName));
                assertTrue(attached.cols() == 140,
                        "ADV1-03: Discovered tmux session must preserve live 140-col desktop width, got " + attached.cols());
                long widthHoldEndNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(250);
                while (System.nanoTime() < widthHoldEndNs) {
                    Process geomCheck = new ProcessBuilder(
                            List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", deskSock, "display-message", "-p", "-t", deskSessionName, "#{window_width}"))
                            .redirectErrorStream(true).start();
                    String liveDeskWidth = new String(geomCheck.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                    geomCheck.waitFor(2, TimeUnit.SECONDS);
                    assertEqualsStr("140", liveDeskWidth,
                            "ADV1-03: Passive -f ignore-size bridge must NEVER shrink 140-col desktop tmux before mobile resizes!");
                    pollPauseMs(40);
                }

                // Initialize mobile buffer at server's initial cols/rows (matching MtlsWsClient.applyJsonToModel!)
                io.shafthq.chaosterm.core.AnsiTerminalBuffer mobileBuf =
                        new io.shafthq.chaosterm.core.AnsiTerminalBuffer(attached.cols(), attached.rows(), 20_000);
                java.util.concurrent.atomic.AtomicLong mobileLastChunkNs =
                        new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
                java.util.concurrent.atomic.AtomicLong mobileTotalBytes =
                        new java.util.concurrent.atomic.AtomicLong(0L);
                mobileMgr.subscribeWithReplay(attached.sessionId(), (sid, chunk, isReplay) -> {
                    mobileBuf.feedBytes(chunk);
                    mobileTotalBytes.addAndGet(chunk.length);
                    mobileLastChunkNs.set(System.nanoTime());
                });
                awaitBufferContains(mobileBuf, "TMUX_DESKTOP_HISTORY_GUARD_OK", 5000);
                awaitBufferEndsWithPrompt(mobileBuf, visiblePrompt, 5000);

                // Simulate mobile client onConnected -> resizeSession(54, 30)
                int mobileCols = 54;
                int mobileRows = 30;
                long beforeResizeBytes = mobileTotalBytes.get();
                mobileBuf.resize(mobileCols, mobileRows);
                mobileMgr.resizeSession(attached.sessionId(), mobileCols, mobileRows);
                awaitTmuxWindowWidthEquals(deskSock, deskSessionName, String.valueOf(mobileCols), 5000);
                assertTrue(
                        awaitCondition(3000, 20, () -> mobileTotalBytes.get() > beforeResizeBytes),
                        "Expected resize redraw bytes after mobile resize");
                awaitAtomicTimestampQuiet(mobileLastChunkNs, 200, 2000);
                awaitBufferLastTwoRowsPrompt(mobileBuf, visiblePrompt, mobileCols, 5000);

                List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> afterResize = mobileBuf.snapshotLines();
                int promptIdx = afterResize.size() - 2;
                assertTrue(promptIdx >= 2, "Expected history lines above 2-row resized tmux prompt");
                List<String> frozenHistory = new ArrayList<>(promptIdx);
                for (int i = 0; i < promptIdx; i++) {
                    frozenHistory.add(afterResize.get(i).plainText());
                }

                // Cycle UP (cmd2), UP (cmd1), DOWN (cmd2), UP (cmd1)
                Object[][] nav = new Object[][]{
                        {"\u001B[A", cmd2},
                        {"\u001B[A", cmd1},
                        {"\u001B[B", cmd2},
                        {"\u001B[A", cmd1}
                };
                for (Object[] step : nav) {
                    mobileMgr.resizeSession(attached.sessionId(), mobileCols, mobileRows);
                    mobileMgr.sendInput(attached.sessionId(), ((String) step[0]).getBytes(StandardCharsets.UTF_8));
                    awaitActiveWrappedPromptEquals(mobileBuf, promptIdx, mobileCols, visiblePrompt + step[1], 5000);

                    List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> snap = mobileBuf.snapshotLines();
                    for (int i = 0; i < promptIdx; i++) {
                        assertEqualsStr(frozenHistory.get(i), snap.get(i).plainText(),
                                "Tmux historical line " + i + " corrupted during mobile UP/DOWN!");
                    }
                }
                assertTrue(manager != null && mobileMgr.stopSession(attached.sessionId(), true), "Stop attached tmux");
            }
        } finally {
            new ProcessBuilder(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", deskSock, "kill-server"))
                    .start()
                    .waitFor(2, TimeUnit.SECONDS);
        }
        System.out.println("  -> [3E] Desktop->Mobile tmux 54-col UP/DOWN readline history 100% pristine!");
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static void pollPauseMs(long ms) throws InterruptedException {
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(Math.max(1L, ms)));
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException("Interrupted while polling");
        }
    }

    private static boolean awaitCondition(long timeoutMs, long pollMs, BooleanSupplier cond)
            throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (System.nanoTime() < deadlineNs) {
            if (cond.getAsBoolean()) {
                return true;
            }
            pollPauseMs(pollMs);
        }
        return cond.getAsBoolean();
    }

    private static void awaitStreamQuiet(ByteArrayOutputStream buffer, long quietMs, long maxWaitMs)
            throws InterruptedException {
        long startNs = System.nanoTime();
        long deadlineNs = startNs + TimeUnit.MILLISECONDS.toNanos(maxWaitMs);
        long quietNs = TimeUnit.MILLISECONDS.toNanos(quietMs);
        int lastSize;
        synchronized (buffer) {
            lastSize = buffer.size();
        }
        long lastChangeNs = startNs;
        while (System.nanoTime() < deadlineNs) {
            pollPauseMs(15);
            int curSize;
            synchronized (buffer) {
                curSize = buffer.size();
            }
            long nowNs = System.nanoTime();
            if (curSize != lastSize) {
                lastSize = curSize;
                lastChangeNs = nowNs;
            } else if ((nowNs - lastChangeNs) >= quietNs) {
                return;
            }
        }
    }

    private static void awaitBufferEndsWithPrompt(
            io.shafthq.chaosterm.core.AnsiTerminalBuffer buf, String prompt, long timeoutMs)
            throws InterruptedException {
        String trimmedPrompt = prompt.stripTrailing();
        boolean ok = awaitCondition(timeoutMs, 20,
                () -> buf.plainTextPreview().stripTrailing().endsWith(trimmedPrompt));
        if (!ok) {
            throw new AssertionError("Timed out awaiting trailing prompt [" + trimmedPrompt + "]:\n"
                    + buf.plainTextPreview());
        }
    }

    private static void awaitBufferLastTwoRowsPrompt(
            io.shafthq.chaosterm.core.AnsiTerminalBuffer buf, String prompt, int cols, long timeoutMs)
            throws InterruptedException {
        String row0 = prompt.substring(0, cols);
        String row1 = prompt.substring(cols);
        boolean ok = awaitCondition(timeoutMs, 20, () -> {
            List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> snap = buf.snapshotLines();
            return snap.size() >= 2
                    && row0.equals(snap.get(snap.size() - 2).plainText())
                    && row1.equals(snap.get(snap.size() - 1).plainText());
        });
        if (!ok) {
            throw new AssertionError("Timed out awaiting 2-row prompt [" + prompt + "]:\n"
                    + buf.plainTextPreview());
        }
    }

    private static String captureTmuxPane(String socket, String sessionName) throws Exception {
        Process proc = new ProcessBuilder(
                List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", socket, "capture-pane", "-p", "-t", sessionName))
                .redirectErrorStream(true).start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        proc.waitFor(2, TimeUnit.SECONDS);
        return out;
    }

    private static void awaitTmuxWindowWidthEquals(
            String socket, String sessionName, String expectedWidth, long timeoutMs) throws Exception {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        String last = "";
        while (System.nanoTime() < deadlineNs) {
            Process p = new ProcessBuilder(
                    List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", socket,
                            "display-message", "-p", "-t", sessionName, "#{window_width}"))
                    .redirectErrorStream(true).start();
            last = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            p.waitFor(2, TimeUnit.SECONDS);
            if (expectedWidth.equals(last)) {
                return;
            }
            pollPauseMs(25);
        }
        throw new AssertionError("Timed out awaiting tmux window_width=" + expectedWidth + ", got: " + last);
    }

    private static void awaitAtomicTimestampQuiet(
            java.util.concurrent.atomic.AtomicLong lastChangeNs, long quietMs, long maxWaitMs)
            throws InterruptedException {
        long startNs = System.nanoTime();
        long deadlineNs = startNs + TimeUnit.MILLISECONDS.toNanos(maxWaitMs);
        long quietNs = TimeUnit.MILLISECONDS.toNanos(quietMs);
        while (System.nanoTime() < deadlineNs) {
            if ((System.nanoTime() - lastChangeNs.get()) >= quietNs) {
                return;
            }
            pollPauseMs(20);
        }
    }

    private static void awaitTmuxPaneContains(
            String socket, String sessionName, String needle, long timeoutMs) throws Exception {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        String last = "";
        while (System.nanoTime() < deadlineNs) {
            last = captureTmuxPane(socket, sessionName);
            if (last.contains(needle)) {
                return;
            }
            pollPauseMs(25);
        }
        throw new AssertionError("Timed out awaiting [" + needle + "] in tmux pane:\n" + last);
    }

    private static void awaitTmuxPaneEndsWithPrompt(
            String socket, String sessionName, String prompt, long timeoutMs) throws Exception {
        String trimmedPrompt = prompt.stripTrailing();
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        String last = "";
        while (System.nanoTime() < deadlineNs) {
            last = captureTmuxPane(socket, sessionName);
            if (last.stripTrailing().endsWith(trimmedPrompt)) {
                return;
            }
            pollPauseMs(25);
        }
        throw new AssertionError("Timed out awaiting trailing tmux prompt [" + trimmedPrompt + "]:\n" + last);
    }

    private static void awaitBufferContains(
            io.shafthq.chaosterm.core.AnsiTerminalBuffer buf, String needle, long timeoutMs) throws InterruptedException {
        boolean ok = awaitCondition(timeoutMs, 20, () -> buf.plainTextPreview().contains(needle));
        if (!ok) {
            throw new AssertionError("Timed out awaiting [" + needle + "] in AnsiTerminalBuffer:\n" + buf.plainTextPreview());
        }
    }

    private static void awaitPromptCountAtLeast(
            io.shafthq.chaosterm.core.AnsiTerminalBuffer buf, int minCount, long timeoutMs) throws InterruptedException {
        boolean ok = awaitCondition(timeoutMs, 20, () -> {
            String joined = buf.plainTextPreview().replace("\n", "");
            return countOccurrences(joined, "automatest-web-app$ ") >= minCount;
        });
        if (!ok) {
            throw new AssertionError("Timed out awaiting prompt count >= " + minCount + ":\n" + buf.plainTextPreview());
        }
    }

    private static void awaitActiveWrappedPromptEquals(
            io.shafthq.chaosterm.core.AnsiTerminalBuffer buf,
            int promptStartIdx,
            int cols,
            String expectedLogical,
            long timeoutMs) throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        String lastActual = "";
        while (System.nanoTime() < deadlineNs) {
            List<io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine> snap = buf.snapshotLines();
            if (snap.size() > promptStartIdx) {
                StringBuilder sb = new StringBuilder();
                for (int i = promptStartIdx; i < snap.size(); i++) {
                    sb.append(snap.get(i).plainText());
                }
                lastActual = sb.toString().stripTrailing();
                if (expectedLogical.equals(lastActual)) {
                    int expectedRows = (expectedLogical.length() + cols - 1) / cols;
                    boolean rowsExact = true;
                    for (int r = 0; r < expectedRows - 1; r++) {
                        if (promptStartIdx + r >= snap.size()
                                || snap.get(promptStartIdx + r).plainText().length() != cols) {
                            rowsExact = false;
                            break;
                        }
                    }
                    if (rowsExact) {
                        return;
                    }
                }
            }
            pollPauseMs(20);
        }
        throw new AssertionError("Timed out awaiting wrapped readline state:\nExpected: <"
                + expectedLogical + ">\nActual:   <" + lastActual + ">\nFull buffer:\n" + buf.plainTextPreview());
    }

    private static void assertEqualsStr(String expected, String actual, String msg) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(msg + " | expected=<" + expected + "> actual=<" + actual + ">");
        }
    }

    // -------------------------------------------------------------------------
    // 4. Real RFC 6455 WebSocket-over-TLS-1.3 SPKI-Pinned mTLS End-to-End Test
    // -------------------------------------------------------------------------
    private static void testMtlsWebSocketRfc6455FullRoundTrip() throws Exception {
        System.out.println("[TEST 4/4] Verifying RFC 6455 WebSocket over TLS 1.3 SPKI-pinned mTLS round-trip...");

        Path tempDir = Files.createTempDirectory("chaosterm-mtls-it-");
        Path serverKsPath = tempDir.resolve("server.p12");
        Path clientKsPath = tempDir.resolve("phone-client.p12");
        Path rogueKsPath = tempDir.resolve("rogue-client.p12");
        Path arpTablePath = tempDir.resolve("proc_net_arp");
        char[] ksPass = "chaosterm-test-pass-2026".toCharArray();

        try {
            generatePkcs12Identity(serverKsPath, "chaos-server", "CN=dev-workstation.local", ksPass);
            generatePkcs12Identity(clientKsPath, "phone-client", "CN=mobile-client.local", ksPass);
            generatePkcs12Identity(rogueKsPath, "rogue-client", "CN=attacker.local", ksPass);

            KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
            KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);
            KeyStore rogueKs = loadPkcs12(rogueKsPath, ksPass);

            String serverSpkiHex = PinnedMtlsFactory.spkiSha256Hex(
                    (X509Certificate) serverKs.getCertificate("chaos-server"));
            String clientSpkiHex = PinnedMtlsFactory.spkiSha256Hex(
                    (X509Certificate) clientKs.getCertificate("phone-client"));

            // Populate simulated /proc/net/arp entry for 127.0.0.1 with the sealed phone Wi-Fi MAC
            Files.writeString(arpTablePath,
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "127.0.0.1        0x1         0x2         " + PHONE_WIFI_MAC + "     *        lo\n",
                    StandardCharsets.UTF_8);

            BuildLockConfig testCfg = createTestBuildLockConfig(clientSpkiHex, serverKsPath);
            SSLContext serverSslCtx = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpkiHex);
            SSLContext pinnedClientSslCtx = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpkiHex);
            SSLContext rogueClientSslCtx = PinnedMtlsFactory.createClientSslContext(rogueKs, ksPass, serverSpkiHex);

            // RSA-2048 OIDC keypair for AUTH_HELLO
            KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
            rsaGen.initialize(2048, new SecureRandom());
            KeyPair oidcRsa = rsaGen.generateKeyPair();
            String jwksJson = buildRsaOnlyJwksJson("ws-kid-1", (RSAPublicKey) oidcRsa.getPublic());
            Instant now = Instant.now();
            OidcTokenVerifier oidcVerifier = new OidcTokenVerifier(
                    testCfg.withOidcEndpoints("https://idp.example.invalid", "https://idp.example.invalid/jwks"),
                    () -> new OidcTokenVerifier.JwksResponse(jwksJson, Optional.of("max-age=600")),
                    Clock.systemUTC());
            KernelArpMacGate arpGate = new KernelArpMacGate(
                    testCfg, arpTablePath, (argv, t) -> Optional.empty(), false);

            try (PtySessionManager ptyManager = new PtySessionManager(false, newIsolatedTestTmuxSocket());
                 MtlsWebSocketServer wsServer = new MtlsWebSocketServer(
                         testCfg,
                         serverSslCtx,
                         0,
                         InetAddress.getByName("127.0.0.1"),
                         arpGate,
                         oidcVerifier,
                         ptyManager)) {

                wsServer.start();
                int port = wsServer.boundPort();

                // 4A. Rogue unpinned client certificate MUST fail TLS 1.3 handshake!
                try (SSLSocket rogueSock = (SSLSocket) rogueClientSslCtx.getSocketFactory()
                        .createSocket("127.0.0.1", port)) {
                    rogueSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                    boolean rejected = false;
                    try {
                        rogueSock.startHandshake();
                        // In TLS 1.3 post-handshake client cert rejection may surface on first read
                        rogueSock.getOutputStream().write('G');
                        rogueSock.getOutputStream().flush();
                        int r = rogueSock.getInputStream().read();
                        rejected = (r == -1);
                    } catch (IOException expected) {
                        rejected = true;
                    }
                    assertTrue(rejected, "Unpinned rogue client certificate must be rejected by mTLS server");
                }

                // 4B. Pre-auth command before AUTH_HELLO MUST be denied with AUTH_ERROR!
                try (TestWsClient unauthClient = TestWsClient.connect(pinnedClientSslCtx, "127.0.0.1", port)) {
                    unauthClient.sendWsEnvelope(WsEnvelope.sessionStart("req-bad", "hack", "/tmp", 80, 24, "/bin/bash"));
                    WsEnvelope errReply = unauthClient.readNextWsEnvelope();
                    assertTrue(errReply != null && WsEnvelope.TYPE_AUTH_ERROR.equals(errReply.type()),
                            "Expected AUTH_ERROR when skipping AUTH_HELLO, got: " + errReply);
                }

                // 4C. Full authenticated round-trip:
                // mTLS 1.3 -> RFC 6455 Upgrade -> AUTH_HELLO -> SESSION_START -> SESSION_INPUT -> SESSION_OUTPUT -> SESSION_STOP
                String validIdToken = signRsa256Jwt(
                        "ws-kid-1",
                        oidcRsa,
                        "https://idp.example.invalid",
                        OAUTH_CLIENT_ID,
                        OWNER_SUB,
                        OWNER_EMAIL,
                        true,
                        now.getEpochSecond() + 600);

                try (TestWsClient wsClient = TestWsClient.connect(pinnedClientSslCtx, "127.0.0.1", port)) {
                    assertTrue("TLSv1.3".equals(wsClient.tlsProtocol()),
                            "Expected TLSv1.3 protocol, got " + wsClient.tlsProtocol());

                    // 1. AUTH_HELLO
                    wsClient.sendWsEnvelope(WsEnvelope.authHello("req-auth-1", validIdToken, PHONE_DEVICE_SEAL));
                    WsEnvelope authResp = wsClient.awaitFrameOfType(WsEnvelope.TYPE_AUTH_OK, 5000);
                    assertTrue("OK".equals(authResp.code()), "Expected AUTH_OK");

                    // 2. SESSION_START
                    wsClient.sendWsEnvelope(WsEnvelope.sessionStart(
                            "req-start-1", "phone-tab-1", "/tmp", 110, 36, "/bin/bash"));
                    WsEnvelope startedList = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && !f.sessions().isEmpty(),
                            5000);
                    String sessionId = startedList.sessions().get(0).sessionId();
                    assertTrue(sessionId != null && !sessionId.isBlank(), "Missing started sessionId");

                    // 3. SESSION_INPUT -> 4. SESSION_OUTPUT
                    String cmd = "echo MTLS_WS_ROUNDTRIP_OK && python3 -c \"import sys; print('WS_PTY_TTY=' + str(sys.stdout.isatty()))\"\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-in-1", sessionId, cmd.getBytes(StandardCharsets.UTF_8)));

                    StringBuilder streamAcc = new StringBuilder();
                    long deadline = System.currentTimeMillis() + 6000L;
                    while (System.currentTimeMillis() < deadline) {
                        if (streamAcc.indexOf("MTLS_WS_ROUNDTRIP_OK") >= 0
                                && streamAcc.indexOf("WS_PTY_TTY=True") >= 0) {
                            break;
                        }
                        WsEnvelope f = wsClient.readNextWsEnvelope();
                        assertTrue(f != null, "Unexpected EOF waiting for SESSION_OUTPUT");
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sessionId.equals(f.sessionId())) {
                            streamAcc.append(new String(f.decodeDataBytes(), StandardCharsets.UTF_8));
                        }
                    }
                    assertTrue(streamAcc.indexOf("MTLS_WS_ROUNDTRIP_OK") >= 0,
                            "Missing MTLS_WS_ROUNDTRIP_OK in SESSION_OUTPUT: " + streamAcc);
                    assertTrue(streamAcc.indexOf("WS_PTY_TTY=True") >= 0,
                            "Missing WS_PTY_TTY=True in SESSION_OUTPUT: " + streamAcc);

                    // 4D. ADV1-09: Massive >6 MiB stdout flood must NEVER trigger 1008 disconnect;
                    //     priority PING->PONG and post-flood SESSION_INPUT must remain responsive!
                    String floodCmd = "python3 -c \"import sys; sys.stdout.write('FLOOD_ROW_0123456789ABCDEF\\n' * 240000); sys.stdout.flush()\"\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-flood-1", sessionId, floodCmd.getBytes(StandardCharsets.UTF_8)));
                    wsClient.sendWsEnvelope(WsEnvelope.ping("req-ping-under-flood"));
                    WsEnvelope pongUnderFlood = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "req-ping-under-flood".equals(f.requestId()),
                            6000);
                    assertTrue(pongUnderFlood != null, "Expected priority PONG during 6 MiB output flood");

                    String postFloodMarkerCmd = "echo POST_FLOOD_ALIVE_991\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-post-flood", sessionId, postFloodMarkerCmd.getBytes(StandardCharsets.UTF_8)));
                    boolean sawPostFlood = false;
                    long floodDeadline = System.currentTimeMillis() + 20_000L;
                    while (System.currentTimeMillis() < floodDeadline) {
                        WsEnvelope f = wsClient.readNextWsEnvelope();
                        assertTrue(f != null, "ADV1-09: Connection must stay alive (never 1008 closed) during stdout flood!");
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sessionId.equals(f.sessionId())) {
                            String chunkStr = new String(f.decodeDataBytes(), StandardCharsets.UTF_8);
                            if (chunkStr.contains("POST_FLOOD_ALIVE_991")) {
                                sawPostFlood = true;
                                break;
                            }
                        }
                    }
                    assertTrue(sawPostFlood, "ADV1-09: Post-flood command output received cleanly without disconnect");

                    // 5. SESSION_STOP
                    wsClient.sendWsEnvelope(WsEnvelope.sessionStop("req-stop-1", sessionId, false));
                    WsEnvelope afterStop = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                    && "req-stop-1".equals(f.requestId()),
                            5000);
                    boolean stillPresent = afterStop.sessions().stream()
                            .anyMatch(s -> sessionId.equals(s.sessionId()));
                    assertTrue(!stillPresent, "Stopped session must be removed from SESSION_LIST");
                }
            }
        } finally {
            Arrays.fill(ksPass, '\0');
            Files.deleteIfExists(arpTablePath);
            Files.deleteIfExists(serverKsPath);
            Files.deleteIfExists(clientKsPath);
            Files.deleteIfExists(rogueKsPath);
            Files.deleteIfExists(tempDir);
        }
        System.out.println("  -> RFC 6455 WebSocket-over-TLS-1.3 mTLS full round-trip OK");
    }

    // -------------------------------------------------------------------------
    // Test Helpers & Minimal RFC 6455 Masked Client
    // -------------------------------------------------------------------------

    private static BuildLockConfig createTestBuildLockConfig(String pinnedClientSpkiHex, Path serverKsPath) {
        String hostHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, CHAOS_WIFI_MAC + "|" + CHAOS_MACHINE_ID + "|" + CHAOS_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_WIFI_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_DEVICE_SEAL);
        String oidcIdHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL.toLowerCase());

        return new BuildLockConfig(
                TEST_SALT_HEX,
                hostHash,
                phoneMacHash,
                phoneDeviceHash,
                oidcIdHash,
                OAUTH_CLIENT_ID,
                pinnedClientSpkiHex,
                serverKsPath.toString(),
                "chaosterm-test-pass-2026".toCharArray(),
                false,
                true);
    }

    private static void generatePkcs12Identity(Path ksPath, String alias, String dname, char[] password)
            throws Exception {
        runCheckedCommand(List.of(
                TestBinaryPaths.resolveKeytoolBinaryPath(),
                "-genkeypair",
                "-keystore", ksPath.toString(),
                "-storetype", "PKCS12",
                "-storepass", new String(password),
                "-keypass", new String(password),
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "7",
                "-dname", dname));
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static void runCheckedCommand(List<String> argv) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        byte[] out;
        try (InputStream in = proc.getInputStream()) {
            out = in.readAllBytes();
            if (!proc.waitFor(10, TimeUnit.SECONDS)) {
                terminateTestProcessTree(proc);
                throw new AssertionError("Command timed out: " + argv);
            }
        } finally {
            terminateTestProcessTree(proc);
        }
        if (proc.exitValue() != 0) {
            throw new IllegalStateException("Command failed (" + proc.exitValue() + "): "
                    + argv + "\n" + new String(out, StandardCharsets.UTF_8));
        }
    }

    private static String signRsa256Jwt(
            String kid,
            KeyPair rsaKp,
            String iss,
            String aud,
            String sub,
            String email,
            boolean emailVerified,
            long expEpochSec) throws Exception {
        String headerJson = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payloadJson = "{"
                + "\"iss\":\"" + iss + "\","
                + "\"aud\":\"" + aud + "\","
                + "\"sub\":\"" + sub + "\","
                + "\"email\":\"" + email + "\","
                + "\"email_verified\":" + emailVerified + ","
                + "\"iat\":" + (expEpochSec - 600) + ","
                + "\"exp\":" + expEpochSec
                + "}";
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64u.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "."
                + b64u.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(rsaKp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64u.encodeToString(sig.sign());
    }

    private static String signEs256Jwt(
            String kid,
            KeyPair ecKp,
            String iss,
            String aud,
            String sub,
            String email,
            long expEpochSec) throws Exception {
        String headerJson = "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payloadJson = "{"
                + "\"iss\":\"" + iss + "\","
                + "\"aud\":\"" + aud + "\","
                + "\"sub\":\"" + sub + "\","
                + "\"email\":\"" + email + "\","
                + "\"email_verified\":true,"
                + "\"iat\":" + (expEpochSec - 600) + ","
                + "\"exp\":" + expEpochSec
                + "}";
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64u.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "."
                + b64u.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
        sig.initSign(ecKp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64u.encodeToString(sig.sign());
    }

    private static String buildRsaOnlyJwksJson(String rsaKid, RSAPublicKey rsaPub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String n = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getModulus()));
        String e = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getPublicExponent()));
        return "{\"keys\":[{"
                + "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + rsaKid + "\","
                + "\"n\":\"" + n + "\",\"e\":\"" + e + "\"}]}";
    }

    private static String buildJwksJson(
            String rsaKid, RSAPublicKey rsaPub, String ecKid, ECPublicKey ecPub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String n = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getModulus()));
        String e = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getPublicExponent()));
        String x = b64u.encodeToString(unsignedFixedBytes(ecPub.getW().getAffineX(), 32));
        String y = b64u.encodeToString(unsignedFixedBytes(ecPub.getW().getAffineY(), 32));
        return "{\"keys\":["
                + "{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + rsaKid + "\","
                + "\"n\":\"" + n + "\",\"e\":\"" + e + "\"},"
                + "{\"kty\":\"EC\",\"alg\":\"ES256\",\"use\":\"sig\",\"crv\":\"P-256\",\"kid\":\"" + ecKid + "\","
                + "\"x\":\"" + x + "\",\"y\":\"" + y + "\"}"
                + "]}";
    }

    private static byte[] unsignedBigIntBytes(BigInteger bi) {
        byte[] raw = bi.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            return Arrays.copyOfRange(raw, 1, raw.length);
        }
        return raw;
    }

    private static byte[] unsignedFixedBytes(BigInteger bi, int len) {
        byte[] unsigned = unsignedBigIntBytes(bi);
        if (unsigned.length == len) {
            return unsigned;
        }
        byte[] out = new byte[len];
        int copyLen = Math.min(unsigned.length, len);
        System.arraycopy(unsigned, unsigned.length - copyLen, out, len - copyLen, copyLen);
        return out;
    }

    private static void awaitOutputContains(ByteArrayOutputStream buffer, String needle, long timeoutMs)
            throws InterruptedException {
        boolean ok = awaitCondition(timeoutMs, 20, () -> {
            synchronized (buffer) {
                return buffer.toString(StandardCharsets.UTF_8).contains(needle);
            }
        });
        if (ok) {
            return;
        }
        String finalSnap;
        synchronized (buffer) {
            finalSnap = buffer.toString(StandardCharsets.UTF_8);
        }
        throw new AssertionError("Timed out waiting for PTY output [" + needle + "]. Actual:\n" + finalSnap);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void expectThrows(Class<? extends Throwable> expectedType, ThrowingRunnable action) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError("Expected " + expectedType.getName() + " but got " + t, t);
        }
        throw new AssertionError("Expected " + expectedType.getName() + " to be thrown, but nothing threw");
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    /**
     * Minimal RFC 6455 masked client over {@link SSLSocket} for integration testing.
     */
    private static final class TestWsClient implements AutoCloseable {
        private final SSLSocket socket;
        private final InputStream in;
        private final OutputStream out;
        private final SecureRandom rng = new SecureRandom();
        private final List<WsEnvelope> bufferedFrames = new ArrayList<>();

        private TestWsClient(SSLSocket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        static TestWsClient connect(SSLContext sslCtx, String host, int port) throws IOException {
            SSLSocket sock = (SSLSocket) sslCtx.getSocketFactory().createSocket(host, port);
            sock.setSoTimeout(8000);
            sock.setEnabledProtocols(new String[]{"TLSv1.3"});
            sock.startHandshake();

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            String secKey = Base64.getEncoder().encodeToString(nonce);

            String req = "GET /chaosterm HTTP/1.1\r\n"
                    + "Host: " + host + ":" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + secKey + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            String respHeaders = readHeaders(in);
            String expectedAccept = MtlsWebSocketServer.computeSecWebSocketAccept(secKey);
            if (!respHeaders.startsWith("HTTP/1.1 101")
                    || !respHeaders.contains("Sec-WebSocket-Accept: " + expectedAccept)) {
                sock.close();
                throw new SSLHandshakeException("WebSocket HTTP 101 Upgrade failed:\n" + respHeaders);
            }
            return new TestWsClient(sock, in, out);
        }

        String tlsProtocol() {
            return socket.getSession().getProtocol();
        }

        void sendWsEnvelope(WsEnvelope frame) throws IOException {
            byte[] payload = WsEnvelopeCodec.encode(frame).getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[4];
            rng.nextBytes(mask);

            ByteArrayOutputStream frameBuf = new ByteArrayOutputStream(payload.length + 14);
            frameBuf.write(0x81); // FIN=1, opcode=1 (TEXT)
            if (payload.length <= 125) {
                frameBuf.write(0x80 | payload.length);
            } else if (payload.length <= 0xFFFF) {
                frameBuf.write(0x80 | 126);
                frameBuf.write((payload.length >>> 8) & 0xFF);
                frameBuf.write(payload.length & 0xFF);
            } else {
                frameBuf.write(0x80 | 127);
                long l = payload.length;
                for (int shift = 56; shift >= 0; shift -= 8) {
                    frameBuf.write((int) ((l >>> shift) & 0xFF));
                }
            }
            frameBuf.write(mask);
            for (int i = 0; i < payload.length; i++) {
                frameBuf.write(payload[i] ^ mask[i & 3]);
            }
            out.write(frameBuf.toByteArray());
            out.flush();
        }

        WsEnvelope awaitFrameOfType(String type, long timeoutMs) throws IOException {
            return awaitFrameMatching(f -> type.equals(f.type()), timeoutMs);
        }

        WsEnvelope awaitFrameMatching(java.util.function.Predicate<WsEnvelope> pred, long timeoutMs)
                throws IOException {
            for (int i = 0; i < bufferedFrames.size(); i++) {
                WsEnvelope candidate = bufferedFrames.get(i);
                if (pred.test(candidate)) {
                    bufferedFrames.remove(i);
                    return candidate;
                }
            }
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                WsEnvelope f = readNextWsEnvelopeRaw();
                if (f == null) {
                    throw new EOFException("WebSocket closed while awaiting frame");
                }
                if (pred.test(f)) {
                    return f;
                }
                bufferedFrames.add(f);
            }
            throw new AssertionError("Timed out awaiting matching WebSocket WsEnvelope");
        }

        WsEnvelope readNextWsEnvelope() throws IOException {
            if (!bufferedFrames.isEmpty()) {
                return bufferedFrames.remove(0);
            }
            return readNextWsEnvelopeRaw();
        }

        private WsEnvelope readNextWsEnvelopeRaw() throws IOException {
            while (true) {
                int b0 = in.read();
                if (b0 == -1) {
                    return null;
                }
                int b1 = in.read();
                if (b1 == -1) {
                    return null;
                }
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                assertTrue(!masked, "RFC 6455 server-to-client frames must NOT be masked");
                int lenInd = b1 & 0x7F;
                long len;
                if (lenInd <= 125) {
                    len = lenInd;
                } else if (lenInd == 126) {
                    len = ((in.read() << 8) | in.read()) & 0xFFFFL;
                } else {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (in.read() & 0xFFL);
                    }
                }
                byte[] payload = in.readNBytes((int) len);
                if (opcode == 0x8) { // CLOSE
                    return null;
                }
                if (opcode == 0x1 || opcode == 0x2) {
                    return WsEnvelopeCodec.decode(new String(payload, StandardCharsets.UTF_8));
                }
            }
        }

        private static String readHeaders(InputStream in) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int state = 0;
            while (buf.size() < 16384) {
                int b = in.read();
                if (b == -1) {
                    throw new EOFException("EOF reading HTTP 101 response");
                }
                buf.write(b);
                state = switch (state) {
                    case 0 -> (b == '\r') ? 1 : 0;
                    case 1 -> (b == '\n') ? 2 : 0;
                    case 2 -> (b == '\r') ? 3 : 0;
                    case 3 -> (b == '\n') ? 4 : 0;
                    default -> 0;
                };
                if (state == 4) {
                    return buf.toString(StandardCharsets.US_ASCII);
                }
            }
            throw new IOException("HTTP response headers too large");
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static void testCycle3DesktopLifecycleGates() throws Exception {
        System.out.println("[TEST 5] Verifying Cycle 3 PDCA-3 Desktop Lifecycle Gates (TC-ADV2-02, 03, 05, 12.1)...");

        Path fakeBin = Files.createTempDirectory("chaosterm-fake-tmux");
        Path fakeTmux = fakeBin.resolve("tmux");
        Files.writeString(fakeTmux, "#!/usr/bin/env bash\nexit 1\n", StandardCharsets.UTF_8);
        fakeTmux.toFile().setExecutable(true);
        Path hookScript = Path.of("scripts/desktop-terminal-hook.sh");
        if (!Files.exists(hookScript)) {
            hookScript = Path.of("../scripts/desktop-terminal-hook.sh");
        }
        assertTrue(Files.isRegularFile(hookScript), "TC-ADV2-03: scripts/desktop-terminal-hook.sh must exist");
        Path setsidBin = Path.of("/usr/bin/setsid");
        List<String> hookCmd = new ArrayList<>();
        if (Files.isExecutable(setsidBin)) {
            hookCmd.add(setsidBin.toString());
            hookCmd.add("-w");
        }
        hookCmd.addAll(List.of(
                "/bin/bash", "--norc", "--noprofile", "-i", "-c",
                "set +m; source '" + hookScript.toAbsolutePath() + "'; echo HOOK_SURVIVED_OK"));
        ProcessBuilder hookPb = new ProcessBuilder(hookCmd);
        hookPb.environment().put("PATH", fakeBin.toAbsolutePath() + ":" + System.getenv("PATH"));
        hookPb.environment().put("DISPLAY", ":0");
        hookPb.environment().put("PS1", "");
        hookPb.environment().remove("TMUX");
        hookPb.environment().remove("CHAOSTERM_MANAGED_PTY");
        hookPb.environment().remove("CHAOSTERM_HOOK_ACTIVE");
        hookPb.environment().remove("SSH_CONNECTION");
        hookPb.redirectInput(new java.io.File("/dev/null"));
        hookPb.redirectErrorStream(true);
        Process hookProc = hookPb.start();
        String hookOut;
        java.io.ByteArrayOutputStream hookBuf = new java.io.ByteArrayOutputStream();
        Thread hookReader = new Thread(() -> {
            byte[] chunk = new byte[4096];
            try (InputStream in = hookProc.getInputStream()) {
                int n;
                while ((n = in.read(chunk)) != -1) {
                    if (hookBuf.size() < 65_536) {
                        hookBuf.write(chunk, 0, Math.min(n, 65_536 - hookBuf.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "hook-stdout-drain");
        hookReader.setDaemon(true);
        hookReader.start();
        try {
            if (!hookProc.waitFor(5, TimeUnit.SECONDS)) {
                terminateTestProcessTree(hookProc);
                throw new AssertionError("TC-ADV2-03a: desktop-terminal-hook.sh timed out");
            }
            hookReader.join(1000L);
            if (hookReader.isAlive()) {
                try {
                    hookProc.getInputStream().close();
                } catch (IOException ignored) {
                }
                hookReader.interrupt();
                hookReader.join(200L);
            }
            hookOut = hookBuf.toString(StandardCharsets.UTF_8);
            assertTrue(hookProc.exitValue() == 0,
                    "TC-ADV2-03a: desktop-terminal-hook.sh must survive non-zero tmux exit without killing interactive bash");
        } finally {
            try {
                hookProc.getInputStream().close();
            } catch (IOException ignored) {
            }
            terminateTestProcessTree(hookProc);
            Files.deleteIfExists(fakeTmux);
            Files.deleteIfExists(fakeBin);
        }
        assertTrue(hookOut.contains("HOOK_SURVIVED_OK"),
                "TC-ADV2-03a: interactive bash continued cleanly after failed tmux startup: " + hookOut);

        String c3Sock = "chaosterm_c3_" + UUID.randomUUID().toString().substring(0, 8);
        runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", c3Sock, "new-session", "-d", "-s", "chaos-desk-213412-5501", "-c", "/", "-x", "180", "-y", "44", "/bin/sh"));
        runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", c3Sock, "new-session", "-d", "-s", "chaos-desk-213455-5602", "-c", "/", "-x", "180", "-y", "44", "/bin/sh"));
        runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", c3Sock, "new-session", "-d", "-s", "my session", "-x", "120", "-y", "36", "/bin/sh"));

        String attachPy = "import errno,fcntl,os,pty,select,signal,struct,sys,termios\n"
                + "sock,target=sys.argv[1],sys.argv[2]\n"
                + "m,s=pty.openpty()\n"
                + "fcntl.ioctl(s,termios.TIOCSWINSZ,struct.pack('HHHH',44,180,0,0))\n"
                + "p=os.fork()\n"
                + "if p==0:\n"
                + "  os.close(m);os.setsid();fcntl.ioctl(s,termios.TIOCSCTTY,0)\n"
                + "  os.environ['TERM']='xterm-256color';os.dup2(s,0);os.dup2(s,1);os.dup2(s,2);os.execvp('tmux',['tmux','-L',sock,'attach-session','-t',target])\n"
                + "os.close(s)\n"
                + "fl=fcntl.fcntl(m,fcntl.F_GETFL);fcntl.fcntl(m,fcntl.F_SETFL,fl|os.O_NONBLOCK)\n"
                + "while True:\n"
                + "  r,_,_=select.select([0,m],[],[],0.5)\n"
                + "  if m in r:\n"
                + "    try:\n"
                + "      if not os.read(m,65536): break\n"
                + "    except OSError: break\n"
                + "  if 0 in r:\n"
                + "    if not os.read(0,64): break\n"
                + "try: os.close(m)\n"
                + "except Exception: pass\n"
                + "try: os.kill(p,signal.SIGHUP);os.waitpid(p,0)\n"
                + "except Exception: pass\n";

        Process extGuiClient1 = new ProcessBuilder(resolveSystemBinary("python3"), "-u", "-c", attachPy, c3Sock, "chaos-desk-213412-5501")
                .redirectErrorStream(true).start();
        Process extGuiClient2 = null;
        try {
            extGuiClient2 = new ProcessBuilder(resolveSystemBinary("python3"), "-u", "-c", attachPy, c3Sock, "chaos-desk-213455-5602")
                    .redirectErrorStream(true).start();

            // Wait deterministically until both simulated desktop clients have registered with tmux
            // before starting PtySessionManager so the external_gui_watchdog never races startup on slower CI runners.
            long attachDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(8_000);
            boolean bothAttached = false;
            while (System.nanoTime() < attachDeadlineNs) {
                boolean c1 = hasTmuxAttachedClient(c3Sock, "chaos-desk-213412-5501");
                boolean c2 = hasTmuxAttachedClient(c3Sock, "chaos-desk-213455-5602");
                if (c1 && c2) {
                    bothAttached = true;
                    break;
                }
                pollPauseMs(25);
            }
            assertTrue(bothAttached, "Both simulated desktop tmux clients must attach before discovery starts");

            try (PtySessionManager mgr = new PtySessionManager(true, c3Sock, "headless")) {
                SessionSummary headless = mgr.startSession("bg-worker", "/tmp", 90, 28, "/bin/sh", "tmux", Boolean.FALSE);
                List<SessionSummary> initial = mgr.listSessions(true);
                assertTrue(initial.stream().anyMatch(s -> s.title().startsWith("my session · ")),
                        "TC-ADV2-05: space-named tmux session must be discovered: " + initial);

                List<SessionSummary> deskTabs = initial.stream()
                        .filter(s -> "desk".equals(s.backend()))
                        .toList();
                assertTrue(deskTabs.size() == 2, "Expected 2 discovered desk tabs, got: " + deskTabs);
                assertTrue(!deskTabs.get(0).title().substring(0, 8).equals(deskTabs.get(1).title().substring(0, 8)),
                        "TC-ADV2-05: desk tab titles must be distinct in their first 8 chars: " + deskTabs);

                Process mouseQuery = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", c3Sock, "show-options", "-v", "-t", "chaos-desk-213412-5501", "mouse")
                        .redirectErrorStream(true).start();
                ProcResult mouseRes;
                try {
                    mouseRes = runBoundedProcessOutput(mouseQuery, 2000L);
                } finally {
                    terminateTestProcessTree(mouseQuery);
                }
                assertTrue(!mouseRes.timedOut(), "TC-ADV2-03c: tmux show-options mouse timed out");
                String mouseVal = mouseRes.output();
                assertTrue(!"on".equalsIgnoreCase(mouseVal),
                        "TC-ADV2-03c: daemon must NOT force `mouse on` onto desktop chaos-desk-* sessions, got: " + mouseVal);

                mgr.resizeSession(headless.sessionId(), 90, 18);
                assertTrue(awaitCondition(2000, 25, () -> mgr.listSessions(true).stream()
                        .anyMatch(s -> s.sessionId().equals(headless.sessionId()) && s.rows() == 18)),
                        "Headless session resize to 18 rows must settle");

                runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", c3Sock, "send-keys", "-t", "chaos-desk-213455-5602", "cd /tmp", "Enter"));
                long cwdDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(10_000);
                long retryAtNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(3_000);
                boolean retriedCwd = false;
                boolean sawTmpCwd = false;
                while (System.nanoTime() < cwdDeadlineNs) {
                    pollPauseMs(50);
                    for (SessionSummary s : mgr.listSessions(true)) {
                        if ("desk".equals(s.backend()) && ("/tmp".equals(s.cwd()) || "/private/tmp".equals(s.cwd()))) {
                            sawTmpCwd = true;
                            break;
                        }
                    }
                    if (sawTmpCwd) break;
                    if (!retriedCwd && System.nanoTime() >= retryAtNs) {
                        retriedCwd = true;
                        runCheckedCommand(List.of(PtySessionManager.resolveTmuxBinaryPath(), "-L", c3Sock, "send-keys", "-t", "chaos-desk-213455-5602", "cd /tmp", "Enter"));
                    }
                }
                assertTrue(sawTmpCwd, "TC-ADV2-05: ManagedSession cwd must dynamically track #{pane_current_path} (/tmp)");

                SessionSummary desk1 = deskTabs.stream()
                        .filter(s -> s.sessionId().contains("5501") || deskTabs.indexOf(s) == 0)
                        .findFirst().orElse(deskTabs.get(0));
                // Close simulated gnome-terminal #1 (EOF on stdin closes PTY master & sends SIGHUP)
                extGuiClient1.getOutputStream().close();
                assertTrue(extGuiClient1.waitFor(5, TimeUnit.SECONDS), "Simulated gnome-terminal #1 closed cleanly");

                long reapDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2000);
                boolean reaped = false;
                while (System.nanoTime() < reapDeadlineNs) {
                    Process hasProc = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", c3Sock, "has-session", "-t", "chaos-desk-213412-5501")
                            .redirectErrorStream(true).start();
                    ProcResult hasRes;
                    try {
                        hasRes = runBoundedProcessOutput(hasProc, 1000L);
                    } finally {
                        if (hasProc.isAlive()) {
                            terminateTestProcessTree(hasProc);
                        }
                    }
                    boolean inList = mgr.listSessions().stream().anyMatch(s -> s.sessionId().equals(desk1.sessionId()));
                    if (!hasRes.timedOut() && hasRes.exitCode() != 0 && !inList) {
                        reaped = true;
                        break;
                    }
                    pollPauseMs(25);
                }
                assertTrue(reaped, "TC-ADV2-02: chaos-desk-213412-5501 must be reaped immediately when external desktop client closes");
                assertTrue(mgr.listSessions().stream().anyMatch(s -> s.sessionId().equals(headless.sessionId())),
                        "TC-ADV2-02: headless session without external client must remain alive");
            }
        } finally {
            terminateTestProcessTree(extGuiClient1);
            terminateTestProcessTree(extGuiClient2);
            Process killServer = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", c3Sock, "kill-server")
                    .redirectErrorStream(true).start();
            try {
                runBoundedProcessOutput(killServer, 2000L);
            } finally {
                if (killServer.isAlive()) {
                    terminateTestProcessTree(killServer);
                }
            }
        }
    }

    private record ProcResult(boolean timedOut, int exitCode, String output) {
    }

    private static ProcResult runBoundedProcessOutput(Process proc, long timeoutMs) throws InterruptedException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        Thread reader = new Thread(() -> {
            byte[] chunk = new byte[4096];
            try (InputStream in = proc.getInputStream()) {
                int n;
                while ((n = in.read(chunk)) != -1) {
                    if (buf.size() < 65_536) {
                        buf.write(chunk, 0, Math.min(n, 65_536 - buf.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "test-proc-drain");
        reader.setDaemon(true);
        reader.start();
        try {
            if (!proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                terminateTestProcessTree(proc);
                try {
                    proc.getInputStream().close();
                } catch (IOException ignored) {
                }
                reader.interrupt();
                reader.join(200L);
                return new ProcResult(true, -1, "");
            }
            reader.join(500L);
            if (reader.isAlive()) {
                try {
                    proc.getInputStream().close();
                } catch (IOException ignored) {
                }
                reader.interrupt();
                reader.join(200L);
            }
            return new ProcResult(false, proc.exitValue(), buf.toString(StandardCharsets.UTF_8).trim());
        } catch (InterruptedException ie) {
            try {
                proc.getInputStream().close();
            } catch (IOException ignored) {
            }
            terminateTestProcessTree(proc);
            reader.interrupt();
            throw ie;
        }
    }

    private static void terminateTestProcessTree(Process proc) {
        if (proc == null) {
            return;
        }
        List<ProcessHandle> descendants = List.of();
        try {
            descendants = proc.descendants().toList();
            for (ProcessHandle d : descendants) {
                try {
                    d.destroyForcibly();
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
        if (proc.isAlive()) {
            proc.destroyForcibly();
        }
        try {
            proc.waitFor(1, TimeUnit.SECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
        for (ProcessHandle d : descendants) {
            try {
                if (d.isAlive()) {
                    d.destroyForcibly();
                }
            } catch (Exception ignored) {
            }
        }
        try {
            proc.descendants().forEach(ProcessHandle::destroyForcibly);
        } catch (Exception ignored) {
        }
    }

    private static boolean hasTmuxAttachedClient(String socket, String sessionName) throws Exception {
        Process proc = new ProcessBuilder(resolveSystemBinary("tmux"), "-L", socket, "list-clients", "-t", sessionName, "-F", "#{client_tty}")
                .redirectErrorStream(true).start();
        ProcResult res;
        try {
            res = runBoundedProcessOutput(proc, 2000L);
        } finally {
            if (proc.isAlive()) {
                terminateTestProcessTree(proc);
            }
        }
        return !res.timedOut() && res.exitCode() == 0 && !res.output().isEmpty();
    }

    private static String resolveBashBinary() {
        for (String candidate : List.of("/opt/homebrew/bin/bash", "/usr/local/bin/bash", "/bin/bash")) {
            if (Files.isExecutable(Path.of(candidate))) {
                return candidate;
            }
        }
        return "/bin/bash";
    }

    private static String resolveSystemBinary(String name) {
        for (String dir : List.of("/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin")) {
            Path candidate = Path.of(dir, name);
            if (Files.isExecutable(candidate)) {
                return candidate.toString();
            }
        }
        throw new IllegalStateException("Required test binary not found in standard paths: " + name);
    }

    private static final java.util.Set<String> TRACKED_TEST_TMUX_SOCKETS =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private static String newIsolatedTestTmuxSocket() {
        String s = "chaosterm-test-" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        TRACKED_TEST_TMUX_SOCKETS.add(s);
        return s;
    }

    @org.testng.annotations.AfterMethod(alwaysRun = true)
    public void cleanupIsolatedTestTmuxSocketsAfterMethod() {
        for (String sock : TRACKED_TEST_TMUX_SOCKETS) {
            if (sock != null && !sock.isBlank()) {
                try {
                    new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                            .redirectErrorStream(true)
                            .start()
                            .waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
                } catch (Exception ignored) {
                }
            }
        }
        TRACKED_TEST_TMUX_SOCKETS.clear();
    }
}
