package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.CursorClusterHit;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.OscNotification;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache;
import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache.Verdict;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Carbon regression verification suite for {@code protocol-core} covering
 * RETRO-CARBON-01 through RETRO-CARBON-06 and all frozen cross-swimlane Java &amp; wire contracts.
 */
public final class CarbonProtocolCoreRegressionTest {

    private static final String SAMPLE_SALT_HEX =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // RETRO-CARBON-01: Never dynamically grow VT100 screen rows on CUP, VPA, or DECSTBM.
    @Test
    public void retroCarbon01_vt100ScreenRowsNeverGrowOnCupVpaOrDecstbm() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 2_000);
        Assertions.assertThat(buf.rows()).isEqualTo(24);

        buf.appendAnsi("\033[180;10H");
        Assertions.assertThat(buf.rows()).as("%s", "CUP must clamp to current rows without growing screen").isEqualTo(24);
        Assertions.assertThat(buf.cursorRow()).isEqualTo(23);
        Assertions.assertThat(buf.cursorCol()).isEqualTo(9);

        buf.appendAnsi("\033[195;4f");
        Assertions.assertThat(buf.rows()).as("%s", "HVP must clamp to current rows without growing screen").isEqualTo(24);
        Assertions.assertThat(buf.cursorRow()).isEqualTo(23);
        Assertions.assertThat(buf.cursorCol()).isEqualTo(3);

        buf.appendAnsi("\033[150d");
        Assertions.assertThat(buf.rows()).as("%s", "VPA must clamp to current rows without growing screen").isEqualTo(24);
        Assertions.assertThat(buf.cursorRow()).isEqualTo(23);

        buf.appendAnsi("\033[1;180r");
        Assertions.assertThat(buf.rows()).as("%s", "DECSTBM must clamp bottom margin to current rows").isEqualTo(24);

        buf.resize(100, 48);
        Assertions.assertThat(buf.cols()).isEqualTo(100);
        Assertions.assertThat(buf.rows()).as("%s", "Explicit resize(cols, rows) must update rows cleanly").isEqualTo(48);
    }

    // RETRO-CARBON-02: Reset CSI/OSC parser to GROUND on MAX_CSI_CHARS/MAX_OSC_CHARS, handle CAN/SUB/0x9C,
    // and assemble multi-chunk Kitty OSC 99 (d=0 / d=1) notifications.
    @Test
    public void retroCarbon02_oversizedCsiAndOscResetToGroundAndKittyOsc99MultiChunkAssembly() {
        AnsiTerminalBuffer csiBuf = new AnsiTerminalBuffer(80, 24, 500);
        csiBuf.appendAnsi("\033[" + "0".repeat(256) + "VISIBLE_AFTER_CSI");
        Assertions.assertThat(csiBuf.plainTextPreview()).as("%s", "Oversized CSI (>= 256 parameter chars) must reset immediately to GROUND without swallowing text").isEqualTo("VISIBLE_AFTER_CSI");

        AnsiTerminalBuffer oscBuf = new AnsiTerminalBuffer(80, 24, 500);
        oscBuf.appendAnsi("\033]0;" + "X".repeat(4094) + "VISIBLE_AFTER_OSC");
        Assertions.assertThat(oscBuf.latestTitle()).as("%s", "Aborted oversized OSC must not commit partial title").isEqualTo("");
        Assertions.assertThat(oscBuf.plainTextPreview()).as("%s", "Oversized OSC (>= 4096 chars) must reset immediately to GROUND without blackholing output").isEqualTo("VISIBLE_AFTER_OSC");

        // CAN (0x18), SUB (0x1A), and 8-bit ST (0x9C) in OSC
        AnsiTerminalBuffer stBuf = new AnsiTerminalBuffer(80, 24, 500);
        stBuf.appendAnsi("\033]2;ValidTitle\u009C\033]2;CancelledTitle\u0018\033]2;SubCancelled\u001AOK");
        Assertions.assertThat(stBuf.latestTitle()).as("%s", "8-bit ST commits OSC while CAN/SUB abort cleanly").isEqualTo("ValidTitle");
        Assertions.assertThat(stBuf.plainTextPreview()).isEqualTo("OK");

        // Kitty OSC 99 multi-chunk (d=0 -> d=1) assembly
        AnsiTerminalBuffer kittyOsc = new AnsiTerminalBuffer(80, 24, 500);
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=title;Deploy \007");
        Assertions.assertThat(kittyOsc.latestOscNotification()).as("%s", "d=0 title chunk must remain buffered").isNull();
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=title;Pipeline\007");
        Assertions.assertThat(kittyOsc.latestOscNotification()).as("%s", "Second d=0 title chunk must remain buffered").isNull();
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=body;All checks \007");
        Assertions.assertThat(kittyOsc.latestOscNotification()).as("%s", "d=0 body chunk must remain buffered").isNull();
        kittyOsc.appendAnsi("\033]99;i=job42:d=1:p=body;succeeded!\007");

        OscNotification assembled = kittyOsc.latestOscNotification();
        Assertions.assertThat(assembled).as("%s", "d=1 final chunk must enqueue assembled OSC 99 notification").isNotNull();
        Assertions.assertThat(assembled.oscCode()).isEqualTo(99);
        Assertions.assertThat(assembled.title()).isEqualTo("Deploy Pipeline");
        Assertions.assertThat(assembled.body()).isEqualTo("All checks succeeded!");

        // Base64 (e=1) multi-chunk OSC 99 assembly
        String b64Title = Base64.getEncoder().encodeToString("Build Alert".getBytes(StandardCharsets.UTF_8));
        String b64Body = Base64.getEncoder().encodeToString("Action required: approve".getBytes(StandardCharsets.UTF_8));
        kittyOsc.appendAnsi("\033]99;i=b64id:e=1:d=0:p=title;" + b64Title + "\007");
        kittyOsc.appendAnsi("\033]99;i=b64id:e=1:d=1:p=body;" + b64Body + "\007");
        OscNotification b64Notif = kittyOsc.latestOscNotification();
        Assertions.assertThat(b64Notif).isNotNull();
        Assertions.assertThat(b64Notif.title()).isEqualTo("Build Alert");
        Assertions.assertThat(b64Notif.body()).isEqualTo("Action required: approve");
    }

    // RETRO-CARBON-03: Contraction-safe quotes, Kitty CSI 27 u / CSI 13 u / pause Space,
    // >= hook timestamp, 8s OSC TASK_FINISHED cooldown, and stateful split-chunk CSI byte counter.
    @Test
    public void retroCarbon03_contractionSafeQuotesKittyCsiUHookBoundaryOscCooldownAndSplitCsiCounter() {
        ProcSnapshot shellProc = new ProcSnapshot(100L, 200L, "deploy", AgentKind.NONE, "", 1, "deploy", false, 1_000L);
        ProcSnapshot claudeProc = new ProcSnapshot(300L, 300L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 1. Two English contractions flanking an active prompt must NOT delete the prompt text
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("We don't have cache yet; won't skip check — Do you want to proceed? [Y/n] ", 1_000L);
            StepEvaluation ev = det.evaluate(shellProc, 1_700L);
            Assertions.assertThat(ev.currentState()).as("%s", "Intra-word contractions (don't ... won't) must not erase active [Y/n] prompt").isEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNotNull();
            Assertions.assertThat(ev.alert().alertKind()).isEqualTo(AlertKind.NEEDS_INPUT);
        }

        // 2. Kitty CSI-u Escape (\033[27u), Kitty CSI-u Enter (\033[13u), and pause-prompt Space (0x20)
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("Do you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n", 1_000L);
            Assertions.assertThat(det.evaluate(claudeProc, 1_700L).currentState()).isEqualTo(ActivityState.NEEDS_INPUT);

            // Space on a non-pause menu must NOT dismiss NEEDS_INPUT
            det.onUserInput(new byte[]{0x20}, 1_800L);
            Assertions.assertThat(det.currentState()).isEqualTo(ActivityState.NEEDS_INPUT);

            // Kitty CSI 27 u Escape dismisses NEEDS_INPUT -> WORKING
            det.onUserInput("\033[27u".getBytes(StandardCharsets.US_ASCII), 1_900L);
            Assertions.assertThat(det.currentState()).isEqualTo(ActivityState.WORKING);

            // New menu prompt dismissed by Kitty CSI 13 u Enter
            det.onPtyOutput("\033[2J\033[HAllow command execution?\r\n❯ 1. Yes\r\n  2. No\r\n", 4_200L);
            Assertions.assertThat(det.evaluate(claudeProc, 4_900L).currentState()).isEqualTo(ActivityState.NEEDS_INPUT);
            det.onUserInput("\033[13u".getBytes(StandardCharsets.US_ASCII), 5_000L);
            Assertions.assertThat(det.currentState()).isEqualTo(ActivityState.WORKING);

            // Pause / any-key prompt IS dismissed by 0x20 Space
            AnsiTerminalBuffer pauseBuf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector pauseDet = new TerminalAgentStateDetector(pauseBuf);
            pauseDet.onPtyOutput("Step 1 complete.\r\nPress any key to continue", 1_000L);
            Assertions.assertThat(pauseDet.evaluate(shellProc, 1_700L).currentState()).isEqualTo(ActivityState.NEEDS_INPUT);
            pauseDet.onUserInput(new byte[]{0x20}, 1_800L);
            Assertions.assertThat(pauseDet.currentState()).as("%s", "Space (0x20) must dismiss latched 'Press any key to continue' prompt").isEqualTo(ActivityState.WORKING);
        }

        // 3. Same-millisecond hook timestamp (>= hookInvalidatedBeforeTsMs) accepted
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run check\r".getBytes(StandardCharsets.UTF_8), 5_000L);
            HookSignal sameMsHook = new HookSignal("needs_input", 0, "Confirm fast hook?", 5_000L);
            StepEvaluation ev = det.evaluate(claudeProc, sameMsHook, 5_050L);
            Assertions.assertThat(ev.currentState()).as("%s", "Same-millisecond hookSignal (timestampMs == hookInvalidatedBeforeTsMs) must be accepted").isEqualTo(ActivityState.NEEDS_INPUT);
            Assertions.assertThat(ev.alert()).isNotNull();
        }

        // 4. OSC TASK_FINISHED enforces 8,000 ms cooldown
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_000L);
            Assertions.assertThat(det.evaluate(claudeProc, 1_100L).currentState()).isEqualTo(ActivityState.WORKING);

            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 2_000L);
            StepEvaluation fin1 = det.evaluate(claudeProc, 2_000L);
            Assertions.assertThat(fin1.currentState()).isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(fin1.alert()).as("%s", "First OSC TASK_FINISHED must fire").isNotNull();

            // Unprompted second turn finishes via OSC 4s later (< 8s cooldown) -> state updates, alert suppressed
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 3_000L);
            Assertions.assertThat(det.evaluate(claudeProc, 3_100L).currentState()).isEqualTo(ActivityState.WORKING);
            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 6_000L);
            StepEvaluation fin2 = det.evaluate(claudeProc, 6_000L);
            Assertions.assertThat(fin2.currentState()).isEqualTo(ActivityState.TASK_FINISHED);
            Assertions.assertThat(fin2.alert()).as("%s", "Second OSC TASK_FINISHED within 8s cooldown must suppress duplicate alert").isNull();

            // Third turn finishes at 11_000L (>= 8s after 2_000L) -> fires cleanly
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 7_000L);
            Assertions.assertThat(det.evaluate(claudeProc, 7_100L).currentState()).isEqualTo(ActivityState.WORKING);
            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 11_000L);
            StepEvaluation fin3 = det.evaluate(claudeProc, 11_000L);
            Assertions.assertThat(fin3.alert()).as("%s", "OSC TASK_FINISHED after 8s cooldown must fire").isNotNull();
        }

        // 5. Stateful chunk-split CSI & OSC printable byte counter
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            byte[] partA = "\033[".getBytes(StandardCharsets.US_ASCII);
            byte[] partB = "38;2;255;128;0m".getBytes(StandardCharsets.US_ASCII);
            Assertions.assertThat(det.countApproxPrintableBytes(partA, 0, partA.length)).isEqualTo(0);
            Assertions.assertThat(det.countApproxPrintableBytes(partB, 0, partB.length)).as("%s", "Split CSI parameters across chunks must count 0 printable bytes").isEqualTo(0);

            byte[] oscA = "\033]0;WindowTitle\033".getBytes(StandardCharsets.US_ASCII);
            byte[] oscB = "\\Hi".getBytes(StandardCharsets.US_ASCII);
            Assertions.assertThat(det.countApproxPrintableBytes(oscA, 0, oscA.length)).isEqualTo(0);
            Assertions.assertThat(det.countApproxPrintableBytes(oscB, 0, oscB.length)).as("%s", "Split OSC ESC \\ terminator must count only 'Hi' (2 bytes)").isEqualTo(2);
        }
    }

    // RETRO-CARBON-04: ClockSkewValidator overflow safety, NonceReplayCache capacity/expiry,
    // PinnedMtlsFactory FD close + KeyManager check, PinnedEcdhE2eeChannel skew/replay/seq,
    // EncryptedRendezvousBeacon bounds, and LockHashEngine parameterized PBKDF2 bounds.
    @Test
    public void retroCarbon04_clockSkewNonceReplayMtlsFdCleanupE2eeBeaconAndPbkdf2Bounds() throws Exception {
        // 1. ClockSkewValidator overflow safety at Long.MIN_VALUE and Long.MAX_VALUE
        long now = 1_796_900_000_000L;
        Assertions.assertThat(ClockSkewValidator.isWithinSymmetricWindow(now, Long.MIN_VALUE, 60_000L)).as("%s", "Long.MIN_VALUE must never bypass skew check via subtraction wraparound").isFalse();
        Assertions.assertThat(ClockSkewValidator.isWithinSymmetricWindow(now, Long.MAX_VALUE, 60_000L)).isFalse();
        Assertions.assertThat(ClockSkewValidator.isWithinSymmetricWindow(Long.MIN_VALUE + 10L, Long.MIN_VALUE, 60_000L)).isTrue();
        Assertions.assertThat(ClockSkewValidator.isWithinSymmetricWindow(Long.MAX_VALUE - 10L, Long.MAX_VALUE, 60_000L)).isTrue();

        // 2. NonceReplayCache atomic replay, invalid nonce, flood cap, and expiry pruning
        NonceReplayCache cache = new NonceReplayCache(3, 5_000L);
        Assertions.assertThat(cache.recordIfFresh("short", 1_000L, 32)).isEqualTo(Verdict.INVALID_NONCE);
        Assertions.assertThat(cache.recordIfFresh("zz" + "0".repeat(30), 1_000L, 32)).isEqualTo(Verdict.INVALID_NONCE);

        String n1 = "a".repeat(32);
        String n2 = "b".repeat(32);
        String n3 = "c".repeat(32);
        String n4 = "d".repeat(32);
        Assertions.assertThat(cache.recordIfFresh(n1, 1_000L, 32)).isEqualTo(Verdict.ACCEPTED);
        Assertions.assertThat(cache.recordIfFresh(n1.toUpperCase(), 1_500L, 32)).isEqualTo(Verdict.REPLAYED);
        Assertions.assertThat(cache.recordIfFresh(n2, 2_000L, 32)).isEqualTo(Verdict.ACCEPTED);
        Assertions.assertThat(cache.recordIfFresh(n3, 3_000L, 32)).isEqualTo(Verdict.ACCEPTED);
        Assertions.assertThat(cache.size()).isEqualTo(3);
        Assertions.assertThat(cache.recordIfFresh(n4, 4_000L, 32)).as("%s", "Flooding beyond maxTrackedNonces before expiry must return CACHE_FULL").isEqualTo(Verdict.CACHE_FULL);
        Assertions.assertThat(cache.recordIfFresh(n4, 6_001L, 32)).as("%s", "Expired nonces must be lazily pruned to admit fresh nonces").isEqualTo(Verdict.ACCEPTED);

        // 3. PinnedMtlsFactory null/empty KeyManager[] rejection & raw TCP socket cleanup on handshake failure
        String dummyPin = "a".repeat(64);
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> PinnedMtlsFactory.createPinnedSslContext((KeyManager[]) null, dummyPin)).actual();
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> PinnedMtlsFactory.createPinnedSslContext(new KeyManager[0], dummyPin)).actual();
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> PinnedMtlsFactory.createPinnedSslContext((java.io.InputStream) null, "pw".toCharArray(), dummyPin)).actual();

        AtomicBoolean peerObservedClientClose = new AtomicBoolean(false);
        try (ServerSocket brokenTlsServer = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            int brokenPort = brokenTlsServer.getLocalPort();
            Thread peerThread = new Thread(() -> {
                try (Socket accepted = brokenTlsServer.accept()) {
                    accepted.setSoTimeout(3_000);
                    // Write non-TLS plaintext alert/garbage to force immediate SSLHandshakeException on client
                    accepted.getOutputStream().write("NOT_TLS_RECORD\r\n".getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                    while (accepted.getInputStream().read() != -1) {
                        // Drain until client closes its underlying TCP FD
                    }
                    peerObservedClientClose.set(true);
                } catch (IOException expectedOnReset) {
                    peerObservedClientClose.set(true);
                }
            }, "broken-tls-peer");
            peerThread.start();

            SSLContext defaultSsl = SSLContext.getInstance("TLSv1.3");
            defaultSsl.init(null, null, null);
            Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> PinnedMtlsFactory.connectPinnedTls13Socket(defaultSsl, "127.0.0.1", brokenPort, 2_000, 2_000)).actual();
            peerThread.join(3_000);
            Assertions.assertThat(peerObservedClientClose.get()).as("%s", "connectPinnedTls13Socket must close underlying TCP socket immediately on handshake exception").isTrue();
        }

        // 4. PinnedEcdhE2eeChannel skew, replay cache, E2EE_REPLY timestampMs, ThreadLocal Cipher, and sequence guards
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair clientKp = ecGen.generateKeyPair();
        KeyPair serverKp = ecGen.generateKeyPair();
        PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(clientKp.getPrivate(), clientKp.getPublic());
        PinnedEcdhE2eeChannel.IdentityMaterial serverId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(serverKp.getPrivate(), serverKp.getPublic());
        String hkdfBinding = SAMPLE_SALT_HEX + "|binding";
        NonceReplayCache e2eeReplay = new NonceReplayCache(16, 120_000L);

        // Long.MIN_VALUE E2EE_INIT timestamp must be rejected
        PinnedEcdhE2eeChannel.ClientHandshakeState minTsInit =
                PinnedEcdhE2eeChannel.initiateClientHandshake(clientId, serverId.spkiSha256Hex(), hkdfBinding, Long.MIN_VALUE);
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> PinnedEcdhE2eeChannel.acceptClientHandshake(
                        minTsInit.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now, e2eeReplay)).actual();

        // Valid handshake + replay rejection + E2EE_REPLY timestampMs skew rejection + frame round-trip + sequence exhaustion
        PinnedEcdhE2eeChannel.ClientHandshakeState validHs =
                PinnedEcdhE2eeChannel.initiateClientHandshake(clientId, serverId.spkiSha256Hex(), hkdfBinding, now);
        PinnedEcdhE2eeChannel.ServerHandshakeResult srvRes =
                PinnedEcdhE2eeChannel.acceptClientHandshake(
                        validHs.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now, e2eeReplay);
        Assertions.assertThat(srvRes.replyFrameJson().contains("\"timestampMs\":\"" + now + "\"")).as("%s", "E2EE_REPLY must stamp timestampMs in fields").isTrue();

        // Replaying the exact same valid E2EE_INIT must fail via NonceReplayCache
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> PinnedEcdhE2eeChannel.acceptClientHandshake(
                        validHs.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now + 5L, e2eeReplay)).actual();

        // Stale E2EE_REPLY (> 60s skew) rejected by client
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(srvRes.replyFrameJson(), now + 60_001L)).actual();

        // Tampered timestampMs (both field and envelope rewritten together) MUST fail signature verification
        String tamperedBothTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":\"" + now + "\"", "\"timestampMs\":\"" + (now + 1L) + "\"")
                .replace("\"timestampMs\":" + now, "\"timestampMs\":" + (now + 1L));
        GeneralSecurityException tamperedEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(tamperedBothTsReply, now + 10L)).actual();
        Assertions.assertThat(tamperedEx.getMessage().contains("signature verification failed")).as("%s", "Unexpected error: " + tamperedEx.getMessage()).isTrue();

        // Mismatched envelope timestampMs vs signed field timestampMs MUST be rejected
        String mismatchedEnvTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":" + now, "\"timestampMs\":" + (now + 5_000L));
        GeneralSecurityException mismatchEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(mismatchedEnvTsReply, now + 10L)).actual();
        Assertions.assertThat(mismatchEx.getMessage().contains("mismatch")).isTrue();

        // Non-canonical timestampMs (leading '+') MUST be rejected
        String nonCanonicalTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":\"" + now + "\"", "\"timestampMs\":\"+" + now + "\"");
        GeneralSecurityException nonCanonEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(nonCanonicalTsReply, now + 10L)).actual();
        Assertions.assertThat(nonCanonEx.getMessage().contains("Non-canonical")).isTrue();

        // Missing or blank timestampMs in E2EE_REPLY MUST be rejected
        String missingTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":\"" + now + "\",", "");
        GeneralSecurityException missingEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(missingTsReply, now + 10L)).actual();
        Assertions.assertThat(missingEx.getMessage().contains("missing required timestampMs")).isTrue();
        String blankTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":\"" + now + "\"", "\"timestampMs\":\"   \"");
        GeneralSecurityException blankEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> validHs.completeWithServerReply(blankTsReply, now + 10L)).actual();
        Assertions.assertThat(blankEx.getMessage().contains("missing required timestampMs")).isTrue();

        // Alert truncation must preserve UTF-16 surrogate pair integrity
        int maxAlertChars = WsEnvelope.MAX_SESSION_ALERT_MESSAGE_CHARS;
        String emojiAtBoundary = "a".repeat(maxAlertChars - 2) + "\uD83D\uDE00" + "tail";
        WsEnvelope alert = WsEnvelope.builder(WsEnvelope.TYPE_SESSION_ALERT)
                .sessionId("s1")
                .title("t1")
                .alertKind("FINISHED")
                .alertSeq(1L)
                .message(emojiAtBoundary)
                .activityState("IDLE")
                .build();
        Assertions.assertThat(alert.message().length()).isEqualTo(maxAlertChars - 1);
        Assertions.assertThat(alert.message().endsWith("…")).isTrue();
        Assertions.assertThat(Character.isHighSurrogate(alert.message().charAt(alert.message().length() - 2))).isFalse();

        PinnedEcdhE2eeChannel clientCh = validHs.completeWithServerReply(srvRes.replyFrameJson(), now + 10L);
        PinnedEcdhE2eeChannel serverCh = srvRes.channel();

        String sealed1 = clientCh.sealUtf8Frame("{\"type\":\"PING\",\"requestId\":\"p1\"}");
        Assertions.assertThat(serverCh.openUtf8Frame(sealed1)).isEqualTo("{\"type\":\"PING\",\"requestId\":\"p1\"}");
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> serverCh.openUtf8Frame(sealed1)).actual();

        // Sequence exhaustion guard at Long.MAX_VALUE and 0L
        clientCh.setNextSendSeqForTesting(Long.MAX_VALUE);
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> clientCh.sealUtf8Frame("{\"type\":\"PING\"}")).actual();
        clientCh.setNextSendSeqForTesting(0L);
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> clientCh.sealUtf8Frame("{\"type\":\"PING\"}")).actual();

        // 5. EncryptedRendezvousBeacon nowMs <= 0 rejection, scheme validation, and 256 KiB / 256-line caps
        String sealedBeacon = EncryptedRendezvousBeacon.sealBeacon(
                "wss://tunnel-check.example.com", now, SAMPLE_SALT_HEX, serverId, clientId.spkiSha256Hex());
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), 0L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), -5L)).actual();
        Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), now + 49L * 3600_000L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> EncryptedRendezvousBeacon.normalizeHttpsRelayBaseUrl("http://insecure-relay.example.com")).actual();
        Assertions.assertThat(EncryptedRendezvousBeacon.normalizeHttpsRelayBaseUrl("https://relay.example.com///")).isEqualTo("https://relay.example.com");

        byte[] oversizedBody = new byte[EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES + 1];
        java.util.Arrays.fill(oversizedBody, (byte) 'A');
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> EncryptedRendezvousBeacon.readBoundedBeaconLines(
                        new ByteArrayInputStream(oversizedBody),
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES,
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES)).actual();

        String tooManyLines = ("RTB1.a.b.c.d\n").repeat(EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES + 1);
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> EncryptedRendezvousBeacon.readBoundedBeaconLines(
                        new ByteArrayInputStream(tooManyLines.getBytes(StandardCharsets.UTF_8)),
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES,
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES)).actual();

        // 6. LockHashEngine parameterized iterations [210,000 .. 2,000,000]
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, "payload", 209_999)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, "payload", 2_000_001)).actual();

        int customIter = 250_000;
        String payload = "workstation-seal|0123456789abcdef";
        String derived250k = LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, payload, customIter);
        PBEKeySpec jcaSpec = new PBEKeySpec(
                payload.toCharArray(), LockHashEngine.decodeHex(SAMPLE_SALT_HEX), customIter, 256);
        byte[] jcaBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(jcaSpec).getEncoded();
        jcaSpec.clearPassword();
        Assertions.assertThat(derived250k).isEqualTo(LockHashEngine.encodeHexLower(jcaBytes));
        Assertions.assertThat(LockHashEngine.matchesConstantTime(SAMPLE_SALT_HEX, payload, derived250k, customIter)).isTrue();
        Assertions.assertThat(LockHashEngine.matchesConstantTime(SAMPLE_SALT_HEX, payload, derived250k, 210_000)).isFalse();
    }

    // RETRO-CARBON-05: 5..200 row / 20..240 col bounds, mouse/focus getters, clear() UTF-8/parser reset,
    // Fitzpatrick/ZWJ/ICH clusters, 256-line BlockSnapshotList immutability, raw paste sanitization, and Auto-Follow OFF pill.
    @Test
    public void retroCarbon05_geometryBoundsMouseFocusClearClustersBlockRingPasteAndAutoFollowOff() {
        // 1. Unified 5..200 row & 20..240 col geometry floor/cap
        Assertions.assertThat(AnsiTerminalBuffer.clampCols(5)).isEqualTo(20);
        Assertions.assertThat(AnsiTerminalBuffer.clampCols(500)).isEqualTo(240);
        Assertions.assertThat(AnsiTerminalBuffer.clampRows(1)).isEqualTo(5);
        Assertions.assertThat(AnsiTerminalBuffer.clampRows(500)).isEqualTo(200);

        AnsiTerminalBuffer clamped = new AnsiTerminalBuffer(8, 2, 20_000);
        Assertions.assertThat(clamped.cols()).isEqualTo(20);
        Assertions.assertThat(clamped.rows()).isEqualTo(5);
        clamped.resize(999, 999);
        Assertions.assertThat(clamped.cols()).isEqualTo(240);
        Assertions.assertThat(clamped.rows()).isEqualTo(200);

        // 2. DEC mouse tracking (?1000/?1002/?1003), SGR mouse (?1006), focus (?1004) & DECSTR reset
        AnsiTerminalBuffer modes = new AnsiTerminalBuffer(80, 24, 500);
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(0);
        Assertions.assertThat(modes.sgrMouseEncoding()).isFalse();
        Assertions.assertThat(modes.focusReportingEnabled()).isFalse();

        modes.appendAnsi("\033[?1002h\033[?1006h\033[?1004h");
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(1002);
        Assertions.assertThat(modes.sgrMouseEncoding()).isTrue();
        Assertions.assertThat(modes.focusReportingEnabled()).isTrue();

        modes.appendAnsi("\033[?1000l"); // disabling 1000 must not clear active 1002
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(1002);
        modes.appendAnsi("\033[?1002l");
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(0);

        modes.appendAnsi("\033[?1003h\033[!p");
        Assertions.assertThat(modes.mouseTrackingMode()).isEqualTo(0);
        Assertions.assertThat(modes.sgrMouseEncoding()).isFalse();
        Assertions.assertThat(modes.focusReportingEnabled()).isFalse();

        // 3. clear() resets partial UTF-8 multibyte state, partial CSI/OSC state, and printableCodePointsWritten
        AnsiTerminalBuffer dirty = new AnsiTerminalBuffer(80, 24, 500);
        dirty.feedBytes(new byte[]{'H', 'i', (byte) 0xF0, (byte) 0x9F}); // incomplete 4-byte UTF-8 lead
        dirty.clear();
        Assertions.assertThat(dirty.printableCodePointsWritten()).isEqualTo(0L);
        dirty.appendAnsi("CLEAN_ASCII");
        Assertions.assertThat(dirty.plainTextPreview()).as("%s", "clear() must reset incomplete UTF-8 bytes so post-clear text has zero U+FFFD replacement chars").isEqualTo("CLEAN_ASCII");
        Assertions.assertThat(dirty.printableCodePointsWritten()).isEqualTo(11L);

        dirty.appendAnsi("\033]0;UnfinishedTitle");
        dirty.clear();
        dirty.appendAnsi("VISIBLE");
        Assertions.assertThat(dirty.plainTextPreview()).as("%s", "clear() must reset unclosed OSC parser state").isEqualTo("VISIBLE");

        // 4. resolveCursorCluster skin-tone gating & ZWJ break + MutableLine ICH right-margin VS16 cluster width
        CursorClusterHit validHand = AnsiTerminalBuffer.resolveCursorCluster("👋🏽X", 2);
        Assertions.assertThat(validHand.matched()).isTrue();
        Assertions.assertThat("👋🏽X".charAt(validHand.start())).as("%s", "👋🏽 occupies cols 0..1 so X is at col 2").isEqualTo('X');

        AnsiTerminalBuffer nonModifierSkin = new AnsiTerminalBuffer(40, 10, 100);
        nonModifierSkin.appendAnsi("A\uD83C\uDFFB" + "Z");
        StyledLine skinLine = nonModifierSkin.snapshotLines(true).get(0);
        Assertions.assertThat(skinLine.cursorCol()).as("%s", "'A' (1) + standalone swatch (2) + 'Z' (1) == 4 cols").isEqualTo(4);
        CursorClusterHit hitZ = AnsiTerminalBuffer.resolveCursorCluster(skinLine.plainText(), 3);
        Assertions.assertThat(hitZ.matched()).isTrue();
        Assertions.assertThat(skinLine.plainText().charAt(hitZ.start())).as("%s", "ASCII 'A' must not absorb Fitzpatrick modifier in resolveCursorCluster").isEqualTo('Z');

        AnsiTerminalBuffer ichVs16 = new AnsiTerminalBuffer(20, 6, 100);
        ichVs16.appendAnsi("012345678901234567⚠️"); // 18 ASCII + 2-cell VS16 ⚠️ fills cols 0..19
        ichVs16.appendAnsi("\r\033[1@"); // ICH shifts right by 1, pushing ⚠️ lead onto col 19 (maxCols - 1)
        String shiftedText = ichVs16.snapshotLines().get(0).plainText();
        Assertions.assertThat(shiftedText.contains("⚠")).as("%s", "ICH pushing 2-cell VS16 cluster onto right margin must clear truncated half-cluster").isFalse();

        // 5. Segmented 256-line BlockSnapshotList zero-copy RandomAccess & immutability across mutations
        AnsiTerminalBuffer ringBuf = new AnsiTerminalBuffer(80, 10, 1_000);
        for (int i = 0; i < 850; i++) {
            ringBuf.appendAnsi("HIST_LINE_" + i + "\r\n");
        }
        ringBuf.appendAnsi("ACTIVE_TAIL");
        List<StyledLine> snap1 = ringBuf.snapshotLines(true);
        Assertions.assertThat(snap1 instanceof RandomAccess).as("%s", "BlockSnapshotList must implement RandomAccess").isTrue();
        Assertions.assertThat(snap1.size()).isEqualTo(851);
        Assertions.assertThat(snap1.get(0).plainText()).isEqualTo("HIST_LINE_0");
        Assertions.assertThat(snap1.get(512).plainText()).isEqualTo("HIST_LINE_512");
        Assertions.assertThat(snap1.get(850).plainText()).isEqualTo("ACTIVE_TAIL");
        Assertions.assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> snap1.remove(0)).actual();

        // Mutate buffer heavily (evicting > 500 lines and then clearing) -> snap1 MUST remain 100% intact!
        for (int i = 850; i < 1_500; i++) {
            ringBuf.appendAnsi("NEW_LINE_" + i + "\r\n");
        }
        ringBuf.clear();
        Assertions.assertThat(snap1.size()).isEqualTo(851);
        Assertions.assertThat(snap1.get(0).plainText()).isEqualTo("HIST_LINE_0");
        Assertions.assertThat(snap1.get(512).plainText()).isEqualTo("HIST_LINE_512");
        Assertions.assertThat(snap1.get(850).plainText()).isEqualTo("ACTIVE_TAIL");

        // 6. TerminalKeyEncoder sanitizes raw paste mode (bracketedPasteActive == false)
        String rawPasteAttack = "echo ok\033[2J\u0003\u0004\u001A\u009B201~safe\n";
        String rawEncoded = TerminalKeyEncoder.encodePaste(rawPasteAttack, false);
        Assertions.assertThat(rawEncoded.contains("\033")).isFalse();
        Assertions.assertThat(rawEncoded.contains("\u0003")).isFalse();
        Assertions.assertThat(rawEncoded.contains("\u009B")).isFalse();
        Assertions.assertThat(rawEncoded).isEqualTo("echo ok[2J201~safe\n");

        // 7. TerminalScrollController Auto-Follow OFF unread line counting & jump-pill visibility
        TerminalScrollController lockSm = new TerminalScrollController();
        Assertions.assertThat(lockSm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
        Assertions.assertThat(lockSm.isJumpPillVisible()).isFalse();

        lockSm.setGlobalAutoFollow(false);
        Assertions.assertThat(lockSm.onOutputSnapshotCommitted(7, false)).isEqualTo(ScrollAction.RESTORE_ANCHOR);
        Assertions.assertThat(lockSm.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(lockSm.isJumpPillVisible()).isTrue();
        Assertions.assertThat(lockSm.unreadLines()).isEqualTo(7);
        Assertions.assertThat(lockSm.formatJumpPillText()).isEqualTo("↓ 7 new");

        lockSm.onOutputSnapshotCommitted(5, false);
        Assertions.assertThat(lockSm.unreadLines()).isEqualTo(12);
        Assertions.assertThat(lockSm.formatJumpPillText()).isEqualTo("↓ 12 new");

        TerminalScrollController pausedSm = new TerminalScrollController();
        pausedSm.onGlobalAutoFollowChanged(false, false);
        Assertions.assertThat(pausedSm.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(pausedSm.isJumpPillVisible()).isTrue();
    }

    // RETRO-CARBON-06: StrictJson RFC 8259 enforcement + frozen WsEnvelope / WsEnvelopeCodec / SessionSummary contracts.
    @Test
    public void retroCarbon06_strictJsonRfc8259AndFrozenWsEnvelopeV36Contracts() {
        // 1. StrictJson limits & RFC 8259 rejections
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":1}", 4, 16)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("[[[[1]]]]", 1024, 3)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":\"\u001F\"}")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":\"\\u+041\"}")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":01}")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":1.}")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":999999999999999999999}")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parse("{\"a\":1} extra")).actual();

        String quoted = StrictJson.quote("line\n\"tab\t🚀");
        Assertions.assertThat(StrictJson.parse(quoted)).isEqualTo("line\n\"tab\t🚀");

        Map<String, Object> obj = StrictJson.parseObject(
                "{\"s\":\"ok\",\"i\":42,\"l\":9000000000,\"b\":true,\"arr\":[1,2],\"sub\":{\"k\":\"v\"}}");
        Assertions.assertThat(StrictJson.reqString(obj, "s")).isEqualTo("ok");
        Assertions.assertThat(StrictJson.optIntOrDefault(obj, "i", 0)).isEqualTo(42);
        Assertions.assertThat(StrictJson.optLongOrDefault(obj, "l", 0L)).isEqualTo(9_000_000_000L);
        Assertions.assertThat(StrictJson.optBool(obj, "b")).isEqualTo(Boolean.TRUE);
        Assertions.assertThat(StrictJson.optList(obj, "arr").size()).isEqualTo(2);
        Assertions.assertThat(StrictJson.optString(StrictJson.optMap(obj, "sub"), "k")).isEqualTo("v");

        // 2. SessionSummary 15-arg extended metadata, wire omission on defaults, and WireFrame bridge
        SessionSummary legacyDefault = new SessionSummary("s-leg", "bash", "/tmp", 80, 24, "PTY", true, 100L);
        Assertions.assertThat(legacyDefault.outputWatermark()).isEqualTo(0L);
        Assertions.assertThat(legacyDefault.exitedAtMs()).isEqualTo(0L);
        Assertions.assertThat(legacyDefault.customTitleLocked()).isFalse();
        String legacyListJson = WsEnvelopeCodec.encode(WsEnvelope.sessionList("r1", List.of(legacyDefault)));
        Assertions.assertThat(legacyListJson.contains("outputWatermark")).as("%s", "Zero outputWatermark must be omitted on wire for backward compatibility").isFalse();
        Assertions.assertThat(legacyListJson.contains("exitedAtMs")).isFalse();
        Assertions.assertThat(legacyListJson.contains("customTitleLocked")).isFalse();

        WireFrame.SessionSummary bridgedWire = legacyDefault.toWireSessionSummary();
        Assertions.assertThat(bridgedWire.toCoreSessionSummary().sessionId()).isEqualTo("s-leg");

        SessionSummary extendedSummary = new SessionSummary(
                "s-ext", "Pinned Build", "/workspace", 120, 40, "tmux",
                false, 42, "FINAL_LINE", 1_700_000_000_000L,
                SessionSummary.STATE_IDLE, "",
                524_288L, 1_700_000_090_000L, true);

        // 3. WsEnvelope v3.6 frozen factories, Builder/toBuilder, and WsEnvelopeCodec round-trips
        Map<String, Long> watermarks = new LinkedHashMap<>();
        watermarks.put("s-1", 16_384L);
        watermarks.put("s-2", 65_536L);
        WsEnvelope helloResume = WsEnvelope.authHelloWithResume(
                "req-h1", "jwt.token.sig", "aid-hash", "seal-hash",
                1_796_900_000_000L, "f".repeat(32), "e".repeat(64),
                watermarks, 19L);
        WsEnvelope decHello = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(helloResume));
        Assertions.assertThat(decHello.resumeWatermarks()).isEqualTo(watermarks);
        Assertions.assertThat(decHello.lastAlertSeq()).isEqualTo(Long.valueOf(19L));

        WsEnvelope authOkTimed = WsEnvelope.authOkWithServerTime(
                "req-h1", List.of(extendedSummary), "Authenticated",
                "a".repeat(32), "b".repeat(64), 1_796_900_000_123L);
        WsEnvelope decAuthOk = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(authOkTimed));
        Assertions.assertThat(decAuthOk.serverTimestampMs()).isEqualTo(Long.valueOf(1_796_900_000_123L));
        Assertions.assertThat(decAuthOk.sessions().get(0)).isEqualTo(extendedSummary);
        Assertions.assertThat(decAuthOk.sessions().get(0).customTitleLocked()).isTrue();

        WsEnvelope attachWm = WsEnvelope.sessionAttachWithWatermark("req-att", "s-ext", 524_288L);
        WsEnvelope decAttach = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(attachWm));
        Assertions.assertThat(decAttach.startOffset()).isEqualTo(Long.valueOf(524_288L));
        Assertions.assertThat(decAttach.resumeWatermarks().get("s-ext")).isEqualTo(Long.valueOf(524_288L));

        WsEnvelope outWm = WsEnvelope.sessionOutputWatermarked(
                "s-ext", "delta-bytes".getBytes(StandardCharsets.UTF_8), false, false, 100L, 111L);
        WsEnvelope decOut = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(outWm));
        Assertions.assertThat(new String(decOut.decodeDataBytes(), StandardCharsets.UTF_8)).isEqualTo("delta-bytes");
        Assertions.assertThat(decOut.startOffset()).isEqualTo(Long.valueOf(100L));
        Assertions.assertThat(decOut.endOffset()).isEqualTo(Long.valueOf(111L));

        WsEnvelope repDoneWm = WsEnvelope.sessionReplayCompleteWatermarked("s-ext", true, 524_288L);
        WsEnvelope decRepDone = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(repDoneWm));
        Assertions.assertThat(decRepDone.type()).isEqualTo(WsEnvelope.TYPE_SESSION_OUTPUT);
        Assertions.assertThat(Boolean.TRUE.equals(decRepDone.replayComplete())).isTrue();
        Assertions.assertThat(decRepDone.isPartialReplay()).isTrue();
        Assertions.assertThat(decRepDone.endOffset()).isEqualTo(Long.valueOf(524_288L));

        WsEnvelope renameEnv = WsEnvelope.sessionRename("req-ren", "s-ext", "Custom Tab");
        WsEnvelope decRename = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(renameEnv));
        Assertions.assertThat(decRename.type()).isEqualTo(WsEnvelope.TYPE_SESSION_RENAME);
        Assertions.assertThat(decRename.sessionId()).isEqualTo("s-ext");
        Assertions.assertThat(decRename.title()).isEqualTo("Custom Tab");

        WsEnvelope healthReq = WsEnvelope.serverHealthRequest("req-hlt");
        Assertions.assertThat(WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(healthReq)).type()).isEqualTo(WsEnvelope.TYPE_SERVER_HEALTH_REQUEST);

        WsEnvelope.ServerHealthSnapshot snap = new WsEnvelope.ServerHealthSnapshot(
                "3.5.0", 3_600_000L, "HYBRID_MTLS_AND_TUNNEL", 2,
                32_000_000L, 256_000_000L, 4, 1, 0L, 0L,
                true, 1_796_899_900_000L, "OK", 120L,
                List.of("AUTH_OK client=1", "SESSION_START id=s-1"));
        WsEnvelope healthResp = WsEnvelope.serverHealth("req-hlt", 1_796_900_000_500L, snap);
        WsEnvelope decHealth = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(healthResp));
        Assertions.assertThat(decHealth.type()).isEqualTo(WsEnvelope.TYPE_SERVER_HEALTH);
        Assertions.assertThat(decHealth.serverTimestampMs()).isEqualTo(Long.valueOf(1_796_900_000_500L));
        Assertions.assertThat(decHealth.serverHealth()).isEqualTo(snap);

        WsEnvelope pongTimed = WsEnvelope.pongWithServerTime("req-ping", 1_796_900_001_000L);
        WsEnvelope decPong = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(pongTimed)).toBuilder().build();
        Assertions.assertThat(decPong.type()).isEqualTo(WsEnvelope.TYPE_PONG);
        Assertions.assertThat(decPong.serverTimestampMs()).isEqualTo(Long.valueOf(1_796_900_001_000L));
    }

    @Test
    public void verifyLegacySudoWireFallbacksRetiredAtTopLevelAndServerHealth() {
        String legacyOnlyTop =
                "{\"type\":\"server_hello\",\"protocolVersion\":1,\"enableSudo\":true,"
                        + "\"daemonNoNewPrivsLocked\":true}";
        WsEnvelope decodedLegacyTop = WsEnvelopeCodec.decode(legacyOnlyTop);
        Assertions.assertThat(decodedLegacyTop.allowSudo()).isNull();
        Assertions.assertThat(decodedLegacyTop.daemonRestartNeededForSudo()).isNull();

        String canonicalFalseWithLegacyTrueTop =
                "{\"type\":\"server_hello\",\"protocolVersion\":1,\"allowSudo\":false,"
                        + "\"enableSudo\":true,\"daemonRestartNeededForSudo\":false,"
                        + "\"daemonNoNewPrivsLocked\":true}";
        WsEnvelope decodedMixedTop = WsEnvelopeCodec.decode(canonicalFalseWithLegacyTrueTop);
        Assertions.assertThat(decodedMixedTop.allowSudo()).isEqualTo(Boolean.FALSE);
        Assertions.assertThat(decodedMixedTop.daemonRestartNeededForSudo()).isEqualTo(Boolean.FALSE);

        String canonicalTrueTop =
                "{\"type\":\"server_hello\",\"protocolVersion\":1,\"allowSudo\":true,"
                        + "\"daemonRestartNeededForSudo\":true}";
        WsEnvelope decodedCanonicalTop = WsEnvelopeCodec.decode(canonicalTrueTop);
        Assertions.assertThat(decodedCanonicalTop.allowSudo()).isEqualTo(Boolean.TRUE);
        Assertions.assertThat(decodedCanonicalTop.daemonRestartNeededForSudo()).isEqualTo(Boolean.TRUE);

        String legacyOnlyHealth =
                "{\"type\":\"server_health\",\"requestId\":\"h-1\",\"serverHealth\":{"
                        + "\"daemonVersion\":\"4.3.1\",\"enableSudo\":true,"
                        + "\"daemonNoNewPrivsLocked\":true}}";
        WsEnvelope.ServerHealthSnapshot legacySnap =
                WsEnvelopeCodec.decode(legacyOnlyHealth).serverHealth();
        Assertions.assertThat(legacySnap).isNotNull();
        Assertions.assertThat(legacySnap.allowSudo()).isNull();
        Assertions.assertThat(legacySnap.daemonRestartNeededForSudo()).isNull();

        String canonicalFalseWithLegacyTrueHealth =
                "{\"type\":\"server_health\",\"requestId\":\"h-2\",\"serverHealth\":{"
                        + "\"daemonVersion\":\"4.3.1\",\"allowSudo\":false,\"enableSudo\":true,"
                        + "\"daemonRestartNeededForSudo\":false,\"daemonNoNewPrivsLocked\":true}}";
        WsEnvelope.ServerHealthSnapshot mixedSnap =
                WsEnvelopeCodec.decode(canonicalFalseWithLegacyTrueHealth).serverHealth();
        Assertions.assertThat(mixedSnap).isNotNull();
        Assertions.assertThat(mixedSnap.allowSudo()).isEqualTo(Boolean.FALSE);
        Assertions.assertThat(mixedSnap.daemonRestartNeededForSudo()).isEqualTo(Boolean.FALSE);

        String canonicalTrueHealth =
                "{\"type\":\"server_health\",\"requestId\":\"h-3\",\"serverHealth\":{"
                        + "\"daemonVersion\":\"4.3.1\",\"allowSudo\":true,"
                        + "\"daemonRestartNeededForSudo\":true}}";
        WsEnvelope.ServerHealthSnapshot canonicalSnap =
                WsEnvelopeCodec.decode(canonicalTrueHealth).serverHealth();
        Assertions.assertThat(canonicalSnap).isNotNull();
        Assertions.assertThat(canonicalSnap.allowSudo()).isEqualTo(Boolean.TRUE);
        Assertions.assertThat(canonicalSnap.daemonRestartNeededForSudo()).isEqualTo(Boolean.TRUE);
    }

    @Test
    public void verifyBeaconRejectsApiTrycloudflarePoisoningAndSkipsToFreshestValidTunnel() throws Exception {
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint("wss://api.trycloudflare.com")).isFalse();
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint("wss://trycloudflare.com")).isFalse();
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint("wss://singleword.trycloudflare.com")).isFalse();
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint("wss://update.argotunnel.com")).isFalse();
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint("https://link-revolutionary-knee-waters.trycloudflare.com")).isFalse();

        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint(
                "wss://link-revolutionary-knee-waters.trycloudflare.com")).isTrue();
        Assertions.assertThat(EncryptedRendezvousBeacon.isValidTunnelWssEndpoint(
                "wss://custom-relay.automatest.org/chaosterm/ws")).isTrue();

        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("EC");
        kpg.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        java.security.KeyPair srvKp = kpg.generateKeyPair();
        java.security.KeyPair cliKp = kpg.generateKeyPair();
        PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(srvKp.getPrivate(), srvKp.getPublic());
        PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(cliKp.getPrivate(), cliKp.getPublic());

        long now = 1_797_000_000_000L;
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> EncryptedRendezvousBeacon.sealBeacon(
                        "wss://api.trycloudflare.com",
                        now,
                        SAMPLE_SALT_HEX,
                        srvId,
                        cliId.spkiSha256Hex())).actual();

        String validSealed = EncryptedRendezvousBeacon.sealBeacon(
                "wss://link-revolutionary-knee-waters.trycloudflare.com",
                now,
                SAMPLE_SALT_HEX,
                srvId,
                cliId.spkiSha256Hex());
        EncryptedRendezvousBeacon.VerifiedBeacon verified =
                EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        validSealed,
                        SAMPLE_SALT_HEX,
                        srvId.spkiSha256Hex(),
                        cliId.spkiSha256Hex(),
                        now + 1_000L);
        Assertions.assertThat(verified.wssUrl()).isEqualTo("wss://link-revolutionary-knee-waters.trycloudflare.com");

        for (String badTopic : new String[]{null, "", "   ", "a/b", "a%2fb", "a?x=1", "a#frag", "..", "a b", "t".repeat(129)}) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> EncryptedRendezvousBeacon.publishBeaconHttps(
                            "https://relay.example.invalid",
                            badTopic,
                            "RTB1.stub",
                            1_000)).actual();
        }
    }

    @Test
    public void e2eeReplyRejectsUnsignedTimestampAndUntrimmedTimestampWhitespace() throws Exception {
        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("EC");
        kpg.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        java.security.KeyPair clientKp = kpg.generateKeyPair();
        java.security.KeyPair serverKp = kpg.generateKeyPair();
        PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(clientKp.getPrivate(), clientKp.getPublic());
        PinnedEcdhE2eeChannel.IdentityMaterial serverId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(serverKp.getPrivate(), serverKp.getPublic());

        long now = 1_797_000_000_000L;
        String hkdfBinding = "salt-01|hw-01|mac-01|dev-01|oid-01";
        PinnedEcdhE2eeChannel.ClientHandshakeState hs =
                PinnedEcdhE2eeChannel.initiateClientHandshake(
                        clientId, serverId.spkiSha256Hex(), hkdfBinding, now);
        PinnedEcdhE2eeChannel.ServerHandshakeResult srvRes =
                PinnedEcdhE2eeChannel.acceptClientHandshake(
                        hs.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now);

        // 1. Untrimmed whitespace around valid timestampMs must be rejected as non-canonical.
        String paddedTsReply = srvRes.replyFrameJson()
                .replace("\"timestampMs\":\"" + now + "\"", "\"timestampMs\":\" " + now + " \"");
        GeneralSecurityException paddedEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> hs.completeWithServerReply(paddedTsReply, now + 10L)).actual();
        Assertions.assertThat(paddedEx.getMessage().contains("Non-canonical")).as("%s", paddedEx.getMessage()).isTrue();

        // 2. Legacy signature omitting timestampMs from baseTranscript must be rejected (fallback sunset).
        WireFrame initFrame = WireCodec.decode(hs.initFrameJson());
        WireFrame replyFrame = WireCodec.decode(srvRes.replyFrameJson());
        java.util.Map<String, String> f = new java.util.LinkedHashMap<>(replyFrame.fields());
        String baseTranscript = "E2EE_REPLY|"
                + f.get("serverStaticSpkiB64") + "|"
                + f.get("serverEphSpkiB64") + "|"
                + initFrame.fields().get("clientEphSpkiB64") + "|"
                + initFrame.fields().get("clientNonceHex") + "|"
                + f.get("serverNonceHex") + "|"
                + clientId.spkiSha256Hex();
        java.security.Signature sig = java.security.Signature.getInstance("SHA256withECDSA");
        sig.initSign(serverId.privateKey());
        sig.update(baseTranscript.getBytes(StandardCharsets.UTF_8));
        f.put("signatureB64", java.util.Base64.getEncoder().encodeToString(sig.sign()));
        String legacyUnsignedTsReply = WireCodec.encode(
                new WireFrame(
                        PinnedEcdhE2eeChannel.TYPE_E2EE_REPLY,
                        replyFrame.seq(),
                        replyFrame.timestampMs(),
                        f,
                        replyFrame.sessions()));

        GeneralSecurityException sigEx = Assertions.assertThatExceptionOfType(GeneralSecurityException.class).isThrownBy(() -> hs.completeWithServerReply(legacyUnsignedTsReply, now + 10L)).actual();
        Assertions.assertThat(sigEx.getMessage().contains("signature verification failed")).as("%s", sigEx.getMessage()).isTrue();
    }
}
