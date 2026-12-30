package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.ComponentId;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.ComponentState;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents.StateStyle;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.DohertyFlowBudget;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FittsHitTargetGuard;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FrequencyZeroGate;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.FrequencyZeroGate.PathKind;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.HicksProgressiveDisclosure;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.MaskedDirectionalReveal;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.MaskedDirectionalReveal.Direction;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.RubberBandBoundary;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion.StagedFocusScrim;
import io.shafthq.chaosterm.core.PinnedMtlsFactory;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM behavioral tests exercising real {@link CaliberTerminalMotion} and
 * {@link CaliberTerminalComponents} methods without android.jar stub failures.
 */
public final class CaliberV21TerminalBehaviorTest {

    private static final List<String> ALL_FACTORY_METHODS = List.of(
            "createSquircleBadge",
            "createActionButton",
            "createCalmPill",
            "createCardSurface",
            "createSharedModalSheet",
            "createSegmentedSwitch",
            "createStatusIndicator",
            "createDisclosurePanel",
            "createToastBanner",
            "createSearchCommandBar",
            "createMetricTile",
            "createEmptyErrorState");

    @Test
    public void testFrequencyZeroGateAndReducedMotion() {
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.PTY_OUTPUT, 220L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.KEYBAR_KEYSTROKE, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.COMMAND_PALETTE_NAV, 240L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.ARROW_NAV, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.TAB_MODIFIER, 180L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_CONFIRM, 220L, true)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_SHEET, 320L, true)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_CONFIRM, 220L, false)).isEqualTo(220L);
        Assertions.assertThat(FrequencyZeroGate.durationMs(PathKind.LOW_FREQ_SHEET, 900L, false))
                .isEqualTo(DohertyFlowBudget.MAX_SETTLE_MS);
        Assertions.assertThat(FrequencyZeroGate.durationMs(null, 200L, false)).isEqualTo(0L);
        Assertions.assertThat(FrequencyZeroGate.allowsSigwinch(PathKind.LOW_FREQ_SHEET)).isFalse();
        Assertions.assertThat(FrequencyZeroGate.allowsSigwinch(PathKind.PTY_OUTPUT)).isFalse();
    }

    @Test
    public void testBlurCapAndRubberBandOverflowSafety() {
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(20.0f)).isEqualTo(8.0f);
        Assertions.assertThat(FrequencyZeroGate.sanitizedBlurPx(20.0f)).isEqualTo(8.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(5.0f)).isEqualTo(5.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(-3.0f)).isEqualTo(0.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(Float.NaN)).isEqualTo(0.0f);
        Assertions.assertThat(StagedFocusScrim.clampBlurPx(Float.POSITIVE_INFINITY)).isEqualTo(0.0f);

        double huge = RubberBandBoundary.compute(1e20, 1e20);
        Assertions.assertThat(Double.isFinite(huge)).isTrue();
        Assertions.assertThat(huge).isGreaterThan(0.0d).isLessThan(1e20);

        double hugeNeg = RubberBandBoundary.compute(-1e20, 1e20);
        Assertions.assertThat(Double.isFinite(hugeNeg)).isTrue();
        Assertions.assertThat(hugeNeg).isEqualTo(-huge);

        double maxFinite = RubberBandBoundary.compute(Double.MAX_VALUE, Double.MAX_VALUE);
        Assertions.assertThat(Double.isFinite(maxFinite)).isTrue();
        Assertions.assertThat(maxFinite).isGreaterThan(0.0d);

        Assertions.assertThat(RubberBandBoundary.compute(100.0d, 400.0d)).isCloseTo(68.75d, Assertions.within(1e-9));
        Assertions.assertThat(RubberBandBoundary.compute(0.0d, 400.0d)).isEqualTo(0.0d);
        Assertions.assertThat(RubberBandBoundary.compute(100.0d, 0.0d)).isEqualTo(0.0d);
        Assertions.assertThat(RubberBandBoundary.compute(Double.NaN, 400.0d)).isEqualTo(0.0d);
    }

    @Test
    public void testMaskedDirectionalRevealRtlInversion() {
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, false, false))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, false, true))
                .isEqualTo(-24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.END, 2.0f, false, false))
                .isEqualTo(-24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.END, 2.0f, false, true))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.UP, 2.0f, false, true))
                .isEqualTo(0.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationX(Direction.START, 2.0f, true, true))
                .isEqualTo(0.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationY(Direction.UP, 2.0f, false))
                .isEqualTo(24.0f);
        Assertions.assertThat(MaskedDirectionalReveal.resolveStartTranslationY(Direction.DOWN, 2.0f, false))
                .isEqualTo(-24.0f);
    }

    @Test
    public void testHicksFittsAndDohertyGuards() {
        Assertions.assertThat(HicksProgressiveDisclosure.requireSinglePrimaryCta(0)).isEqualTo(0);
        Assertions.assertThat(HicksProgressiveDisclosure.requireSinglePrimaryCta(1)).isEqualTo(1);
        Assertions.assertThatThrownBy(() -> HicksProgressiveDisclosure.requireSinglePrimaryCta(2))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> HicksProgressiveDisclosure.requireSinglePrimaryCta(-1))
                .isInstanceOf(IllegalArgumentException.class);

        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createActionButton(
                        null, "Save", true, 0, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createActionButton(
                        null, "Save", true, 2, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createCardSurface(
                        null, 1, 8, 12, 2, false, ComponentState.DEFAULT))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createSharedModalSheet(
                        null, "Sheet", 2, false, ComponentState.DEFAULT, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createDisclosurePanel(
                        null, "Details", 2, false, ComponentState.DEFAULT, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createEmptyErrorState(
                        null, "Empty", "None", "Retry", 0, true, false, ComponentState.ERROR, null))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() ->
                CaliberTerminalComponents.createEmptyErrorState(
                        null, "Empty", "None", "Retry", 2, true, false, ComponentState.ERROR, null))
                .isInstanceOf(IllegalArgumentException.class);

        Assertions.assertThat(FittsHitTargetGuard.ANDROID_MIN_DP).isEqualTo(48);
        Assertions.assertThat(FittsHitTargetGuard.IOS_MIN_PT).isEqualTo(48);
        Assertions.assertThat(FittsHitTargetGuard.meetsAndroidFloorDp(48)).isTrue();
        Assertions.assertThat(FittsHitTargetGuard.meetsAndroidFloorDp(44)).isFalse();
        Assertions.assertThat(FittsHitTargetGuard.expandInsetPx(34, 48)).isEqualTo(7);

        DohertyFlowBudget.requireWithinBudget(100L, 380L);
        Assertions.assertThatThrownBy(() -> DohertyFlowBudget.requireWithinBudget(101L, 300L))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> DohertyFlowBudget.requireWithinBudget(50L, 381L))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThat(CaliberTerminalMotion.isReducedMotionEnabled(null)).isFalse();
    }

    @Test
    public void testTwelveComponentsEightStatesColorsAndFactoriesPresent() {
        Assertions.assertThat(CaliberTerminalComponents.ALL_COMPONENTS).hasSize(12);
        Assertions.assertThat(CaliberTerminalComponents.ALL_STATES).hasSize(8);
        Assertions.assertThat(CaliberTerminalComponents.concentricOuterRadiusDp(8, 12)).isEqualTo(20);

        Assertions.assertThat(CaliberTerminalComponents.DARK_CTA).isEqualTo(0xFFE11D48);
        Assertions.assertThat(CaliberTerminalComponents.statusErrorColor(false)).isEqualTo(0xFFF87171);
        Assertions.assertThat(CaliberTerminalComponents.statusErrorColor(true)).isEqualTo(0xFFC4162A);
        Assertions.assertThat(CaliberTerminalComponents.statusConnectedColor(true)).isEqualTo(0xFF15803D);
        Assertions.assertThat(CaliberTerminalComponents.statusConnectedColor(false)).isEqualTo(0xFF22C55E);
        Assertions.assertThat(CaliberTerminalComponents.statusReconnectingColor(true)).isEqualTo(0xFFB45309);
        Assertions.assertThat(CaliberTerminalComponents.statusReconnectingColor(false)).isEqualTo(0xFFF59E0B);
        Assertions.assertThat(CaliberTerminalComponents.statusInactiveColor(false)).isEqualTo(0xFF64748B);

        for (ComponentId id : CaliberTerminalComponents.ALL_COMPONENTS) {
            for (ComponentState state : CaliberTerminalComponents.ALL_STATES) {
                for (boolean isLight : new boolean[] {true, false}) {
                    StateStyle style = CaliberTerminalComponents.resolveStateStyle(id, state, isLight);
                    Assertions.assertThat(style).isNotNull();
                    if (state == ComponentState.LOADING) {
                        Assertions.assertThat(style.showSpinner).isTrue();
                        Assertions.assertThat(style.enabled).isFalse();
                    }
                    if (state == ComponentState.FOCUS_VISIBLE) {
                        Assertions.assertThat(style.focusRingArgb).isNotEqualTo(0);
                        Assertions.assertThat(style.borderWidthDp).isEqualTo(2);
                    }
                }
            }
        }

        StateStyle defaultPrimary =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_ACTION_BUTTON, ComponentState.DEFAULT, false);
        Assertions.assertThat(defaultPrimary.bgArgb).isEqualTo(0xFFE11D48);
        Assertions.assertThat(defaultPrimary.borderWidthDp).isEqualTo(0);

        StateStyle darkCardTier2 =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_CARD_SURFACE, ComponentState.DEFAULT, false, 2);
        Assertions.assertThat(darkCardTier2.bgArgb).isEqualTo(CaliberTerminalComponents.DARK_L2_ELEVATED);

        StateStyle darkErrorCard =
                CaliberTerminalComponents.resolveStateStyle(
                        ComponentId.CALIBER_CARD_SURFACE, ComponentState.ERROR, false);
        Assertions.assertThat(darkErrorCard.fgArgb).isEqualTo(0xFFF87171);

        Method[] methods = CaliberTerminalComponents.class.getDeclaredMethods();
        for (String name : ALL_FACTORY_METHODS) {
            boolean found = false;
            for (Method m : methods) {
                if (m.getName().equals(name)) {
                    found = true;
                    break;
                }
            }
            Assertions.assertThat(found).as("Missing factory method %s", name).isTrue();
        }
    }

    @Test
    public void testCaliberV21EndToEndJourneyColdLaunchPtyAttachmentModalAndContrast() {
        // 1. Cold launch cached shell budget (0ms cached shell, <= 400ms fan-out)
        Assertions.assertThat(CaliberTerminalComponents.CACHED_SHELL_MS).isEqualTo(0);
        Assertions.assertThat(CaliberTerminalComponents.LAUNCH_FANOUT_MAX_MS).isLessThanOrEqualTo(400);
        DohertyFlowBudget.requireWithinBudget(0L, 380L);

        // 2. 0ms PTY keystroke & scroll latency with reduced motion enabled (0 SIGWINCH)
        for (PathKind highFreq :
                new PathKind[] {
                    PathKind.PTY_OUTPUT,
                    PathKind.KEYBAR_KEYSTROKE,
                    PathKind.COMMAND_PALETTE_NAV,
                    PathKind.ARROW_NAV,
                    PathKind.TAB_MODIFIER
                }) {
            Assertions.assertThat(FrequencyZeroGate.durationMs(highFreq, 220L, true)).isEqualTo(0L);
            Assertions.assertThat(FrequencyZeroGate.durationMs(highFreq, 220L, false)).isEqualTo(0L);
            Assertions.assertThat(FrequencyZeroGate.allowsSigwinch(highFreq)).isFalse();
        }

        // 3. File attachment upload chip lifecycle: UPLOADING (0% -> 65%) -> READY (@path) -> send batch
        PendingAttachmentTrayState tray = new PendingAttachmentTrayState();
        PendingAttachmentTrayState.PendingAttachment created =
                tray.addUploading(
                        "tx-caliber-1",
                        "sess-pty-1",
                        "screenshot.png",
                        "image/png",
                        4096L,
                        "content://test/screenshot.png",
                        false);
        Assertions.assertThat(created.status()).isEqualTo(PendingAttachmentTrayState.Status.UPLOADING);
        Assertions.assertThat(created.progressPct()).isEqualTo(0);
        Assertions.assertThat(tray.updateProgress("tx-caliber-1", 65)).isTrue();
        Assertions.assertThat(tray.itemsForSession("sess-pty-1").get(0).progressPct()).isEqualTo(65);
        Assertions.assertThat(
                        tray.markCommitted(
                                "tx-caliber-1",
                                "/tmp/uploads/screenshot.png",
                                "@/tmp/uploads/screenshot.png",
                                false,
                                false))
                .isTrue();
        PendingAttachmentTrayState.PendingAttachment ready = tray.itemsForSession("sess-pty-1").get(0);
        Assertions.assertThat(ready.status()).isEqualTo(PendingAttachmentTrayState.Status.READY);
        Assertions.assertThat(ready.isSendable()).isTrue();
        PendingAttachmentTrayState.SendBatch batch =
                tray.consumeReadyAttachmentsForSend("sess-pty-1", "inspect this");
        Assertions.assertThat(batch.hasPayload()).isTrue();
        Assertions.assertThat(batch.composedDraft()).contains("@/tmp/uploads/screenshot.png");

        // 4. Light & Dark WCAG 2.2 SC 1.4.11 border contrast & dark CTA fill contrast
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgVoid))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.border, ThemePalette.DARK.bgElevated))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.jumpPillFill, ThemePalette.DARK.bgVoid))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(contrastRatio(ThemePalette.DARK.jumpPillText, ThemePalette.DARK.jumpPillFill))
                .isGreaterThanOrEqualTo(4.5d);
        Assertions.assertThat(contrastRatio(ThemePalette.LIGHT.jumpPillText, ThemePalette.LIGHT.jumpPillFill))
                .isGreaterThanOrEqualTo(4.5d);
    }

    @Test
    public void testPostHandshakeServerSessionPinAcceptAndReject() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-client-pin-verify-");
        try {
            char[] pass = "pin-verify-pass".toCharArray();
            Path srvP12 = tmp.resolve("srv.p12");
            Path cliP12 = tmp.resolve("cli.p12");
            generateLeafPkcs12(srvP12, "srv", "CN=lan-host.local", pass);
            generateLeafPkcs12(cliP12, "cli", "CN=mobile-handheld.local", pass);

            KeyStore srvKs = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(srvP12)) {
                srvKs.load(in, pass);
            }
            KeyStore cliKs = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(cliP12)) {
                cliKs.load(in, pass);
            }
            String srvSpki = PinnedMtlsFactory.computeSpkiSha256Hex((X509Certificate) srvKs.getCertificate("srv"));
            String cliSpki = PinnedMtlsFactory.computeSpkiSha256Hex((X509Certificate) cliKs.getCertificate("cli"));

            SSLContext srvCtx = PinnedMtlsFactory.createServerSslContext(srvKs, pass, cliSpki);
            SSLContext cliCtx = PinnedMtlsFactory.createClientSslContext(cliKs, pass, srvSpki);

            try (SSLServerSocket serverSocket =
                    PinnedMtlsFactory.createPinnedServerSocket(srvCtx, 0, 4, InetAddress.getByName("127.0.0.1"))) {
                int port = serverSocket.getLocalPort();
                CountDownLatch accepted = new CountDownLatch(1);
                AtomicReference<Throwable> srvErr = new AtomicReference<>();
                Thread acceptThread =
                        new Thread(
                                () -> {
                                    try (SSLSocket s = (SSLSocket) serverSocket.accept()) {
                                        s.setSoTimeout(5_000);
                                        s.startHandshake();
                                        accepted.countDown();
                                        s.getInputStream().read();
                                    } catch (Throwable t) {
                                        srvErr.set(t);
                                        accepted.countDown();
                                    }
                                },
                                "client-pin-verify-srv");
                acceptThread.setDaemon(true);
                acceptThread.start();

                try (SSLSocket clientSock =
                        PinnedMtlsFactory.connectPinnedTls13Socket(cliCtx, "127.0.0.1", port, 5_000, 5_000)) {
                    Assertions.assertThat(accepted.await(5L, TimeUnit.SECONDS)).isTrue();
                    Assertions.assertThat(srvErr.get()).isNull();

                    // Matching SPKI + HTTPS endpoint identification passes post-handshake defense-in-depth verification
                    Assertions.assertThat(clientSock.getSSLParameters().getEndpointIdentificationAlgorithm())
                            .isEqualTo("HTTPS");
                    MtlsWsClient.verifyPostHandshakeServerSessionPin(clientSock, srvSpki);

                    // Mismatched / null / non-SSLSocket / cleared endpoint identification fail closed with fatal SecurityAlertException
                    String wrongSpki = (srvSpki.charAt(0) == '0' ? "1" : "0") + srvSpki.substring(1);
                    Assertions.assertThatThrownBy(
                                    () -> MtlsWsClient.verifyPostHandshakeServerSessionPin(clientSock, wrongSpki))
                            .isInstanceOf(MtlsWsClient.SecurityAlertException.class);
                    Assertions.assertThatThrownBy(
                                    () -> MtlsWsClient.verifyPostHandshakeServerSessionPin(clientSock, null))
                            .isInstanceOf(MtlsWsClient.SecurityAlertException.class);
                    javax.net.ssl.SSLParameters strippedParams = clientSock.getSSLParameters();
                    strippedParams.setEndpointIdentificationAlgorithm("");
                    clientSock.setSSLParameters(strippedParams);
                    Assertions.assertThat(clientSock.getSSLParameters().getEndpointIdentificationAlgorithm())
                            .isEmpty();
                    Assertions.assertThatThrownBy(
                                    () -> MtlsWsClient.verifyPostHandshakeServerSessionPin(clientSock, srvSpki))
                            .isInstanceOf(MtlsWsClient.SecurityAlertException.class);
                    try (java.net.Socket plainSock = new java.net.Socket()) {
                        Assertions.assertThatThrownBy(
                                        () -> MtlsWsClient.verifyPostHandshakeServerSessionPin(plainSock, srvSpki))
                                .isInstanceOf(MtlsWsClient.SecurityAlertException.class);
                    }
                }
                acceptThread.join(3_000L);
            }
        } finally {
            try (var walk = Files.walk(tmp)) {
                walk.sorted(java.util.Comparator.reverseOrder())
                        .forEach(p -> {
                            try {
                                Files.deleteIfExists(p);
                            } catch (Exception ignored) {
                            }
                        });
            }
        }
    }

    private static double contrastRatio(int argb1, int argb2) {
        double l1 = relativeLuminance(argb1);
        double l2 = relativeLuminance(argb2);
        return (Math.max(l1, l2) + 0.05d) / (Math.min(l1, l2) + 0.05d);
    }

    private static double relativeLuminance(int argb) {
        double r = linearize(((argb >> 16) & 0xFF) / 255.0d);
        double g = linearize(((argb >> 8) & 0xFF) / 255.0d);
        double b = linearize((argb & 0xFF) / 255.0d);
        return 0.2126d * r + 0.7152d * g + 0.0722d * b;
    }

    private static double linearize(double srgb) {
        return srgb <= 0.04045d ? (srgb / 12.92d) : Math.pow((srgb + 0.055d) / 1.055d, 2.4d);
    }

    private static void generateLeafPkcs12(Path out, String alias, String dname, char[] pass) throws Exception {
        String javaHome = System.getProperty("java.home");
        String exe = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")
                ? "keytool.exe"
                : "keytool";
        Path candidate = javaHome != null ? Path.of(javaHome, "bin", exe) : Path.of(exe);
        String keytool = Files.isExecutable(candidate) ? candidate.toString() : "keytool";
        ProcessBuilder pb = new ProcessBuilder(
                keytool,
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "7",
                "-dname", dname,
                "-ext", "BasicConstraints:critical=ca:false",
                "-storetype", "PKCS12",
                "-keystore", out.toString(),
                "-storepass", new String(pass),
                "-keypass", new String(pass));
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Thread drainer =
                new Thread(
                        () -> {
                            try (InputStream is = p.getInputStream()) {
                                is.transferTo(buf);
                            } catch (Exception ignored) {
                            }
                        },
                        "keytool-drainer");
        drainer.setDaemon(true);
        drainer.start();
        if (!p.waitFor(15L, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            drainer.join(1_000L);
            throw new IllegalStateException("keytool timed out: " + buf);
        }
        drainer.join(2_000L);
        if (p.exitValue() != 0) {
            throw new IllegalStateException("keytool failed: " + buf);
        }
    }
}
