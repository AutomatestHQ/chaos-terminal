package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.LeaseStepSummaryFormatter;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class CompanionHudAndApprovalUiTest {

    @Test
    public void manifestVersionMatchesCanonicalFactsAndIncrementsMonotonically() throws Exception {
        String manifest = readAndroidSource("src/main/AndroidManifest.xml");
        Path factsPath = Path.of("").toAbsolutePath().resolve("docs/governance/canonical-facts.json");
        if (!Files.isRegularFile(factsPath)) {
            factsPath = Path.of("").toAbsolutePath().resolve("../docs/governance/canonical-facts.json");
        }
        String factsJson = Files.readString(factsPath, StandardCharsets.UTF_8);
        java.util.regex.Matcher vcMatcher =
                java.util.regex.Pattern.compile("\"android_version_code\"\\s*:\\s*(\\d+)").matcher(factsJson);
        java.util.regex.Matcher verMatcher =
                java.util.regex.Pattern.compile("\"release_version\"\\s*:\\s*\"([^\"]+)\"").matcher(factsJson);
        Assertions.assertThat(vcMatcher.find()).as("%s", "Missing android_version_code in canonical-facts.json").isTrue();
        Assertions.assertThat(verMatcher.find()).as("%s", "Missing release_version in canonical-facts.json").isTrue();
        int expectedVc = Integer.parseInt(vcMatcher.group(1));
        Assertions.assertThat(expectedVc >= 28).as("%s", "Expected monotonic versionCode >= 28, got " + expectedVc).isTrue();
        Assertions.assertThat(manifest.contains("android:versionCode=\"" + expectedVc + "\"")).as("%s", manifest).isTrue();
        Assertions.assertThat(manifest.contains("android:versionName=\"" + verMatcher.group(1) + "\"")).as("%s", manifest).isTrue();
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.emitsSigwinch()).isFalse();
    }

    @Test
    public void liveHudAndApprovalSheetCallTheHelpers() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(main.contains("onCompanionHud")).isTrue();
        Assertions.assertThat(main.contains("onMobileOverlay")).isTrue();
        Assertions.assertThat(main.contains("CompanionHudAlerts.formatPillBar")).isTrue();
        Assertions.assertThat(main.contains("MobileOverlayInspectors.formatPillBar")).isTrue();
        Assertions.assertThat(main.contains("MobileOverlayInspectors.formatInspectorSheet")).isTrue();
        Assertions.assertThat(main.contains("OverlayInspectorSheet.show")).isTrue();
        Assertions.assertThat(main.contains("maybeOpenOverlayInspector")).isTrue();
        Assertions.assertThat(main.contains("OverlayPillComposer.compose")).isTrue();
        Assertions.assertThat(main.contains("statusPillOverlay.show")).isTrue();
        Assertions.assertThat(main.contains("leasePillVisible = false;\n        companionPillVisible = true")).isFalse();
        String approvalSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/AguiInterruptApprovalSheet.java");
        Assertions.assertThat(approvalSheet.contains("LeaseStepSummaryFormatter.fromInterrupt")).isTrue();
        Assertions.assertThat(approvalSheet.contains("Show full argv")).isTrue();
        Assertions.assertThat(approvalSheet.contains("Hide full argv")).isTrue();
        Assertions.assertThat(approvalSheet.contains("dismissOpen();")).isTrue();
        Assertions.assertThat(approvalSheet.contains("interrupt.payloadSha256()")).isTrue();
        Assertions.assertThat(approvalSheet.contains("Typeface.MONOSPACE")).isTrue();
        Assertions.assertThat(approvalSheet.contains("verifyInterruptDigest")).isTrue();
        Assertions.assertThat(approvalSheet.contains("emitsSigwinch()")).isTrue();
        Assertions.assertThat(approvalSheet.contains("new ScrollView(")).isFalse();
        Assertions.assertThat(approvalSheet.contains("MAX_COMMAND_ECHO_SUMMARY_CHARS")).isFalse();
        Assertions.assertThat(AguiInterruptApprovalSheet.emitsSigwinch()).isFalse();
        Assertions.assertThat(StatusPillOverlay.formatQuotaBadge(-32003)).isEqualTo(CompanionHudAlerts.PILL_ACP_QUOTA);
        String client = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assertions.assertThat(client.contains("TYPE_COMPANION_HUD")).isTrue();
        Assertions.assertThat(client.contains("CompanionHudAlerts.parseStatusJson")).isTrue();
        Assertions.assertThat(client.contains("MobileOverlayInspectors.parseStatusJson")).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
        Assertions.assertThat(client.contains("transportRetry.onHealthy")).isTrue();
        String overlay =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/StatusPillOverlay.java");
        Assertions.assertThat(overlay.contains("emitsSigwinch()")).isTrue();
        Assertions.assertThat(overlay.contains("return false;")).isTrue();
        String inspectorSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/OverlayInspectorSheet.java");
        Assertions.assertThat(inspectorSheet.contains("MobileOverlayInspectors.formatInspectorSheet")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("wrapBottomSheetCardInScrollView")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("styleBottomSheetWindow")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("emitsSigwinch()")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("overlayActionsDispatch")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("failClosedActionNote")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("overlayOpSentNote")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("sendOverlayOp")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("CHILD-STOP")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("SHADOW-RESTORE")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("RECOMPILE")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("LOOP-HALT")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("sheet.show()")).isFalse();
        Assertions.assertThat(OverlayInspectorSheet.emitsSigwinch()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.formatInspectorSheet(null)).isEqualTo("");
        Assertions.assertThat(MobileOverlayInspectors.overlayActionsDispatch()).isTrue();
        Assertions.assertThat(main.contains("sendOverlayOp")).isTrue();
        Assertions.assertThat(main.contains("onOverlayOpResult")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("applyOpResult")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("public static boolean refresh")).isTrue();
        Assertions.assertThat(main.contains("subordinate.cancel")).isFalse();
        Assertions.assertThat(main.contains("workspace.shadow_restore")).isFalse();
        Assertions.assertThat(client.contains("TYPE_OVERLAY_OP")).isTrue();
        Assertions.assertThat(client.contains("sendOverlayOp")).isTrue();
    }

    @Test
    public void showingOverlayInspectorIsNotRebuiltOnHudTick() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        int start = main.indexOf("public void onMobileOverlay");
        int end = main.indexOf("private void maybeOpenOverlayInspector");
        Assertions.assertThat(start >= 0 && end > start).as("%s", main).isTrue();
        String onMobileOverlay = main.substring(start, end);
        Assertions.assertThat(onMobileOverlay.contains("OverlayInspectorSheet.refresh")).isTrue();
        Assertions.assertThat(onMobileOverlay.contains("maybeOpenOverlayInspector")).isFalse();
        Assertions.assertThat(onMobileOverlay.contains("dismissOverlayInspectorIfShown();\n            maybeOpenOverlayInspector")).isFalse();
        String inspectorSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/OverlayInspectorSheet.java");
        Assertions.assertThat(inspectorSheet.contains("public static boolean refresh")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("liveActionNote")).isTrue();
        Assertions.assertThat(inspectorSheet.contains("bindChips")).isTrue();
        Assertions.assertThat(OverlayInspectorSheet.emitsSigwinch()).isFalse();
    }

    @Test
    public void overlaysClearOnDisconnectAndNeverFloatRawPttOrStopOverChrome() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(main.contains("clearTransientRemoteHudOverlays();")).isTrue();
        Assertions.assertThat(main.contains("pttLp.bottomMargin = 160;")).isFalse();
        int offlineStart = main.indexOf("public void onOfflineReconnecting");
        int offlineEnd = main.indexOf("public void onProtocolError");
        Assertions.assertThat(offlineStart >= 0 && offlineEnd > offlineStart).isTrue();
        Assertions.assertThat(main.substring(offlineStart, offlineEnd).contains("clearTransientRemoteHudOverlays();")).isTrue();

        String overlay =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/StatusPillOverlay.java");
        Assertions.assertThat(overlay.contains("pill.setSingleLine(true);")).isTrue();
        Assertions.assertThat(overlay.contains("TextUtils.TruncateAt.END")).isTrue();
        Assertions.assertThat(overlay.contains("TOP_BAR_CLEARANCE_DP")).isTrue();

        String estop =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/EmergencyStopController.java");
        Assertions.assertThat(estop.contains("pill.setVisibility(View.GONE);")).isTrue();
        Assertions.assertThat(estop.contains("TOP_BAR_CLEARANCE_DP")).isTrue();

        String client =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assertions.assertThat(client.contains("manualReconnectRequested = true;")).isTrue();
        Assertions.assertThat(client.contains("tryDiscoverLatestWssBeacon(ephemeralReconnect);")).isTrue();
    }

    @Test
    public void keyDockUsesCrispVectorIconsForKeyboardClipboardAndModeSwitcher() throws Exception {
        String icons =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalVectorIcons.java");
        Assertions.assertThat(icons.contains("createKeyboardDrawable(")).isTrue();
        Assertions.assertThat(icons.contains("createClipboardPasteDrawable(")).isTrue();
        Assertions.assertThat(icons.contains("createComposerModeDrawable(")).isTrue();

        String dock =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
        Assertions.assertThat(dock.contains("TerminalVectorIcons.createKeyboardDrawable(")).isTrue();
        Assertions.assertThat(dock.contains("TerminalVectorIcons.createClipboardPasteDrawable(")).isTrue();
        Assertions.assertThat(dock.contains("TerminalVectorIcons.createComposerModeDrawable(")).isTrue();
        Assertions.assertThat(dock.contains("imeToggleBtn.setText(")).isFalse();
        Assertions.assertThat(dock.contains("linePasteBtn.setText(")).isFalse();
        Assertions.assertThat(dock.contains("inputModeToggleChip.setText(")).isFalse();

        String client =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assertions.assertThat(client.contains("networkaddress.cache.negative.ttl")).isTrue();
        Assertions.assertThat(client.contains("freshTarget.host.equalsIgnoreCase(effectiveHost)")).isTrue();
    }

    @Test
    public void wave6CacheEpochAlertUsesToneRedZeroSigwinchAndWcagContrast() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(main.contains("lastOverlaySnapshot.cacheEpoch().isAlert()")).as("%s", main).isTrue();
        Assertions.assertThat(main.contains("CompanionHudAlerts.TONE_RED")).as("%s", main).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            double ratio = contrastRatio(pal.red, pal.redTint);
            Assertions.assertThat(ratio >= 4.5).as("%s", "TONE_RED pill contrast " + ratio + " < 4.5 in " + (pal.isLight ? "LIGHT" : "DARK")).isTrue();
        }
    }

    @Test
    public void mcpUnpinnedInspectorDismissAndNonOccludingHeaderDockPreserveZeroSigwinch()
            throws Exception {
        CompanionHudAlerts.Snapshot snap =
                CompanionHudAlerts.parseStatusJson(
                        "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                                + "\"mcp_policy_package\":\"chrome-devtools-mcp@latest\","
                                + "\"mcp_policy_scope\":\"host\"}");
        String body = CompanionHudAlerts.formatMcpUnpinnedInspector(snap);
        Assertions.assertThat(body).contains("MCP-UNPINNED");
        Assertions.assertThat(body).contains("chrome-devtools-mcp@latest");
        Assertions.assertThat(body).contains("outside ChaosTerminal sessions");
        Assertions.assertThat(body).contains("unreviewed updates");
        Assertions.assertThat(body).contains("Pin an explicit version or commit SHA");
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();

        String pill =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/StatusPillOverlay.java");
        Assertions.assertThat(pill.contains("public void attachToHeaderSlot(")).isTrue();
        Assertions.assertThat(pill.contains("TerminalUiKit.MIN_TOUCH_TARGET_DP")).isTrue();
        Assertions.assertThat(pill.contains("TypedValue.COMPLEX_UNIT_SP, 11f")).isTrue();
        Assertions.assertThat(pill.contains("new InsetDrawable(pillBg")).isTrue();
        Assertions.assertThat(pill.contains("emitsSigwinch()")).isTrue();
        Assertions.assertThat(pill.contains("return false;")).isTrue();

        String viewport =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assertions.assertThat(viewport.contains("void suppressNextHeaderHeightResizeForZeroSigwinchPill()")).isTrue();
        Assertions.assertThat(viewport.contains("suppressZeroSigwinchHeaderResize")).isTrue();
        Assertions.assertThat(viewport.contains("setZeroSigwinchHeaderHeightProvider(")).isTrue();
        // #380: Non-height-only, detach, or zero-delta expiry MUST clear suppressZeroSigwinchHeaderResize latch
        int postLayoutIdx = viewport.indexOf("private void executeCoalescedPostLayoutSync()");
        int nonHeightBranchIdx = viewport.indexOf("if (widthChanged)", postLayoutIdx);
        int clearLatchIdx = viewport.indexOf("clearZeroSigwinchHeaderLatch();", nonHeightBranchIdx);
        int cancelPendingIdx = viewport.indexOf("cancelPendingHeightOnlyResize();", nonHeightBranchIdx);
        Assertions.assertThat(postLayoutIdx).isGreaterThan(0);
        Assertions.assertThat(nonHeightBranchIdx).isGreaterThan(postLayoutIdx);
        Assertions.assertThat(clearLatchIdx)
                .as("#380: executeCoalescedPostLayoutSync must clear latch on !heightOnlyChange")
                .isGreaterThan(nonHeightBranchIdx)
                .isLessThan(cancelPendingIdx);
        Assertions.assertThat(viewport).contains("ZERO_SIGWINCH_LATCH_EXPIRY_MS");

        // Runtime latch state machine regression (#380)
        ViewportScrollAndZoomController.ZeroSigwinchLatchPolicy latch =
                new ViewportScrollAndZoomController.ZeroSigwinchLatchPolicy();
        long g1 = latch.arm(true);
        Assertions.assertThat(latch.isArmed()).isTrue();
        // Zero-delta pill toggle followed by non-height-only layout clears latch before later split-screen resize
        latch.clearOnNonHeightOrDetach();
        Assertions.assertThat(latch.isArmed()).isFalse();
        Assertions.assertThat(latch.consumeOnHeightOnlyLayout(true)).isFalse();
        // Zero-delta pill toggle that produces no layout event expires via matching generation
        long g2 = latch.arm(true);
        Assertions.assertThat(g2).isGreaterThan(g1);
        latch.expireIfGenerationMatches(g1); // stale timer must not clear newer latch
        Assertions.assertThat(latch.isArmed()).isTrue();
        latch.expireIfGenerationMatches(g2);
        Assertions.assertThat(latch.isArmed()).isFalse();
        // Active pill toggle with immediate height-only delta consumes once and disarms
        latch.arm(true);
        Assertions.assertThat(latch.consumeOnHeightOnlyLayout(true)).isTrue();
        Assertions.assertThat(latch.consumeOnHeightOnlyLayout(true)).isFalse();

        // Pure-JVM verification of zero-SIGWINCH header-slot height accounting across pill toggle,
        // IME visible, and real window resize transitions.
        int stable = 1000;
        int pillH = 96;
        int threshold = 48;
        // 1. Pill shows -> raw frame shrinks by pillH, compensated height stays 1000 (0 SIGWINCH)
        Assertions.assertThat(
                ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, false, 1000 - pillH, pillH, stable, threshold)).isFalse();
        Assertions.assertThat(
                ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        1000 - pillH, 0, false, pillH, stable, threshold)).isEqualTo(1000);
        // 2. Pill hides -> raw frame returns to 1000, compensated stays 1000 (0 SIGWINCH)
        Assertions.assertThat(
                ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, false, 1000, 0, stable, threshold)).isFalse();
        Assertions.assertThat(
                ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        1000, 0, false, 0, stable, threshold)).isEqualTo(1000);
        // 3. Pill toggles while IME is visible -> never poisons stableNonImeFrameHeightPx
        Assertions.assertThat(
                ViewportScrollAndZoomController.updateStableHeightOnZeroSigwinchHeaderChange(
                        true, 400, 504, pillH, stable)).isEqualTo(1000);
        Assertions.assertThat(
                ViewportScrollAndZoomController.updateStableHeightOnZeroSigwinchHeaderChange(
                        false, 0, 1000 - pillH, pillH, stable)).isEqualTo(1000);
        Assertions.assertThat(
                ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, true, 400, false, 504, pillH, stable, threshold)).isFalse();
        // 4. Real window resize while pill is visible -> still triggers PTY resize and updates stable
        Assertions.assertThat(
                ViewportScrollAndZoomController.shouldTriggerDebouncedPtyHeightResize(
                        false, false, 0, false, 700 - pillH, pillH, stable, threshold)).isTrue();
        Assertions.assertThat(
                ViewportScrollAndZoomController.resolvePtyMeasurementFrameHeightPx(
                        700 - pillH, 0, false, pillH, stable, threshold)).isEqualTo(700);

        String inspector =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/OverlayInspectorSheet.java");
        Assertions.assertThat(inspector.contains("CompanionHudAlerts.formatMcpUnpinnedInspector")).isTrue();
        Assertions.assertThat(inspector.contains("CompanionHudAlerts.formatMcpUnpinnedDetails")).isTrue();
        Assertions.assertThat(inspector.contains("\"Dismiss (this session)\"")).isTrue();
        Assertions.assertThat(inspector.contains("TerminalUiKit.MIN_TOUCH_TARGET_DP")).isTrue();
        Assertions.assertThat(inspector.contains("capturedDismiss")).isTrue();
        Assertions.assertThat(inspector.contains("sheet.show()")).isFalse();
        Assertions.assertThat(OverlayInspectorSheet.emitsSigwinch()).isFalse();

        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assertions.assertThat(main.contains("statusPillOverlay.attachToHeaderSlot(")).isTrue();
        Assertions.assertThat(main.contains("setZeroSigwinchHeaderHeightProvider(statusPillOverlay::headerSlotHeightPx)")).isTrue();
        Assertions.assertThat(main.contains("suppressNextHeaderHeightResizeForZeroSigwinchPill()")).isTrue();
        Assertions.assertThat(main.contains("dismissedMcpAlertsBySession")).isTrue();
        Assertions.assertThat(main.contains("captureMcpDismissAction(")).isTrue();
        Assertions.assertThat(main.contains("scopedDismissKeyForMcpUnpinned(")).isTrue();
        Assertions.assertThat(main.contains("CompanionHudAlerts.formatMcpUnpinnedInspector")).isTrue();
    }

    private static double contrastRatio(int argb1, int argb2) {
        double l1 = relativeLuminance(argb1);
        double l2 = relativeLuminance(argb2);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    private static double relativeLuminance(int argb) {
        double r = linearize(((argb >>> 16) & 0xFF) / 255.0);
        double g = linearize(((argb >>> 8) & 0xFF) / 255.0);
        double b = linearize((argb & 0xFF) / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double linearize(double srgb) {
        return (srgb <= 0.04045) ? (srgb / 12.92) : Math.pow((srgb + 0.055) / 1.055, 2.4);
    }

    private static String readAndroidSource(String relative) throws Exception {
        Path cwd = Path.of("").toAbsolutePath();
        Path direct = cwd.resolve(relative);
        if (Files.isRegularFile(direct)) {
            return Files.readString(direct, StandardCharsets.UTF_8);
        }
        Path nested = cwd.resolve("android-app").resolve(relative);
        if (Files.isRegularFile(nested)) {
            return Files.readString(nested, StandardCharsets.UTF_8);
        }
        Path fromRepo = cwd.getParent() == null ? nested : cwd.getParent().resolve("android-app").resolve(relative);
        return Files.readString(fromRepo, StandardCharsets.UTF_8);
    }
}
