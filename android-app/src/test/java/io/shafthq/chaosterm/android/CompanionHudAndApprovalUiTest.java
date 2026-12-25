package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.LeaseStepSummaryFormatter;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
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
        Assert.assertTrue(vcMatcher.find(), "Missing android_version_code in canonical-facts.json");
        Assert.assertTrue(verMatcher.find(), "Missing release_version in canonical-facts.json");
        int expectedVc = Integer.parseInt(vcMatcher.group(1));
        Assert.assertTrue(expectedVc >= 28, "Expected monotonic versionCode >= 28, got " + expectedVc);
        Assert.assertTrue(manifest.contains("android:versionCode=\"" + expectedVc + "\""), manifest);
        Assert.assertTrue(manifest.contains("android:versionName=\"" + verMatcher.group(1) + "\""), manifest);
        Assert.assertFalse(CompanionHudAlerts.emitsSigwinch());
        Assert.assertFalse(LeaseStepSummaryFormatter.emitsSigwinch());
    }

    @Test
    public void liveHudAndApprovalSheetCallTheHelpers() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assert.assertTrue(main.contains("onCompanionHud"));
        Assert.assertTrue(main.contains("onMobileOverlay"));
        Assert.assertTrue(main.contains("CompanionHudAlerts.formatPillBar"));
        Assert.assertTrue(main.contains("MobileOverlayInspectors.formatPillBar"));
        Assert.assertTrue(main.contains("MobileOverlayInspectors.formatInspectorSheet"));
        Assert.assertTrue(main.contains("OverlayInspectorSheet.show"));
        Assert.assertTrue(main.contains("maybeOpenOverlayInspector"));
        Assert.assertTrue(main.contains("OverlayPillComposer.compose"));
        Assert.assertTrue(main.contains("statusPillOverlay.show"));
        Assert.assertFalse(main.contains("leasePillVisible = false;\n        companionPillVisible = true"));
        String approvalSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/AguiInterruptApprovalSheet.java");
        Assert.assertTrue(approvalSheet.contains("LeaseStepSummaryFormatter.fromInterrupt"));
        Assert.assertTrue(approvalSheet.contains("Show full argv"));
        Assert.assertTrue(approvalSheet.contains("Hide full argv"));
        Assert.assertTrue(approvalSheet.contains("dismissOpen();"));
        Assert.assertTrue(approvalSheet.contains("interrupt.payloadSha256()"));
        Assert.assertTrue(approvalSheet.contains("Typeface.MONOSPACE"));
        Assert.assertTrue(approvalSheet.contains("verifyInterruptDigest"));
        Assert.assertTrue(approvalSheet.contains("emitsSigwinch()"));
        Assert.assertFalse(approvalSheet.contains("new ScrollView("));
        Assert.assertFalse(approvalSheet.contains("MAX_COMMAND_ECHO_SUMMARY_CHARS"));
        Assert.assertFalse(AguiInterruptApprovalSheet.emitsSigwinch());
        Assert.assertEquals(StatusPillOverlay.formatQuotaBadge(-32003), CompanionHudAlerts.PILL_ACP_QUOTA);
        String client = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assert.assertTrue(client.contains("TYPE_COMPANION_HUD"));
        Assert.assertTrue(client.contains("CompanionHudAlerts.parseStatusJson"));
        Assert.assertTrue(client.contains("MobileOverlayInspectors.parseStatusJson"));
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
        Assert.assertTrue(client.contains("transportRetry.onHealthy"));
        String overlay =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/StatusPillOverlay.java");
        Assert.assertTrue(overlay.contains("emitsSigwinch()"));
        Assert.assertTrue(overlay.contains("return false;"));
        String inspectorSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/OverlayInspectorSheet.java");
        Assert.assertTrue(inspectorSheet.contains("MobileOverlayInspectors.formatInspectorSheet"));
        Assert.assertTrue(inspectorSheet.contains("wrapBottomSheetCardInScrollView"));
        Assert.assertTrue(inspectorSheet.contains("styleBottomSheetWindow"));
        Assert.assertTrue(inspectorSheet.contains("emitsSigwinch()"));
        Assert.assertTrue(inspectorSheet.contains("overlayActionsDispatch"));
        Assert.assertTrue(inspectorSheet.contains("failClosedActionNote"));
        Assert.assertTrue(inspectorSheet.contains("overlayOpSentNote"));
        Assert.assertTrue(inspectorSheet.contains("sendOverlayOp"));
        Assert.assertTrue(inspectorSheet.contains("CHILD-STOP"));
        Assert.assertTrue(inspectorSheet.contains("SHADOW-RESTORE"));
        Assert.assertTrue(inspectorSheet.contains("RECOMPILE"));
        Assert.assertTrue(inspectorSheet.contains("LOOP-HALT"));
        Assert.assertFalse(inspectorSheet.contains("sheet.show()"));
        Assert.assertFalse(OverlayInspectorSheet.emitsSigwinch());
        Assert.assertEquals(MobileOverlayInspectors.formatInspectorSheet(null), "");
        Assert.assertTrue(MobileOverlayInspectors.overlayActionsDispatch());
        Assert.assertTrue(main.contains("sendOverlayOp"));
        Assert.assertTrue(main.contains("onOverlayOpResult"));
        Assert.assertTrue(inspectorSheet.contains("applyOpResult"));
        Assert.assertTrue(inspectorSheet.contains("public static boolean refresh"));
        Assert.assertFalse(main.contains("subordinate.cancel"));
        Assert.assertFalse(main.contains("workspace.shadow_restore"));
        Assert.assertTrue(client.contains("TYPE_OVERLAY_OP"));
        Assert.assertTrue(client.contains("sendOverlayOp"));
    }

    @Test
    public void showingOverlayInspectorIsNotRebuiltOnHudTick() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        int start = main.indexOf("public void onMobileOverlay");
        int end = main.indexOf("private void maybeOpenOverlayInspector");
        Assert.assertTrue(start >= 0 && end > start, main);
        String onMobileOverlay = main.substring(start, end);
        Assert.assertTrue(onMobileOverlay.contains("OverlayInspectorSheet.refresh"));
        Assert.assertFalse(onMobileOverlay.contains("maybeOpenOverlayInspector"));
        Assert.assertFalse(onMobileOverlay.contains("dismissOverlayInspectorIfShown();\n            maybeOpenOverlayInspector"));
        String inspectorSheet =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/OverlayInspectorSheet.java");
        Assert.assertTrue(inspectorSheet.contains("public static boolean refresh"));
        Assert.assertTrue(inspectorSheet.contains("liveActionNote"));
        Assert.assertTrue(inspectorSheet.contains("bindChips"));
        Assert.assertFalse(OverlayInspectorSheet.emitsSigwinch());
    }

    @Test
    public void overlaysClearOnDisconnectAndNeverFloatRawPttOrStopOverChrome() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assert.assertTrue(main.contains("clearTransientRemoteHudOverlays();"));
        Assert.assertFalse(main.contains("pttLp.bottomMargin = 160;"));
        int offlineStart = main.indexOf("public void onOfflineReconnecting");
        int offlineEnd = main.indexOf("public void onProtocolError");
        Assert.assertTrue(offlineStart >= 0 && offlineEnd > offlineStart);
        Assert.assertTrue(
                main.substring(offlineStart, offlineEnd).contains("clearTransientRemoteHudOverlays();"));

        String overlay =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/StatusPillOverlay.java");
        Assert.assertTrue(overlay.contains("pill.setSingleLine(true);"));
        Assert.assertTrue(overlay.contains("TextUtils.TruncateAt.END"));
        Assert.assertTrue(overlay.contains("TOP_BAR_CLEARANCE_DP"));

        String estop =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/EmergencyStopController.java");
        Assert.assertTrue(estop.contains("pill.setVisibility(View.GONE);"));
        Assert.assertTrue(estop.contains("TOP_BAR_CLEARANCE_DP"));

        String client =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assert.assertTrue(client.contains("manualReconnectRequested = true;"));
        Assert.assertTrue(client.contains("tryDiscoverLatestWssBeacon(ephemeralReconnect);"));
    }

    @Test
    public void keyDockUsesCrispVectorIconsForKeyboardClipboardAndModeSwitcher() throws Exception {
        String icons =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalVectorIcons.java");
        Assert.assertTrue(icons.contains("createKeyboardDrawable("));
        Assert.assertTrue(icons.contains("createClipboardPasteDrawable("));
        Assert.assertTrue(icons.contains("createComposerModeDrawable("));

        String dock =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/TerminalKeyDockController.java");
        Assert.assertTrue(dock.contains("TerminalVectorIcons.createKeyboardDrawable("));
        Assert.assertTrue(dock.contains("TerminalVectorIcons.createClipboardPasteDrawable("));
        Assert.assertTrue(dock.contains("TerminalVectorIcons.createComposerModeDrawable("));
        Assert.assertFalse(dock.contains("imeToggleBtn.setText("));
        Assert.assertFalse(dock.contains("linePasteBtn.setText("));
        Assert.assertFalse(dock.contains("inputModeToggleChip.setText("));

        String client =
                readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MtlsWsClient.java");
        Assert.assertTrue(client.contains("networkaddress.cache.negative.ttl"));
        Assert.assertTrue(client.contains("freshTarget.host.equalsIgnoreCase(effectiveHost)"));
    }

    @Test
    public void wave6CacheEpochAlertUsesToneRedZeroSigwinchAndWcagContrast() throws Exception {
        String main = readAndroidSource("src/main/java/io/shafthq/chaosterm/android/MainActivity.java");
        Assert.assertTrue(main.contains("lastOverlaySnapshot.cacheEpoch().isAlert()"), main);
        Assert.assertTrue(main.contains("CompanionHudAlerts.TONE_RED"), main);
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
        for (ThemePalette pal : new ThemePalette[] {ThemePalette.DARK, ThemePalette.LIGHT}) {
            double ratio = contrastRatio(pal.red, pal.redTint);
            Assert.assertTrue(
                    ratio >= 4.5,
                    "TONE_RED pill contrast " + ratio + " < 4.5 in " + (pal.isLight ? "LIGHT" : "DARK"));
        }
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
