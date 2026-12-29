package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.SessionActionsSheetModel.ActionKind;
import io.shafthq.chaosterm.android.SessionActionsSheetModel.ActionSink;
import io.shafthq.chaosterm.android.SessionActionsSheetModel.ActionSpec;
import io.shafthq.chaosterm.android.SessionActionsSheetModel.TerminateTapOutcome;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import io.shafthq.chaosterm.android.caliber.CaliberTerminalMotion;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM E2E behavioral and contract verification suite for the unified single-sheet Caliber v2.1
 * Session Actions Menu (#325) and Launcher-Name/Caliber UX alignment (#314).
 */
public final class SessionActionsSheetBehaviorTest {

    @Test
    public void testRunningSessionExposesExactOneLevelActionsAndZeroNestedDialog() {
        TerminalSessionModel running =
                new TerminalSessionModel(
                        "sess-run-1",
                        "build-agent-1234abcd",
                        "tmux",
                        "~/projects/chaos-terminal",
                        "/bin/bash",
                        true,
                        0,
                        false);

        SessionActionsSheetModel model = SessionActionsSheetModel.forSession(running, null);
        Assertions.assertThat(model.headerTitle()).isEqualTo("build-agent");
        Assertions.assertThat(model.metadataLine())
                .isEqualTo("Running \u00B7 tmux \u00B7 ~/projects/chaos-terminal");
        Assertions.assertThat(model.dismissesImeOnOpen()).isTrue();
        Assertions.assertThat(model.launchesNestedDialog()).isFalse();
        Assertions.assertThat(model.destructiveDividerIndex()).isEqualTo(2);

        List<ActionSpec> actions = model.actions();
        Assertions.assertThat(actions).hasSize(4);
        Assertions.assertThat(actions.stream().map(a -> a.kind).toList())
                .containsExactly(
                        ActionKind.RENAME,
                        ActionKind.DETACH,
                        ActionKind.TERMINATE,
                        ActionKind.CANCEL);
        Assertions.assertThat(actions.stream().map(a -> a.title).toList())
                .containsExactly("Rename", "Detach", "Terminate", "Cancel");
        Assertions.assertThat(actions.get(0).subtitle)
                .isEqualTo("Change session title across devices");
        Assertions.assertThat(actions.get(1).subtitle)
                .isEqualTo("Hide from phone; keep running on workstation");
        Assertions.assertThat(actions.get(2).subtitle)
                .isEqualTo("Stop process on workstation");
        for (ActionSpec spec : actions) {
            Assertions.assertThat(spec.minHeightDp)
                    .isGreaterThanOrEqualTo(CaliberTerminalMotion.FittsHitTargetGuard.ANDROID_MIN_DP);
        }

        // Custom session name overrides default displayTitle in header
        SessionActionsSheetModel customModel =
                SessionActionsSheetModel.forSession(running, "Release Pipeline");
        Assertions.assertThat(customModel.headerTitle()).isEqualTo("Release Pipeline");

        // Running local: on-device shell omits Detach (in-process shell cannot detach to workstation)
        TerminalSessionModel localRunning =
                new TerminalSessionModel(
                        "local:7",
                        "Local Shell",
                        "LOCAL",
                        "/data/user/0/files",
                        "/system/bin/sh",
                        true,
                        0,
                        false);
        SessionActionsSheetModel localModel =
                SessionActionsSheetModel.forSession(localRunning, null);
        Assertions.assertThat(localModel.isLocalSession()).isTrue();
        Assertions.assertThat(localModel.actions().stream().map(a -> a.kind).toList())
                .containsExactly(ActionKind.RENAME, ActionKind.TERMINATE, ActionKind.CANCEL);
        Assertions.assertThat(localModel.destructiveDividerIndex()).isEqualTo(1);
        Assertions.assertThat(localModel.actions().get(1).subtitle)
                .isEqualTo("Stop local shell on this device");
        List<String> localEvents = new ArrayList<>();
        ActionSink localSink = recordingSink(localEvents, new AtomicInteger());
        Assertions.assertThat(localModel.dispatch(ActionKind.DETACH, 1_000L, localSink)).isFalse();
        Assertions.assertThat(localEvents).isEmpty();
    }

    @Test
    public void testExitedSessionExposesRenameRemoveExitedAndCancel() {
        TerminalSessionModel exited =
                new TerminalSessionModel(
                        "sess-exit-1",
                        "ci-worker",
                        "HEADLESS",
                        "~/logs",
                        "tmux",
                        false,
                        0,
                        false);

        SessionActionsSheetModel model = SessionActionsSheetModel.forSession(exited, "");
        Assertions.assertThat(model.headerTitle()).isEqualTo("ci-worker");
        Assertions.assertThat(model.metadataLine()).isEqualTo("Exited \u00B7 ~/logs");
        Assertions.assertThat(model.destructiveDividerIndex()).isEqualTo(1);

        List<ActionSpec> actions = model.actions();
        Assertions.assertThat(actions).hasSize(3);
        Assertions.assertThat(actions.stream().map(a -> a.kind).toList())
                .containsExactly(ActionKind.RENAME, ActionKind.REMOVE_EXITED, ActionKind.CANCEL);
        Assertions.assertThat(actions.stream().map(a -> a.title).toList())
                .containsExactly("Rename", "Remove exited session", "Cancel");
        for (ActionSpec spec : actions) {
            Assertions.assertThat(spec.minHeightDp).isGreaterThanOrEqualTo(48);
        }

        List<String> events = new ArrayList<>();
        ActionSink sink = recordingSink(events, new AtomicInteger());
        // Detach and Terminate are no-ops for exited sessions
        Assertions.assertThat(model.dispatch(ActionKind.DETACH, 1_000L, sink)).isFalse();
        Assertions.assertThat(model.onTerminateTap(1_000L))
                .isEqualTo(TerminateTapOutcome.IGNORED_NOT_RUNNING);
        // Remove exited session fires in 1 tap
        Assertions.assertThat(model.dispatch(ActionKind.REMOVE_EXITED, 1_000L, sink)).isTrue();
        Assertions.assertThat(events).containsExactly("remove_exited:sess-exit-1");
    }

    @Test
    public void testOneTapDetachAndTwoTapTerminateWithFourSecondAutoReset() {
        TerminalSessionModel running =
                new TerminalSessionModel(
                        "sess-live-42",
                        "agent-main",
                        "HEADLESS",
                        "~/repo",
                        "tmux",
                        true,
                        0,
                        false);
        SessionActionsSheetModel model = SessionActionsSheetModel.forSession(running, null);
        List<String> events = new ArrayList<>();
        AtomicInteger armedCount = new AtomicInteger(0);
        ActionSink sink = recordingSink(events, armedCount);

        // 1. Detach fires stopSession(sid, false) in 1 tap
        Assertions.assertThat(model.dispatch(ActionKind.DETACH, 10_000L, sink)).isTrue();
        Assertions.assertThat(events).containsExactly("detach:sess-live-42");
        events.clear();

        // 2. Terminate tap 1 arms in-place without terminating
        Assertions.assertThat(model.dispatch(ActionKind.TERMINATE, 20_000L, sink)).isFalse();
        Assertions.assertThat(armedCount.get()).isEqualTo(1);
        Assertions.assertThat(events).isEmpty();
        Assertions.assertThat(model.isTerminateArmed(20_000L)).isTrue();
        Assertions.assertThat(model.isTerminateArmed(23_999L)).isTrue();
        Assertions.assertThat(SessionActionsSheetModel.terminateTitle(true))
                .isEqualTo("Tap again to terminate");

        // 3. Auto-reset cleanly at >= 4,000ms without firing terminate
        Assertions.assertThat(model.isTerminateArmed(24_000L)).isFalse();
        Assertions.assertThat(SessionActionsSheetModel.terminateTitle(false))
                .isEqualTo("Terminate");

        // 4. Tap after 4s expiry re-arms instead of firing terminate
        Assertions.assertThat(model.dispatch(ActionKind.TERMINATE, 25_000L, sink)).isFalse();
        Assertions.assertThat(armedCount.get()).isEqualTo(2);
        Assertions.assertThat(events).isEmpty();
        Assertions.assertThat(model.isTerminateArmed(26_500L)).isTrue();

        // 5. Second tap within 4s fires terminate and resets arm state
        Assertions.assertThat(model.dispatch(ActionKind.TERMINATE, 26_500L, sink)).isTrue();
        Assertions.assertThat(events).containsExactly("terminate:sess-live-42");
        Assertions.assertThat(model.isTerminateArmed(26_600L)).isFalse();

        // 6. Rename and Cancel clear any armed state
        Assertions.assertThat(model.dispatch(ActionKind.TERMINATE, 30_000L, sink)).isFalse();
        Assertions.assertThat(model.isTerminateArmed(30_500L)).isTrue();
        Assertions.assertThat(model.dispatch(ActionKind.CANCEL, 30_600L, sink)).isTrue();
        Assertions.assertThat(model.isTerminateArmed(30_600L)).isFalse();
        Assertions.assertThat(events).containsExactly("terminate:sess-live-42", "cancel");
    }

    @Test
    public void testCaliberV21ContrastFittsAndZeroStockGreyOrTealTokens() {
        // Dark surface #162033, scrim #0F172A, border #64748B (>= 3.0:1 SC 1.4.11), divider #334155
        Assertions.assertThat(SessionActionsSheetModel.surfaceColor(false)).isEqualTo(0xFF162033);
        Assertions.assertThat(SessionActionsSheetModel.DARK_SCRIM_RGB).isEqualTo(0xFF0F172A);
        Assertions.assertThat(SessionActionsSheetModel.borderColor(false)).isEqualTo(0xFF64748B);
        Assertions.assertThat(SessionActionsSheetModel.dividerColor(false)).isEqualTo(0xFF334155);
        Assertions.assertThat(SessionActionsSheetModel.surfaceColor(true)).isEqualTo(0xFFFFFFFF);
        Assertions.assertThat(SessionActionsSheetModel.borderColor(true)).isEqualTo(0xFFCBD5E1);
        Assertions.assertThat(SessionActionsSheetModel.destructiveFillColor(false, true))
                .isEqualTo(0xFFC4162A);
        Assertions.assertThat(SessionActionsSheetModel.destructiveTextColor(false, true))
                .isEqualTo(0xFFFFFFFF);

        // WCAG 2.2 SC 1.4.11 (>= 3.0:1) border contrast & AA (>= 4.5:1) text contrast
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.DARK_BORDER_ARGB,
                                SessionActionsSheetModel.DARK_SCRIM_RGB))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.DARK_BORDER_ARGB,
                                SessionActionsSheetModel.DARK_SURFACE_ARGB))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(
                        contrastRatio(
                                CaliberTerminalComponents.DARK_INK,
                                SessionActionsSheetModel.DARK_SURFACE_ARGB))
                .isGreaterThanOrEqualTo(4.5d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.DESTRUCTIVE_ARM_TEXT_ARGB,
                                SessionActionsSheetModel.DESTRUCTIVE_ARM_FILL_ARGB))
                .isGreaterThanOrEqualTo(4.5d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.destructiveTextColor(false, false),
                                SessionActionsSheetModel.DARK_SURFACE_ARGB))
                .isGreaterThanOrEqualTo(4.5d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.destructiveTextColor(true, false),
                                SessionActionsSheetModel.LIGHT_SURFACE_ARGB))
                .isGreaterThanOrEqualTo(4.5d);
        // SC 1.4.11 (>= 3.0:1) for dark/light armed borders and unarmed destructive accent bar
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.destructiveBorderColor(false, true),
                                SessionActionsSheetModel.DARK_SURFACE_ARGB))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.destructiveAccentBarColor(false),
                                SessionActionsSheetModel.destructiveFillColor(false, false)))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(
                        contrastRatio(
                                SessionActionsSheetModel.destructiveAccentBarColor(true),
                                SessionActionsSheetModel.destructiveFillColor(true, false)))
                .isGreaterThanOrEqualTo(3.0d);
        Assertions.assertThat(SessionActionsSheetModel.MIN_FITTS_TARGET_DP)
                .isGreaterThanOrEqualTo(48);
    }

    @Test
    public void testZeroNestedStockDialogsImeAutoDismissAndAppleContractParity() throws Exception {
        String drawer = readSource("android-app/src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java");
        String copyCtrl = readSource("android-app/src/main/java/io/shafthq/chaosterm/android/TerminalCopySheetController.java");
        String modelSrc = readSource("android-app/src/main/java/io/shafthq/chaosterm/android/SessionActionsSheetModel.java");
        String swiftSrc = readSource("apple-client/CaliberTerminalKit/Sources/CaliberTerminalMotionAndComponents.swift");
        String swiftTestSrc = readSource("apple-client/CaliberTerminalKit/Tests/CaliberTerminalKitTests/CaliberTerminalKitTests.swift");

        // Zero stock #424242 grey or #80CBC4 Android default teal anywhere in session-action surfaces
        for (String src : List.of(drawer, copyCtrl, modelSrc, swiftSrc)) {
            String upper = src.toUpperCase(java.util.Locale.ROOT);
            Assertions.assertThat(upper).doesNotContain("424242");
            Assertions.assertThat(upper).doesNotContain("80CBC4");
        }

        // VerticalTabDrawerView delegates directly to unified sheet (zero AlertDialog / Theme_Material_Dialog_Alert)
        Assertions.assertThat(drawer).doesNotContain("Theme_Material_Dialog_Alert");
        Assertions.assertThat(drawer).doesNotContain("Theme_Material_Light_Dialog_Alert");
        Assertions.assertThat(drawer).doesNotContain("\"Rename Session\"");
        Assertions.assertThat(drawer).doesNotContain("\"Close Session\"");
        Assertions.assertThat(drawer).contains("callback.onSessionActionsRequested(session);");

        // TerminalCopySheetController routes showStopSessionDialog -> showSessionActionsSheet (zero nested modal)
        String stopBody = extractBracedBlock(copyCtrl, "void\\s+showStopSessionDialog\\s*\\([^)]*\\)");
        Assertions.assertThat(stopBody).contains("showSessionActionsSheet(session);");
        Assertions.assertThat(stopBody).doesNotContain("AlertDialog");
        Assertions.assertThat(stopBody).doesNotContain("Kill Terminal");
        Assertions.assertThat(stopBody).doesNotContain("Detach Only");

        String actionsBody = extractBracedBlock(copyCtrl, "void\\s+showSessionActionsSheet\\s*\\([^)]*\\)");
        Assertions.assertThat(actionsBody).contains("dismissSoftKeyboardBeforeModal();");
        Assertions.assertThat(actionsBody).contains("SOFT_INPUT_STATE_ALWAYS_HIDDEN");
        Assertions.assertThat(actionsBody).contains("resolveBottomSystemInsetPx");
        Assertions.assertThat(actionsBody).contains("CaliberTerminalMotion.ConfirmPulse.apply(");
        Assertions.assertThat(actionsBody).contains("wsClient.stopSession(sid, false);");
        Assertions.assertThat(actionsBody).contains("wsClient.stopSession(sid, true);");
        Assertions.assertThat(actionsBody).contains("TERMINATE_ARM_TIMEOUT_MS");
        Assertions.assertThat(actionsBody).doesNotContain("AlertDialog");

        String renameBody = extractBracedBlock(copyCtrl, "void\\s+showRenameChatDialog\\s*\\([^)]*\\)");
        Assertions.assertThat(renameBody).doesNotContain("newThemedAlertDialogBuilder");
        Assertions.assertThat(renameBody).doesNotContain("AlertDialog");
        Assertions.assertThat(renameBody).contains("SOFT_INPUT_STATE_VISIBLE");
        Assertions.assertThat(renameBody).contains("Close rename session dialog");

        // Apple SwiftTerm CaliberTerminalKit contract parity check
        for (String marker :
                List.of(
                        "enum CaliberSessionActionKind",
                        "struct CaliberSessionActionsSheetModel",
                        "terminateArmTimeoutSeconds: Double = 4.0",
                        "dismissesImeOnOpen: Bool = true",
                        "launchesNestedDialog: Bool = false",
                        "destructiveArmFillHex = \"#C4162A\"",
                        "Tap again to terminate",
                        "Remove exited session",
                        "Hide from phone; keep running on workstation")) {
            Assertions.assertThat(swiftSrc).as("Swift parity missing %s", marker).contains(marker);
        }
        Assertions.assertThat(swiftTestSrc).contains("testUnifiedSessionActionsSheetContractParity");
    }

    private static ActionSink recordingSink(List<String> events, AtomicInteger armedCount) {
        return new ActionSink() {
            @Override
            public void onRename(TerminalSessionModel session) {
                events.add("rename:" + session.sessionId());
            }

            @Override
            public void onDetach(String sessionId) {
                events.add("detach:" + sessionId);
            }

            @Override
            public void onTerminate(String sessionId) {
                events.add("terminate:" + sessionId);
            }

            @Override
            public void onRemoveExited(String sessionId) {
                events.add("remove_exited:" + sessionId);
            }

            @Override
            public void onCancel() {
                events.add("cancel");
            }

            @Override
            public void onTerminateArmed() {
                armedCount.incrementAndGet();
            }
        };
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

    private static String readSource(String relPath) throws Exception {
        Path p = Path.of(relPath);
        if (!Files.exists(p)) {
            p = Path.of("..").resolve(relPath);
        }
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    private static String extractBracedBlock(String src, String signatureRegex) {
        Matcher m = Pattern.compile(signatureRegex).matcher(src);
        Assertions.assertThat(m.find()).as("Method signature not found: %s", signatureRegex).isTrue();
        int open = src.indexOf('{', m.end());
        Assertions.assertThat(open).isGreaterThan(0);
        int depth = 1;
        int i = open + 1;
        while (i < src.length() && depth > 0) {
            char c = src.charAt(i++);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
            }
        }
        return src.substring(m.start(), i);
    }
}
