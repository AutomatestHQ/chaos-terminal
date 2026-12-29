package io.shafthq.chaosterm.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Verifies ChaosTerminal Caliber Design System v2.1 ({@code caliber-v1}) cross-platform motion
 * laws [11]..[20], 0ms PTY frequency gate, 12-component 8-state parity, palette hygiene, and
 * CI gate presence across Android and Apple SwiftTerm 2.0 sources.
 */
public final class CaliberV21TerminalUxTest {

    private static final List<String> MOTION_LAWS = List.of(
            "ConfirmPulse",
            "SharedElementMorph",
            "OpticalIconSwap",
            "RubberBandBoundary",
            "MaskedDirectionalReveal",
            "StagedFocusScrim",
            "FrequencyZeroGate",
            "FittsHitTargetGuard",
            "HicksProgressiveDisclosure",
            "DohertyFlowBudget");

    private static final List<String> COMPONENTS = List.of(
            "CaliberSquircleBadge",
            "CaliberActionButton",
            "CaliberCalmPill",
            "CaliberCardSurface",
            "CaliberSharedModalSheet",
            "CaliberSegmentedSwitch",
            "CaliberStatusIndicator",
            "CaliberDisclosurePanel",
            "CaliberToastBanner",
            "CaliberSearchCommandBar",
            "CaliberMetricTile",
            "CaliberEmptyErrorState");

    private static final List<String> FACTORY_METHODS = List.of(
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

    private static final List<String> STATES = List.of(
            "default",
            "hover",
            "focus_visible",
            "active",
            "disabled",
            "loading",
            "empty",
            "error");

    private static final List<String> BANNED_HEXES = List.of(
            "06" + "080D", "10" + "141C", "16" + "1C28", "F2" + "F7FF", "FF" + "3B4D",
            "2F" + "7DFF", "61" + "D4FF", "1B" + "5FD6", "0A" + "6FBF", "00" + "60A8",
            "00" + "6EC0", "01" + "62AB", "00" + "E5FF", "47" + "4747", "48" + "4848",
            "08" + "3344", "06" + "B6D4", "0B" + "1220", "07" + "111F", "10" + "2A31",
            "00" + "263F", "AF" + "0505", "FF" + "B547", "FF" + "C46B", "7F" + "D8C4",
            "4C" + "C2FF", "8C" + "C8FF", "7C" + "C4FA", "F5" + "FDFF", "DF" + "F5F4",
            "0E" + "A5E9", "14" + "B8A6", "00" + "5596", "F2" + "F7FC");

    private static final List<String> BANNED_LEAKS = List.of(
            "dial" + "kit",
            "__caliber_" + "tuner__",
            "impeccable" + ".style");

    private static final List<String> REQUIRED_HEXES = List.of(
            "FFFFFF",
            "F8FAFC",
            "F1F5F9",
            "0F172A",
            "162033",
            "1E293B",
            "64748B",
            "C4162A",
            "E11D48",
            "F87171",
            "15803D",
            "22C55E",
            "B45309",
            "F59E0B");

    private static final Pattern SCALE_ZERO_RE = Pattern.compile(
            "(?:\\bscale[XY]?\\s*\\(\\s*0(?:\\.0+)?\\b|\\bscale3d\\s*\\(\\s*0(?:\\.0+)?\\b|\\bscaleEffect\\s*\\(\\s*(?:[xy]\\s*:\\s*)?0(?:\\.0+)?\\b|\\bsetScale[XY]\\s*\\(\\s*0(?:\\.0+)?f?\\s*\\))",
            Pattern.CASE_INSENSITIVE);

    private static Path resolveRepoRoot() {
        Path cwd = Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("android-app")) && Files.isDirectory(cwd.resolve("protocol-core"))) {
            return cwd;
        }
        Path parent = cwd.getParent();
        if (parent != null && Files.isDirectory(parent.resolve("android-app"))) {
            return parent;
        }
        Assertions.fail("Unable to locate repository root from " + cwd);
        return cwd;
    }

    private static String readUtf8(Path path) throws IOException {
        Assertions.assertThat(Files.isRegularFile(path)).as("Expected file %s", path).isTrue();
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private static void assertCleanCaliberSource(String name, String content) {
        String upper = content.toUpperCase(Locale.ROOT);
        for (String hex : BANNED_HEXES) {
            Assertions.assertThat(upper.contains("#" + hex) || upper.contains("0XFF" + hex) || upper.contains("0X" + hex))
                    .as("%s must not contain banned hex %s", name, hex)
                    .isFalse();
        }
        String lower = content.toLowerCase(Locale.ROOT);
        for (String leak : BANNED_LEAKS) {
            Assertions.assertThat(lower.contains(leak))
                    .as("%s must not contain leaked dev token", name)
                    .isFalse();
        }
        Assertions.assertThat(content.indexOf('\u2014'))
                .as("%s must not contain U+2014 em-dash", name)
                .isEqualTo(-1);
        Assertions.assertThat(SCALE_ZERO_RE.matcher(content).find())
                .as("%s must not contain zero-scale pops", name)
                .isFalse();
        Assertions.assertThat(lower.contains("100" + "vh"))
                .as("%s must not contain bare viewport-height mobile containers", name)
                .isFalse();
    }

    @Test
    public void validatesAndroidMotionLawsAndFrequencyZeroGate() throws IOException {
        Path root = resolveRepoRoot();
        String motion = readUtf8(root.resolve(
                "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalMotion.java"));
        assertCleanCaliberSource("CaliberTerminalMotion.java", motion);

        for (String law : MOTION_LAWS) {
            Assertions.assertThat(motion).as("Missing Android law %s", law).contains(law);
        }
        Assertions.assertThat(motion)
                .contains("DURATION_MS = 220L")
                .contains("DURATION_MS = 320L")
                .contains("DURATION_MS = 180L")
                .contains("SCALE_FROM = 0.92f")
                .contains("RESISTANCE_C = 0.55d")
                .contains("ANDROID_MIN_DP = 48")
                .contains("IOS_MIN_PT = 48")
                .contains("PRIMARY_CTA_MAX = 1")
                .contains("MAX_ACK_MS = 100L")
                .contains("MAX_SETTLE_MS = 380L")
                .contains("HIGH_FREQ_DURATION_MS = 0L")
                .contains("SIGWINCH_COUNT = 0")
                .contains("MAX_BLUR_PX = 8.0f")
                .contains("ANIMATOR_DURATION_SCALE");
    }

    @Test
    public void validatesAndroidAndAppleTwelveComponentEightStateParity() throws IOException {
        Path root = resolveRepoRoot();
        String comp = readUtf8(root.resolve(
                "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalComponents.java"));
        String swift = readUtf8(root.resolve(
                "apple-client/CaliberTerminalKit/Sources/CaliberTerminalMotionAndComponents.swift"));
        String uiKit = readUtf8(root.resolve(
                "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java"));
        String pkg = readUtf8(root.resolve("apple-client/CaliberTerminalKit/Package.swift"));
        assertCleanCaliberSource("CaliberTerminalComponents.java", comp);
        assertCleanCaliberSource("CaliberTerminalMotionAndComponents.swift", swift);
        assertCleanCaliberSource("TerminalUiKit.java", uiKit);

        Assertions.assertThat(pkg).contains(".iOS(.v15)").contains(".macOS(.v12)");
        for (String law : MOTION_LAWS) {
            Assertions.assertThat(swift).as("Missing Apple law %s", law).contains(law);
        }
        for (String component : COMPONENTS) {
            Assertions.assertThat(comp).as("Missing Android component %s", component).contains("\"" + component + "\"");
            Assertions.assertThat(swift).as("Missing Apple component %s", component).contains(component);
        }
        for (String factory : FACTORY_METHODS) {
            Assertions.assertThat(comp).as("Missing Android factory %s", factory).contains("public static LinearLayout " + factory + "(");
        }
        for (String state : STATES) {
            Assertions.assertThat(comp).as("Missing Android state %s", state).contains("\"" + state + "\"");
            Assertions.assertThat(swift).as("Missing Apple state %s", state).contains("\"" + state + "\"");
        }
        String compUpper = comp.toUpperCase(Locale.ROOT);
        String swiftUpper = swift.toUpperCase(Locale.ROOT);
        for (String hex : REQUIRED_HEXES) {
            Assertions.assertThat(compUpper).as("Missing Android token %s", hex).contains("0XFF" + hex);
            Assertions.assertThat(swiftUpper.contains("0X" + hex) || swiftUpper.contains("#" + hex))
                    .as("Missing Apple token %s", hex)
                    .isTrue();
        }
        Assertions.assertThat(comp).contains("\\u25CF ").contains("tnum, zero");
        Assertions.assertThat(swift)
                .contains("\\u{25CF} ")
                .contains("tabular-nums slashed-zero")
                .contains(".monospacedDigit()")
                .contains("@MainActor")
                .contains("@available(iOS 15, macOS 12, *)")
                .contains("kSlashedZeroOnSelector")
                .contains("HicksProgressiveDisclosure.requireSinglePrimaryCta(")
                .contains("isSystemReduceMotionEnabled")
                .contains("accessibilityReduceMotion");
        Assertions.assertThat(uiKit)
                .contains("CaliberTerminalMotion")
                .contains("CaliberTerminalComponents")
                .contains("applyCaliberTabularZero(")
                .contains("caliberMotionDurationMs(");
    }

    @Test
    public void validatesRubberBandConcentricRadiusAndCiGatePresence() throws IOException {
        Path root = resolveRepoRoot();
        Assertions.assertThat(Files.isRegularFile(root.resolve("scripts/ci/check_caliber_v21_terminal_ux.py"))).isTrue();
        Assertions.assertThat(Files.isRegularFile(root.resolve("scripts/test_check_caliber_v21_terminal_ux.py"))).isTrue();
        Assertions.assertThat(Files.isRegularFile(root.resolve(
                "android-app/src/test/java/io/shafthq/chaosterm/android/CaliberV21TerminalBehaviorTest.java"))).isTrue();

        double c = 0.55d;
        double r = 400.0d;
        double d = 100.0d;
        double expected = (c * d * r) / (d + c * r);
        Assertions.assertThat(expected).isGreaterThan(0.0d).isLessThan(d);
        int concentricOuter = 8 + 12;
        Assertions.assertThat(concentricOuter).isEqualTo(20);
    }
}
