package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;
import org.testng.annotations.Test;

/**
 * Verifies {@code protocol-core} default terminal canvas constants and main sources
 * stay aligned with the Caliber v2.0 palette without legacy hex literals.
 */
public final class CaliberDefaultsRegressionTest {

    private static final List<String> BANNED_LEGACY_HEXES = List.of(
            "06080D",
            "10141C",
            "161C28",
            "F2F7FF",
            "FF3B4D",
            "2F7DFF",
            "61D4FF",
            "1B5FD6",
            "0A6FBF",
            "0060A8",
            "0162AB",
            "00E5FF",
            "474747",
            "484848"
    );

    @Test
    public void defaultCanvasConstantsMatchCaliberV2() {
        Assertions.assertThat(AnsiTerminalBuffer.DEFAULT_BG_ARGB).as("%s", "DEFAULT_BG_ARGB must be Caliber Stealth Obsidian").isEqualTo(0xFF0F172A);
        Assertions.assertThat(AnsiTerminalBuffer.DEFAULT_FG_ARGB).as("%s", "DEFAULT_FG_ARGB must be Caliber Calm Canvas white").isEqualTo(0xFFFFFFFF);
    }

    @Test
    public void protocolCoreMainSourcesContainNoBannedLegacyHexes() throws IOException {
        Path base = Path.of(System.getProperty("user.dir", "."));
        Path mainSrc = Files.isDirectory(base.resolve("src/main/java"))
                ? base.resolve("src/main/java")
                : base.resolve("protocol-core/src/main/java");
        Assertions.assertThat(Files.isDirectory(mainSrc)).as("%s", "Could not locate protocol-core/src/main/java from " + base).isTrue();

        List<String> hits = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(mainSrc)) {
            for (Path file : walk.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".java")).toList()) {
                String content = Files.readString(file, StandardCharsets.UTF_8).toUpperCase(Locale.ROOT);
                for (String hex : BANNED_LEGACY_HEXES) {
                    if (content.contains("#" + hex) || content.contains("0XFF" + hex) || content.contains("0X" + hex)) {
                        hits.add(mainSrc.relativize(file) + " -> " + hex);
                    }
                }
            }
        }
        Assertions.assertThat(hits.isEmpty()).as("%s", "Banned legacy hex literals found in protocol-core/src/main/java: " + hits).isTrue();
    }
}
