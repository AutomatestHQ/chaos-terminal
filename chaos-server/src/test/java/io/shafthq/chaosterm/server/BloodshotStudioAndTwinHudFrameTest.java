package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class BloodshotStudioAndTwinHudFrameTest {

    @Test
    public void sanitizePreservesZwjAndStripsAnsiCsiOscBidiAndControls() {
        String dirty = "celadon\u001B[31mRED\u001B[0m\u001B]52;c;AAAA\u0007\u001B]0;t\u001B\\"
                + "\u009B32mG\u009D52;c;BBBB\u009C\u001B\u202E\u2066\u061C\u0085\u007F\u200D_v1\r\n";

        String clean = BloodshotStudioAndTwinHudFrame.sanitizeTerminalTextPreservingZwj(dirty);

        assertThat(clean).isEqualTo("celadonREDG\u200D_v1");
        assertThat(clean).contains("\u200D");
        assertThat(clean).doesNotContain("\u001B", "\u009B", "\u009D", "\u0007", "\u0085", "\u007F",
                "\u202E", "\u2066", "\u061C", "\r", "\n", "AAAA", "BBBB", "31m");
    }

    @Test
    public void sanitizeStripsUnterminatedOscAndRejectsNull() {
        assertThat(BloodshotStudioAndTwinHudFrame.sanitizeTerminalTextPreservingZwj("ok\u001B]52;c;leaked"))
                .isEqualTo("ok");
        assertThatThrownBy(() -> BloodshotStudioAndTwinHudFrame.sanitizeTerminalTextPreservingZwj(null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> BloodshotStudioAndTwinHudFrame.formatHudLine(null, 0, 0.0, true, 100, 80, true))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    public void formatHealthyUsesThemeAccentAndNeverLegacySapphire() {
        String legacy = "005" + "596";
        String darkHud = BloodshotStudioAndTwinHudFrame.formatHudLine("celadon", 0, 0.4, true, 3120, 96, true);
        String lightHud = BloodshotStudioAndTwinHudFrame.formatHudLine("celadon", 0, -5.0, true, 4740, 96, false);

        assertThat(darkHud)
                .contains(BloodshotStudioAndTwinHudFrame.BG_OBSIDIAN)
                .contains(BloodshotStudioAndTwinHudFrame.FG_OK_DARK)
                .contains("QA:30/30")
                .contains("TWIN:MM-OK")
                .contains("DRIFT:0.4ms")
                .contains("VRAM:3120/4740M");
        assertThat(darkHud.toLowerCase(Locale.ROOT)).doesNotContain(legacy);

        assertThat(lightHud)
                .contains(BloodshotStudioAndTwinHudFrame.FG_OK_LIGHT)
                .contains("QA:30/30")
                .contains("DRIFT:-5.0ms")
                .contains("VRAM:4740/4740M");
    }

    @Test
    public void formatMarksUnhealthyForLintDriftBilabialAndVramBounds() {
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 2, 1.0, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT).contains("QA:FAIL(2)");
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", -1, 0.0, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT).contains("QA:FAIL(-1)");
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, 5.1, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, -5.1, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, Double.NaN, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, Double.POSITIVE_INFINITY, true, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, 0.0, false, 1000, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT).contains("TWIN:MM-GAP");
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, 0.0, true, 4741, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
        assertThat(BloodshotStudioAndTwinHudFrame.formatHudLine("s", 0, 0.0, true, -1, 96, true))
                .contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);
    }

    @Test
    public void formatClampsWidthToMinimum28AndPreservesSurrogatePairs() {
        String clamped44 = BloodshotStudioAndTwinHudFrame.formatHudLine("twin", 2, 1.0, false, 4900, 44, false);
        assertThat(clamped44).hasSize(44).contains(BloodshotStudioAndTwinHudFrame.FG_ALERT);

        String clampedMin = BloodshotStudioAndTwinHudFrame.formatHudLine("twin", 0, 0.0, true, 100, 5, true);
        assertThat(clampedMin).hasSize(28);

        // Prefix "[#0F172A|#4ADE32] " is 18 chars; 9 ASCII 'a' -> index 26, surrogate pair at 27..28.
        String scene = "aaaaaaaaa\uD83D\uDE00tail";
        String clamped = BloodshotStudioAndTwinHudFrame.formatHudLine(scene, 0, 0.0, true, 100, 28, true);
        assertThat(clamped).hasSize(27);
        assertThat(Character.isHighSurrogate(clamped.charAt(clamped.length() - 1))).isFalse();
        assertThat(clamped.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(BloodshotStudioAndTwinHudFrame.MAX_HUD_BYTES);

        // Trailing ZWJ at clamp boundary is trimmed and DCS/APC/PM/SOS payloads are stripped.
        String zwjScene = "aaaaaaaaa\u200Dtail";
        String zwjClamped = BloodshotStudioAndTwinHudFrame.formatHudLine(zwjScene, 0, 0.0, true, 100, 28, true);
        assertThat(zwjClamped.endsWith("\u200D")).isFalse();

        String dcsDirty = "ok\u001BP+q544e\u001B\\\u001B_apc\u001B\\\u001B^pm\u001B\\\u001BXsos\u001B\\\u0090dcs8\u009C\u2028\u2029!";
        assertThat(BloodshotStudioAndTwinHudFrame.sanitizeTerminalTextPreservingZwj(dcsDirty)).isEqualTo("ok!");

        // Wide multibyte column input truncates safely at UTF-8 byte cap without throwing.
        String wideMultibyte = BloodshotStudioAndTwinHudFrame.formatHudLine(
                "\u4E2D".repeat(7000), 0, 0.0, true, 100, 8000, true);
        assertThat(wideMultibyte.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(BloodshotStudioAndTwinHudFrame.MAX_HUD_BYTES);
    }
}
